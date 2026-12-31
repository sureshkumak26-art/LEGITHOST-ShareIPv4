#!/usr/bin/env bash
# Read-only LEGITHOST gateway preflight. Does not change routes, firewall, sysctl or services.
set -uo pipefail

ROOT="\${APP_DIR:-$(cd "$(dirname "\${BASH_SOURCE[0]}")/.." && pwd -P)}"
ENV_FILE="$ROOT/.env"
WARNINGS=0
FAILURES=0

pass(){ printf '[PASS] %s\n' "$*"; }
warn(){ printf '[WARN] %s\n' "$*"; WARNINGS=$((WARNINGS+1)); }
fail(){ printf '[FAIL] %s\n' "$*"; FAILURES=$((FAILURES+1)); }
section(){ printf '\n===== %s =====\n' "$*"; }

# Read values without sourcing .env (never execute configuration as shell code).
env_value(){
  local key="$1"
  [[ -f "$ENV_FILE" ]] || return 0
  awk -v key="$key" '
    index($0, "=") {
      name=substr($0, 1, index($0, "=")-1)
      if (name == key) {
        value=substr($0, index($0, "=")+1)
        sub(/^[[:space:]]*/, "", value)
        sub(/[[:space:]]*$/, "", value)
        if (value ~ /^".*"$/ || value ~ /^'\''.*'\''$/) value=substr(value, 2, length(value)-2)
        print value
        exit
      }
    }' "$ENV_FILE"
}

is_true(){ [[ "\${1,,}" == "1" || "\${1,,}" == "true" || "\${1,,}" == "yes" ]]; }

section "LEGITHOST gateway preflight (READ ONLY)"
printf 'Project: %s\n' "$ROOT"
if [[ ! -f "$ROOT/main.py" || ! -f "$ROOT/shareipv4.py" ]]; then
  fail "Run from a LEGITHOST-ShareIPv4 checkout or set APP_DIR."
  exit 2
fi
if [[ -f "$ENV_FILE" ]]; then pass "Private .env file exists"; else warn "No .env file found"; fi

SHARE_ENABLED="$(env_value SHAREIPV4_ENABLED)"
PUBLIC_IP="$(env_value SHAREIPV4_PUBLIC_IPV4)"
PUBLIC_IF="$(env_value SHAREIPV4_INTERFACE)"
TARGET_CIDRS="$(env_value SHAREIPV4_ALLOWED_TARGET_CIDRS)"
TLS_ENABLED="$(env_value ATYRO_TLS_GATEWAY_ENABLED)"
CTRL_PORT="$(env_value ATYRO_PORT)"
CTRL_PORT="\${CTRL_PORT:-8080}"

section "Configuration"
printf 'SHAREIPV4_ENABLED=%s\n' "\${SHARE_ENABLED:-<unset>}"
printf 'SHAREIPV4_PUBLIC_IPV4=%s\n' "\${PUBLIC_IP:-<unset>}"
printf 'SHAREIPV4_INTERFACE=%s\n' "\${PUBLIC_IF:-<unset>}"
printf 'SHAREIPV4_ALLOWED_TARGET_CIDRS=%s\n' "\${TARGET_CIDRS:-<unset>}"
printf 'ATYRO_TLS_GATEWAY_ENABLED=%s\n' "\${TLS_ENABLED:-<unset>}"
printf 'ATYRO_PORT=%s\n' "$CTRL_PORT"

if is_true "$SHARE_ENABLED"; then
  fail "ShareIPv4 forwarding is ENABLED. This script cannot certify provider ingress or return routing."
else
  pass "ShareIPv4 forwarding is disabled (safe default)"
fi
if [[ -z "$PUBLIC_IP" || -z "$PUBLIC_IF" || -z "$TARGET_CIDRS" ]]; then
  warn "Public IPv4, interface, and/or target allowlist are not fully configured."
fi
if [[ "$TARGET_CIDRS" == *"0.0.0.0/0"* ]]; then
  fail "Target allowlist contains 0.0.0.0/0; this is unsafe."
fi
if [[ -n "$PUBLIC_IP" ]] && ! python3 - "$PUBLIC_IP" <<'PY' >/dev/null 2>&1
import ipaddress,sys
ipaddress.IPv4Address(sys.argv[1])
PY
then
  fail "SHAREIPV4_PUBLIC_IPV4 is not a valid IPv4 address."
fi

section "Interfaces and routes"
if command -v ip >/dev/null 2>&1; then
  ip -brief -4 address || true
  DEFAULT_IF="$(ip -4 route show default 2>/dev/null | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}')"
  printf 'Default route interface: %s\n' "\${DEFAULT_IF:-<none>}"
  if [[ -n "$PUBLIC_IF" ]]; then
    if ip link show dev "$PUBLIC_IF" >/dev/null 2>&1; then
      pass "Configured interface $PUBLIC_IF exists"
      if [[ -n "$PUBLIC_IP" ]] && ip -o -4 addr show dev "$PUBLIC_IF" | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "$PUBLIC_IP"; then
        pass "Configured public IPv4 is directly assigned to $PUBLIC_IF"
      else
        warn "Configured public IPv4 is not directly assigned to $PUBLIC_IF (could be provider NAT or a routed /32; provider confirmation required)."
      fi
    else
      fail "Configured interface $PUBLIC_IF does not exist."
    fi
  fi
else
  fail "iproute2 command 'ip' is missing."
fi

section "Public egress and forwarding"
if command -v curl >/dev/null 2>&1; then
  EGRESS_IP="$(curl -4fsS --connect-timeout 3 --max-time 6 https://api.ipify.org 2>/dev/null || true)"
  printf 'Observed public egress IPv4: %s\n' "\${EGRESS_IP:-<unavailable>}"
  if [[ -n "$PUBLIC_IP" && -n "$EGRESS_IP" && "$PUBLIC_IP" == "$EGRESS_IP" ]]; then
    pass "Configured public IPv4 matches egress IPv4"
  elif [[ -n "$PUBLIC_IP" && -n "$EGRESS_IP" ]]; then
    warn "Configured gateway IPv4 differs from egress IPv4. Confirm provider NAT/routed-IP design."
  else
    warn "Could not compare configured IPv4 with public egress."
  fi
else
  warn "curl is missing; public egress IP could not be checked."
fi
if [[ -r /proc/sys/net/ipv4/ip_forward ]]; then
  FORWARDING="$(cat /proc/sys/net/ipv4/ip_forward)"
  if [[ "$FORWARDING" == "1" ]]; then pass "IPv4 forwarding is enabled"; else warn "IPv4 forwarding is disabled"; fi
else
  warn "Could not read net.ipv4.ip_forward."
fi

section "Firewall tooling and ShareIPv4 rules"
if command -v nft >/dev/null 2>&1; then
  pass "nftables command is installed"
  if nft list table inet legithost_shareipv4 >/dev/null 2>&1; then
    pass "Dedicated inet legithost_shareipv4 table exists"
  else
    warn "Dedicated ShareIPv4 nftables table is not present (normal while forwarding is disabled)."
  fi
else
  if is_true "$SHARE_ENABLED"; then fail "nftables is missing while ShareIPv4 is enabled."; else warn "nftables is not installed."; fi
fi

section "Listeners and tunnel prerequisites"
if command -v ss >/dev/null 2>&1; then
  echo "Controller port listener:"
  ss -lntp "sport = :$CTRL_PORT" 2>/dev/null || true
  echo "TCP 443 listener (TLS gateway may need this port):"
  ss -lntp 'sport = :443' 2>/dev/null || true
  echo "UDP 51820 listener (WireGuard):"
  ss -lnup 'sport = :51820' 2>/dev/null || true
else
  warn "ss command is missing; listener conflicts could not be checked."
fi
if is_true "$TLS_ENABLED"; then
  if [[ -c /dev/net/tun ]]; then pass "TUN device exists for TLS gateway"; else fail "TLS gateway enabled but /dev/net/tun is missing."; fi
else
  pass "TLS gateway is disabled"
fi

section "Services"
for unit in legithost-controller.service legithost-worker.service; do
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$unit"; then
    pass "$unit is active"
  elif command -v systemctl >/dev/null 2>&1; then
    warn "$unit is not active"
  fi
done

section "External checks that this host cannot prove"
warn "Provider inbound TCP/UDP delivery to this IPv4/port range must be confirmed in the provider panel or by provider support."
warn "Target-node return routing (or a deliberately designed SNAT path) must be confirmed."
warn "Test an allocated port from a different internet connection before selling endpoints."

section "Summary"
printf 'Failures: %s | Warnings: %s\n' "$FAILURES" "$WARNINGS"
if (( FAILURES > 0 )); then
  echo "RESULT: NOT SAFE TO ENABLE ShareIPv4."
  exit 2
elif (( WARNINGS > 0 )); then
  echo "RESULT: REVIEW WARNINGS. Do not enable forwarding until provider ingress and return routing are verified."
  exit 1
else
  echo "RESULT: Local checks passed; external provider routing still requires an independent test."
fi
