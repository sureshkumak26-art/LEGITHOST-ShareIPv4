#!/usr/bin/env bash
# LEGITHOST ShareIPv4 one-click Ubuntu installer.
set -Eeuo pipefail

REPO_URL="https://github.com/sureshkumak26-art/LEGITHOST-ShareIPv4.git"
INSTALL_BRANCH="feature/one-click-installer"
SERVICE_USER="root"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo bash install.sh"
  exit 1
fi

echo "===== LEGITHOST ONE-CLICK INSTALLER ====="

ROOT=""
if [[ -f "$PWD/main.py" && -f "$PWD/shareipv4.py" ]]; then
  ROOT="$(pwd -P)"
elif [[ -f /root/LEGITHOST-ShareIPv4/main.py && -f /root/LEGITHOST-ShareIPv4/shareipv4.py ]]; then
  ROOT="/root/LEGITHOST-ShareIPv4"
else
  ROOT="/opt/legithost-shareipv4"
  if [[ ! -f "$ROOT/main.py" ]]; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y git ca-certificates
    git clone --branch "$INSTALL_BRANCH" --single-branch "$REPO_URL" "$ROOT"
  fi
fi

if [[ "$ROOT" == *" "* ]]; then
  echo "ERROR: Installation path must not contain spaces: $ROOT"
  exit 1
fi
cd "$ROOT"

# If this is the existing Git checkout, safely move to the installer branch.
# Never overwrite tracked local edits.
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  ORIGIN="$(git remote get-url origin 2>/dev/null || true)"
  if [[ "$ORIGIN" == *"sureshkumak26-art/LEGITHOST-ShareIPv4"* ]]; then
    if ! git diff --quiet || ! git diff --cached --quiet; then
      echo "ERROR: Tracked local edits detected. Commit or stash them before automatic update."
      exit 1
    fi
    cp -a main.py "main.py.before-oneclick-$(date +%Y%m%d-%H%M%S)"
    git fetch origin "$INSTALL_BRANCH"
    git checkout -B "$INSTALL_BRANCH" FETCH_HEAD
  fi
fi

for required in main.py shareipv4.py requirements.txt; do
  [[ -f "$required" ]] || { echo "ERROR: Missing $required in $ROOT"; exit 1; }
done

echo "[1/7] Installing Ubuntu prerequisites..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv python3-pip ca-certificates curl

echo "[2/7] Creating Python environment and installing requirements..."
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

echo "[3/7] Preparing private configuration..."
mkdir -p data
chmod 700 data
if [[ -f .env ]] && grep -Eiq '^SHAREIPV4_ENABLED=(true|1|yes)$' .env; then
  echo "ERROR: SHAREIPV4_ENABLED is true in the existing .env."
  echo "Disable it and verify the gateway network before installing."
  exit 1
fi

.venv/bin/python - <<'PY'
from pathlib import Path

path = Path(".env")
lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
managed = {
    "ATYRO_ENV": "production",
    "ATYRO_HOST": "0.0.0.0",
    "ATYRO_PORT": "8080",
    "ATYRO_DB_URL": "sqlite:///./data/atyro_controller.db",
    "ATYRO_NETWORK_AUTOCONFIG": "false",
    "ATYRO_TLS_GATEWAY_ENABLED": "false",
    "SHAREIPV4_ENABLED": "false",
    "SHAREIPV4_PORT_MIN": "20000",
    "SHAREIPV4_PORT_MAX": "59999",
    "SHAREIPV4_MAX_PER_CUSTOMER": "50",
}
seen = set()
out = []
for line in lines:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or "=" not in line:
        out.append(line)
        continue
    key = line.split("=", 1)[0].strip()
    if key in managed:
        if key in {"ATYRO_NETWORK_AUTOCONFIG", "ATYRO_TLS_GATEWAY_ENABLED", "SHAREIPV4_ENABLED"}:
            out.append(f"{key}={managed[key]}")
        else:
            out.append(line)
        seen.add(key)
    else:
        out.append(line)
for key, value in managed.items():
    if key not in seen:
        out.append(f"{key}={value}")
path.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
path.chmod(0o600)
PY

echo "[4/7] Checking integration and Python syntax..."
if ! grep -q 'install_shareipv4(' main.py; then
  if [[ -f scripts/enable_shareipv4.py ]]; then
    .venv/bin/python scripts/enable_shareipv4.py
  else
    echo "ERROR: ShareIPv4 router integration is missing."
    exit 1
  fi
fi
.venv/bin/python -m py_compile main.py shareipv4.py

PORT="$(awk -F= '$1=="ATYRO_PORT" {v=$2} END {gsub(/[ "\047]/,"",v); print v}' .env)"
[[ "$PORT" =~ ^[0-9]+$ ]] || { echo "ERROR: Invalid ATYRO_PORT in .env"; exit 1; }

if ! systemctl is-active --quiet legithost-controller.service && ss -ltnH "sport = :$PORT" 2>/dev/null | grep -q .; then
  echo "ERROR: TCP port $PORT is already in use by another process."
  ss -lntp "sport = :$PORT" || true
  exit 1
fi

echo "[5/7] Installing LEGITHOST systemd services..."
cat > /etc/systemd/system/legithost-controller.service <<UNIT
[Unit]
Description=LEGITHOST ShareIPv4 Controller and Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$ROOT
EnvironmentFile=$ROOT/.env
Environment=PYTHONUNBUFFERED=1
ExecStart=$ROOT/.venv/bin/python $ROOT/main.py controller
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/legithost-worker.service <<UNIT
[Unit]
Description=LEGITHOST ShareIPv4 Background Worker
After=network-online.target legithost-controller.service
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$ROOT
EnvironmentFile=$ROOT/.env
Environment=PYTHONUNBUFFERED=1
ExecStart=$ROOT/.venv/bin/python $ROOT/main.py worker
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload

echo "[6/7] Enabling and starting controller + worker..."
systemctl enable legithost-controller.service legithost-worker.service
systemctl restart legithost-controller.service
systemctl restart legithost-worker.service

echo "[7/7] Waiting for HTTP dashboard..."
READY=0
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:$PORT/" -o /dev/null; then
    READY=1
    break
  fi
  sleep 2
done

echo
echo "===== LEGITHOST INSTALL RESULT ====="
systemctl --no-pager --full status legithost-controller.service || true
systemctl --no-pager --full status legithost-worker.service || true
echo "Install directory: $ROOT"
echo "Dashboard URL: http://$(hostname -I | awk '{print $1}'):$PORT/"
echo "Customer ShareIPv4: http://SERVER-IP:$PORT/shareipv4"
echo "Admin ShareIPv4: http://SERVER-IP:$PORT/shareipv4/admin"
echo "Gateway forwarding: DISABLED"
echo "Host network auto-configuration: DISABLED"
echo "TLS tunnel gateway: DISABLED"

if [[ "$READY" -ne 1 ]]; then
  echo "ERROR: HTTP health check did not pass. Recent controller logs:"
  journalctl -u legithost-controller.service -n 80 --no-pager
  exit 1
fi

echo "HTTP dashboard check: PASS"
echo "First account registration: the first registered user becomes superadmin."
echo "IMPORTANT: Allow TCP $PORT in your VPS/provider firewall if external access is required."
echo "LEGITHOST installation completed."
