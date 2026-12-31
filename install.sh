#!/usr/bin/env bash
# LEGITHOST ShareIPv4 - safe one-click Ubuntu installer
set -Eeuo pipefail

APP_DIR="${APP_DIR:-/root/LEGITHOST-ShareIPv4}"
SERVICE_PREFIX="legithost"
PYTHON_BIN="${PYTHON_BIN:-python3}"

log(){ printf '\n[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die(){ echo "ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Run as root: sudo bash install.sh"
[[ -d "$APP_DIR" ]] || die "Project directory not found: $APP_DIR"
cd "$APP_DIR"

[[ -f main.py && -f shareipv4.py && -f requirements.txt ]] || die "Expected main.py, shareipv4.py and requirements.txt in $APP_DIR"
. /etc/os-release
[[ "${ID:-}" == ubuntu ]] || echo "WARNING: This installer is designed for Ubuntu; continuing cautiously."

log "Installing OS prerequisites"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3 python3-venv python3-pip ca-certificates curl

log "Creating virtual environment and installing Python requirements"
if [[ ! -x .venv/bin/python ]]; then
  "$PYTHON_BIN" -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

log "Preparing private environment file"
if [[ ! -f .env ]]; then
  if [[ -f .env.example ]]; then
    install -m 600 .env.example .env
  else
    install -m 600 /dev/null .env
  fi
fi
chmod 600 .env
ensure_env(){
  local key="$1" value="$2"
  if grep -qE "^(${key})=" .env; then
    sed -i "s|^${key}=.*|${key}=${value}|" .env
  else
    printf '%s=%s\n' "$key" "$value" >> .env
  fi
}
# These are safety controls, not user credentials. Preserve all other existing settings.
ensure_env SHAREIPV4_ENABLED false
ensure_env ATYRO_NETWORK_AUTOCONFIG false
ensure_env ATYRO_TLS_GATEWAY_ENABLED false

log "Checking Python syntax"
.venv/bin/python -m py_compile main.py shareipv4.py

log "Installing LEGITHOST systemd controller and worker"
cat > "/etc/systemd/system/${SERVICE_PREFIX}-controller.service" <<UNIT
[Unit]
Description=LEGITHOST Controller API and Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/main.py controller
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT

cat > "/etc/systemd/system/${SERVICE_PREFIX}-worker.service" <<UNIT
[Unit]
Description=LEGITHOST Background Worker
After=network-online.target ${SERVICE_PREFIX}-controller.service
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/main.py worker
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT

log "Enabling and starting services"
systemctl daemon-reload
systemctl enable --now ${SERVICE_PREFIX}-controller.service
systemctl enable --now ${SERVICE_PREFIX}-worker.service

log "Waiting for controller startup"
PORT="$("$APP_DIR/.venv/bin/python" - <<'PY'
import main
print(int(main.settings.port))
PY
)"
HOST="$("$APP_DIR/.venv/bin/python" - <<'PY'
import main
print(main.settings.host)
PY
)"
CHECK_HOST="127.0.0.1"
for i in $(seq 1 30); do
  if curl -fsS --max-time 3 "http://${CHECK_HOST}:${PORT}/" >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
curl -fsS --max-time 5 "http://${CHECK_HOST}:${PORT}/" >/dev/null || {
  journalctl -u ${SERVICE_PREFIX}-controller.service -n 80 --no-pager
  die "Controller did not pass HTTP check. Review logs above."
}

log "Deployment complete"
systemctl --no-pager --full status ${SERVICE_PREFIX}-controller.service | sed -n '1,12p'
systemctl --no-pager --full status ${SERVICE_PREFIX}-worker.service | sed -n '1,12p'
echo
echo "Dashboard URL: http://<YOUR-VPS-IP>:${PORT}/"
echo "Customer ShareIPv4: http://<YOUR-VPS-IP>:${PORT}/shareipv4"
echo "Admin ShareIPv4: http://<YOUR-VPS-IP>:${PORT}/shareipv4/admin"
echo "Gateway forwarding: DISABLED"
echo "Host network auto-configuration: DISABLED"
echo "TLS gateway: DISABLED"
echo "IMPORTANT: Allow TCP ${PORT} in your provider firewall only if you want public access."
