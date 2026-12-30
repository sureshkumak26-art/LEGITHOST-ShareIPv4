#!/usr/bin/env bash
set -euo pipefail

# Atyro Cloud IPv4 Controller & Gateway Installer (Debian 12/13 & Ubuntu 22.04/24.04)
if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo)." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip wireguard-tools iproute2 nftables sqlite3

INSTALL_DIR="/opt/atyro-ipv4"
mkdir -p "$INSTALL_DIR"
cp -r . "$INSTALL_DIR/"
cd "$INSTALL_DIR"

python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "[Atyro] Created .env from .env.example — update ATYRO_PUBLIC_URL and ATYRO_BOOTSTRAP_ADMIN_PASSWORD!"
fi

# Enable IPv4 forwarding on gateway without touching existing firewall rules
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-atyro-gateway.conf

cp systemd/atyro-controller.service /etc/systemd/system/
cp systemd/atyro-worker.service /etc/systemd/system/
cp systemd/atyro-tls-gateway.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now atyro-controller atyro-worker atyro-tls-gateway

echo "[Atyro] Controller, Worker, and Layer-3 TLS Gateway installed and running."
