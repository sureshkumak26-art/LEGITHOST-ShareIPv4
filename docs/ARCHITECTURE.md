# Atyro Cloud IPv4 Platform Architecture

## 1. Control Plane (`atyro_controller`)
- **REST API & Web UI**: FastAPI serving `/api/v1/*` and the dark admin dashboard at `/`.
- **Database & Migrations**: SQLAlchemy 2.0 ORM with Alembic migrations (`alembic/versions/`).
- **Duplicate-IP Prevention**: Optimistic locking (`IPAddress.version`) + status state machine (`available` -> `reserved` -> `deployed` -> `released`) + active deployment uniqueness checks.
- **Single-Use Signed Enrollment**:
  - `POST /api/v1/deployments` issues a high-entropy token (`atyro_enr_...`) stored only as SHA-256 hash, with TTL and Ed25519 manifest signature.
  - `POST /api/v1/agent/enroll` atomically consumes the token (`uses_count == 1`), binds the node's WireGuard public key, generates an encrypted `tunnel_secret`, and returns an Ed25519-signed configuration bundle.

## 2. Dual Layer-3 Data Plane
- **WireGuard UDP (`wireguard_gw.py` / `WireGuardNodeClient`)**: Routes `/32` public IPv4s over `wg-atyro-gw` <-> `wg-atyro`.
- **TCP/TLS 1.3 Layer-3 Tunnel (`tcp_tls_server.py` / `Layer3TLSClient`)**:
  - Gateway opens `/dev/net/tun` (`atyro-tls-gw`) and listens on TLS 1.3 port `443`.
  - Node opens `/dev/net/tun` (`atyro-tls0`), authenticates with `AUTH`, and exchanges raw IPv4 packets in `[type:1B][length:2B][payload]` frames.
  - Gateway enforces per-node anti-spoofing (`is_packet_allowed_for_node`) on both egress (`src_ip in allowed_ips`) and ingress (`dst_ip in allowed_ips`).

## 3. Node Agent (`atyro_agent`)
- **Modular Adapters** (`vps_linux`, `kvm`, `proxmox`, `docker`, `physical`) using policy routing tables (`ip rule` + `ip route table <vrf_id>`) so host default routes remain untouched.
- **Safe Firewall** (`SafeFirewallManager`): Dedicated `inet atyro_isolation` nftables table or `ATYRO_INPUT`/`ATYRO_OUTPUT` iptables chains. Never flushes host rules.
- **Background Daemon**: Monitors WireGuard handshake age, triggers failover/recovery, and reports heartbeats every 20 seconds.
