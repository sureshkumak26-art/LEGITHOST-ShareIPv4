# Providers, Routing Modes & Troubleshooting

## Provider Routing Validation
Before any deployment is created, `validate_provider_routing()` checks:
1. Target IP belongs to the pool CIDR and is not network/broadcast (for prefix < `/31`).
2. `requires_proxy_arp` is only permitted when `supports_proxy_arp` is `True`.
3. If `requires_gateway_on_subnet` is `True`, a valid gateway within the pool CIDR must be present.
4. MTU is within `1280..9000` (warns if `> 1400` when TCP/TLS fallback is enabled).

## Infrastructure Adapters
- `vps_linux`: Debian 12/13 & Ubuntu 22.04/24.04 routed `/32` with policy routing.
- `kvm`: Routes `/32` to `virbr0` (or configured KVM bridge) with `net.ipv4.ip_forward=1`.
- `proxmox`: Routes `/32` to `vmbr0` on Proxmox VE hosts.
- `docker`: Policy-routes `/32` without altering `docker0` or `DOCKER` chains.
- `physical`: Bare-metal NIC routing with conditional proxy-ARP.

## Troubleshooting (`atyro-diag`)
Run on any node or gateway:
```bash
atyro-diag --wg-endpoint gateway.atyro.cloud:51820 --tls-endpoint gateway.atyro.cloud:443
```
This verifies `/dev/net/tun`, `ip`, `wg`, `nft`/`iptables`, UDP reachability, TCP/TLS 443 RTT, and active interfaces.
