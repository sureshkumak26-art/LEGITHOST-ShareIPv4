# Gateway preflight checks

Run the read-only diagnostic from the project directory:

```bash
bash scripts/gateway-preflight.sh
```

Or point it at another checkout:

```bash
APP_DIR=/opt/legithost-shareipv4 bash /opt/legithost-shareipv4/scripts/gateway-preflight.sh
```

The script does **not** enable ShareIPv4, change sysctl values, edit routes, install packages, alter nftables/iptables, or restart services. It reports:

- `.env` gateway settings and unsafe `0.0.0.0/0` target allowlists;
- configured interface, directly assigned IPs, default route and observed public egress IP;
- IPv4 forwarding and nftables availability / dedicated table presence;
- listeners on the controller port, TCP 443 and UDP 51820;
- TUN availability when the optional TLS gateway is enabled;
- controller and worker systemd service state.

## What the result does not prove

A local diagnostic cannot verify that a provider delivers unsolicited inbound TCP/UDP packets to this VPS. A public egress IP is not proof of inbound reachability or ownership of a routed address. A provider may use NAT or route a /32 without placing that address directly on the NIC.

Before enabling `SHAREIPV4_ENABLED=true`, independently confirm all of these:

1. The provider permits inbound traffic for the public IPv4 and allocated port range (TCP **and** UDP if both are sold).
2. The address is assigned/routed to this gateway, or the provider's inbound NAT forwards to it.
3. Each target VPS has a return route through the gateway, or a documented and tested SNAT design.
4. The provider firewall and host firewall allow the intended traffic.
5. A test mapping works from a separate external network.

Keep forwarding disabled if any item is unknown. Do not add a broad target allowlist or flush existing firewall rules.

## Port 443 note

The FastAPI controller's application lifespan can start the Layer-3 TLS gateway when `ATYRO_TLS_GATEWAY_ENABLED=true` and `/dev/net/tun` exists. The gateway binds `ATYRO_TLS_GATEWAY_PORT` (default 443) in the **controller process**. Do not enable it if another service such as Nginx already owns that port. Inspect the listener first with:

```bash
ss -lntp 'sport = :443'
```

The optional standalone systemd template is not required when the controller lifespan manages the TLS gateway; do not run two gateway instances on the same port.
