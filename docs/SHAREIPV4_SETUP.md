# LEGITHOST ShareIPv4

ShareIPv4 adds customer-owned TCP/UDP port mappings to the existing LEGITHOST controller.

## Backend scope

- Customer mappings are scoped to the authenticated customer's customer_id.
- TCP and UDP mappings use a unique public IPv4, protocol and public port tuple.
- Public ports are allocated from a configurable range (default 20000-59999).
- Customer mapping count is limited (default 50).
- Mappings expire after 1-365 days; the existing controller worker expires mappings and reconciles the gateway.
- Admin endpoints expose mapping inventory, gateway readiness and manual reconciliation.
- Firewall updates use only the dedicated nftables table inet legithost_shareipv4.
- Firewall activation is opt-in and defaults to disabled.

## Install into the existing controller

From the repository root, run:

    python3 scripts/enable_shareipv4.py
    python3 -m py_compile main.py shareipv4.py

The patcher creates main.py.pre-shareipv4.bak before changing main.py. It is safe to run again.

## Environment

Add these values to the private .env file. Never commit .env.

    SHAREIPV4_ENABLED=false
    SHAREIPV4_PUBLIC_IPV4=
    SHAREIPV4_INTERFACE=
    SHAREIPV4_PORT_MIN=20000
    SHAREIPV4_PORT_MAX=59999
    SHAREIPV4_MAX_PER_CUSTOMER=50
    SHAREIPV4_ALLOWED_TARGET_CIDRS=

Set SHAREIPV4_ENABLED=true only after all of the following are true:

1. The configured public IPv4 is assigned or routed to this gateway.
2. The configured interface is the real internet-facing interface, such as eth0 or ens3.
3. SHAREIPV4_ALLOWED_TARGET_CIDRS lists only VPS/node address ranges customers may target.
4. nft is installed and the service has the required CAP_NET_ADMIN or root privileges.
5. The gateway provider/network permits forwarding and the target VPS has a return route through this gateway, or an explicitly designed SNAT setup.

Do not use 0.0.0.0/0 as the target allowlist. Never enable this feature on a control-only VPS that does not own the public gateway address.

## API

All endpoints require the existing Bearer token or atyro_session cookie.

- GET /api/v1/shareipv4 — customer's mappings; operators see all.
- POST /api/v1/shareipv4 — create mapping. JSON body:
    {
      "target_ipv4": "10.20.0.10",
      "target_port": 25565,
      "protocol": "tcp",
      "label": "Minecraft",
      "expires_in_days": 30
    }
- PATCH /api/v1/shareipv4/{id} — body {"enabled": false} to disable or true to re-enable.
- DELETE /api/v1/shareipv4/{id} — delete a mapping.
- GET /api/v1/shareipv4/admin/mappings — operator/admin inventory.
- GET /api/v1/shareipv4/admin/gateway — gateway configuration readiness.
- POST /api/v1/shareipv4/admin/reconcile — superadmin-only nftables reconciliation.

The customer API returns the public endpoint as public_endpoint, for example PUBLIC_IPV4:20000.

## Network notes

This backend iteration uses DNAT and a dedicated forward-chain allow rule. It deliberately does not add broad masquerade/SNAT rules because return routing depends on provider topology. A target VPS must route replies back through this gateway. Test external reachability from a separate network after configuration; an API success response alone does not prove internet packet forwarding.
