# LEGITHOST ShareIPv4

**Made by alyagamer.yt**

LEGITHOST ShareIPv4 is an extension to the existing FastAPI IPv4 control plane. It introduces customer-scoped TCP/UDP port mappings through a configured public IPv4 gateway.

## Current status

- Existing IPv4 controller, provider, pool, node, enrollment and deployment features remain the foundation.
- ShareIPv4 backend API is added in shareipv4.py.
- `main.py` loads the private project `.env`, registers the ShareIPv4 router, and reconciles committed state from the worker.
- Gateway packet forwarding is opt-in and defaults to disabled. Database changes are committed before nftables reconciliation; periodic worker reconciliation repairs drift and skips unchanged rulesets.
- A responsive customer portal is served at `/shareipv4`; it supports endpoint creation, listing, copy, enable/disable, delete and expiry visibility.

## One-click Ubuntu 22.04 installation

From an existing checkout, run:

```bash
sudo bash install.sh
```

Or install from the repository in one command:

```bash
curl -fsSL https://raw.githubusercontent.com/sureshkumak26-art/LEGITHOST-ShareIPv4/feature/one-click-installer/install.sh | sudo bash
```

The installer creates a Python virtual environment, installs requirements, prepares a private `.env`, installs and enables the LEGITHOST controller and worker systemd services, and checks the dashboard over HTTP. It preserves existing application settings, creates runtime cryptographic keys on first startup, and does not print secrets.

**Safety defaults:** ShareIPv4 forwarding, host network auto-configuration, and the TLS tunnel gateway remain disabled. The installer does not change UFW or provider firewall rules. Open the configured controller TCP port in your provider firewall only when you intend to expose the dashboard.

The first registered account becomes the superadmin. Keep the `.env` file and `data/` directory private.

## Install / integrate

On Ubuntu 22.04, from the repository directory:

    python3 -m venv .venv
    . .venv/bin/activate
    pip install -r requirements.txt
    python3 scripts/enable_shareipv4.py  # safe/idempotent on already integrated checkouts
    python3 -m py_compile main.py shareipv4.py

Keep the real .env private. Use .env.example as a template. Do not commit passwords, tokens, keys, certificates, or database files.

## ShareIPv4 configuration

Set these values in the private .env file:

    SHAREIPV4_ENABLED=false
    SHAREIPV4_PUBLIC_IPV4=
    SHAREIPV4_INTERFACE=
    SHAREIPV4_PORT_MIN=20000
    SHAREIPV4_PORT_MAX=59999
    SHAREIPV4_MAX_PER_CUSTOMER=50
    SHAREIPV4_ALLOWED_TARGET_CIDRS=

Read docs/SHAREIPV4_SETUP.md before enabling the gateway. The gateway must own or route the public IPv4, have nftables and forwarding permissions, and have a return path from each target VPS.

## Main components

- main.py — existing FastAPI controller and dashboard.
- shareipv4.py — customer mapping API, database model, port allocator and dedicated nftables reconciler.
- scripts/enable_shareipv4.py — idempotent integration patcher; backs up main.py before editing.
- systemd/ — existing controller, worker, TLS gateway and node-agent units.
- docs/ — architecture, provider networking and ShareIPv4 setup.

## ShareIPv4 endpoints

- GET /shareipv4 — customer portal page
- GET /shareipv4/admin — admin-only gateway setup page
- GET /api/v1/shareipv4/status — authenticated gateway readiness summary
- GET /api/v1/shareipv4
- POST /api/v1/shareipv4
- PATCH /api/v1/shareipv4/{mapping_id}
- DELETE /api/v1/shareipv4/{mapping_id}
- GET /api/v1/shareipv4/admin/mappings
- GET /api/v1/shareipv4/admin/gateway
- POST /api/v1/shareipv4/admin/reconcile

All endpoints use the existing controller authentication. Customers can only access mappings attached to their own customer account.

## Important network limitation

A successful API response does not prove external forwarding works. Configure the real gateway, provider firewall, Linux forwarding and return routing, then test from a separate external network. This release does not install broad SNAT/masquerade rules automatically.
