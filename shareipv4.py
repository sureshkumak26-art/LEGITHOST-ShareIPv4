"""LEGITHOST ShareIPv4 TCP/UDP port-sharing API and nftables reconciler.

This module is loaded by main.py through scripts/enable_shareipv4.py.
Firewall changes are opt-in: SHAREIPV4_ENABLED must be true.
Only the dedicated inet legithost_shareipv4 table is managed.
"""

import datetime as dt
import hashlib
import ipaddress
import os
import re
from pathlib import Path
import shutil
import subprocess
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, ForeignKey, Integer, String, UniqueConstraint, func, select
from sqlalchemy.orm import Mapped, Session, mapped_column


TABLE = "legithost_shareipv4"
_EXPIRE_HANDLER = None
_RECONCILE_HANDLER = None
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        raise HTTPException(status_code=500, detail=f"Invalid server setting: {name}")
    if not low <= value <= high:
        raise HTTPException(status_code=500, detail=f"Server setting out of range: {name}")
    return value


def _config() -> dict:
    enabled = os.getenv("SHAREIPV4_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")
    public_ip = os.getenv("SHAREIPV4_PUBLIC_IPV4", "").strip()
    interface = os.getenv("SHAREIPV4_INTERFACE", "").strip()
    port_min = _env_int("SHAREIPV4_PORT_MIN", 20000, 1024, 65535)
    port_max = _env_int("SHAREIPV4_PORT_MAX", 59999, port_min, 65535)
    max_per_customer = _env_int("SHAREIPV4_MAX_PER_CUSTOMER", 50, 1, 10000)
    allowed = []
    for raw in os.getenv("SHAREIPV4_ALLOWED_TARGET_CIDRS", "").split(","):
        raw = raw.strip()
        if raw:
            try:
                allowed.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                raise HTTPException(status_code=500, detail="Invalid SHAREIPV4_ALLOWED_TARGET_CIDRS")
    return {
        "enabled": enabled, "public_ip": public_ip, "interface": interface,
        "port_min": port_min, "port_max": port_max,
        "max_per_customer": max_per_customer, "allowed": allowed,
    }


def _validate_target(host: str, port: int, cfg: dict) -> str:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise HTTPException(status_code=422, detail="Target must be an IPv4 address")
    if addr.version != 4 or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        raise HTTPException(status_code=422, detail="Target IPv4 address is not permitted")
    if not any(addr in net for net in cfg["allowed"]):
        raise HTTPException(status_code=403, detail="Target IP is outside the administrator allowlist")
    if not 1 <= port <= 65535:
        raise HTTPException(status_code=422, detail="Target port must be between 1 and 65535")
    return str(addr)


def _validate_gateway(cfg: dict) -> None:
    if not cfg["enabled"]:
        raise HTTPException(status_code=503, detail="ShareIPv4 gateway is disabled by the administrator")
    try:
        public = ipaddress.ip_address(cfg["public_ip"])
    except ValueError:
        raise HTTPException(status_code=503, detail="SHAREIPV4_PUBLIC_IPV4 is not configured")
    if public.version != 4 or not public.is_global:
        raise HTTPException(status_code=503, detail="SHAREIPV4_PUBLIC_IPV4 must be a public IPv4 address")
    if not _IFACE_RE.fullmatch(cfg["interface"]):
        raise HTTPException(status_code=503, detail="SHAREIPV4_INTERFACE is not configured or invalid")
    if not cfg["allowed"]:
        raise HTTPException(status_code=503, detail="No SHAREIPV4_ALLOWED_TARGET_CIDRS allowlist is configured")


def install_shareipv4(*, app, Base, get_db, require_role, get_current_admin, AdminUser, Customer, record_audit) -> None:
    global _EXPIRE_HANDLER
    """Register ShareIPv4 ORM model and API routes on the existing controller app."""

    class PortMapping(Base):
        __tablename__ = "shareipv4_mappings"
        __table_args__ = (
            UniqueConstraint("public_ipv4", "protocol", "public_port", name="uq_shareipv4_public_endpoint"),
        )
        id: Mapped[str] = mapped_column(String(36), primary_key=True)
        customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), nullable=False, index=True)
        created_by_user_id: Mapped[str] = mapped_column(ForeignKey("admin_users.id", ondelete="CASCADE"), nullable=False)
        public_ipv4: Mapped[str] = mapped_column(String(15), nullable=False)
        protocol: Mapped[str] = mapped_column(String(3), nullable=False)
        public_port: Mapped[int] = mapped_column(Integer, nullable=False)
        target_ipv4: Mapped[str] = mapped_column(String(15), nullable=False)
        target_port: Mapped[int] = mapped_column(Integer, nullable=False)
        label: Mapped[str] = mapped_column(String(80), nullable=False, default="")
        status: Mapped[str] = mapped_column(String(16), nullable=False, default="active", index=True)
        expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
        created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_now)

    class MappingCreate(BaseModel):
        target_ipv4: str
        target_port: int = Field(ge=1, le=65535)
        protocol: str = Field(default="tcp", pattern="^(tcp|udp)$")
        label: str = Field(default="", max_length=80)
        expires_in_days: int = Field(default=30, ge=1, le=365)

    class MappingUpdate(BaseModel):
        enabled: bool

    router = APIRouter(prefix="/api/v1/shareipv4", tags=["ShareIPv4"])

    @app.get("/shareipv4", response_class=HTMLResponse, include_in_schema=False)
    def shareipv4_customer_dashboard():
        page = Path(__file__).with_name("shareipv4_customer.html")
        return HTMLResponse(page.read_text(encoding="utf-8"))

    @app.get("/shareipv4/admin", response_class=HTMLResponse, include_in_schema=False)
    def shareipv4_admin_dashboard(user=Depends(require_role("superadmin", "operator"))):
        page = Path(__file__).with_name("shareipv4_admin.html")
        return HTMLResponse(page.read_text(encoding="utf-8"))

    def db_session():
        yield from get_db()

    def require_customer(user):
        if user.role == "customer":
            if not user.customer_id:
                raise HTTPException(status_code=403, detail="Customer account is not linked")
            return user.customer_id
        if user.role in ("superadmin", "operator"):
            return None
        raise HTTPException(status_code=403, detail="Customer or operator access required")

    def _mapping_out(row: PortMapping) -> dict:
        return {
            "id": row.id, "customer_id": row.customer_id,
            "public_endpoint": f"{row.public_ipv4}:{row.public_port}",
            "public_ipv4": row.public_ipv4, "public_port": row.public_port,
            "protocol": row.protocol, "target_ipv4": row.target_ipv4,
            "target_port": row.target_port, "label": row.label,
            "status": row.status, "expires_at": row.expires_at.isoformat(),
            "created_at": row.created_at.isoformat(),
        }

    def _active_rows(db: Session):
        return list(db.scalars(select(PortMapping).where(
            PortMapping.status == "active", PortMapping.expires_at > _now()
        ).order_by(PortMapping.public_port.asc())).all())

    def _reconcile(db: Session) -> dict:
        cfg = _config()
        if shutil.which("nft") is None:
            raise HTTPException(status_code=503, detail="nftables binary is not installed; gateway state cannot be reconciled safely")
        if not cfg["enabled"]:
            # Disabling ShareIPv4 must remove only our dedicated table so old DNAT
            # rules cannot remain active after the feature is switched off.
            exists = subprocess.run(["nft", "list", "table", "inet", TABLE], capture_output=True, text=True)
            if exists.returncode != 0:
                return {"enabled": False, "applied_mappings": 0, "table": TABLE, "changed": False}
            removed = subprocess.run(["nft", "delete", "table", "inet", TABLE], capture_output=True, text=True)
            if removed.returncode != 0:
                raise HTTPException(status_code=503, detail=f"Could not remove disabled ShareIPv4 nftables table: {removed.stderr[-500:]}")
            return {"enabled": False, "applied_mappings": 0, "table": TABLE, "changed": True}
        _validate_gateway(cfg)
        try:
            public = str(ipaddress.IPv4Address(cfg["public_ip"]))
        except ValueError:
            raise HTTPException(status_code=503, detail="Invalid gateway public IPv4")
        rows = [r for r in _active_rows(db) if r.public_ipv4 == public]
        # A stable signature makes periodic worker reconciliation a no-op when
        # the desired mappings have not changed, avoiding needless nft table rebuilds.
        signature_data = "\n".join([
            public,
            cfg["interface"],
            *[
                f"{r.id}|{r.protocol}|{r.public_port}|{r.target_ipv4}|{r.target_port}"
                for r in rows
            ],
        ])
        signature = hashlib.sha256(signature_data.encode("utf-8")).hexdigest()
        table_comment = f"legithost-shareipv4:{signature}"
        exists = subprocess.run(["nft", "list", "table", "inet", TABLE], capture_output=True, text=True)
        if exists.returncode == 0 and table_comment in exists.stdout:
            return {"applied_mappings": len(rows), "table": TABLE, "changed": False}
        # Replace only our dedicated table in one nftables transaction.
        lines = []
        if exists.returncode == 0:
            lines.append(f"delete table inet {TABLE}")
        lines.extend([
            f'add table inet {TABLE} {{ comment "{table_comment}"; }}',
            f"add chain inet {TABLE} prerouting {{ type nat hook prerouting priority -100; policy accept; }}",
            f"add chain inet {TABLE} forward {{ type filter hook forward priority 0; policy accept; }}",
            f'add rule inet {TABLE} forward ct state established,related accept',
        ])
        for row in rows:
            proto = "tcp" if row.protocol == "tcp" else "udp"
            lines.append(
                f'add rule inet {TABLE} prerouting iifname "{cfg["interface"]}" '
                f'ip daddr {public} {proto} dport {row.public_port} '
                f'dnat to {row.target_ipv4}:{row.target_port}'
            )
        lines.append(f"add rule inet {TABLE} forward ct status dnat accept")
        result = subprocess.run(["nft", "-f", "-"], input="\n".join(lines) + "\n",
                                capture_output=True, text=True)
        if result.returncode != 0:
            raise HTTPException(status_code=503, detail=f"nftables reconciliation failed: {result.stderr[-500:]}")
        return {"applied_mappings": len(rows), "table": TABLE, "changed": True}

    @router.get("/status")
    def customer_gateway_status(user=Depends(get_current_admin)):
        cfg = _config()
        return {
            "enabled": cfg["enabled"],
            "gateway_configured": bool(
                cfg["public_ip"] and cfg["interface"] and cfg["allowed"]
                and shutil.which("nft")
            ),
            "port_range": [cfg["port_min"], cfg["port_max"]],
            "max_per_customer": cfg["max_per_customer"],
        }

    @router.get("")
    def list_my_mappings(user=Depends(get_current_admin), db: Session = Depends(db_session)):
        customer_id = require_customer(user)
        stmt = select(PortMapping).order_by(PortMapping.created_at.desc())
        if customer_id:
            stmt = stmt.where(PortMapping.customer_id == customer_id)
        return [_mapping_out(r) for r in db.scalars(stmt).all()]

    @router.post("", status_code=201)
    def create_mapping(body: MappingCreate, request: Request,
                       user=Depends(get_current_admin), db: Session = Depends(db_session)):
        customer_id = require_customer(user)
        if customer_id is None:
            raise HTTPException(status_code=400, detail="Admin must create mappings from the admin workflow")
        cfg = _config()
        _validate_gateway(cfg)
        customer = db.get(Customer, customer_id)
        if not customer or customer.status != "active":
            raise HTTPException(status_code=403, detail="Customer account is not active")
        target = _validate_target(body.target_ipv4, body.target_port, cfg)
        count = db.scalar(select(func.count()).select_from(PortMapping).where(
            PortMapping.customer_id == customer_id,
            PortMapping.status == "active",
            PortMapping.expires_at > _now()
        )) or 0
        if count >= cfg["max_per_customer"]:
            raise HTTPException(status_code=409, detail="Customer mapping limit reached")
        public = str(ipaddress.IPv4Address(cfg["public_ip"]))
        selected = None
        # Bounded deterministic scan; DB uniqueness protects concurrent allocators.
        used = set(db.scalars(select(PortMapping.public_port).where(
            PortMapping.public_ipv4 == public, PortMapping.protocol == body.protocol,
            PortMapping.status.in_(("active", "disabled")), PortMapping.expires_at > _now()
        )).all())
        for port in range(cfg["port_min"], cfg["port_max"] + 1):
            if port not in used:
                selected = port
                break
        if selected is None:
            raise HTTPException(status_code=409, detail="No public ports are currently available")
        import uuid
        row = PortMapping(
            id=str(uuid.uuid4()), customer_id=customer_id, created_by_user_id=user.id,
            public_ipv4=public, protocol=body.protocol, public_port=selected,
            target_ipv4=target, target_port=body.target_port, label=body.label.strip(),
            status="active", expires_at=_now() + dt.timedelta(days=body.expires_in_days),
        )
        db.add(row)
        try:
            db.flush()
            record_audit(db, actor_type="customer", actor_id=user.id, actor_name=user.username,
                         action="shareipv4.create", resource_type="shareipv4_mapping",
                         resource_id=row.id, details=_mapping_out(row),
                         ip_address=request.client.host if request.client else None)
            db.commit()
        except Exception:
            db.rollback()
            raise
        db.refresh(row)
        try:
            result = _reconcile(db)
        except HTTPException as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Mapping was saved, but gateway reconciliation failed: {exc.detail}. Retry the admin reconcile action.",
            ) from exc
        return {**_mapping_out(row), "gateway": result}

    @router.patch("/{mapping_id}")
    def update_mapping(mapping_id: str, body: MappingUpdate, request: Request,
                       user=Depends(get_current_admin), db: Session = Depends(db_session)):
        customer_id = require_customer(user)
        row = db.get(PortMapping, mapping_id)
        if not row or (customer_id and row.customer_id != customer_id):
            raise HTTPException(status_code=404, detail="Mapping not found")
        if body.enabled and row.expires_at <= _now():
            raise HTTPException(status_code=410, detail="Mapping has expired; create a new mapping")
        row.status = "active" if body.enabled else "disabled"
        db.flush()
        record_audit(db, actor_type="customer" if user.role == "customer" else "admin",
                     actor_id=user.id, actor_name=user.username, action="shareipv4.update",
                     resource_type="shareipv4_mapping", resource_id=row.id,
                     details={"status": row.status},
                     ip_address=request.client.host if request.client else None)
        try:
            db.commit()
        except Exception:
            db.rollback()
            raise
        try:
            result = _reconcile(db)
        except HTTPException as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Mapping change was saved, but gateway reconciliation failed: {exc.detail}. Retry the admin reconcile action.",
            ) from exc
        return {**_mapping_out(row), "gateway": result}

    @router.delete("/{mapping_id}")
    def delete_mapping(mapping_id: str, request: Request,
                       user=Depends(get_current_admin), db: Session = Depends(db_session)):
        customer_id = require_customer(user)
        row = db.get(PortMapping, mapping_id)
        if not row or (customer_id and row.customer_id != customer_id):
            raise HTTPException(status_code=404, detail="Mapping not found")
        mapping_id_saved = row.id
        db.delete(row)
        db.flush()
        record_audit(db, actor_type="customer" if user.role == "customer" else "admin",
                     actor_id=user.id, actor_name=user.username, action="shareipv4.delete",
                     resource_type="shareipv4_mapping", resource_id=mapping_id_saved,
                     ip_address=request.client.host if request.client else None)
        try:
            db.commit()
        except Exception:
            db.rollback()
            raise
        try:
            result = _reconcile(db)
        except HTTPException as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Mapping deletion was saved, but gateway reconciliation failed: {exc.detail}. Retry the admin reconcile action.",
            ) from exc
        return {"status": "deleted", "id": mapping_id_saved, "gateway": result}

    @router.get("/admin/mappings")
    def admin_list_mappings(user=Depends(require_role("superadmin", "operator")), db: Session = Depends(db_session)):
        return [_mapping_out(r) for r in db.scalars(
            select(PortMapping).order_by(PortMapping.created_at.desc())
        ).all()]

    @router.get("/admin/gateway")
    def admin_gateway_status(user=Depends(require_role("superadmin", "operator"))):
        cfg = _config()
        nft_available = shutil.which("nft") is not None
        return {
            "enabled": cfg["enabled"], "public_ipv4_configured": bool(cfg["public_ip"]),
            "interface_configured": bool(cfg["interface"]),
            "allowed_target_cidrs": [str(n) for n in cfg["allowed"]],
            "port_range": [cfg["port_min"], cfg["port_max"]],
            "max_per_customer": cfg["max_per_customer"],
            "nftables_available": nft_available,
            "table": TABLE,
            "ready": bool(cfg["enabled"] and cfg["public_ip"] and cfg["interface"] and cfg["allowed"] and nft_available),
        }

    @router.post("/admin/reconcile")
    def admin_reconcile(user=Depends(require_role("superadmin")), db: Session = Depends(db_session)):
        return _reconcile(db)

    def _expire_cycle(db: Session) -> int:
        rows = list(db.scalars(select(PortMapping).where(
            PortMapping.status == "active", PortMapping.expires_at <= _now()
        )).all())
        for expired in rows:
            expired.status = "expired"
        return len(rows)

    _EXPIRE_HANDLER = _expire_cycle
    _RECONCILE_HANDLER = _reconcile

    # Ensure this new model table exists even if the controller's bootstrap ran earlier.
    gen = get_db()
    db = next(gen)
    try:
        Base.metadata.create_all(bind=db.get_bind(), tables=[PortMapping.__table__])
    finally:
        gen.close()

    app.include_router(router)


def expire_shareipv4_cycle(db: Session) -> int:
    """Mark expired mappings inside the caller's transaction; do not touch nftables here."""
    if _EXPIRE_HANDLER is None:
        return 0
    return _EXPIRE_HANDLER(db)


def reconcile_shareipv4(db: Session) -> dict:
    """Apply committed ShareIPv4 state; safe to call periodically from the worker."""
    if _RECONCILE_HANDLER is None:
        return {"enabled": False, "skipped": True}
    return _RECONCILE_HANDLER(db)
