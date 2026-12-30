#!/usr/bin/env python3
"""Atyro Cloud Public IPv4 Management & Deployment Platform (Single-File Edition).

Contains the complete production system in one self-contained Python module:
- Cryptography: PBKDF2-HMAC-SHA256, SHA-256 tokens, AES-256-GCM, Ed25519 signing, X25519 WG keys, X.509 TLS
- Layer-3 Protocol: Binary TunnelFrame (DATA/AUTH/PING/PONG/ROUTE_SYNC) & IPv4 anti-spoofing
- Provider Routing Validation: routed_32, proxy_arp (conditional), bgp_anycast, gre_encap, nat_1to1
- Controller & Gateway: FastAPI REST API, SQLAlchemy 2.0 ORM, RBAC, Duplicate-IP prevention, Rollback, Backups
- Embedded Dark Web Admin Dashboard served at /
- Dual Layer-3 Transports: WireGuard UDP + TCP/TLS 1.3 (port 443) TUN Gateway & Client with Auto-Failover/Recovery
- Node Agent: Modular adapters (vps_linux, kvm, proxmox, docker, physical), SafeFirewallManager, Diagnostics (diag)

Usage:
  python main.py controller        # Run Controller API & Dark Admin Dashboard
  python main.py worker            # Run Background Heartbeat & Token Expiry Worker
  python main.py tls-gateway       # Run Layer-3 TCP/TLS 443 TUN Gateway
  python main.py agent enroll ...  # Enroll a VPS/Node with single-use token
  python main.py agent run         # Run Node Agent heartbeat & failover daemon
  python main.py diag              # Run network & transport diagnostics
"""

from __future__ import annotations

import argparse
import asyncio
import threading
import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import platform
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import uuid
from abc import ABC, abstractmethod
from collections import deque
from contextlib import asynccontextmanager
from dotenv import load_dotenv
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from pathlib import Path
from typing import Any, Callable, Dict, Generator, List, Optional, Tuple

import httpx
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    func,
    select,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("atyro")

# Load the private project .env for both Pydantic settings and extensions using os.getenv.
load_dotenv(Path(__file__).resolve().parent / ".env", override=False)

__version__ = "1.0.0"

# =============================================================================
# 1. CONFIGURATION
# =============================================================================


def generate_master_key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


class ControllerSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ATYRO_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = "production"
    host: str = "0.0.0.0"
    port: int = 8080
    use_tls: bool = False
    public_url: str = "http://localhost:8080"
    db_url: str = "sqlite:///./data/atyro_controller.db"

    master_key: str = ""
    jwt_secret: str = ""
    signing_private_key_path: str = "./data/keys/controller_ed25519.pem"
    signing_public_key_path: str = "./data/keys/controller_ed25519.pub"

    tls_cert_path: str = "./data/certs/server.crt"
    tls_key_path: str = "./data/certs/server.key"
    tls_gateway_host: str = "0.0.0.0"
    tls_gateway_port: int = 443
    tls_gateway_public_endpoint: str = "gateway.atyro.cloud:443"

    wg_interface: str = "wg-atyro-gw"
    wg_listen_port: int = 51820
    wg_public_endpoint: str = "gateway.atyro.cloud:51820"
    wg_tunnel_cidr: str = "10.250.0.0/16"
    wg_gateway_tunnel_ip: str = "10.250.0.1"
    wg_private_key_path: str = "./data/keys/wg_gateway.key"

    token_ttl_seconds: int = 900
    heartbeat_timeout_seconds: int = 90
    backup_dir: str = "./data/backups"

    def ensure_runtime_keys(self) -> None:
        data_dir = Path("./data")
        data_dir.mkdir(parents=True, exist_ok=True)
        key_file = data_dir / ".runtime_master.key"
        if not self.master_key:
            if key_file.exists():
                self.master_key = key_file.read_text(encoding="utf-8").strip()
            else:
                self.master_key = generate_master_key()
                key_file.write_text(self.master_key, encoding="utf-8")
        if not self.jwt_secret:
            jwt_file = data_dir / ".runtime_jwt.key"
            if jwt_file.exists():
                self.jwt_secret = jwt_file.read_text(encoding="utf-8").strip()
            else:
                self.jwt_secret = generate_master_key()
                jwt_file.write_text(self.jwt_secret, encoding="utf-8")


settings = ControllerSettings()

# =============================================================================
# 2. CRYPTOGRAPHY UTILITIES
# =============================================================================

PBKDF2_ITERATIONS = 310_000


def hash_password(password: str, salt: bytes | None = None) -> str:
    if not password:
        raise ValueError("Password cannot be empty")
    salt_bytes = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt_bytes).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iters_s, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt_bytes = base64.b64decode(salt_b64)
        expected_dk = base64.b64decode(dk_b64)
        actual_dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, iters)
        return hmac.compare_digest(actual_dk, expected_dk)
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_enrollment_token() -> Tuple[str, str, str]:
    raw_token = f"atyro_enr_{secrets.token_urlsafe(36)}"
    return raw_token, raw_token[:18], hash_token(raw_token)


def _normalize_aes_key(master_key: str) -> bytes:
    raw = master_key.strip()
    try:
        decoded = base64.urlsafe_b64decode(raw.encode("ascii"))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    return hashlib.sha256(raw.encode("utf-8")).digest()


def encrypt_secret(plaintext: str, master_key: str) -> str:
    key = _normalize_aes_key(master_key)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_secret(token: str, master_key: str) -> str:
    key = _normalize_aes_key(master_key)
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    if len(raw) < 13:
        raise ValueError("Invalid encrypted secret payload")
    return AESGCM(key).decrypt(raw[:12], raw[12:], None).decode("utf-8")


def generate_wireguard_keypair() -> Tuple[str, str]:
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_b64 = base64.b64encode(
        priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ).decode("ascii")
    pub_b64 = base64.b64encode(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
    return priv_b64, pub_b64


def derive_wireguard_public_key(private_key_b64: str) -> str:
    priv = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64.strip()))
    pub = priv.public_key()
    return base64.b64encode(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")


def ensure_ed25519_keypair(
    private_path: Path, public_path: Path
) -> Tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    if private_path.exists() and public_path.exists():
        priv = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
        pub = serialization.load_pem_public_key(public_path.read_bytes())
        assert isinstance(priv, ed25519.Ed25519PrivateKey)
        assert isinstance(pub, ed25519.Ed25519PublicKey)
        return priv, pub

    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    private_path.write_bytes(
        priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    try:
        os.chmod(private_path, 0o600)
    except OSError:
        pass
    public_path.write_bytes(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv, pub


def sign_payload(payload: bytes, private_key: ed25519.Ed25519PrivateKey) -> str:
    return base64.b64encode(private_key.sign(payload)).decode("ascii")


def verify_signature(payload: bytes, signature_b64: str, public_key: ed25519.Ed25519PublicKey) -> bool:
    try:
        public_key.verify(base64.b64decode(signature_b64.strip()), payload)
        return True
    except Exception:
        return False


def ensure_self_signed_tls_cert(cert_path: Path, key_path: Path, common_name: str = "atyro-gateway") -> str:
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if cert_path.exists() and key_path.exists():
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return cert.fingerprint(hashes.SHA256()).hex()

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Atyro Cloud"), x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(common_name), x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert.fingerprint(hashes.SHA256()).hex()


# =============================================================================
# 3. LAYER-3 PROTOCOL & PROVIDER ROUTING VALIDATION
# =============================================================================

HEADER_FORMAT = "!BH"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_FRAME_PAYLOAD = 65535


class FrameType(IntEnum):
    DATA = 0x01
    AUTH = 0x02
    AUTH_OK = 0x03
    AUTH_ERR = 0x04
    PING = 0x05
    PONG = 0x06
    ROUTE_SYNC = 0x07


@dataclass(frozen=True)
class TunnelFrame:
    frame_type: FrameType
    payload: bytes

    def encode(self) -> bytes:
        if len(self.payload) > MAX_FRAME_PAYLOAD:
            raise ValueError(f"Payload too large: {len(self.payload)}")
        return struct.pack(HEADER_FORMAT, int(self.frame_type), len(self.payload)) + self.payload

    @classmethod
    def decode_from_buffer(cls, buf: bytearray) -> "TunnelFrame | None":
        if len(buf) < HEADER_SIZE:
            return None
        ftype_raw, length = struct.unpack(HEADER_FORMAT, buf[:HEADER_SIZE])
        if len(buf) < HEADER_SIZE + length:
            return None
        payload = bytes(buf[HEADER_SIZE : HEADER_SIZE + length])
        del buf[: HEADER_SIZE + length]
        return cls(frame_type=FrameType(ftype_raw), payload=payload)


def make_json_frame(frame_type: FrameType, data: dict) -> TunnelFrame:
    return TunnelFrame(frame_type=frame_type, payload=json.dumps(data).encode("utf-8"))


def parse_ipv4_packet_ips(packet: bytes) -> Tuple[str, str] | None:
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl:
        return None
    return str(ipaddress.IPv4Address(packet[12:16])), str(ipaddress.IPv4Address(packet[16:20]))


def is_packet_allowed_for_node(packet: bytes, allowed_ips: set[str], direction: str) -> bool:
    parsed = parse_ipv4_packet_ips(packet)
    if parsed is None:
        return False
    src_ip, dst_ip = parsed
    if direction == "egress":
        return src_ip in allowed_ips
    if direction == "ingress":
        return dst_ip in allowed_ips
    return False


class RoutingMode(str, Enum):
    ROUTED_32 = "routed_32"
    PROXY_ARP = "proxy_arp"
    BGP_ANYCAST = "bgp_anycast"
    GRE_ENCAP = "gre_encap"
    NAT_1TO1 = "nat_1to1"


@dataclass
class ProviderRoutingProfile:
    provider_name: str
    routing_mode: RoutingMode
    requires_proxy_arp: bool = False
    supports_proxy_arp: bool = False
    mtu_default: int = 1420
    gateway_ip: str | None = None
    requires_gateway_on_subnet: bool = False


@dataclass
class ValidationResult:
    valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def validate_provider_routing(
    profile: ProviderRoutingProfile,
    pool_cidr: str,
    assigned_ip: str,
    pool_gateway: str | None = None,
    transport_mode: str = "auto",
) -> ValidationResult:
    errors: List[str] = []
    warnings: List[str] = []
    try:
        net = ipaddress.IPv4Network(pool_cidr, strict=False)
    except ValueError as exc:
        return ValidationResult(valid=False, errors=[f"Invalid pool CIDR '{pool_cidr}': {exc}"])
    try:
        ip_obj = ipaddress.IPv4Address(assigned_ip)
    except ValueError as exc:
        return ValidationResult(valid=False, errors=[f"Invalid IPv4 '{assigned_ip}': {exc}"])

    if ip_obj not in net:
        errors.append(f"IP {assigned_ip} is not within pool CIDR {pool_cidr}")
    if net.prefixlen < 31 and ip_obj in (net.network_address, net.broadcast_address):
        errors.append(f"IP {assigned_ip} is network/broadcast address of {pool_cidr}")
    if profile.requires_proxy_arp and not profile.supports_proxy_arp:
        errors.append(f"Provider '{profile.provider_name}' requires proxy_arp, but supports_proxy_arp is False")
    if profile.routing_mode == RoutingMode.PROXY_ARP and not profile.supports_proxy_arp:
        errors.append(f"Routing mode 'proxy_arp' selected for '{profile.provider_name}', but proxy ARP is not supported")
    if profile.routing_mode == RoutingMode.PROXY_ARP and profile.supports_proxy_arp:
        warnings.append("Proxy ARP will be enabled ONLY on the validated tunnel/handoff interface.")

    gw = pool_gateway or profile.gateway_ip
    if profile.requires_gateway_on_subnet:
        if not gw:
            errors.append(f"Provider '{profile.provider_name}' requires a gateway IP on subnet {pool_cidr}")
        else:
            try:
                if ipaddress.IPv4Address(gw) not in net:
                    errors.append(f"Gateway {gw} is outside pool subnet {pool_cidr}")
            except ValueError as exc:
                errors.append(f"Invalid gateway IP '{gw}': {exc}")

    if profile.mtu_default < 1280 or profile.mtu_default > 9000:
        errors.append(f"Invalid MTU {profile.mtu_default}; must be between 1280 and 9000")
    elif transport_mode in ("tcp_tls", "auto") and profile.mtu_default > 1400:
        warnings.append(f"MTU {profile.mtu_default} may fragment over TCP/TLS; 1380-1400 recommended.")

    return ValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings)


# =============================================================================
# 4. DATABASE & ORM MODELS
# =============================================================================


class Base(DeclarativeBase):
    pass


def _make_engine(db_url: str):
    connect_args = {}
    if db_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        if ":///" in db_url and ":memory:" not in db_url:
            Path(db_url.split(":///", 1)[1]).parent.mkdir(parents=True, exist_ok=True)
    eng = create_engine(db_url, connect_args=connect_args, pool_pre_ping=True, future=True)
    if db_url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_connection, _):
            cur = dbapi_connection.cursor()
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.close()
    return eng


engine = _make_engine(settings.db_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def reconfigure_database(db_url: str) -> None:
    global engine, SessionLocal
    engine = _make_engine(db_url)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class AdminUser(Base):
    __tablename__ = "admin_users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="operator")
    customer_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_login_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Provider(Base):
    __tablename__ = "providers"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    slug: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    routing_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="routed_32")
    requires_proxy_arp: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    supports_proxy_arp: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    supports_bgp: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    requires_gateway_on_subnet: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mtu_default: Mapped[int] = mapped_column(Integer, default=1420, nullable=False)
    gateway_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    uplink_interface: Mapped[str] = mapped_column(String(64), default="eth0", nullable=False)
    encrypted_api_secret: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    pools: Mapped[list["IPPool"]] = relationship(back_populates="provider", cascade="all, delete-orphan")


class IPPool(Base):
    __tablename__ = "ip_pools"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    provider_id: Mapped[str] = mapped_column(ForeignKey("providers.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    cidr: Mapped[str] = mapped_column(String(49), nullable=False, unique=True)
    gateway_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    uplink_interface: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, default="auto")
    dns_servers: Mapped[str] = mapped_column(String(256), default="1.1.1.1,8.8.8.8", nullable=False)
    vlan_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    default_monthly_price_cents: Mapped[int] = mapped_column(Integer, default=500, nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="USD", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    provider: Mapped["Provider"] = relationship(back_populates="pools")
    ips: Mapped[list["IPAddress"]] = relationship(back_populates="pool", cascade="all, delete-orphan")


class Customer(Base):
    __tablename__ = "customers"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    email: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    company: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    account_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    isolation_vrf_id: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    billing_tier: Mapped[str] = mapped_column(String(32), default="standard", nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    ips: Mapped[list["IPAddress"]] = relationship(back_populates="customer")


class Node(Base):
    __tablename__ = "nodes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    os_family: Mapped[str] = mapped_column(String(64), default="debian", nullable=False)
    os_version: Mapped[str] = mapped_column(String(32), default="12", nullable=False)
    adapter_type: Mapped[str] = mapped_column(String(32), default="vps_linux", nullable=False)
    management_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    tunnel_ip: Mapped[str] = mapped_column(String(45), unique=True, nullable=False)
    wg_public_key: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    encrypted_tunnel_secret: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tls_cert_fingerprint: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    transport_mode: Mapped[str] = mapped_column(String(32), default="auto", nullable=False)
    active_transport: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    last_heartbeat_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    agent_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    capabilities_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rx_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tx_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dry_run_only: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    deployments: Mapped[list["Deployment"]] = relationship(back_populates="node")


class SystemSetting(Base):
    __tablename__ = "system_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class IPAddress(Base):
    __tablename__ = "ip_addresses"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    pool_id: Mapped[str] = mapped_column(ForeignKey("ip_pools.id", ondelete="CASCADE"), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="available", nullable=False, index=True)
    assigned_customer_id: Mapped[Optional[str]] = mapped_column(ForeignKey("customers.id", ondelete="SET NULL"), nullable=True)
    assigned_node_id: Mapped[Optional[str]] = mapped_column(ForeignKey("nodes.id", ondelete="SET NULL"), nullable=True)
    monthly_price_cents: Mapped[int] = mapped_column(Integer, default=500, nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="USD", nullable=False)
    allocation_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    allocated_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    released_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    bandwidth_limit_gb: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    rate_limit_mbps: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    pool: Mapped["IPPool"] = relationship(back_populates="ips")
    customer: Mapped[Optional["Customer"]] = relationship(back_populates="ips")
    deployments: Mapped[list["Deployment"]] = relationship(back_populates="ip")


class Deployment(Base):
    __tablename__ = "deployments"
    __table_args__ = (UniqueConstraint("ip_id", "status", name="uq_active_ip_deployment_hint"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    ip_id: Mapped[str] = mapped_column(ForeignKey("ip_addresses.id", ondelete="CASCADE"), nullable=False)
    node_id: Mapped[str] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    customer_id: Mapped[Optional[str]] = mapped_column(ForeignKey("customers.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending_token", nullable=False, index=True)
    transport_requested: Mapped[str] = mapped_column(String(32), default="auto", nullable=False)
    transport_used: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    wg_endpoint: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    tls_endpoint: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    config_snapshot_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rollback_snapshot_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    deployed_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    rolled_back_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ip: Mapped["IPAddress"] = relationship(back_populates="deployments")
    node: Mapped["Node"] = relationship(back_populates="deployments")
    tokens: Mapped[list["EnrollmentToken"]] = relationship(back_populates="deployment", cascade="all, delete-orphan")


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    token_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    deployment_id: Mapped[str] = mapped_column(ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False)
    node_id: Mapped[str] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    ip_id: Mapped[str] = mapped_column(ForeignKey("ip_addresses.id", ondelete="CASCADE"), nullable=False)
    expires_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    uses_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    package_signature: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    deployment: Mapped["Deployment"] = relationship(back_populates="tokens")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_name: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), nullable=False)
    details_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class SystemBackup(Base):
    __tablename__ = "system_backups"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


def record_audit(
    db: Session,
    *,
    actor_type: str,
    actor_id: str,
    actor_name: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Optional[dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> AuditLog:
    entry = AuditLog(
        actor_type=actor_type,
        actor_id=actor_id,
        actor_name=actor_name,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details_json=json.dumps(details or {}, default=str),
        ip_address=ip_address,
    )
    db.add(entry)
    return entry


# =============================================================================
# 5. AUTHENTICATION, RBAC & PYDANTIC SCHEMAS
# =============================================================================

bearer_scheme = HTTPBearer(auto_error=False)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode((data + "=" * (-len(data) % 4)).encode("ascii"))


def create_access_token(user: AdminUser, ttl_seconds: int = 28800) -> str:
    settings.ensure_runtime_keys()
    now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url_encode(
        json.dumps({"sub": user.id, "username": user.username, "role": user.role, "iat": now, "exp": now + ttl_seconds}).encode(
            "utf-8"
        )
    )
    sig = hmac.new(settings.jwt_secret.encode("utf-8"), f"{header}.{payload}".encode("ascii"), hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict:
    settings.ensure_runtime_keys()
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        expected_sig = hmac.new(
            settings.jwt_secret.encode("utf-8"), f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected_sig, _b64url_decode(sig_b64)):
            raise ValueError("Invalid signature")
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if payload.get("exp", 0) < int(datetime.datetime.now(datetime.timezone.utc).timestamp()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid or expired token: {exc}")


def get_current_admin(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> AdminUser:
    token = creds.credentials if creds else request.cookies.get("atyro_session")
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    payload = decode_access_token(token)
    user = db.get(AdminUser, payload.get("sub"))
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Admin account disabled or missing")
    return user


def require_role(*allowed_roles: str) -> Callable:
    def _checker(current_user: AdminUser = Depends(get_current_admin)) -> AdminUser:
        if current_user.role not in allowed_roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Role '{current_user.role}' forbidden")
        return current_user

    return _checker


class LoginRequest(BaseModel):
    username: str
    password: str


class AdminUserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern="^[a-zA-Z0-9_.-]+$")
    email: str = Field(min_length=5, max_length=128)
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(default="customer", pattern="^(superadmin|operator|auditor|viewer|customer)$")
    name: Optional[str] = Field(default=None, max_length=128)
    company: Optional[str] = Field(default=None, max_length=128)


class AdminUserUpdate(BaseModel):
    username: Optional[str] = Field(default=None, min_length=3, max_length=64, pattern="^[a-zA-Z0-9_.-]+$")
    email: Optional[str] = Field(default=None, min_length=5, max_length=128)
    role: Optional[str] = Field(default=None, pattern="^(superadmin|operator|auditor|viewer|customer)$")
    is_active: Optional[bool] = None
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)
    name: Optional[str] = Field(default=None, max_length=128)
    company: Optional[str] = Field(default=None, max_length=128)


class UserProfileUpdate(BaseModel):
    email: Optional[str] = Field(default=None, min_length=5, max_length=128)
    name: Optional[str] = Field(default=None, max_length=128)
    company: Optional[str] = Field(default=None, max_length=128)
    current_password: Optional[str] = Field(default=None, min_length=1, max_length=128)
    new_password: Optional[str] = Field(default=None, min_length=8, max_length=128)


class AdminUserOut(BaseModel):
    id: str
    username: str
    email: str
    role: str
    customer_id: Optional[str] = None
    is_active: bool
    created_at: datetime.datetime
    last_login_at: Optional[datetime.datetime] = None
    model_config = {"from_attributes": True}


class UserAccountOut(AdminUserOut):
    name: Optional[str] = None
    company: Optional[str] = None
    account_code: Optional[str] = None
    isolation_vrf_id: Optional[int] = None
    assigned_ips_count: int = 0


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern="^[a-zA-Z0-9_.-]+$")
    email: str = Field(min_length=5, max_length=128)
    password: str = Field(min_length=8, max_length=128)
    name: Optional[str] = Field(default=None, max_length=128)
    company: Optional[str] = Field(default=None, max_length=128)


class UserBuyIPRequest(BaseModel):
    ip_id: str
    transport_mode: str = Field(default="tcp_tls", pattern="^(auto|wireguard|tcp_tls|prefer_tcp_tls)$")
    target_interface: str = Field(default="auto", min_length=1, max_length=64)


class ProviderCreate(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    slug: str = Field(min_length=2, max_length=64, pattern="^[a-z0-9-]+$")
    routing_mode: str = Field(default="routed_32", pattern="^(routed_32|proxy_arp|bgp_anycast|gre_encap|nat_1to1)$")
    requires_proxy_arp: bool = False
    supports_proxy_arp: bool = False
    supports_bgp: bool = False
    requires_gateway_on_subnet: bool = False
    mtu_default: int = Field(default=1420, ge=1280, le=9000)
    gateway_ip: Optional[str] = None
    uplink_interface: str = "eth0"
    api_secret: Optional[str] = None
    notes: Optional[str] = None


class ProviderOut(BaseModel):
    id: str
    name: str
    slug: str
    routing_mode: str
    requires_proxy_arp: bool
    supports_proxy_arp: bool
    supports_bgp: bool
    requires_gateway_on_subnet: bool
    mtu_default: int
    gateway_ip: Optional[str]
    uplink_interface: str
    notes: Optional[str]
    is_active: bool
    created_at: datetime.datetime
    model_config = {"from_attributes": True}


class IPPoolCreate(BaseModel):
    provider_id: str
    name: str = Field(min_length=2, max_length=128)
    cidr: str
    gateway_ip: Optional[str] = None
    uplink_interface: Optional[str] = "auto"
    dns_servers: str = "1.1.1.1,8.8.8.8"
    vlan_id: Optional[int] = Field(default=None, ge=1, le=4094)
    default_monthly_price_cents: int = Field(default=500, ge=0)
    currency: str = "USD"
    populate_ips: bool = True
    exclude_network_broadcast: bool = True


class IPPoolOut(BaseModel):
    id: str
    provider_id: str
    name: str
    cidr: str
    gateway_ip: Optional[str]
    uplink_interface: Optional[str] = "auto"
    dns_servers: str
    vlan_id: Optional[int]
    default_monthly_price_cents: int
    currency: str
    is_active: bool
    created_at: datetime.datetime
    model_config = {"from_attributes": True}


class IPAddressUpdate(BaseModel):
    monthly_price_cents: Optional[int] = Field(default=None, ge=0)
    status: Optional[str] = Field(default=None, pattern="^(available|reserved|quarantined|released|deployed|in_use)$")
    assigned_customer_id: Optional[str] = None
    assigned_node_id: Optional[str] = None
    allocation_notes: Optional[str] = None
    expires_at: Optional[datetime.datetime] = None
    expiry_days: Optional[int] = Field(default=None, ge=0, le=3650)
    bandwidth_limit_gb: Optional[int] = Field(default=None, ge=0, le=1000000)
    rate_limit_mbps: Optional[int] = Field(default=None, ge=0, le=100000)
    transport_mode: Optional[str] = Field(default=None, pattern="^(auto|wireguard|tcp_tls|prefer_tcp_tls)$")
    adapter_type: Optional[str] = Field(default=None, pattern="^(vps_linux|kvm|proxmox|docker|physical)$")
    target_interface: Optional[str] = Field(default=None, min_length=1, max_length=64)
    target_subnet_prefix: Optional[int] = Field(default=None, ge=22, le=32)
    custom_cidr: Optional[str] = None


class DeploymentUpdate(BaseModel):
    node_id: Optional[str] = None
    customer_id: Optional[str] = None
    transport_mode: Optional[str] = Field(default=None, pattern="^(auto|wireguard|tcp_tls|prefer_tcp_tls)$")
    adapter_type: Optional[str] = Field(default=None, pattern="^(vps_linux|kvm|proxmox|docker|physical)$")
    target_interface: Optional[str] = Field(default=None, min_length=1, max_length=64)
    target_subnet_prefix: Optional[int] = Field(default=None, ge=22, le=32)
    custom_cidr: Optional[str] = None
    expiry_days: Optional[int] = Field(default=None, ge=0, le=3650)
    bandwidth_limit_gb: Optional[int] = Field(default=None, ge=0, le=1000000)
    rate_limit_mbps: Optional[int] = Field(default=None, ge=0, le=100000)
    allocation_notes: Optional[str] = None
    dry_run: Optional[bool] = None


class IPAddressOut(BaseModel):
    id: str
    pool_id: str
    ip_address: str
    status: str
    assigned_customer_id: Optional[str]
    assigned_node_id: Optional[str]
    monthly_price_cents: int
    currency: str
    allocation_notes: Optional[str]
    allocated_at: Optional[datetime.datetime]
    released_at: Optional[datetime.datetime]
    expires_at: Optional[datetime.datetime] = None
    bandwidth_limit_gb: Optional[int] = None
    rate_limit_mbps: Optional[int] = None
    version: int
    model_config = {"from_attributes": True}


class CustomerCreate(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    email: str = Field(min_length=5, max_length=128)
    company: Optional[str] = None
    account_code: str = Field(min_length=2, max_length=32, pattern="^[A-Za-z0-9_-]+$")
    billing_tier: str = "standard"
    notes: Optional[str] = None


class CustomerOut(BaseModel):
    id: str
    name: str
    email: str
    company: Optional[str]
    account_code: str
    isolation_vrf_id: int
    status: str
    billing_tier: str
    notes: Optional[str]
    created_at: datetime.datetime
    model_config = {"from_attributes": True}


class NodeCreate(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    hostname: str = Field(min_length=2, max_length=255)
    os_family: str = Field(default="debian", pattern="^(debian|ubuntu)$")
    os_version: str = "12"
    adapter_type: str = Field(default="vps_linux", pattern="^(vps_linux|kvm|proxmox|docker|physical)$")
    management_ip: Optional[str] = None
    transport_mode: str = Field(default="tcp_tls", pattern="^(auto|wireguard|tcp_tls|prefer_tcp_tls)$")
    dry_run_only: bool = False


class NodeOut(BaseModel):
    id: str
    name: str
    hostname: str
    os_family: str
    os_version: str
    adapter_type: str
    management_ip: Optional[str]
    tunnel_ip: str
    wg_public_key: Optional[str]
    transport_mode: str
    active_transport: Optional[str]
    status: str
    last_heartbeat_at: Optional[datetime.datetime]
    agent_version: Optional[str]
    capabilities_json: Optional[str] = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    dry_run_only: bool
    created_at: datetime.datetime
    model_config = {"from_attributes": True}


class ProviderUpdate(BaseModel):
    name: Optional[str] = None
    routing_mode: Optional[str] = Field(default=None, pattern="^(routed_32|proxy_arp|bgp_anycast|gre_encap|nat_1to1)$")
    requires_proxy_arp: Optional[bool] = None
    supports_proxy_arp: Optional[bool] = None
    mtu_default: Optional[int] = Field(default=None, ge=1280, le=9000)
    gateway_ip: Optional[str] = None
    uplink_interface: Optional[str] = None
    notes: Optional[str] = None
    is_active: Optional[bool] = None


class IPPoolUpdate(BaseModel):
    provider_id: Optional[str] = None
    name: Optional[str] = None
    gateway_ip: Optional[str] = None
    uplink_interface: Optional[str] = None
    dns_servers: Optional[str] = None
    vlan_id: Optional[int] = Field(default=None, ge=1, le=4094)
    default_monthly_price_cents: Optional[int] = Field(default=None, ge=0)
    is_active: Optional[bool] = None


class CustomerUpdate(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    company: Optional[str] = None
    billing_tier: Optional[str] = None
    status: Optional[str] = None
    notes: Optional[str] = None


class NodeUpdate(BaseModel):
    name: Optional[str] = None
    hostname: Optional[str] = None
    adapter_type: Optional[str] = Field(default=None, pattern="^(vps_linux|kvm|proxmox|docker|physical)$")
    transport_mode: Optional[str] = Field(default=None, pattern="^(auto|wireguard|tcp_tls|prefer_tcp_tls)$")
    dry_run_only: Optional[bool] = None
    status: Optional[str] = Field(default=None, pattern="^(online|offline|pending|degraded)$")


class SystemSettingsUpdate(BaseModel):
    site_name: Optional[str] = None
    site_subtitle: Optional[str] = None
    public_url: Optional[str] = None
    token_ttl_seconds: Optional[int] = Field(default=None, ge=60, le=86400)
    heartbeat_timeout_seconds: Optional[int] = Field(default=None, ge=30, le=3600)
    default_ip_price_cents: Optional[int] = Field(default=None, ge=0)
    currency: Optional[str] = None
    allow_registration: Optional[bool] = None
    tunnel_interface_name: Optional[str] = Field(default=None, pattern="^[a-zA-Z0-9_-]{2,15}$")
    default_transport_mode: Optional[str] = Field(default=None, pattern="^(auto|wireguard|tcp_tls|prefer_tcp_tls)$")
    default_adapter_type: Optional[str] = Field(default=None, pattern="^(vps_linux|kvm|proxmox|docker|physical)$")
    default_target_interface: Optional[str] = Field(default=None, min_length=1, max_length=64)
    default_mtu: Optional[int] = Field(default=None, ge=1280, le=9000)


class DeployRequest(BaseModel):
    ip_id: str
    node_id: Optional[str] = None
    customer_id: Optional[str] = None
    transport_mode: str = Field(default="tcp_tls", pattern="^(auto|wireguard|tcp_tls|prefer_tcp_tls)$")
    target_interface: str = Field(default="auto", min_length=1, max_length=64)
    dry_run: bool = False
    confirm_provider_routing: bool = True
    token_ttl_seconds: Optional[int] = Field(default=None, ge=60, le=86400)
    expiry_days: Optional[int] = Field(default=None, ge=1, le=3650)
    bandwidth_limit_gb: Optional[int] = Field(default=None, ge=1, le=1000000)
    rate_limit_mbps: Optional[int] = Field(default=None, ge=1, le=100000)


class PoolSplitRequest(BaseModel):
    new_prefix: int = Field(ge=16, le=30)


class BatchDeployRequest(BaseModel):
    ip_ids: Optional[List[str]] = None
    pool_id: Optional[str] = None
    subnet_cidr: Optional[str] = None
    subnet_prefix: Optional[int] = Field(default=None, ge=16, le=32)
    count: Optional[int] = Field(default=None, ge=1, le=254)
    node_id: Optional[str] = None
    customer_id: Optional[str] = None
    adapter_type: str = Field(default="proxmox", pattern="^(vps_linux|kvm|proxmox|docker|physical)$")
    transport_mode: str = Field(default="tcp_tls", pattern="^(auto|wireguard|tcp_tls|prefer_tcp_tls)$")
    target_interface: str = Field(default="vmbr0", min_length=1, max_length=64)
    dry_run: bool = False
    confirm_provider_routing: bool = True
    token_ttl_seconds: Optional[int] = Field(default=None, ge=60, le=86400)
    expiry_days: Optional[int] = Field(default=None, ge=1, le=3650)
    bandwidth_limit_gb: Optional[int] = Field(default=None, ge=1, le=1000000)
    rate_limit_mbps: Optional[int] = Field(default=None, ge=1, le=100000)


class DeploymentOut(BaseModel):
    id: str
    ip_id: str
    node_id: str
    customer_id: Optional[str]
    status: str
    transport_requested: str
    transport_used: Optional[str]
    wg_endpoint: Optional[str]
    tls_endpoint: Optional[str]
    error_message: Optional[str]
    dry_run: bool
    created_by: str
    created_at: datetime.datetime
    deployed_at: Optional[datetime.datetime]
    rolled_back_at: Optional[datetime.datetime]
    model_config = {"from_attributes": True}


class NodeEnrollRequest(BaseModel):
    enrollment_token: str
    wg_public_key: str
    hostname: Optional[str] = None
    os_family: Optional[str] = None
    os_version: Optional[str] = None
    adapter_type: Optional[str] = None
    management_ip: Optional[str] = None
    capabilities: dict[str, Any] = Field(default_factory=dict)
    agent_version: str = "1.0.0"


class NodeStatusReportRequest(BaseModel):
    node_id: str
    deployment_id: str
    tunnel_secret: str
    status: str = Field(pattern="^(active|failed|rolled_back)$")
    transport_used: str = Field(pattern="^(wireguard|tcp_tls)$")
    rollback_snapshot: Optional[dict[str, Any]] = None
    error_message: Optional[str] = None


class NodeHeartbeatRequest(BaseModel):
    node_id: str
    tunnel_secret: str
    active_transport: str = Field(default="tcp_tls", pattern="^(wireguard|tcp_tls|none|)$")
    wg_handshake_age_seconds: Optional[int] = None
    tls_rtt_ms: Optional[float] = None
    rx_bytes: Optional[int] = None
    tx_bytes: Optional[int] = None
    assigned_ips_verified: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)


# =============================================================================
# 6. DEPLOYMENT, ENROLLMENT, ROLLBACK & BACKUP SERVICES
# =============================================================================


def allocate_next_tunnel_ip(db: Session) -> str:
    net = ipaddress.IPv4Network(settings.wg_tunnel_cidr, strict=False)
    gw_ip = ipaddress.IPv4Address(settings.wg_gateway_tunnel_ip)
    used = set(db.scalars(select(Node.tunnel_ip)).all())
    for host in net.hosts():
        if host != gw_ip and str(host) not in used:
            return str(host)
    raise HTTPException(status_code=500, detail="Tunnel IP pool exhausted")


def create_deployment_and_token(
    db: Session,
    *,
    ip_id: str,
    node_id: str | None,
    customer_id: str | None,
    transport_mode: str,
    target_interface: str = "auto",
    dry_run: bool,
    confirm_provider_routing: bool,
    token_ttl_seconds: int | None,
    admin: AdminUser,
    client_ip: str | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    ip_obj = db.get(IPAddress, ip_id)
    if not ip_obj:
        raise HTTPException(status_code=404, detail="IP address not found")
    if ip_obj.status not in ("available", "released"):
        raise HTTPException(status_code=409, detail=f"IP {ip_obj.ip_address} is '{ip_obj.status}' (duplicate prevention).")

    existing_active = db.scalar(
        select(Deployment).where(
            Deployment.ip_id == ip_obj.id,
            Deployment.status.in_(("pending_token", "enrolling", "configuring", "active")),
        )
    )
    if existing_active:
        raise HTTPException(status_code=409, detail=f"IP {ip_obj.ip_address} already has active deployment {existing_active.id}")

    if not node_id or node_id == "auto":
        tunnel_ip = allocate_next_tunnel_ip(db)
        auto_name = f"vps-{secrets.token_hex(3)}"
        node = Node(
            name=auto_name,
            hostname="pending-auto-discover",
            adapter_type="vps_linux",
            tunnel_ip=tunnel_ip,
            transport_mode=transport_mode,
            status="pending",
        )
        db.add(node)
        db.flush()
    else:
        node = db.get(Node, node_id)
        if not node:
            raise HTTPException(status_code=404, detail="Destination node not found")
        if node.status == "revoked":
            raise HTTPException(status_code=400, detail="Destination node is revoked")

    pool = db.get(IPPool, ip_obj.pool_id)
    if not pool or not pool.is_active:
        raise HTTPException(status_code=400, detail="IP pool is inactive or missing")
    provider = db.get(Provider, pool.provider_id)
    if not provider or not provider.is_active:
        raise HTTPException(status_code=400, detail="Provider is inactive or missing")

    customer = db.get(Customer, customer_id) if customer_id else None
    if customer_id and not customer:
        raise HTTPException(status_code=404, detail="Customer not found")

    profile = ProviderRoutingProfile(
        provider_name=provider.name,
        routing_mode=RoutingMode(provider.routing_mode),
        requires_proxy_arp=provider.requires_proxy_arp,
        supports_proxy_arp=provider.supports_proxy_arp,
        mtu_default=provider.mtu_default,
        gateway_ip=provider.gateway_ip,
        requires_gateway_on_subnet=provider.requires_gateway_on_subnet,
    )
    validation = validate_provider_routing(
        profile=profile,
        pool_cidr=pool.cidr,
        assigned_ip=ip_obj.ip_address,
        pool_gateway=pool.gateway_ip,
        transport_mode=transport_mode,
    )
    if not validation.valid:
        raise HTTPException(status_code=422, detail={"message": "Provider routing validation failed", "errors": validation.errors})
    if not confirm_provider_routing:
        raise HTTPException(status_code=400, detail="Provider routing confirmation required before deployment.")

    effective_dry_run = dry_run or node.dry_run_only
    now = datetime.datetime.now(datetime.timezone.utc)
    ip_obj.status = "reserved"
    ip_obj.assigned_node_id = node.id
    ip_obj.assigned_customer_id = customer.id if customer else ip_obj.assigned_customer_id
    ip_obj.allocated_at = now
    ip_obj.version += 1

    config_snapshot = {
        "ip_address": ip_obj.ip_address,
        "cidr": f"{ip_obj.ip_address}/32",
        "pool_cidr": pool.cidr,
        "gateway_ip": pool.gateway_ip or provider.gateway_ip,
        "dns_servers": [d.strip() for d in pool.dns_servers.split(",") if d.strip()],
        "provider": {
            "id": provider.id,
            "name": provider.name,
            "slug": provider.slug,
            "routing_mode": provider.routing_mode,
            "requires_proxy_arp": provider.requires_proxy_arp,
            "supports_proxy_arp": provider.supports_proxy_arp,
            "mtu": provider.mtu_default,
            "uplink_interface": (pool.uplink_interface if (pool.uplink_interface and pool.uplink_interface != "auto") else provider.uplink_interface),
        },
        "customer_vrf_id": customer.isolation_vrf_id if customer else 100,
        "node_tunnel_ip": node.tunnel_ip,
        "gateway_tunnel_ip": settings.wg_gateway_tunnel_ip,
        "transport_mode": transport_mode,
        "target_interface": target_interface or "auto",
        "dry_run": effective_dry_run,
        "warnings": validation.warnings,
    }

    base_host = None
    if base_url:
        try:
            from urllib.parse import urlparse
            base_host = urlparse(base_url).hostname
        except Exception:
            base_host = None

    wg_ep = settings.wg_public_endpoint
    if base_host and "gateway.atyro.cloud" in wg_ep:
        wg_ep = f"{base_host}:{settings.wg_listen_port}"
    tls_ep = settings.tls_gateway_public_endpoint
    if base_host and "gateway.atyro.cloud" in tls_ep:
        tls_ep = f"{base_host}:{settings.tls_gateway_port}"

    deployment = Deployment(
        ip_id=ip_obj.id,
        node_id=node.id,
        customer_id=customer.id if customer else None,
        status="pending_token",
        transport_requested=transport_mode,
        wg_endpoint=wg_ep,
        tls_endpoint=tls_ep,
        config_snapshot_json=json.dumps(config_snapshot),
        dry_run=effective_dry_run,
        created_by=admin.username,
    )
    db.add(deployment)
    db.flush()

    raw_token, token_prefix, token_hash = generate_enrollment_token()
    expires_at = now + datetime.timedelta(seconds=token_ttl_seconds or settings.token_ttl_seconds)
    priv_key, _ = ensure_ed25519_keypair(Path(settings.signing_private_key_path), Path(settings.signing_public_key_path))
    manifest = {
        "deployment_id": deployment.id,
        "node_id": node.id,
        "ip_address": ip_obj.ip_address,
        "token_prefix": token_prefix,
        "expires_at": expires_at.isoformat(),
        "controller_url": settings.public_url,
    }
    signature = sign_payload(json.dumps(manifest, sort_keys=True).encode("utf-8"), priv_key)

    enr_token = EnrollmentToken(
        token_hash=token_hash,
        token_prefix=token_prefix,
        deployment_id=deployment.id,
        node_id=node.id,
        ip_id=ip_obj.id,
        expires_at=expires_at,
        package_signature=signature,
        created_by=admin.username,
    )
    db.add(enr_token)
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="deployment.create",
        resource_type="deployment",
        resource_id=deployment.id,
        details={"ip_address": ip_obj.ip_address, "node_name": node.name, "dry_run": effective_dry_run},
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(deployment)

    effective_url = (
        base_url
        if (base_url and ("localhost" in settings.public_url or "controller.atyro.cloud" in settings.public_url))
        else settings.public_url.rstrip("/")
    )
    dry_flag = " --dry-run" if effective_dry_run else ""
    iface_flag = f" --iface {target_interface}" if (target_interface and target_interface != "auto") else ""
    install_cmd = (
        f"curl -fsSL {effective_url}/api/v1/deployments/{deployment.id}/install.sh | "
        f"sudo bash -s -- --controller {effective_url} "
        f"--token {raw_token} --adapter {node.adapter_type}{iface_flag}{dry_flag}"
    )
    return {
        "deployment_id": deployment.id,
        "ip_address": ip_obj.ip_address,
        "node_id": node.id,
        "node_name": node.name,
        "status": deployment.status,
        "dry_run": effective_dry_run,
        "enrollment_token": raw_token,
        "token_id": enr_token.id,
        "token_prefix": token_prefix,
        "expires_at": expires_at.isoformat(),
        "package_signature": signature,
        "install_command": install_cmd,
        "warnings": validation.warnings,
    }


def enroll_node_with_token(
    db: Session,
    *,
    raw_token: str,
    wg_public_key: str,
    hostname: str | None,
    os_family: str | None,
    os_version: str | None,
    adapter_type: str | None = None,
    management_ip: str | None = None,
    capabilities: dict[str, Any],
    agent_version: str,
    client_ip: str | None = None,
) -> dict[str, Any]:
    settings.ensure_runtime_keys()
    enr = db.scalar(select(EnrollmentToken).where(EnrollmentToken.token_hash == hash_token(raw_token)))
    if not enr:
        raise HTTPException(status_code=401, detail="Invalid enrollment token")
    now = datetime.datetime.now(datetime.timezone.utc)
    if enr.revoked_at is not None:
        raise HTTPException(status_code=401, detail="Enrollment token has been revoked")
    exp = enr.expires_at if enr.expires_at.tzinfo else enr.expires_at.replace(tzinfo=datetime.timezone.utc)
    if now > exp:
        raise HTTPException(status_code=401, detail="Enrollment token has expired")
    if enr.uses_count >= enr.max_uses or enr.used_at is not None:
        raise HTTPException(status_code=401, detail="Enrollment token has already been used")

    deployment = db.get(Deployment, enr.deployment_id)
    node = db.get(Node, enr.node_id)
    ip_obj = db.get(IPAddress, enr.ip_id)
    if not deployment or not node or not ip_obj:
        raise HTTPException(status_code=404, detail="Enrollment target resources missing")

    enr.uses_count += 1
    enr.used_at = now
    tunnel_secret = f"atyro_tun_{secrets.token_urlsafe(32)}"
    node.wg_public_key = wg_public_key
    node.encrypted_tunnel_secret = encrypt_secret(tunnel_secret, settings.master_key)
    if hostname:
        node.hostname = hostname
        if node.name.startswith("vps-"):
            candidate = hostname.split(".")[0][:64]
            if candidate and not db.scalar(select(Node).where(Node.name == candidate, Node.id != node.id)):
                node.name = candidate
    node.os_family = os_family or node.os_family
    node.os_version = os_version or node.os_version
    if adapter_type in ("vps_linux", "kvm", "proxmox", "docker", "physical"):
        node.adapter_type = adapter_type
    node.management_ip = management_ip or client_ip or node.management_ip
    node.capabilities_json = json.dumps(capabilities)
    node.agent_version = agent_version
    node.status = "online"
    node.last_heartbeat_at = now
    deployment.status = "configuring"
    for sib in db.scalars(select(Deployment).where(Deployment.node_id == node.id, Deployment.status == "pending_token")).all():
        sib.status = "configuring"
    db.flush()
    all_node_ips = sorted(
        set(
            db.scalars(
                select(IPAddress.ip_address)
                .join(Deployment, Deployment.ip_id == IPAddress.id)
                .where(Deployment.node_id == node.id, Deployment.status.in_(("configuring", "active")))
            ).all()
        )
    )
    if ip_obj.ip_address not in all_node_ips:
        all_node_ips.append(ip_obj.ip_address)

    wg_key_path = Path(settings.wg_private_key_path)
    wg_key_path.parent.mkdir(parents=True, exist_ok=True)
    if wg_key_path.exists():
        gw_wg_pub = derive_wireguard_public_key(wg_key_path.read_text(encoding="utf-8").strip())
    else:
        gw_wg_priv, gw_wg_pub = generate_wireguard_keypair()
        wg_key_path.write_text(gw_wg_priv, encoding="utf-8")

    priv_key, _ = ensure_ed25519_keypair(Path(settings.signing_private_key_path), Path(settings.signing_public_key_path))
    bundle = {
        "deployment_id": deployment.id,
        "node_id": node.id,
        "node_name": node.name,
        "adapter_type": node.adapter_type,
        "tunnel_secret": tunnel_secret,
        "tunnel_ip": node.tunnel_ip,
        "gateway_tunnel_ip": settings.wg_gateway_tunnel_ip,
        "wg_gateway_public_key": gw_wg_pub,
        "wg_endpoint": deployment.wg_endpoint or settings.wg_public_endpoint,
        "tls_endpoint": deployment.tls_endpoint or settings.tls_gateway_public_endpoint,
        "assigned_ip": ip_obj.ip_address,
        "assigned_ips": all_node_ips,
        "network_config": json.loads(deployment.config_snapshot_json or "{}"),
        "transport_mode": deployment.transport_requested,
        "dry_run": deployment.dry_run,
    }
    bundle_sig = sign_payload(json.dumps(bundle, sort_keys=True).encode("utf-8"), priv_key)

    record_audit(
        db,
        actor_type="node",
        actor_id=node.id,
        actor_name=node.name,
        action="node.enroll",
        resource_type="deployment",
        resource_id=deployment.id,
        details={"ip_address": ip_obj.ip_address, "token_prefix": enr.token_prefix},
        ip_address=client_ip,
    )
    db.commit()
    if deployment.transport_requested in ("auto", "wireguard"):
        try:
            gw_mgr = WireGuardGatewayManager(settings.wg_interface, settings.wg_listen_port)
            if gw_mgr.ensure_interface(settings.wg_private_key_path, f"{settings.wg_gateway_tunnel_ip}/16"):
                gw_mgr.sync_peer(wg_public_key, node.tunnel_ip, [ip_obj.ip_address])
        except Exception as exc:
            logger.info("Gateway WG sync skipped: %s", exc)
    return {
        "bundle": bundle,
        "signature": bundle_sig,
        "signing_public_key_pem": Path(settings.signing_public_key_path).read_text(encoding="utf-8"),
    }


def verify_node_secret(node: Node, tunnel_secret: str) -> bool:
    settings.ensure_runtime_keys()
    if not node.encrypted_tunnel_secret:
        return False
    try:
        return secrets.compare_digest(decrypt_secret(node.encrypted_tunnel_secret, settings.master_key), tunnel_secret)
    except Exception:
        return False


def rollback_deployment(
    db: Session, *, deployment_id: str, admin: AdminUser, reason: str = "Admin requested rollback", client_ip: str | None = None
) -> Deployment:
    deployment = db.get(Deployment, deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")
    if deployment.status == "rolled_back":
        return deployment
    for old_rb in db.scalars(
        select(Deployment).where(Deployment.ip_id == deployment.ip_id, Deployment.status == "rolled_back", Deployment.id != deployment.id)
    ).all():
        db.delete(old_rb)
    db.flush()
    now = datetime.datetime.now(datetime.timezone.utc)
    deployment.status = "rolled_back"
    deployment.rolled_back_at = now
    deployment.error_message = reason
    for tok in deployment.tokens:
        if tok.used_at is None and tok.revoked_at is None:
            tok.revoked_at = now
    ip_obj = db.get(IPAddress, deployment.ip_id)
    if ip_obj and (ip_obj.assigned_node_id == deployment.node_id or ip_obj.status in ("deployed", "reserved")):
        ip_obj.status = "available"
        ip_obj.assigned_node_id = None
        ip_obj.assigned_customer_id = None
        ip_obj.expires_at = None
        ip_obj.released_at = now
        ip_obj.version += 1
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="deployment.rollback",
        resource_type="deployment",
        resource_id=deployment.id,
        details={"reason": reason, "ip_id": deployment.ip_id},
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(deployment)
    try:
        if ip_obj:
            WireGuardGatewayManager(settings.wg_interface, settings.wg_listen_port).remove_peer(
                deployment.node.wg_public_key if deployment.node else None, [ip_obj.ip_address]
            )
            if ACTIVE_TLS_GATEWAY is not None:
                ACTIVE_TLS_GATEWAY.revoke_ip(deployment.node_id, ip_obj.ip_address)
    except Exception as exc:
        logger.warning("Gateway remove warning: %s", exc)
    return deployment


def create_encrypted_backup(db: Session, created_by: str) -> SystemBackup:
    settings.ensure_runtime_keys()
    backup_dir = Path(settings.backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    snapshot = {
        "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "providers": [{"id": p.id, "name": p.name, "slug": p.slug, "routing_mode": p.routing_mode} for p in db.scalars(select(Provider)).all()],
        "pools": [{"id": pl.id, "provider_id": pl.provider_id, "name": pl.name, "cidr": pl.cidr} for pl in db.scalars(select(IPPool)).all()],
        "ips": [{"id": i.id, "ip_address": i.ip_address, "status": i.status, "price": i.monthly_price_cents} for i in db.scalars(select(IPAddress)).all()],
        "customers": [{"id": c.id, "name": c.name, "account_code": c.account_code} for c in db.scalars(select(Customer)).all()],
        "nodes": [{"id": n.id, "name": n.name, "tunnel_ip": n.tunnel_ip, "status": n.status} for n in db.scalars(select(Node)).all()],
        "deployments": [{"id": d.id, "ip_id": d.ip_id, "node_id": d.node_id, "status": d.status} for d in db.scalars(select(Deployment)).all()],
    }
    encrypted_payload = encrypt_secret(json.dumps(snapshot, indent=2), settings.master_key).encode("utf-8")
    filename = f"atyro_backup_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.enc.json"
    (backup_dir / filename).write_bytes(encrypted_payload)
    rec = SystemBackup(
        filename=filename,
        size_bytes=len(encrypted_payload),
        sha256=hashlib.sha256(encrypted_payload).hexdigest(),
        encrypted=True,
        created_by=created_by,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


# =============================================================================
# 7. EMBEDDED DARK WEB ADMIN DASHBOARD HTML/CSS/JS
# =============================================================================

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, viewport-fit=cover" />
  <meta name="theme-color" content="#050507" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <title>LEGITHOST ShareIPv4 | IPv4 Control Plane</title>
  <style>
    :root {
      --bg: #050507;
      --sidebar: #09090b;
      --surface: #111114;
      --surface-2: #18181b;
      --surface-hover: #202026;
      --border: #1d1d22;
      --border-strong: #2c2c34;
      --text: #fafafa;
      --text-soft: #a1a1aa;
      --muted: #71717a;
      --white: #ffffff;
      --accent: #ffffff;
      --accent-strong: #e4e4e7;
      --accent-dim: rgba(255, 255, 255, 0.08);
      --teal: #14b8a6;
      --green: #10b981;
      --blue: #38bdf8;
      --amber: #f59e0b;
      --red: #ef4444;
      --radius: 14px;
      --ease: cubic-bezier(0.16, 1, 0.3, 1);
    }
    * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
    html, body {
      margin: 0;
      padding: 0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      overflow-x: clip;
    }
    code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.82rem; }
    svg { display: block; flex-shrink: 0; }

    @keyframes fadeSlideUp {
      from { opacity: 0; transform: translateY(10px); }
      to { opacity: 1; transform: translateY(0); }
    }
    @keyframes pulseGlow {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.5; transform: scale(0.85); }
    }
    @keyframes drawLine {
      from { stroke-dashoffset: 1200; }
      to { stroke-dashoffset: 0; }
    }
    @keyframes barGrow {
      from { transform: scaleY(0); }
      to { transform: scaleY(1); }
    }

    .layout { display: flex; min-height: 100vh; }

    /* Sidebar */
    .sidebar {
      width: 260px;
      background: var(--sidebar);
      border-right: 1px solid var(--border);
      padding: 18px 14px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      flex-shrink: 0;
      position: sticky;
      top: 0;
      height: 100vh;
      overflow-y: auto;
    }
    .brand-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 4px 6px 14px;
    }
    .brand-left { display: flex; align-items: center; gap: 10px; }
    .brand-logo {
      width: 28px; height: 28px; border-radius: 8px;
      background: #ffffff; border: 1px solid rgba(255,255,255,0.25);
      display: grid; place-items: center; color: #050507;
      transition: transform 0.25s var(--ease);
    }
    .brand-logo:hover { transform: scale(1.06); }
    .brand-title { font-size: 0.95rem; font-weight: 700; letter-spacing: -0.2px; color: var(--white); }
    .search-trigger {
      width: 100%;
      display: flex; align-items: center; justify-content: space-between;
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 9px; padding: 8px 11px; color: var(--muted);
      font-size: 0.83rem; cursor: pointer; margin-bottom: 16px;
      transition: all 0.18s var(--ease);
    }
    .search-trigger:hover { border-color: var(--border-strong); color: var(--text-soft); background: var(--surface-2); }
    .kbd {
      font-size: 0.7rem; background: var(--surface-2); border: 1px solid var(--border-strong);
      padding: 1px 6px; border-radius: 5px; color: var(--text-soft);
    }
    .nav-group { font-size: 0.72rem; color: var(--muted); padding: 10px 10px 6px; font-weight: 500; }
    .nav-btn {
      width: 100%;
      display: flex; align-items: center; gap: 10px;
      background: transparent; border: 1px solid transparent;
      color: var(--text-soft); text-align: left;
      padding: 9px 11px; border-radius: 9px; cursor: pointer;
      font-size: 0.86rem; font-weight: 500; margin-bottom: 2px;
      transition: all 0.18s var(--ease);
    }
    .nav-btn:hover { background: var(--surface); color: var(--white); transform: translateX(3px); }
    .nav-btn.active {
      background: linear-gradient(90deg, rgba(255,255,255,0.13), rgba(255,255,255,0.02));
      border-color: rgba(255,255,255,0.22);
      border-right: 3px solid var(--white);
      color: var(--white);
      font-weight: 600;
    }
    .nav-btn svg { width: 16px; height: 16px; opacity: 0.78; }
    .nav-btn.active svg { opacity: 1; }

    .sidebar-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 13px;
      margin-top: 14px;
    }
    .sidebar-card-title { font-size: 0.78rem; font-weight: 600; color: var(--text-soft); display: flex; align-items: center; gap: 6px; margin-bottom: 8px; }
    .sidebar-card ul { margin: 0; padding-left: 16px; color: var(--muted); font-size: 0.76rem; line-height: 1.75; }
    .user-pill {
      margin-top: 12px;
      display: flex; align-items: center; justify-content: space-between;
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 11px; padding: 9px 11px;
    }
    .user-avatar {
      width: 28px; height: 28px; border-radius: 8px;
      background: var(--white); color: #09090b; font-weight: 700; font-size: 0.78rem;
      display: grid; place-items: center;
    }

    /* Subtle Top Ambient Glow + Custom Scrollbar */
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: var(--bg); }
    ::-webkit-scrollbar-thumb { background: #27272f; border-radius: 999px; }
    ::-webkit-scrollbar-thumb:hover { background: #3f3f46; }
    .main {
      flex: 1; width: 100%; padding: 26px 32px; min-width: 0;
      background: radial-gradient(ellipse 75% 32% at 50% 0%, rgba(255,255,255,0.045), transparent);
      font-variant-numeric: tabular-nums;
    }
    .ip-detail-grid { display: grid; grid-template-columns: 350px 1fr; gap: 16px; margin-bottom: 16px; }
    .config-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
    .config-item { display: flex; align-items: center; gap: 10px; background: var(--bg); border: 1px solid var(--border); border-radius: 11px; padding: 10px 12px; }
    .config-icon { width: 32px; height: 32px; border-radius: 50%; background: var(--surface-2); border: 1px solid var(--border-strong); display: grid; place-items: center; color: var(--accent); flex-shrink: 0; }
    .rings-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
    .ring-card { display: flex; align-items: center; gap: 11px; background: var(--bg); border: 1px solid var(--border); border-radius: 11px; padding: 11px 12px; }
    .ring-svg { width: 46px; height: 46px; transform: rotate(-90deg); flex-shrink: 0; }
    .hbar-row { display: grid; grid-template-columns: 115px 1fr 48px; align-items: center; gap: 10px; margin-bottom: 11px; font-size: 0.78rem; }
    .hbar-track { height: 10px; background: var(--bg); border-radius: 6px; overflow: hidden; }
    .hbar-fill { height: 100%; border-radius: 6px; transition: width 0.5s var(--ease); }
    .bw-bars { display: flex; align-items: flex-end; justify-content: space-between; gap: 7px; height: 115px; padding-top: 10px; }
    .bw-bar { flex: 1; background: var(--teal); border-radius: 5px 5px 2px 2px; min-height: 6px; transition: height 0.45s var(--ease); opacity: 0.9; }
    .bw-bar:hover { opacity: 1; filter: brightness(1.15); }
    .user-ip-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }
    .user-ip-card { background: var(--bg); border: 1px solid var(--border); border-radius: 13px; padding: 16px; transition: all 0.18s var(--ease); }
    .user-ip-card:hover { border-color: var(--accent); transform: translateY(-2px); }
    .card, .panel, .sidebar-card {
      box-shadow: inset 0 1px 0 rgba(255,255,255,0.05), 0 8px 24px rgba(0,0,0,0.35);
    }
    .filter-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .chip {
      background: var(--bg); border: 1px solid var(--border-strong); color: var(--text-soft);
      padding: 5px 12px; border-radius: 999px; font-size: 0.76rem; font-weight: 500;
      cursor: pointer; transition: all 0.15s var(--ease);
    }
    .chip:hover { border-color: var(--white); color: var(--white); }
    .chip.active { background: var(--white); color: #09090b; border-color: var(--white); font-weight: 600; }
    .ip-pub { cursor: pointer; transition: all 0.15s; }
    .ip-pub:hover { background: rgba(255,255,255,0.18); border-color: var(--white); }
    .page-sub { font-size: 0.82rem; color: var(--muted); margin-top: 2px; }
    .topbar {
      display: flex; justify-content: space-between; align-items: center;
      margin-bottom: 22px; gap: 12px; flex-wrap: wrap;
    }
    .topbar h2 { margin: 0; font-size: 1.4rem; font-weight: 600; letter-spacing: -0.4px; }
    .topbar-right { display: flex; align-items: center; gap: 8px; }
    .live-pill {
      display: inline-flex; align-items: center; gap: 6px;
      font-size: 0.74rem; font-weight: 600; color: var(--green);
      background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.25);
      padding: 4px 10px; border-radius: 999px;
    }
    .live-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--green); animation: pulseGlow 2s infinite; }

    /* Bento KPIs */
    .grid-cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      margin-bottom: 16px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 18px 20px;
      transition: transform 0.2s var(--ease), border-color 0.2s var(--ease);
      animation: fadeSlideUp 0.35s var(--ease) backwards;
    }
    .card:hover { transform: translateY(-2px); border-color: var(--border-strong); }
    .card-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
    .card-label { font-size: 0.8rem; color: var(--text-soft); font-weight: 500; }
    .delta-pill {
      display: inline-flex; align-items: center; gap: 4px;
      font-size: 0.72rem; font-weight: 600; padding: 2px 8px; border-radius: 999px;
    }
    .delta-green { color: var(--green); background: rgba(16, 185, 129, 0.12); }
    .delta-blue { color: var(--blue); background: rgba(56, 189, 248, 0.12); }
    .delta-red { color: var(--red); background: rgba(239, 68, 68, 0.12); }
    .card-bottom { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
    .card-value { font-size: 1.75rem; font-weight: 700; color: var(--white); letter-spacing: -0.6px; }
    .card-sub { font-size: 0.76rem; color: var(--muted); }
    .card-sub b { color: var(--green); font-weight: 600; }

    /* Bento Charts & Panels */
    .bento-2 {
      display: grid;
      grid-template-columns: 1.1fr 1fr;
      gap: 14px;
      margin-bottom: 16px;
    }
    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 20px;
      margin-bottom: 16px;
      animation: fadeSlideUp 0.4s var(--ease) backwards;
    }
    .panel-header {
      display: flex; justify-content: space-between; align-items: center;
      margin-bottom: 14px; flex-wrap: wrap; gap: 10px;
    }
    h3 { margin: 0; font-size: 0.96rem; font-weight: 600; color: var(--white); }

    /* SVG Chart */
    .chart-box { position: relative; width: 100%; height: 185px; margin-top: 8px; }
    .chart-svg { width: 100%; height: 100%; overflow: visible; }
    .chart-line { stroke-dasharray: 1200; animation: drawLine 1.1s var(--ease) forwards; }
    .chart-tooltip {
      position: absolute; top: 18px; left: 22%;
      background: var(--surface-2); border: 1px solid var(--border-strong);
      border-radius: 10px; padding: 7px 12px; font-size: 0.76rem;
      box-shadow: 0 12px 28px rgba(0,0,0,0.6); pointer-events: none;
    }
    .chart-pill-row {
      display: flex; justify-content: space-between; align-items: center;
      font-size: 0.72rem; color: var(--muted); margin-top: 6px; padding: 0 6px;
    }
    .chart-pill-active {
      background: var(--white); color: #09090b; font-weight: 700;
      padding: 2px 10px; border-radius: 999px;
    }

    /* Segmented Progress & Bar Chart */
    .seg-bar { display: flex; gap: 6px; height: 7px; margin: 14px 0 16px; }
    .seg-fill { border-radius: 999px; transition: width 0.5s var(--ease); }
    .mini-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .mini-card {
      background: var(--bg); border: 1px solid var(--border);
      border-radius: 11px; padding: 13px 15px;
    }
    .mini-card-label { font-size: 0.74rem; color: var(--muted); margin-bottom: 4px; }
    .mini-card-val { font-size: 1.35rem; font-weight: 700; color: var(--white); }
    .bar-chart { display: flex; align-items: flex-end; justify-content: space-between; height: 112px; gap: 8px; padding-top: 14px; }
    .bar-col { flex: 1; display: flex; flex-direction: column; align-items: center; gap: 6px; height: 100%; justify-content: flex-end; }
    .bar-stack { width: 100%; max-width: 18px; display: flex; gap: 3px; align-items: flex-end; height: 85%; }
    .bar-w { flex: 1; background: var(--white); border-radius: 4px 4px 0 0; transform-origin: bottom; animation: barGrow 0.6s var(--ease) backwards; }
    .bar-g { flex: 1; background: #27272f; border-radius: 4px 4px 0 0; transform-origin: bottom; animation: barGrow 0.7s var(--ease) backwards; }
    .bar-lbl { font-size: 0.68rem; color: var(--muted); }

    /* Tables & IP Pairs */
    .table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
    table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
    th, td { padding: 12px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; white-space: nowrap; }
    th { color: var(--muted); font-weight: 500; font-size: 0.73rem; text-transform: uppercase; letter-spacing: 0.6px; }
    tbody tr { transition: background 0.15s; }
    tbody tr:hover { background: var(--surface-2); }
    .ip-pair { display: inline-flex; align-items: center; gap: 7px; }
    .ip-priv {
      background: var(--bg); border: 1px solid var(--border-strong); color: var(--text-soft);
      padding: 3px 8px; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 0.78rem;
    }
    .ip-arrow { color: var(--muted); font-size: 0.8rem; }
    .ip-pub {
      background: rgba(255,255,255,0.09); border: 1px solid rgba(255,255,255,0.22); color: var(--white);
      font-weight: 600; padding: 3px 9px; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 0.8rem;
    }

    /* Status Badges */
    .badge {
      display: inline-flex; align-items: center; gap: 5px;
      padding: 3px 9px; border-radius: 999px; font-size: 0.71rem; font-weight: 600; text-transform: uppercase;
    }
    .badge-green { background: rgba(16,185,129,0.14); color: var(--green); border: 1px solid rgba(16,185,129,0.28); }
    .badge-blue { background: rgba(56,189,248,0.14); color: var(--blue); border: 1px solid rgba(56,189,248,0.28); }
    .badge-warn { background: rgba(245,158,11,0.14); color: var(--amber); border: 1px solid rgba(245,158,11,0.28); }
    .badge-red { background: rgba(239,68,68,0.14); color: var(--red); border: 1px solid rgba(239,68,68,0.28); }
    .badge-white { background: rgba(255,255,255,0.09); color: var(--white); border: 1px solid rgba(255,255,255,0.2); }

    /* Buttons & Forms */
    .btn {
      background: var(--white); color: #050507; border: 1px solid var(--white);
      padding: 9px 16px; border-radius: 9px; cursor: pointer; font-weight: 600; font-size: 0.84rem;
      transition: all 0.2s var(--ease); display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    }
    .btn:hover { background: #e4e4e7; border-color: #e4e4e7; transform: translateY(-1px); box-shadow: 0 6px 20px rgba(255,255,255,0.12); }
    .btn:active { transform: scale(0.97); }
    .btn-secondary { background: var(--surface-2); border-color: var(--border-strong); color: var(--white); }
    .btn-secondary:hover { background: var(--surface-hover); border-color: var(--text-soft); }
    .btn-danger { background: rgba(239,68,68,0.12); border-color: rgba(239,68,68,0.4); color: var(--red); }
    .btn-danger:hover { background: var(--red); color: var(--white); border-color: var(--red); }
    .btn-sm { padding: 6px 11px; font-size: 0.76rem; border-radius: 8px; }
    .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 14px; }
    label { display: block; font-size: 0.77rem; color: var(--text-soft); margin-bottom: 5px; font-weight: 500; }
    input, select {
      width: 100%; padding: 10px 12px; background: var(--bg);
      border: 1px solid var(--border-strong); border-radius: 9px;
      color: var(--white); font-size: 0.86rem; outline: none; transition: border-color 0.15s;
    }
    input:focus, select:focus { border-color: var(--white); }
    .code-box {
      background: var(--bg); border: 1px solid var(--border-strong); border-radius: 10px;
      padding: 13px; font-family: ui-monospace, monospace; font-size: 0.8rem;
      color: var(--white); word-break: break-all; margin-top: 8px;
    }

    .tab-section { animation: fadeSlideUp 0.25s var(--ease); }
    .hidden { display: none !important; }
    .login-wrap {
      min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
      background: radial-gradient(ellipse 70% 45% at 50% 0%, rgba(255,255,255,0.06), transparent), #09090b;
    }
    .login-card {
      width: 410px; max-width: 100%; background: var(--surface); border: 1px solid var(--border-strong);
      border-radius: 18px; padding: 28px 26px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,0.08), 0 28px 70px rgba(0,0,0,0.85);
      animation: fadeSlideUp 0.35s var(--ease);
    }
    .login-badge {
      display: inline-flex; align-items: center; gap: 6px; font-size: 0.72rem; font-weight: 600;
      color: var(--green); background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.25);
      padding: 3px 10px; border-radius: 999px; margin-bottom: 14px;
    }
    .pass-wrap { position: relative; }
    .pass-toggle {
      position: absolute; right: 10px; top: 50%; transform: translateY(-50%);
      background: transparent; border: none; color: var(--muted); font-size: 0.75rem;
      cursor: pointer; padding: 4px 6px;
    }
    .pass-toggle:hover { color: var(--white); }
    .toast {
      position: fixed; bottom: 24px; right: 24px; background: var(--white); color: #09090b;
      padding: 10px 16px; border-radius: 10px; font-weight: 600; font-size: 0.84rem;
      box-shadow: 0 12px 32px rgba(0,0,0,0.65); z-index: 9999; animation: fadeSlideUp 0.22s var(--ease);
    }
    .toast-err { background: var(--red); color: var(--white); }

    /* Command Search Modal */
    .modal-backdrop {
      position: fixed; inset: 0; background: rgba(0,0,0,0.72); backdrop-filter: blur(8px);
      display: flex; align-items: flex-start; justify-content: center; padding-top: 12vh; z-index: 9990;
    }
    .modal-box {
      width: 520px; max-width: 92vw; background: var(--surface); border: 1px solid var(--border-strong);
      border-radius: 14px; padding: 14px; box-shadow: 0 24px 64px rgba(0,0,0,0.8);
    }
    .search-res-item {
      display: flex; justify-content: space-between; align-items: center;
      padding: 9px 11px; border-radius: 8px; cursor: pointer; font-size: 0.84rem;
    }
    .search-res-item:hover { background: var(--surface-2); }

    /* Mobile App Header & Bottom Nav */
    .mobile-header { display: none; }
    .mobile-bottom-nav { display: none; }
    .mobile-sheet { display: none; }

    @media (max-width: 960px) {
      .ip-detail-grid { grid-template-columns: 1fr; }
      .config-grid, .rings-grid { grid-template-columns: 1fr 1fr; }
    }
    @media (max-width: 860px) {
      .sidebar { display: none; }
      .bento-2 { grid-template-columns: 1fr; }
      .main { padding: 72px 14px 92px; }
      .topbar { display: none; }
      .grid-cards { grid-template-columns: 1fr 1fr; gap: 10px; }
      .config-grid, .rings-grid { grid-template-columns: 1fr 1fr; gap: 8px; }
      .card { padding: 14px; }
      .card-value { font-size: 1.4rem; }
      .panel { padding: 15px; border-radius: 14px; }
      .toast { bottom: 82px; right: 14px; left: 14px; text-align: center; }

      .mobile-header {
        display: flex; align-items: center; justify-content: space-between;
        position: fixed; top: 0; left: 0; right: 0; height: 58px; z-index: 900;
        background: rgba(9, 9, 11, 0.88); backdrop-filter: blur(16px);
        border-bottom: 1px solid var(--border); padding: 0 14px;
      }
      .mobile-bottom-nav {
        display: grid; grid-template-columns: repeat(5, 1fr);
        position: fixed; bottom: 0; left: 0; right: 0; z-index: 900;
        background: rgba(9, 9, 11, 0.94); backdrop-filter: blur(18px);
        border-top: 1px solid var(--border);
        padding: 6px 4px calc(6px + env(safe-area-inset-bottom));
      }
      .m-nav-btn {
        background: transparent; border: none; color: var(--muted);
        display: flex; flex-direction: column; align-items: center; justify-content: center;
        gap: 3px; padding: 6px 2px; font-size: 0.67rem; font-weight: 500; cursor: pointer;
        border-radius: 10px; transition: color 0.15s;
      }
      .m-nav-btn svg { width: 19px; height: 19px; }
      .m-nav-btn.active { color: var(--accent); font-weight: 600; }
      .mobile-sheet {
        position: fixed; inset: 0; background: rgba(0,0,0,0.7); backdrop-filter: blur(6px);
        z-index: 950; display: flex; align-items: flex-end;
      }
      .mobile-sheet-body {
        width: 100%; background: var(--surface); border-top: 1px solid var(--border-strong);
        border-radius: 18px 18px 0 0; padding: 18px 16px calc(24px + env(safe-area-inset-bottom));
        animation: fadeSlideUp 0.22s var(--ease);
      }
    }
  </style>
</head>
<body>
  <div id="login-view" class="login-wrap">
    <div class="login-card">
      <div class="login-badge"><span class="live-dot"></span> Layer-3 Control Plane</div>
      <div style="display:flex;align-items:center;gap:11px;margin-bottom:6px;">
        <div class="brand-logo" style="width:32px;height:32px;border-radius:9px;"><svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor"><rect x="1" y="1" width="4" height="4"/><rect x="6" y="6" width="4" height="4"/><rect x="11" y="1" width="4" height="4"/><rect x="1" y="11" width="4" height="4"/><rect x="11" y="11" width="4" height="4"/></svg></div>
        <div>
          <h2 id="brand-title-login" style="margin:0;color:var(--white);font-size:1.28rem;letter-spacing:-0.3px;">LEGITHOST</h2>
          <div id="brand-sub-login" style="font-size:0.78rem;color:var(--muted);">ShareIPv4 Management &amp; Gateway</div>
        </div>
      </div>
      <div style="font-size:0.70rem;color:var(--muted);margin:4px 0 12px;">LEGITHOST ShareIPv4 · Made by alyagamer.yt</div>
      <div style="height:1px;background:var(--border);margin:14px 0 14px;"></div>
      <div id="setup-banner" class="hidden" style="background:rgba(34,197,94,0.12);border:1px solid rgba(34,197,94,0.35);color:var(--green);border-radius:10px;padding:10px 12px;font-size:0.78rem;margin-bottom:12px;">
        <strong>First-Time Setup:</strong> No accounts exist yet. Register the first account below to become <strong>Superadmin</strong>.
      </div>
      <div id="auth-tabs" class="hidden" style="display:flex;gap:8px;margin-bottom:14px;">
        <button type="button" id="auth-tab-login" class="chip active" style="flex:1;text-align:center;" onclick="setAuthMode('login')">Sign In</button>
        <button type="button" id="auth-tab-reg" class="chip" style="flex:1;text-align:center;" onclick="setAuthMode('register')">Create Account</button>
      </div>
      <form id="login-form" onsubmit="handleLogin(event)">
        <div style="margin-bottom:13px;"><label>Username</label><input id="login-user" type="text" placeholder="username" autocomplete="username" required /></div>
        <div style="margin-bottom:18px;">
          <label>Password</label>
          <div class="pass-wrap">
            <input id="login-pass" type="password" placeholder="••••••••••••" autocomplete="current-password" style="padding-right:52px;" required />
            <button type="button" class="pass-toggle" onclick="togglePass()">Show</button>
          </div>
        </div>
        <button class="btn" style="width:100%;padding:11px 16px;font-size:0.9rem;" type="submit">Sign In to Console →</button>
        <p id="login-err" style="color:var(--red);font-size:0.82rem;margin:10px 0 0;text-align:center;"></p>
      </form>
      <form id="register-form" class="hidden" onsubmit="handleRegister(event)">
        <div style="margin-bottom:10px;"><label>Username</label><input id="reg-user" type="text" placeholder="john_doe" minlength="3" required /></div>
        <div style="margin-bottom:10px;"><label>Email</label><input id="reg-email" type="email" placeholder="john@example.com" required /></div>
        <div style="margin-bottom:10px;"><label>Full Name / Company (Optional)</label><input id="reg-name" type="text" placeholder="John Doe" /></div>
        <div style="margin-bottom:16px;"><label>Password (min 8 chars)</label><input id="reg-pass" type="password" placeholder="••••••••" minlength="8" required /></div>
        <button id="reg-submit-btn" class="btn" style="width:100%;padding:11px 16px;font-size:0.9rem;" type="submit">Create User Account →</button>
        <p id="reg-err" style="color:var(--red);font-size:0.82rem;margin:10px 0 0;text-align:center;"></p>
      </form>
      <div style="margin-top:18px;padding-top:14px;border-top:1px solid var(--border);display:flex;justify-content:space-between;font-size:0.72rem;color:var(--muted);">
        <span>TCP/TLS 443 · WireGuard</span>
        <span>Ed25519 Signed</span>
      </div>
    </div>
  </div>

  <div id="app-view" class="layout hidden">
    <!-- Mobile Sticky App Header -->
    <header class="mobile-header">
      <div class="brand-left">
        <div class="brand-logo"><svg width="13" height="13" viewBox="0 0 16 16" fill="currentColor"><rect x="1" y="1" width="4" height="4"/><rect x="6" y="6" width="4" height="4"/><rect x="11" y="1" width="4" height="4"/><rect x="1" y="11" width="4" height="4"/><rect x="11" y="11" width="4" height="4"/></svg></div>
        <span id="brand-title-mob" style="font-weight:700;font-size:0.95rem;">LEGITHOST</span>
      </div>
      <div style="display:flex;align-items:center;gap:8px;">
        <span class="live-pill"><span class="live-dot"></span> Live</span>
        <button class="btn btn-secondary btn-sm" onclick="openSearch()" aria-label="Search">Search</button>
        <button class="btn btn-secondary btn-sm" onclick="refreshAll()" aria-label="Refresh">↻</button>
      </div>
    </header>

    <!-- Desktop Sidebar -->
    <aside class="sidebar">
      <div>
        <div class="brand-row">
          <div class="brand-left">
            <div class="brand-logo"><svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor"><rect x="1" y="1" width="4" height="4"/><rect x="6" y="6" width="4" height="4"/><rect x="11" y="1" width="4" height="4"/><rect x="1" y="11" width="4" height="4"/><rect x="11" y="11" width="4" height="4"/></svg></div>
            <span id="brand-title-side" class="brand-title">LEGITHOST</span>
          </div>
          <span class="live-pill"><span class="live-dot"></span></span>
        </div>

        <button class="search-trigger" onclick="openSearch()">
          <span>Search IPs, nodes...</span>
          <span class="kbd">⌘ K</span>
        </button>

        <div class="nav-group customer-nav hidden" id="customer-ip-nav">My IP Services</div>
        <a class="nav-btn customer-nav hidden" id="customer-my-ips" href="/shareipv4" style="text-decoration:none;">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/></svg>
          My IPs · View Endpoints
        </a>
        <a class="nav-btn customer-nav hidden" id="customer-manage-ips" href="/shareipv4" style="text-decoration:none;">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 7h16M4 12h16M4 17h10"/><circle cx="18" cy="17" r="3"/></svg>
          Manage ShareIPv4
        </a>
        <div class="nav-group admin-share-nav">Platform</div>
        <button class="nav-btn active" data-tab="overview" onclick="switchTab('overview')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>
          Dashboard
        </button>
        <button class="nav-btn" data-tab="deploy" onclick="switchTab('deploy')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/></svg>
          Deploy IPv4
        </button>
        <button class="nav-btn" data-tab="inventory" onclick="switchTab('inventory')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/></svg>
          IP Inventory
        </button>
        <button class="nav-btn admin-share-nav" data-tab="nodes" onclick="switchTab('nodes')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="20" height="7" rx="2"/><rect x="2" y="13" width="20" height="7" rx="2"/></svg>
          VPS / Nodes
        </button>
        <button class="nav-btn" data-tab="deployments" onclick="switchTab('deployments')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
          Deployments
        </button>
        <button class="nav-btn" data-tab="providers" onclick="switchTab('providers')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 17l6-6-6-6M12 19h8"/></svg>
          Providers
        </button>
        <button class="nav-btn" data-tab="users" onclick="switchTab('users')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg>
          Users
        </button>
        <button class="nav-btn" data-tab="user-area" onclick="switchTab('user-area')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
          User Area
        </button>
        <button class="nav-btn" data-tab="profile" onclick="switchTab('profile')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 12c2.7 0 5-2.3 5-5s-2.3-5-5-5-5 2.3-5 5 2.3 5 5 5zm0 2c-3.3 0-10 1.7-10 5v3h20v-3c0-3.3-6.7-5-10-5z"/></svg>
          My Profile
        </button>

        <div class="nav-group admin-share-nav">ShareIPv4 Gateway</div>
        <button class="nav-btn admin-share-nav" type="button" onclick="window.open('/shareipv4/admin','_blank')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2v20M2 12h20"/><circle cx="12" cy="12" r="9"/></svg>
          ShareIPv4 Setup
        </button>
        <button class="nav-btn admin-share-nav" type="button" onclick="switchTab('nodes')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="20" height="7" rx="2"/><rect x="2" y="13" width="20" height="7" rx="2"/></svg>
          Node Setup
        </button>
        <div class="nav-group admin-share-nav">System</div>
        <button class="nav-btn" data-tab="audit" onclick="switchTab('audit')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          Audit &amp; Backups
        </button>
        <button class="nav-btn" data-tab="settings" onclick="switchTab('settings')">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
          Admin Settings
        </button>
      </div>

      <div>
        <div class="sidebar-card">
          <div class="sidebar-card-title">✦ Live Tunnel Engine</div>
          <ul>
            <li id="sidebar-tls-lbl">TCP/TLS 443 L3 Active</li>
            <li>Auto-Discover VPS Ready</li>
            <li>Instant Rollback Sync</li>
          </ul>
        </div>
        <div style="padding:10px 4px 8px;text-align:center;font-size:0.68rem;color:var(--muted);">LEGITHOST ShareIPv4<br><span style="color:var(--text-soft);">Made by alyagamer.yt</span></div>
        <div class="user-pill">
          <div style="display:flex;align-items:center;gap:9px;">
            <div class="user-avatar" id="user-avatar">A</div>
            <div>
              <div id="whoami" style="font-size:0.8rem;font-weight:600;color:var(--white);">admin</div>
              <div id="who-role" style="font-size:0.68rem;color:var(--muted);">superadmin</div>
            </div>
          </div>
          <button class="btn btn-secondary btn-sm" onclick="logout()">Exit</button>
        </div>
      </div>
    </aside>

    <!-- Main Workspace -->
    <main class="main">
      <div class="topbar">
        <h2 id="page-title">Dashboard</h2>
        <div class="topbar-right">
          <span class="live-pill"><span class="live-dot"></span> Auto-Sync 10s</span>
          <button class="btn btn-secondary btn-sm" onclick="refreshAll()">Refresh</button>
        </div>
      </div>

      <!-- KPI Row -->
      <div class="grid-cards">
        <div class="card">
          <div class="card-top"><span class="card-label">Total IPv4s</span><span class="delta-pill delta-green" id="p-avail-pct">100%</span></div>
          <div class="card-bottom"><span class="card-value" id="m-total-ips">0</span><span class="card-sub"><b id="m-avail-ips">0</b> available</span></div>
        </div>
        <div class="card">
          <div class="card-top"><span class="card-label">In Use / Deployed</span><span class="delta-pill delta-blue">L3 /32</span></div>
          <div class="card-bottom"><span class="card-value" id="m-deployed-ips">0</span><span class="card-sub">active tunnels</span></div>
        </div>
        <div class="card">
          <div class="card-top"><span class="card-label">Nodes Online</span><span class="delta-pill delta-green" id="p-node-badge">LIVE</span></div>
          <div class="card-bottom"><span class="card-value" id="m-nodes-online">0/0</span><span class="card-sub">auto-discovered</span></div>
        </div>
        <div class="card">
          <div class="card-top"><span class="card-label">Total Traffic</span><span class="delta-pill delta-blue">RX + TX</span></div>
          <div class="card-bottom"><span class="card-value" id="m-revenue">0 B</span><span class="card-sub">gateway throughput</span></div>
        </div>
      </div>

      <section id="tab-overview" class="tab-section">
        <!-- 2-Col Bento Row: Pool Allocation + Live Gateway & Traffic Summary (No Empty Charts) -->
        <div class="bento-2">
          <div class="panel" style="margin-bottom:0;">
            <div class="panel-header"><h3>IPv4 Pool Allocation</h3><span style="font-size:0.75rem;color:var(--muted);">Live stock breakdown</span></div>
            <div class="seg-bar">
              <div id="seg-avail" class="seg-fill" style="width:50%;background:var(--white);"></div>
              <div id="seg-dep" class="seg-fill" style="width:35%;background:var(--green);"></div>
              <div id="seg-res" class="seg-fill" style="width:15%;background:var(--amber);"></div>
            </div>
            <div class="mini-grid">
              <div class="mini-card"><div class="mini-card-label">Available Stock (Unpingable)</div><div class="mini-card-val" id="mini-avail">0</div></div>
              <div class="mini-card"><div class="mini-card-label">Active / Deployed</div><div class="mini-card-val" style="color:var(--green);" id="mini-dep">0</div></div>
            </div>
          </div>

          <div class="panel" style="margin-bottom:0;">
            <div class="panel-header"><h3>Gateway &amp; Traffic Summary</h3><span class="delta-pill delta-green" id="health-tls-badge">443 TLS</span></div>
            <div class="mini-grid">
              <div class="mini-card"><div class="mini-card-label">Inbound RX</div><div class="mini-card-val" style="color:var(--green);" id="rx-total-val">0 B</div><div style="font-size:0.72rem;color:var(--muted);" id="rx-rate-val">0 B/s</div></div>
              <div class="mini-card"><div class="mini-card-label">Outbound TX</div><div class="mini-card-val" style="color:var(--blue);" id="tx-total-val">0 B</div><div style="font-size:0.72rem;color:var(--muted);" id="tx-rate-val">0 B/s</div></div>
            </div>
            <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap;">
              <button class="btn btn-sm" onclick="switchTab('deploy')">+ Deploy IPv4</button>
              <button class="btn btn-secondary btn-sm" onclick="switchTab('inventory')">Manage Inventory</button>
              <button class="btn btn-secondary btn-sm" onclick="switchTab('user-area')">User Area</button>
            </div>
          </div>
        </div>

        <!-- Live Private <-> Public IPv4 Mapping -->
        <div class="panel" style="margin-top:16px;">
          <div class="panel-header">
            <div>
              <h3>Active IPv4 Usage &amp; Tunnel Mapping (Private ↔ Public)</h3>
              <div class="page-sub">Real-time Private Tunnel IPv4 to Public IPv4 &amp; RX/TX counters</div>
            </div>
            <button class="btn btn-sm" onclick="switchTab('deploy')">+ Deploy New IPv4</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Node</th><th>Private Tunnel IPv4 ↔ Public IPv4</th><th>RX / TX</th><th>Transport</th><th>Node Status</th><th>Deployment</th><th>Actions</th></tr></thead>
              <tbody id="tbl-live-map"></tbody>
            </table>
          </div>
        </div>
      </section>

      <section id="tab-deploy" class="tab-section hidden">
        <div class="panel">
          <div class="panel-header">
            <div>
              <h3>Deploy Public IPv4 to VPS</h3>
              <div class="page-sub">Only unpingable (free) Public IPv4 addresses are eligible for deployment</div>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" onclick="scanAvailableIps(true)">Rescan Free IPs</button>
          </div>
          <form onsubmit="submitDeploy(event)">
            <div class="form-grid">
              <div>
                <label>Deployment Mode</label>
                <select id="deploy-mode" onchange="onDeployModeChange()">
                  <option value="single" selected>Single Public IPv4</option>
                  <option value="multi">Custom Multi-IP (2 IPs, 4 IPs, Custom Pick)</option>
                  <option value="pool">Entire Split Subnet / Pool (/28, /29, /26...)</option>
                </select>
              </div>
              <div id="deploy-single-wrap">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                  <label>Available Public IPv4 (Unpingable Only)</label>
                  <button type="button" onclick="scanAvailableIps(true)" style="background:none;border:none;color:var(--blue);font-size:0.72rem;cursor:pointer;padding:0;margin-bottom:4px;" id="ip-scan-status">Rescan</button>
                </div>
                <select id="deploy-ip"></select>
              </div>
              <div id="deploy-pool-wrap" class="hidden">
                <label>Source Pool / Split Subnet</label>
                <select id="deploy-pool" onchange="renderDeployMultiList()"></select>
              </div>
              <div id="deploy-subnet-wrap" class="hidden">
                <label>Target Subnet Size / Block</label>
                <select id="deploy-subnet-prefix" onchange="onSubnetPrefixChange()">
                  <option value="">Full Pool (All Available IPs)</option>
                  <option value="30">/30 Block (2 usable IPs)</option>
                  <option value="29">/29 Block (6 usable IPs)</option>
                  <option value="28">/28 Block (14 usable IPs)</option>
                  <option value="27">/27 Block (30 usable IPs)</option>
                  <option value="26">/26 Block (62 usable IPs)</option>
                  <option value="25">/25 Block (126 usable IPs)</option>
                  <option value="custom">Custom Subnet CIDR...</option>
                </select>
              </div>
              <div id="deploy-custom-cidr-wrap" class="hidden">
                <label>Custom Subnet CIDR</label>
                <input id="deploy-custom-cidr" placeholder="e.g. 211.193.103.64/28" />
              </div>
              <div id="deploy-count-wrap" class="hidden">
                <label>Quick IP Count (or pick below)</label>
                <div style="display:flex;gap:6px;align-items:center;">
                  <input id="deploy-count" type="number" min="1" max="254" placeholder="e.g. 2 or 4" style="width:110px;" />
                  <button type="button" class="chip" onclick="selectTopNIps(2)">2 IPs</button>
                  <button type="button" class="chip" onclick="selectTopNIps(4)">4 IPs</button>
                  <button type="button" class="chip" onclick="selectTopNIps(8)">8 IPs</button>
                </div>
              </div>
              <div><label>Destination VPS / Node</label><select id="deploy-node"></select></div>
              <div>
                <label>Node Adapter / Virtualization</label>
                <select id="deploy-adapter" onchange="onDeployAdapterChange()">
                  <option value="vps_linux" selected>vps_linux (Standard Linux VPS)</option>
                  <option value="proxmox">proxmox (Bridge vmbr0 · Multi-VM)</option>
                  <option value="kvm">kvm (KVM / Libvirt Bridge)</option>
                  <option value="docker">docker (Docker Host)</option>
                  <option value="physical">physical (Bare Metal)</option>
                </select>
              </div>
              <div><label>Customer (Optional)</label><select id="deploy-customer"></select></div>
              <div><label>Tunnel Transport</label><select id="deploy-transport"><option value="tcp_tls" selected id="opt-tls-label">TCP/TLS 443 Layer-3 Only</option><option value="auto">Auto (WG + TLS)</option><option value="wireguard">WireGuard UDP</option></select></div>
              <div>
                <label>Target Network Interface</label>
                <input id="deploy-iface" list="iface-presets" value="auto" placeholder="auto, vmbr0, eth0, ens3..." />
                <datalist id="iface-presets">
                  <option value="auto">auto (Tunnel: atyro-tls0 / wg-atyro)</option>
                  <option value="vmbr0">vmbr0 (Proxmox Bridge - Route to VMs)</option>
                  <option value="vmbr1">vmbr1 (Proxmox Secondary Bridge)</option>
                  <option value="primary">primary (Auto-Detect Default NIC)</option>
                  <option value="eth0">eth0</option>
                  <option value="ens3">ens3</option>
                  <option value="enp0s3">enp0s3</option>
                  <option value="ens18">ens18</option>
                  <option value="lo">lo (Loopback)</option>
                </datalist>
              </div>
              <div><label>IP Expiry (Days, Optional)</label><input id="deploy-expiry" type="number" min="1" max="3650" placeholder="Never (e.g. 30)" /></div>
              <div><label>Bandwidth Quota (GB, Optional)</label><input id="deploy-bw-gb" type="number" min="1" placeholder="Unlimited (e.g. 1000)" /></div>
              <div><label>Speed Limit (Mbps, Optional)</label><input id="deploy-rate-mbps" type="number" min="1" placeholder="Unlimited (e.g. 100)" /></div>
            </div>
            <div id="deploy-multi-box" class="hidden" style="margin-bottom:14px;">
              <label>Select Custom Public IPv4s (<span id="deploy-multi-cnt">0</span> selected)</label>
              <div id="deploy-multi-list" style="max-height:170px;overflow-y:auto;display:grid;grid-template-columns:repeat(auto-fill,minmax(165px,1fr));gap:6px;background:var(--bg);border:1px solid var(--border-strong);border-radius:10px;padding:10px;"></div>
            </div>
            <div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-top:6px;">
              <label style="display:flex;gap:6px;align-items:center;width:auto;"><input type="checkbox" id="deploy-dryrun" style="width:auto;" /> Dry-Run</label>
              <label style="display:flex;gap:6px;align-items:center;width:auto;"><input type="checkbox" id="deploy-confirm" checked style="width:auto;" /> Confirm Routing</label>
              <button class="btn" type="submit">Deploy &amp; Generate Command</button>
            </div>
          </form>
        </div>
      </section>

      <section id="tab-inventory" class="tab-section hidden">
        <div class="panel">
          <div class="panel-header"><div><h3>Add IPv4 Pool / Subnet</h3><div class="page-sub">Select which Gateway VPS interface (NIC) owns this IPv4 pool &amp; auto-populate inventory</div></div></div>
          <form onsubmit="submitPool(event)"><div class="form-grid"><div><label>Provider</label><select id="pool-provider" required></select></div><div><label>Name</label><input id="pool-name" placeholder="EU-FRA-01" required /></div><div><label>CIDR</label><input id="pool-cidr" placeholder="203.0.113.0/29" required /></div><div><label>Gateway IP</label><input id="pool-gw" placeholder="Optional" /></div><div><label>Gateway Interface (NIC)</label><select id="pool-iface"><option value="auto">auto (Default Gateway NIC)</option></select></div></div><button class="btn" type="submit">Create Pool &amp; Populate IPs</button></form>
        </div>
        <div class="panel"><div class="panel-header"><h3>IPv4 Pools</h3><span class="badge badge-white" id="cnt-pools">0 pools</span></div><div class="table-wrap"><table><thead><tr><th>Name</th><th>CIDR</th><th>Gateway</th><th>Gateway NIC</th><th>Actions</th></tr></thead><tbody id="tbl-pools"></tbody></table></div></div>
        <div class="panel">
          <div class="panel-header">
            <div><h3>IPv4 Inventory</h3><div class="page-sub">Click any Public IPv4 pill to manage · Pingable IPs are marked In Use</div></div>
            <div class="filter-bar">
              <input id="ip-filter-q" placeholder="Filter IP..." style="width:150px;padding:6px 10px;font-size:0.78rem;" oninput="renderFilteredTables()" />
              <button class="chip active" data-ipf="all" onclick="setIpFilter('all',this)">All</button>
              <button class="chip" data-ipf="available" onclick="setIpFilter('available',this)">Available</button>
              <button class="chip" data-ipf="deployed" onclick="setIpFilter('deployed',this)">Deployed</button>
              <button class="chip" data-ipf="in_use" onclick="setIpFilter('in_use',this)">In Use (Pingable)</button>
              <button class="chip" data-ipf="reserved" onclick="setIpFilter('reserved',this)">Reserved</button>
            </div>
          </div>
          <div class="table-wrap"><table><thead><tr><th>Public IPv4</th><th>Status</th><th>Limits &amp; Expiry</th><th>Assigned Node (Private Tunnel IP)</th><th>Customer</th><th>Actions</th></tr></thead><tbody id="tbl-ips"></tbody></table></div>
        </div>
      </section>

      <section id="tab-providers" class="tab-section hidden">
        <div class="panel"><div class="panel-header"><div><h3>Register Upstream Provider</h3><div class="page-sub">Configure provider-specific routing mode &amp; MTU</div></div></div><form onsubmit="submitProvider(event)"><div class="form-grid"><div><label>Name</label><input id="prov-name" placeholder="Hetzner DE" required /></div><div><label>Slug</label><input id="prov-slug" placeholder="hetzner-de" required /></div><div><label>Routing Mode</label><select id="prov-mode"><option value="routed_32">routed_32</option><option value="proxy_arp">proxy_arp</option><option value="bgp_anycast">bgp_anycast</option><option value="gre_encap">gre_encap</option></select></div><div><label>MTU</label><input id="prov-mtu" type="number" value="1400" /></div><div><label>Gateway</label><input id="prov-gw" placeholder="Optional" /></div></div><div style="display:flex;gap:16px;margin-bottom:12px;"><label style="display:flex;gap:6px;width:auto;color:var(--text-soft);"><input type="checkbox" id="prov-sup-arp" style="width:auto;" /> Supports Proxy ARP</label><label style="display:flex;gap:6px;width:auto;color:var(--text-soft);"><input type="checkbox" id="prov-req-arp" style="width:auto;" /> Requires Proxy ARP</label></div><button class="btn" type="submit">Add Provider</button></form></div>
        <div class="panel"><div class="panel-header"><h3>Active Providers</h3><span class="badge badge-white" id="cnt-provs">0 providers</span></div><div class="table-wrap"><table><thead><tr><th>Name</th><th>Slug</th><th>Routing Mode</th><th>Proxy ARP</th><th>MTU</th><th>Gateway</th><th>Actions</th></tr></thead><tbody id="tbl-providers"></tbody></table></div></div>
      </section>

      <section id="tab-nodes" class="tab-section hidden">
        <div class="panel">
          <div class="panel-header">
            <div><h3>Auto-Discovered VPS / Nodes</h3><div class="page-sub">A-to-Z OS, hardware, management IP, RX/TX &amp; Private ↔ Public tunnel mapping</div></div>
            <div class="filter-bar">
              <span class="badge badge-green" id="cnt-nodes-on">0 online</span>
              <span class="badge badge-blue" id="cnt-nodes-tls">0 TLS 443</span>
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Node / Hostname</th><th>OS &amp; Hardware</th><th>Management IP</th><th>Adapter</th><th>Private Tunnel IPv4 ↔ Public IPv4</th><th>RX / TX</th><th>Transport</th><th>Status</th><th>Actions</th></tr></thead>
              <tbody id="tbl-nodes"></tbody>
            </table>
          </div>
        </div>
      </section>

      <section id="tab-users" class="tab-section hidden">
        <div class="panel">
          <div class="panel-header"><div><h3>Create User Account</h3><div class="page-sub">Create admin or normal user accounts; normal users receive an isolated VRF routing table</div></div></div>
          <form onsubmit="submitUser(event)">
            <div class="form-grid">
              <div><label>Username</label><input id="usr-username" placeholder="john_doe" minlength="3" required /></div>
              <div><label>Email</label><input id="usr-email" type="email" placeholder="john@example.com" required /></div>
              <div><label>Full Name (Optional)</label><input id="usr-name" placeholder="John Doe" /></div>
              <div><label>Company (Optional)</label><input id="usr-company" placeholder="Acme Corp" /></div>
              <div><label>Role</label><select id="usr-role"><option value="customer">Normal User (customer)</option><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="auditor">Auditor</option><option value="superadmin">Superadmin</option></select></div>
              <div><label>Password (min 8 chars)</label><input id="usr-password" type="password" placeholder="••••••••" minlength="8" required /></div>
            </div>
            <button class="btn" type="submit">Create User</button>
          </form>
        </div>
        <div class="panel">
          <div class="panel-header"><h3>Registered Users Directory</h3><span class="badge badge-white" id="cnt-users">0 users</span></div>
          <div class="table-wrap"><table><thead><tr><th>User</th><th>Email</th><th>Role</th><th>VRF / Account</th><th>Assigned IPs</th><th>Status</th><th>Last Login</th><th>Actions</th></tr></thead><tbody id="tbl-users"></tbody></table></div>
        </div>
      </section>

      <section id="tab-deployments" class="tab-section hidden">
        <div class="panel">
          <div class="panel-header">
            <div><h3>Deployments History</h3><div class="page-sub">Rollback any deployment to immediately remove IP from VPS &amp; return to stock</div></div>
            <div class="filter-bar">
              <button class="chip active" data-depf="all" onclick="setDepFilter('all',this)">All</button>
              <button class="chip" data-depf="active" onclick="setDepFilter('active',this)">Active</button>
              <button class="chip" data-depf="configuring" onclick="setDepFilter('configuring',this)">Configuring</button>
              <button class="chip" data-depf="rolled_back" onclick="setDepFilter('rolled_back',this)">Rolled Back</button>
            </div>
          </div>
          <div class="table-wrap"><table><thead><tr><th>Node</th><th>Private ↔ Public IPv4</th><th>Status</th><th>Transport</th><th>Mode</th><th>By</th><th>Actions</th></tr></thead><tbody id="tbl-deployments"></tbody></table></div>
        </div>
      </section>

      <section id="tab-audit" class="tab-section hidden">
        <div class="panel"><div class="panel-header"><div><h3>Encrypted Backups</h3><div class="page-sub">AES-256-GCM encrypted controller snapshots</div></div><button class="btn btn-sm" onclick="createBackup()">Create Encrypted Backup</button></div><div class="table-wrap"><table><thead><tr><th>Filename</th><th>Size</th><th>SHA-256</th><th>Created</th></tr></thead><tbody id="tbl-backups"></tbody></table></div></div>
        <div class="panel"><div class="panel-header"><h3>Audit Logs</h3><span class="badge badge-white" id="cnt-audits">0 events</span></div><div class="table-wrap"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th></tr></thead><tbody id="tbl-audits"></tbody></table></div></div>
      </section>

      <section id="tab-ip-detail" class="tab-section hidden">
        <!-- NetOps-style Dedicated Per-IP Management Page -->
        <div class="panel" style="padding:14px 18px;margin-bottom:14px;">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
            <div style="display:flex;align-items:center;gap:12px;">
              <button class="btn btn-secondary btn-sm" onclick="switchTab('inventory')" title="Back to IP Inventory">← Back</button>
              <div>
                <div style="display:flex;align-items:center;gap:10px;">
                  <h2 id="ipd-title" style="margin:0;font-size:1.25rem;font-weight:700;">-</h2>
                  <span id="ipd-status-badge"></span>
                </div>
                <div id="ipd-subtitle" style="font-size:0.78rem;color:var(--muted);margin-top:2px;">-</div>
              </div>
            </div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <button class="btn btn-secondary btn-sm" id="ipd-btn-copy">Copy IP</button>
              <button class="btn btn-secondary btn-sm" id="ipd-btn-edit">Edit IP</button>
              <button class="btn btn-secondary btn-sm hidden" id="ipd-btn-regen">Regen Command</button>
              <button class="btn btn-danger btn-sm hidden" id="ipd-btn-rollback">Rollback</button>
              <button class="btn btn-sm" id="ipd-btn-deploy">Deploy IPv4</button>
            </div>
          </div>
        </div>

        <div class="ip-detail-grid">
          <!-- Left Hero Card: IP Address -->
          <div class="panel" style="margin-bottom:0;display:flex;flex-direction:column;justify-content:space-between;">
            <div>
              <div class="panel-header" style="margin-bottom:10px;">
                <h3>IP Address</h3>
                <span class="badge badge-white" id="ipd-pool-cidr">/24</span>
              </div>
              <div id="ipd-hero-ip" style="font-size:2rem;font-weight:700;letter-spacing:-0.8px;color:var(--white);cursor:pointer;margin-bottom:4px;" title="Click to copy">-</div>
              <div style="font-size:0.78rem;color:var(--muted);margin-bottom:18px;" id="ipd-tunnel-map">Primary Public IPv4</div>

              <div style="display:grid;gap:12px;border-top:1px solid var(--border);padding-top:14px;">
                <div><div style="font-size:0.73rem;color:var(--muted);">Assigned VPS / Hostname</div><div id="ipd-node-name" style="font-size:0.88rem;font-weight:600;margin-top:2px;">-</div></div>
                <div><div style="font-size:0.73rem;color:var(--muted);">Customer / Owner</div><div id="ipd-customer-name" style="font-size:0.88rem;font-weight:600;margin-top:2px;">-</div></div>
                <div><div style="font-size:0.73rem;color:var(--muted);">Gateway &amp; Uplink NIC</div><div id="ipd-gw-nic" style="font-size:0.86rem;margin-top:2px;">-</div></div>
                <div><div style="font-size:0.73rem;color:var(--muted);">Notes / Reverse PTR</div><div id="ipd-notes" style="font-size:0.84rem;color:var(--text-soft);margin-top:2px;">-</div></div>
              </div>
            </div>
            <div style="margin-top:16px;padding-top:12px;border-top:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;gap:12px;">
              <span style="font-size:0.76rem;color:var(--muted);">Limits &amp; Expiry</span>
              <strong id="ipd-cost" style="font-size:0.86rem;color:var(--white);text-align:right;">Unlimited · Full Speed · No Expiry</strong>
            </div>
          </div>

          <!-- Right Column: Configuration + Resources Rings -->
          <div style="display:grid;gap:16px;">
            <div class="panel" style="margin-bottom:0;">
              <div class="panel-header" style="margin-bottom:12px;">
                <h3>Configuration</h3>
                <span style="font-size:0.76rem;color:var(--muted);" id="ipd-deployed-date">Not deployed</span>
              </div>
              <div class="config-grid">
                <div class="config-item">
                  <div class="config-icon">⚙</div>
                  <div><div style="font-size:0.7rem;color:var(--muted);">Processor (CPU)</div><div id="ipd-cfg-cpu" style="font-size:0.84rem;font-weight:600;">-</div></div>
                </div>
                <div class="config-item">
                  <div class="config-icon">◫</div>
                  <div><div style="font-size:0.7rem;color:var(--muted);">Memory (RAM)</div><div id="ipd-cfg-ram" style="font-size:0.84rem;font-weight:600;">-</div></div>
                </div>
                <div class="config-item">
                  <div class="config-icon">◈</div>
                  <div><div style="font-size:0.7rem;color:var(--muted);">OS / Adapter</div><div id="ipd-cfg-os" style="font-size:0.84rem;font-weight:600;">-</div></div>
                </div>
                <div class="config-item">
                  <div class="config-icon">⇄</div>
                  <div><div style="font-size:0.7rem;color:var(--muted);">Transport</div><div id="ipd-cfg-tr" style="font-size:0.84rem;font-weight:600;">-</div></div>
                </div>
              </div>
            </div>

            <div class="panel" style="margin-bottom:0;">
              <div class="panel-header" style="margin-bottom:12px;">
                <h3>Resources &amp; Traffic Health</h3>
                <span class="delta-pill delta-green" id="ipd-node-health">Standby</span>
              </div>
              <div class="rings-grid" id="ipd-rings"></div>
            </div>
          </div>
        </div>

        <!-- Per-IP Charts Row -->
        <div class="bento-2">
          <div class="panel" style="margin-bottom:0;">
            <div class="panel-header"><h3>Gateway Live RX Rate <span style="font-size:0.72rem;color:var(--muted);font-weight:400;">(Node Total)</span></h3><span class="badge badge-green" id="ipd-rx-total">0 B</span></div>
            <div class="chart-box" style="height:150px;">
              <svg class="chart-svg" viewBox="0 0 800 140" preserveAspectRatio="none">
                <defs><linearGradient id="ipdRxGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#a78bfa" stop-opacity="0.28"/><stop offset="100%" stop-color="#a78bfa" stop-opacity="0"/></linearGradient></defs>
                <line x1="0" y1="35" x2="800" y2="35" stroke="#201e2c" stroke-dasharray="3 4"/>
                <line x1="0" y1="75" x2="800" y2="75" stroke="#201e2c" stroke-dasharray="3 4"/>
                <line x1="0" y1="115" x2="800" y2="115" stroke="#201e2c" stroke-dasharray="3 4"/>
                <path id="ipd-rx-area" d="M0,125 L800,125 L800,135 L0,135 Z" fill="url(#ipdRxGrad)"/>
                <path id="ipd-rx-line" d="M0,125 L800,125" fill="none" stroke="#c4b5fd" stroke-width="2.2"/>
              </svg>
            </div>
          </div>
          <div class="panel" style="margin-bottom:0;">
            <div class="panel-header"><h3>Gateway Live TX Rate <span style="font-size:0.72rem;color:var(--muted);font-weight:400;">(Node Total)</span></h3><span class="badge badge-blue" id="ipd-tx-total">0 B</span></div>
            <div class="chart-box" style="height:150px;">
              <svg class="chart-svg" viewBox="0 0 800 140" preserveAspectRatio="none">
                <defs><linearGradient id="ipdTxGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#14b8a6" stop-opacity="0.26"/><stop offset="100%" stop-color="#14b8a6" stop-opacity="0"/></linearGradient></defs>
                <line x1="0" y1="35" x2="800" y2="35" stroke="#201e2c" stroke-dasharray="3 4"/>
                <line x1="0" y1="75" x2="800" y2="75" stroke="#201e2c" stroke-dasharray="3 4"/>
                <line x1="0" y1="115" x2="800" y2="115" stroke="#201e2c" stroke-dasharray="3 4"/>
                <path id="ipd-tx-area" d="M0,125 L800,125 L800,135 L0,135 Z" fill="url(#ipdTxGrad)"/>
                <path id="ipd-tx-line" d="M0,125 L800,125" fill="none" stroke="#14b8a6" stroke-width="2.2"/>
              </svg>
            </div>
          </div>
        </div>

        <!-- Bottom Row: Pool Breakdown Bars + Bandwidth Usage -->
        <div class="bento-2" style="margin-top:16px;">
          <div class="panel" style="margin-bottom:0;">
            <div class="panel-header"><h3>Subnet &amp; Pool Allocation</h3><span style="font-size:0.75rem;color:var(--muted);" id="ipd-pool-name">-</span></div>
            <div id="ipd-hbars"></div>
          </div>
          <div class="panel" style="margin-bottom:0;">
            <div class="panel-header"><h3>Gateway Bandwidth Intervals (RX + TX)</h3><span class="badge badge-white" id="ipd-bw-badge">0 B/s</span></div>
            <div class="bw-bars" id="ipd-bw-bars"></div>
          </div>
        </div>
      </section>

      <section id="tab-user-area" class="tab-section hidden">
        <!-- Dedicated User / Customer Area -->
        <div class="panel">
          <div class="panel-header">
            <div>
              <h3>User Area &amp; IPv4 Portal</h3>
              <div class="page-sub">Manage assigned Public IPv4 allocations, VRF isolation, bandwidth limits &amp; expiry</div>
            </div>
            <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
              <select id="ua-customer-select" style="width:240px;" onchange="renderUserArea()"></select>
              <button id="ua-assign-btn" class="btn btn-sm" onclick="switchTab('deploy')">+ Assign New IPv4</button>
            </div>
          </div>
          <div class="grid-cards" style="margin-bottom:0;">
            <div class="mini-card"><div class="mini-card-label">Assigned IPv4s</div><div class="mini-card-val" id="ua-ip-count">0</div></div>
            <div class="mini-card"><div class="mini-card-label">Active Nodes</div><div class="mini-card-val" style="color:var(--green);" id="ua-node-count">0</div></div>
            <div class="mini-card"><div class="mini-card-label">Total Traffic (RX + TX)</div><div class="mini-card-val" style="color:var(--teal);" id="ua-bw-total">0 B</div></div>
            <div class="mini-card"><div class="mini-card-label">Active Limits</div><div class="mini-card-val" style="color:var(--white);" id="ua-mrr">0</div></div>
          </div>
        </div>

        <div class="panel" id="ua-profile-panel">
          <div class="panel-header">
            <div><h3 id="ua-prof-name">Customer Account</h3><div class="page-sub" id="ua-prof-meta">-</div></div>
            <span class="badge badge-green" id="ua-prof-vrf">VRF</span>
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <h3>Assigned Public IPv4 Services</h3>
            <span class="page-sub">Click "Manage IP" on any card to open its dedicated Per-IP Control Page</span>
          </div>
          <div id="ua-ip-cards" class="user-ip-grid"></div>
        </div>
      </section>

      <section id="tab-settings" class="tab-section hidden">
        <div class="panel">
          <div class="panel-header">
            <div><h3>Admin Control Plane Settings</h3><div class="page-sub">Customize site branding, client tunnel interface name, user registration, public URL &amp; timeouts</div></div>
            <span class="badge badge-blue" id="set-env-ports">TLS Port: 443 (.env)</span>
          </div>
          <form onsubmit="submitSettings(event)">
            <div class="form-grid">
              <div><label>Site / Brand Name</label><input id="set-site-name" placeholder="LEGITHOST" required /></div>
              <div><label>Site Subtitle</label><input id="set-site-sub" placeholder="Public IPv4 Control Plane" required /></div>
              <div><label>Public Controller URL</label><input id="set-public-url" placeholder="http://your-ip:8080" required /></div>
              <div><label>VPS Tunnel Interface Name</label><input id="set-tun-iface" placeholder="atyro-tls0" pattern="^[a-zA-Z0-9_-]{2,15}$" maxlength="15" required /></div>
              <div><label>Enrollment Token TTL (seconds)</label><input id="set-ttl" type="number" min="60" max="86400" required /></div>
              <div><label>Heartbeat Timeout (seconds)</label><input id="set-hb-timeout" type="number" min="30" max="3600" required /></div>
              <div><label>Default Tunnel Transport</label><select id="set-def-tr"><option value="tcp_tls">tcp_tls</option><option value="auto">auto</option><option value="wireguard">wireguard</option><option value="prefer_tcp_tls">prefer_tcp_tls</option></select></div>
              <div><label>Default Node Adapter</label><select id="set-def-ad"><option value="vps_linux">vps_linux</option><option value="proxmox">proxmox</option><option value="kvm">kvm</option><option value="docker">docker</option><option value="physical">physical</option></select></div>
              <div><label>Default Target Interface</label><input id="set-def-iface" placeholder="auto, vmbr0, eth0..." /></div>
              <div><label>Default Tunnel MTU</label><input id="set-def-mtu" type="number" min="1280" max="9000" value="1400" /></div>
              <div style="display:flex;align-items:flex-end;padding-bottom:6px;">
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer;margin:0;color:var(--white);">
                  <input id="set-allow-reg" type="checkbox" style="width:auto;" /> Enable Public User Registration
                </label>
              </div>
            </div>
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-top:8px;">
              <div style="font-size:0.76rem;color:var(--muted);">Gateway TLS &amp; WireGuard ports are strictly read from <code>.env</code> (<code>ATYRO_TLS_GATEWAY_PORT</code>).</div>
              <button class="btn" type="submit">Save Settings</button>
            </div>
          </form>
        </div>
      </section>

      <section id="tab-profile" class="tab-section hidden">
        <div class="bento-2">
          <div class="panel" style="margin-bottom:0;">
            <div class="panel-header">
              <div><h3>My Profile</h3><div class="page-sub">Manage your account contact details &amp; isolation metadata</div></div>
              <span class="badge badge-white" id="prof-role-badge">user</span>
            </div>
            <form onsubmit="submitProfile(event)">
              <div class="form-grid">
                <div><label>Username</label><input id="prof-username" disabled /></div>
                <div><label>Email</label><input id="prof-email" type="email" required /></div>
                <div id="prof-name-wrap"><label>Full Name</label><input id="prof-name" placeholder="Your Name" /></div>
                <div id="prof-comp-wrap"><label>Company</label><input id="prof-company" placeholder="Optional" /></div>
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;margin-top:8px;flex-wrap:wrap;gap:10px;">
                <span style="font-size:0.76rem;color:var(--muted);" id="prof-vrf-meta">Account active</span>
                <button class="btn" type="submit">Save Profile</button>
              </div>
            </form>
          </div>
          <div class="panel" style="margin-bottom:0;">
            <div class="panel-header">
              <div><h3>Security &amp; Password</h3><div class="page-sub">Update your password (minimum 8 characters)</div></div>
              <span class="badge badge-green">Protected</span>
            </div>
            <form onsubmit="submitPasswordChange(event)">
              <div class="form-grid">
                <div><label>Current Password</label><input id="prof-cur-pass" type="password" placeholder="••••••••" required /></div>
                <div><label>New Password (min 8 chars)</label><input id="prof-new-pass" type="password" placeholder="••••••••" minlength="8" required /></div>
                <div><label>Confirm New Password</label><input id="prof-conf-pass" type="password" placeholder="••••••••" minlength="8" required /></div>
              </div>
              <button class="btn" type="submit">Update Password</button>
            </form>
          </div>
        </div>
      </section>
    </main>

    <!-- Mobile App Bottom Navigation -->
    <nav class="mobile-bottom-nav">
      <button class="m-nav-btn active" data-tab="overview" onclick="switchTab('overview')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>
        Home
      </button>
      <button class="m-nav-btn" data-tab="deploy" onclick="switchTab('deploy')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/></svg>
        Deploy
      </button>
      <button class="m-nav-btn" data-tab="inventory" onclick="switchTab('inventory')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/></svg>
        IPs
      </button>
      <button class="m-nav-btn" data-tab="user-area" onclick="switchTab('user-area')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
        User Area
      </button>
      <button class="m-nav-btn" onclick="toggleMoreSheet(true)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="1.5"/><circle cx="19" cy="12" r="1.5"/><circle cx="5" cy="12" r="1.5"/></svg>
        More
      </button>
    </nav>

    <!-- Mobile More Drawer -->
    <div id="mobile-sheet" class="mobile-sheet hidden" onclick="if(event.target===this)toggleMoreSheet(false)">
      <div class="mobile-sheet-body">
        <div style="width:36px;height:4px;background:var(--border-strong);border-radius:999px;margin:0 auto 14px;"></div>
        <div style="display:grid;gap:8px;">
          <button class="btn btn-secondary admin-share-nav" onclick="switchTab('nodes');toggleMoreSheet(false)">VPS / Nodes</button>
          <button class="btn btn-secondary" onclick="window.location.href='/shareipv4'">My IPs / Manage ShareIPv4</button>
          <button class="btn btn-secondary admin-share-nav" onclick="window.location.href='/shareipv4/admin'">ShareIPv4 Gateway Setup</button>
          <button class="btn btn-secondary admin-share-nav" onclick="switchTab('deployments');toggleMoreSheet(false)">Deployments History</button>
          <button class="btn btn-secondary admin-share-nav" onclick="switchTab('providers');toggleMoreSheet(false)">Providers &amp; Routing</button>
          <button class="btn btn-secondary admin-share-nav" onclick="switchTab('users');toggleMoreSheet(false)">Users</button>
          <button class="btn btn-secondary" onclick="switchTab('profile');toggleMoreSheet(false)">My Profile</button>
          <button class="btn btn-secondary admin-share-nav" onclick="switchTab('audit');toggleMoreSheet(false)">Audit Logs &amp; Backups</button>
          <button class="btn btn-secondary admin-share-nav" onclick="switchTab('settings');toggleMoreSheet(false)">Admin Settings</button>
          <button class="btn btn-danger" onclick="logout()">Logout</button>
        </div>
      </div>
    </div>
  </div>

  <!-- Search Modal -->
  <div id="search-modal" class="modal-backdrop hidden" onclick="if(event.target===this)closeSearch()">
    <div class="modal-box">
      <input id="search-input" placeholder="Search IPv4, node name, or tunnel IP..." oninput="renderSearch(this.value)" />
      <div id="search-results" style="margin-top:10px;max-height:260px;overflow-y:auto;"></div>
    </div>
  </div>

  <!-- Ready-to-Copy Command Popup Modal -->
  <div id="cmd-modal" class="modal-backdrop hidden" onclick="if(event.target===this)closeCmdModal()">
    <div class="modal-box" style="width:620px;padding:22px;animation:fadeSlideUp 0.2s var(--ease);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <div style="display:flex;align-items:center;gap:8px;">
          <span class="badge badge-green">Ready</span>
          <h3 id="cmd-modal-title">Ready-to-Copy Node Command</h3>
        </div>
        <button class="btn btn-secondary btn-sm" onclick="closeCmdModal()">✕</button>
      </div>
      <div id="cmd-modal-meta" style="font-size:0.78rem;color:var(--muted);margin-bottom:10px;"></div>
      <div id="cmd-modal-text" class="code-box" style="user-select:all;"></div>
      <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:14px;">
        <button class="btn btn-secondary btn-sm" onclick="closeCmdModal()">Close</button>
        <button class="btn btn-sm" onclick="copyText(document.getElementById('cmd-modal-text').textContent, 'Install command')">Copy Command</button>
      </div>
    </div>
  </div>

  <!-- Reusable Edit Modal -->
  <div id="edit-modal" class="modal-backdrop hidden" onclick="if(event.target===this)closeEditModal()">
    <div class="modal-box" style="width:520px;padding:22px;animation:fadeSlideUp 0.2s var(--ease);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
        <h3 id="edit-modal-title">Edit Record</h3>
        <button class="btn btn-secondary btn-sm" onclick="closeEditModal()">✕</button>
      </div>
      <form onsubmit="submitEditModal(event)">
        <div id="edit-modal-fields" class="form-grid" style="grid-template-columns:1fr;"></div>
        <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:16px;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="closeEditModal()">Cancel</button>
          <button type="submit" class="btn btn-sm">Save Changes</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Split Subnet Modal -->
  <div id="split-modal" class="modal-backdrop hidden" onclick="if(event.target===this)closeSplitModal()">
    <div class="modal-box" style="width:460px;padding:22px;animation:fadeSlideUp 0.2s var(--ease);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <h3 id="split-modal-title">Split IPv4 Subnet</h3>
        <button class="btn btn-secondary btn-sm" onclick="closeSplitModal()">✕</button>
      </div>
      <div id="split-modal-info" style="font-size:0.8rem;color:var(--text-soft);margin-bottom:12px;"></div>
      <form onsubmit="submitSplitModal(event)">
        <label>Target Split Prefix</label>
        <select id="split-prefix-select" required></select>
        <div style="display:flex;justify-content:flex-end;gap:10px;margin-top:16px;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="closeSplitModal()">Cancel</button>
          <button type="submit" class="btn btn-sm">Split Subnet Now</button>
        </div>
      </form>
    </div>
  </div>

  <div id="toast" class="toast hidden"></div>

  <script>
    const state = { token: localStorage.getItem("atyro_token") || "", user: null, timer: null, ipFilter: "all", depFilter: "all", editCtx: null, cache: { ips: [], nodes: [], deps: [], custs: [], provs: [], pools: [], sysSettings: null } };
    function toast(msg, isErr=false){ const el=document.getElementById("toast"); el.textContent=msg; el.className=isErr?"toast toast-err":"toast"; setTimeout(()=>el.classList.add("hidden"),3200); }
    async function copyText(text, label="Text"){
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta=document.createElement("textarea");
          ta.value=text; ta.style.position="fixed"; ta.style.left="-9999px";
          document.body.appendChild(ta); ta.focus(); ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
        }
        toast(`${label} copied!`);
      } catch(e) { toast("Copy failed — select and press Ctrl+C", true); }
    }
    function copyIp(ip){ copyText(ip, ip); }
    function togglePass(){ const p=document.getElementById("login-pass"); const b=event.target; p.type=p.type==="password"?"text":"password"; b.textContent=p.type==="password"?"Show":"Hide"; }
    function openCmdModal(res){
      document.getElementById("cmd-modal-title").textContent=`Node Command · ${res.ip_address||""}`;
      document.getElementById("cmd-modal-meta").textContent=`Node: ${res.node_name||"auto"} | Token: ${res.token_prefix} | Expires: ${res.expires_at}`;
      document.getElementById("cmd-modal-text").textContent=res.install_command;
      document.getElementById("cmd-modal").classList.remove("hidden");
    }
    function closeCmdModal(){ document.getElementById("cmd-modal").classList.add("hidden"); }
    function setIpFilter(f, btn){ state.ipFilter=f; document.querySelectorAll("[data-ipf]").forEach(b=>b.classList.toggle("active", b===btn)); renderFilteredTables(); }
    function setDepFilter(f, btn){ state.depFilter=f; document.querySelectorAll("[data-depf]").forEach(b=>b.classList.toggle("active", b===btn)); renderFilteredTables(); }
    function setSelectOptions(id, html){
      const el=document.getElementById(id);
      if(!el || el.dataset.optHash === html) return;
      const prev=el.value;
      el.innerHTML=html;
      el.dataset.optHash=html;
      if(prev && Array.from(el.options).some(o=>o.value===prev)) el.value=prev;
    }
    async function api(p, o={}) {
      const h = { "Content-Type":"application/json", ...(o.headers||{}) };
      if (state.token) h["Authorization"] = `Bearer ${state.token}`;
      const r = await fetch(p, {...o, headers:h});
      if (r.status === 401) { showLogin(); throw new Error("Unauthorized"); }
      const rawTxt = await r.text();
      let d = {};
      try { d = rawTxt ? JSON.parse(rawTxt) : {}; } catch {}
      if (!r.ok) throw new Error(typeof d.detail==="string" ? d.detail : (d.detail ? JSON.stringify(d.detail) : (rawTxt || `HTTP ${r.status}`)));
      return d;
    }
    async function loadAuthConfig(){
      try{
        const cfg=await fetch("/api/v1/auth/config").then(r=>r.json());
        if(cfg.site_name){ const el=document.getElementById("brand-title-login"); if(el) el.textContent=cfg.site_name; }
        if(cfg.site_subtitle){ const el=document.getElementById("brand-sub-login"); if(el) el.textContent=cfg.site_subtitle; }
        const tabs=document.getElementById("auth-tabs");
        const banner=document.getElementById("setup-banner");
        const regBtn=document.getElementById("reg-submit-btn");
        if(cfg.needs_initial_setup){
          if(banner) banner.classList.remove("hidden");
          if(tabs) tabs.classList.remove("hidden");
          if(regBtn) regBtn.textContent="Create Superadmin Account →";
          setAuthMode("register");
        } else {
          if(banner) banner.classList.add("hidden");
          if(regBtn) regBtn.textContent="Create User Account →";
          if(tabs) tabs.classList.toggle("hidden", !cfg.allow_registration);
          if(!cfg.allow_registration) setAuthMode("login");
        }
      }catch{}
    }
    function setAuthMode(m){
      const isReg=m==="register";
      document.getElementById("login-form").classList.toggle("hidden", isReg);
      document.getElementById("register-form").classList.toggle("hidden", !isReg);
      document.getElementById("auth-tab-login").classList.toggle("active", !isReg);
      document.getElementById("auth-tab-reg").classList.toggle("active", isReg);
    }
    function showLogin(){ if(state.timer){clearInterval(state.timer);state.timer=null;} document.getElementById("login-view").classList.remove("hidden"); document.getElementById("app-view").classList.add("hidden"); loadAuthConfig(); }
    function showApp(){ document.getElementById("login-view").classList.add("hidden"); document.getElementById("app-view").classList.remove("hidden"); if(!state.timer) state.timer=setInterval(refreshAll, 10000); }
    function toggleMoreSheet(show){ document.getElementById("mobile-sheet").classList.toggle("hidden", !show); }
    function openSearch(){ document.getElementById("search-modal").classList.remove("hidden"); const i=document.getElementById("search-input"); i.value=""; i.focus(); renderSearch(""); }
    function closeSearch(){ document.getElementById("search-modal").classList.add("hidden"); }
    window.addEventListener("keydown", e=>{ if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==="k"){ e.preventDefault(); openSearch(); } if(e.key==="Escape") closeSearch(); });
    function renderSearch(q){
      q=q.trim().toLowerCase();
      const hits=[];
      state.cache.ips.filter(i=>!q||i.ip_address.includes(q)).slice(0,6).forEach(i=>hits.push(`<div class="search-res-item" onclick="openIpDetail('${i.id}');closeSearch()"><span>IP <code>${i.ip_address}</code></span>${badge(i.status)}</div>`));
      state.cache.nodes.filter(n=>!q||n.name.toLowerCase().includes(q)||n.tunnel_ip.includes(q)).slice(0,5).forEach(n=>hits.push(`<div class="search-res-item" onclick="switchTab('nodes');closeSearch()"><span>Node <strong>${n.name}</strong> <code>${n.tunnel_ip}</code></span>${badge(n.status)}</div>`));
      document.getElementById("search-results").innerHTML = hits.length ? hits.join("") : `<div style="color:var(--muted);font-size:0.82rem;padding:8px;">No matching IPs or nodes</div>`;
    }
    function badge(s){
      const m={available:"badge-green",online:"badge-green",active:"badge-green",deployed:"badge-blue",tcp_tls:"badge-blue",wireguard:"badge-blue",reserved:"badge-warn",configuring:"badge-warn",pending_token:"badge-warn",pending:"badge-warn",degraded:"badge-warn",in_use:"badge-red",offline:"badge-red",failed:"badge-red",rolled_back:"badge-red",revoked:"badge-red"};
      return `<span class="badge ${m[s]||"badge-white"}">${s||"-"}</span>`;
    }
    function ipPairHtml(privIp, pubIps){
      const pubs = Array.isArray(pubIps) ? pubIps : (pubIps ? [pubIps] : []);
      const pubStr = pubs.length ? pubs.map(x=>`<span class="ip-pub" title="Click to copy" onclick="copyIp('${x}')">${x}</span>`).join(" ") : `<span style="color:var(--muted);">No Public IP</span>`;
      return `<div class="ip-pair"><span class="ip-priv">${privIp||"-"}</span><span class="ip-arrow">↔</span>${pubStr}</div>`;
    }
    function copyCmd(){ navigator.clipboard.writeText(document.getElementById("deploy-cmd").textContent); toast("Install command copied!"); }
    async function handleLogin(e){ e.preventDefault(); document.getElementById("login-err").textContent=""; try{ const res=await api("/api/v1/auth/login",{method:"POST",body:JSON.stringify({username:document.getElementById("login-user").value,password:document.getElementById("login-pass").value})}); state.token=res.access_token; localStorage.setItem("atyro_token",state.token); setUser(res.user); showApp(); switchTab(res.user.role==="customer"?"user-area":"overview"); }catch(err){ document.getElementById("login-err").textContent=err.message; } }
    async function handleRegister(e){ e.preventDefault(); document.getElementById("reg-err").textContent=""; try{ const res=await api("/api/v1/auth/register",{method:"POST",body:JSON.stringify({username:document.getElementById("reg-user").value,email:document.getElementById("reg-email").value,name:document.getElementById("reg-name").value||null,password:document.getElementById("reg-pass").value})}); state.token=res.access_token; localStorage.setItem("atyro_token",state.token); setUser(res.user); showApp(); toast(res.user.role==="superadmin"?"Superadmin account created!":"Account created! Welcome."); switchTab(res.user.role==="customer"?"user-area":"overview"); }catch(err){ document.getElementById("reg-err").textContent=err.message; } }
    function setUser(u){
      state.user=u;
      document.getElementById("whoami").textContent=u.username;
      document.getElementById("who-role").textContent=u.role==="customer"?"user":u.role;
      document.getElementById("user-avatar").textContent=(u.username||"A")[0].toUpperCase();
      const isCust=u.role==="customer";
      const adminTabs=new Set(["overview","deploy","inventory","nodes","deployments","providers","users","audit","settings"]);
      document.querySelectorAll(".customer-nav").forEach(el=>el.classList.toggle("hidden", !isCust));
      document.querySelectorAll(".admin-share-nav").forEach(el=>el.classList.toggle("hidden", isCust));
      document.querySelectorAll(".nav-btn[data-tab],.m-nav-btn[data-tab]").forEach(b=>{
        if(adminTabs.has(b.dataset.tab)) b.classList.toggle("hidden", isCust);
      });
      document.querySelectorAll(".nav-group").forEach(g=>{ if(g.textContent.trim()==="System") g.classList.toggle("hidden", isCust); });
      const kpiGrid=document.querySelector(".grid-cards");
      if(kpiGrid) kpiGrid.classList.toggle("hidden", isCust);
      const uaSel=document.getElementById("ua-customer-select");
      if(uaSel) uaSel.classList.toggle("hidden", isCust);
      const uaAssign=document.getElementById("ua-assign-btn");
      if(uaAssign) uaAssign.classList.toggle("hidden", isCust);
    }
    function logout(){ state.token=""; state.user=null; localStorage.removeItem("atyro_token"); toggleMoreSheet(false); showLogin(); }
    function switchTab(t){
      const titles={overview:"Dashboard",deploy:"Deploy IPv4",inventory:"IP Inventory & Pools","ip-detail":"IPv4 Management",nodes:"VPS / Nodes",deployments:"Deployments",providers:"Providers & Routing",users:"Users & Accounts","user-area":"User Area",profile:"My Profile & Security",audit:"Audit Logs & Backups",settings:"Admin Settings"};
      document.getElementById("page-title").textContent=titles[t]||"Dashboard";
      document.querySelectorAll(".nav-btn,.m-nav-btn").forEach(b=>b.classList.toggle("active",b.dataset.tab===t));
      document.querySelectorAll(".tab-section").forEach(s=>s.classList.toggle("hidden",s.id!==`tab-${t}`));
      if(t==="profile") loadProfile();
      refreshAll();
    }
    function fmtBytes(b){
      b=Number(b||0);
      if(b<1024) return `${b} B`;
      if(b<1048576) return `${(b/1024).toFixed(1)} KB`;
      if(b<1073741824) return `${(b/1048576).toFixed(2)} MB`;
      return `${(b/1073741824).toFixed(2)} GB`;
    }
    function renderTrafficChart(traf){
      const hist=(traf&&Array.isArray(traf.history)&&traf.history.length)?traf.history:[{ts:"Now",rx_rate_bps:0,tx_rate_bps:0}];
      const last=hist[hist.length-1]||{};
      const rxEl=document.getElementById("rx-total-val"), txEl=document.getElementById("tx-total-val");
      const rxREl=document.getElementById("rx-rate-val"), txREl=document.getElementById("tx-rate-val");
      if(rxEl) rxEl.textContent=fmtBytes(traf.total_rx_bytes||0);
      if(txEl) txEl.textContent=fmtBytes(traf.total_tx_bytes||0);
      if(rxREl) rxREl.textContent=`${fmtBytes(last.rx_rate_bps||0)}/s`;
      if(txREl) txREl.textContent=`${fmtBytes(last.tx_rate_bps||0)}/s`;
    }
    function applyBrandSettings(s){
      if(!s) return;
      if(s.site_name){
        document.title=`${s.site_name} · ${s.site_subtitle||"IPv4 Control Plane"}`;
        ["brand-title-login","brand-title-mob","brand-title-side"].forEach(id=>{ const el=document.getElementById(id); if(el) el.textContent=s.site_name; });
      }
      if(s.site_subtitle){ const el=document.getElementById("brand-sub-login"); if(el) el.textContent=s.site_subtitle; }
      if(s.tls_gateway_port){
        const p=s.tls_gateway_port;
        const sb=document.getElementById("sidebar-tls-lbl"); if(sb) sb.textContent=`TCP/TLS ${p} L3 Active`;
        const hb=document.getElementById("health-tls-badge"); if(hb) hb.textContent=`${p} TLS`;
        const ol=document.getElementById("opt-tls-label"); if(ol) ol.textContent=`TCP/TLS ${p} Layer-3 Only`;
        const ep=document.getElementById("set-env-ports"); if(ep) ep.textContent=`TLS: ${p} · WG: ${s.wg_gateway_port||51820} (.env)`;
      }
      const activeId=document.activeElement?.id||"";
      if(!activeId.startsWith("set-")){
        const map={"set-site-name":s.site_name,"set-site-sub":s.site_subtitle,"set-public-url":s.public_url,"set-tun-iface":s.tunnel_interface_name||"atyro-tls0","set-ttl":s.token_ttl_seconds,"set-hb-timeout":s.heartbeat_timeout_seconds,"set-def-tr":s.default_transport_mode||"tcp_tls","set-def-ad":s.default_adapter_type||"vps_linux","set-def-iface":s.default_target_interface||"auto","set-def-mtu":s.default_mtu||1400};
        Object.entries(map).forEach(([k,v])=>{ const el=document.getElementById(k); if(el && v!==undefined && v!==null) el.value=v; });
        const ar=document.getElementById("set-allow-reg"); if(ar) ar.checked=!!s.allow_registration;
      }
    }
    async function refreshAll(){
      try {
        if(state.user && state.user.role==="customer"){
          const [myData, traf, sysSet]=await Promise.all([api("/api/v1/user/my-ips"), api("/api/v1/system/traffic").catch(()=>({total_rx_bytes:0,total_tx_bytes:0,history:[]})), api("/api/v1/system/settings").catch(()=>null)]);
          const custList=myData.customer?[myData.customer]:[];
          state.cache={ips:myData.ips||[],nodes:myData.nodes||[],deps:myData.deployments||[],custs:custList,provs:myData.providers||[],pools:myData.pools||[],sysSettings:sysSet,traf};
          if(myData.customer) state.activeCustomerId=myData.customer.id;
          applyBrandSettings(sysSet);
          renderUserArea();
          if(state.activeIpId) renderIpDetail();
          return;
        }
        const [sum,provs,pools,ips,nodes,custs,usersList,deps,auds,bks,gwIfaces,traf,sysSet]=await Promise.all([api("/api/v1/system/summary"),api("/api/v1/providers"),api("/api/v1/pools"),api("/api/v1/ips"),api("/api/v1/nodes"),api("/api/v1/customers"),api("/api/v1/auth/users").catch(()=>[]),api("/api/v1/deployments"),api("/api/v1/system/audit-logs?limit=50").catch(()=>[]),api("/api/v1/system/backups").catch(()=>[]),api("/api/v1/system/interfaces").catch(()=>[]),api("/api/v1/system/traffic").catch(()=>({total_rx_bytes:0,total_tx_bytes:0,history:[]})),api("/api/v1/system/settings").catch(()=>null)]);
        state.cache={ips,nodes,deps,custs,users:usersList,provs,pools,sysSettings:sysSet,traf};
        applyBrandSettings(sysSet);
        renderTrafficChart(traf);
        const ipById=Object.fromEntries(ips.map(i=>[i.id,i]));
        const nodeById=Object.fromEntries(nodes.map(n=>[n.id,n]));
        const custById=Object.fromEntries(custs.map(c=>[c.id,c]));
        const nodePubIps={};
        const custIpCount={};
        ips.forEach(i=>{
          if(i.assigned_node_id && (i.status==="deployed"||i.status==="reserved")){ (nodePubIps[i.assigned_node_id] ||= []).push(i.ip_address); }
          if(i.assigned_customer_id && (i.status==="deployed"||i.status==="reserved")){ custIpCount[i.assigned_customer_id]=(custIpCount[i.assigned_customer_id]||0)+1; }
        });

        const tot=Math.max(sum.total_ips,1);
        const availPct=Math.round((sum.available_ips/tot)*100);
        const depPct=Math.round((sum.deployed_ips/tot)*100);
        const resPct=Math.max(0,100-availPct-depPct);
        const totTraf=fmtBytes(Number(traf?.total_rx_bytes||0)+Number(traf?.total_tx_bytes||0));

        document.getElementById("m-total-ips").textContent=sum.total_ips;
        document.getElementById("m-avail-ips").textContent=sum.available_ips;
        document.getElementById("p-avail-pct").textContent=`${availPct}% free`;
        document.getElementById("m-deployed-ips").textContent=sum.deployed_ips;
        document.getElementById("m-nodes-online").textContent=`${sum.nodes_online}/${sum.nodes_total}`;
        document.getElementById("m-revenue").textContent=totTraf;
        document.getElementById("mini-avail").textContent=sum.available_ips;
        document.getElementById("mini-dep").textContent=sum.deployed_ips;
        document.getElementById("seg-avail").style.width=`${availPct?Math.max(availPct,2):0}%`;
        document.getElementById("seg-dep").style.width=`${depPct?Math.max(depPct,2):0}%`;
        document.getElementById("seg-res").style.width=`${resPct?Math.max(resPct,2):0}%`;

        if(!state.scannedOnce){ state.scannedOnce=true; scanAvailableIps(false); }
        setSelectOptions("deploy-node", `<option value="">+ Auto-Discover New VPS (On Install)</option>`+nodes.map(n=>`<option value="${n.id}">${n.name} — ${n.tunnel_ip} (${n.adapter_type})</option>`).join(""));
        setSelectOptions("deploy-customer", `<option value="">-- Unassigned --</option>`+custs.map(c=>`<option value="${c.id}">${c.name} (${c.account_code})</option>`).join(""));
        setSelectOptions("pool-provider", provs.map(p=>`<option value="${p.id}">${p.name}</option>`).join(""));
        setSelectOptions("pool-iface", `<option value="auto">auto (Default Gateway NIC)</option>` + gwIfaces.map(f=>`<option value="${f.name}">${f.name}${f.ips.length ? " ("+f.ips.join(", ")+")" : ""} [${f.state}]</option>`).join(""));

        const activeDeps = deps.filter(d=>d.status!=="rolled_back" && d.status!=="failed");
        const depsByNode={};
        activeDeps.forEach(d=>{ (depsByNode[d.node_id] ||= []).push(d); });
        const nodeGroups=Object.entries(depsByNode);
        document.getElementById("tbl-live-map").innerHTML = nodeGroups.length ? nodeGroups.map(([nid, gDeps])=>{
          const n=nodeById[nid]||{};
          const d0=gDeps[0];
          const gIps=gDeps.map(d=>ipById[d.ip_id]).filter(Boolean);
          const pubAddrs=gIps.map(x=>x.ip_address);
          const allAct=gDeps.every(d=>d.status==="active");
          const depIdsCsv=gDeps.map(d=>d.id).join(",");
          const firstIpId=gIps[0]?.id||"";
          return `<tr>
            <td><strong>${n.name||nid.slice(0,8)}</strong><div style="font-size:0.74rem;color:var(--muted);">${n.hostname||""}</div></td>
            <td>${ipPairHtml(n.tunnel_ip, pubAddrs)}</td>
            <td style="font-size:0.76rem;"><span style="color:var(--green);">↓ ${fmtBytes(n.rx_bytes||0)}</span> / <span style="color:var(--blue);">↑ ${fmtBytes(n.tx_bytes||0)}</span></td>
            <td>${badge(d0.transport_used||n.active_transport||d0.transport_requested)}</td>
            <td>${badge(n.status||"pending")}</td>
            <td>${badge(allAct?"active":d0.status)}</td>
            <td><div style="display:flex;gap:6px;"><button class="btn btn-secondary btn-sm" onclick="openIpDetail('${firstIpId}')">Manage</button><button class="btn btn-danger btn-sm" onclick="${gDeps.length>1?`rollbackNodeDeps('${depIdsCsv}')`:`doRollback('${d0.id}')`}">${gDeps.length>1?`Rollback (${gDeps.length})`:"Rollback"}</button></div></td>
          </tr>`;
        }).join("") : `<tr><td colspan="7" style="color:var(--muted);text-align:center;padding:24px;">No active IPv4 deployments yet. Click "+ Deploy New IPv4" above.</td></tr>`;

        document.getElementById("cnt-pools").textContent=`${pools.length} pools`;
        document.getElementById("cnt-provs").textContent=`${provs.length} providers`;
        document.getElementById("cnt-users").textContent=`${usersList.length} users`;
        document.getElementById("cnt-audits").textContent=`${auds.length} events`;
        document.getElementById("cnt-nodes-on").textContent=`${nodes.filter(n=>n.status==="online").length} online`;
        document.getElementById("cnt-nodes-tls").textContent=`${nodes.filter(n=>n.active_transport==="tcp_tls").length} TLS`;

        document.getElementById("tbl-providers").innerHTML=provs.map(p=>`<tr><td><strong>${p.name}</strong></td><td><code>${p.slug}</code></td><td>${badge(p.routing_mode)}</td><td>${p.supports_proxy_arp?"Yes":"No"}</td><td>${p.mtu_default}</td><td>${p.gateway_ip||"-"}</td><td><div style="display:flex;gap:6px;"><button class="btn btn-secondary btn-sm" onclick="openEditModal('provider','${p.id}')">Edit</button><button class="btn btn-danger btn-sm" onclick="deleteResource('provider','${p.id}','${p.name}')">Delete</button></div></td></tr>`).join("");
        document.getElementById("tbl-pools").innerHTML=pools.map(pl=>`<tr><td><strong>${pl.name}</strong></td><td><code>${pl.cidr}</code></td><td>${pl.gateway_ip||"-"}</td><td><span class="badge badge-white">${pl.uplink_interface||"auto"}</span></td><td><div style="display:flex;gap:6px;"><button class="btn btn-sm" onclick="openSplitModal('${pl.id}')">Split</button><button class="btn btn-secondary btn-sm" onclick="openEditModal('pool','${pl.id}')">Edit</button><button class="btn btn-danger btn-sm" onclick="deleteResource('pool','${pl.id}','${pl.name}')">Delete</button></div></td></tr>`).join("");
        setSelectOptions("deploy-pool", `<option value="">-- All Pools --</option>`+pools.map(pl=>`<option value="${pl.id}">${pl.name} (${pl.cidr})</option>`).join(""));
        renderDeployMultiList();
        document.getElementById("tbl-nodes").innerHTML=nodes.map(n=>{
          let caps={}; try{ caps=JSON.parse(n.capabilities_json||"{}"); }catch{}
          const hw=caps.cpu_cores ? `${caps.cpu_cores} vCPU · ${caps.ram_mb||0} MB` : (caps.kernel||"-");
          const ifaces=caps.interfaces ? `<div style="font-size:0.7rem;color:var(--muted);">NICs: ${caps.interfaces}</div>` : "";
          return `<tr>
            <td><strong>${n.name}</strong><div style="font-size:0.74rem;color:var(--muted);">${n.hostname}</div></td>
            <td><code>${n.os_family} ${n.os_version}</code><div style="font-size:0.72rem;color:var(--muted);">${hw}</div>${ifaces}</td>
            <td><code>${n.management_ip||"-"}</code></td>
            <td><code>${n.adapter_type}</code></td>
            <td>${ipPairHtml(n.tunnel_ip, nodePubIps[n.id])}</td>
            <td style="font-size:0.76rem;"><span style="color:var(--green);">↓ ${fmtBytes(n.rx_bytes||0)}</span><br/><span style="color:var(--blue);">↑ ${fmtBytes(n.tx_bytes||0)}</span></td>
            <td>${badge(n.active_transport||n.transport_mode)}</td>
            <td>${badge(n.status)}<div style="font-size:0.7rem;color:var(--muted);margin-top:3px;">${n.last_heartbeat_at ? new Date(n.last_heartbeat_at).toLocaleTimeString() : "never"}</div></td>
            <td><div style="display:flex;gap:6px;"><button class="btn btn-secondary btn-sm" onclick="openEditModal('node','${n.id}')">Edit</button><button class="btn btn-danger btn-sm" onclick="deleteResource('node','${n.id}','${n.name}')">Delete</button></div></td>
          </tr>`;
        }).join("");
        document.getElementById("tbl-users").innerHTML=usersList.map(u=>{
          const vrfStr=u.isolation_vrf_id?`<span class="badge badge-white">VRF-${u.isolation_vrf_id}</span> <code style="font-size:0.72rem;">${u.account_code||""}</code>`:`<span style="color:var(--muted);font-size:0.76rem;">Control Plane</span>`;
          const lastLog=u.last_login_at?new Date(u.last_login_at).toLocaleString():"Never";
          return `<tr>
            <td><strong>${u.username}</strong>${u.name?`<div style="font-size:0.72rem;color:var(--muted);">${u.name}${u.company?" · "+u.company:""}</div>`:""}</td>
            <td>${u.email}</td>
            <td>${badge(u.role)}</td>
            <td>${vrfStr}</td>
            <td><strong>${u.assigned_ips_count||0}</strong></td>
            <td>${badge(u.is_active?"active":"disabled")}</td>
            <td style="font-size:0.75rem;color:var(--muted);">${lastLog}</td>
            <td><div style="display:flex;gap:6px;flex-wrap:wrap;">
              ${u.customer_id?`<button class="btn btn-sm" onclick="openUserArea('${u.customer_id}')">User Area</button>`:""}
              <button class="btn btn-secondary btn-sm" onclick="openEditModal('user','${u.id}')">Edit / Password</button>
              <button class="btn btn-danger btn-sm" onclick="deleteResource('user','${u.id}','${u.username}')">Delete</button>
            </div></td>
          </tr>`;
        }).join("");
        document.getElementById("tbl-audits").innerHTML=auds.map(a=>`<tr><td style="font-size:0.76rem;color:var(--muted);">${a.created_at}</td><td>${a.actor_name}</td><td>${badge(a.action)}</td><td>${a.resource_type}</td></tr>`).join("");
        document.getElementById("tbl-backups").innerHTML=bks.map(b=>`<tr><td><code>${b.filename}</code></td><td>${b.size_bytes} B</td><td><code title="${b.sha256}">${b.sha256.slice(0,16)}...</code></td><td>${b.created_at}</td></tr>`).join("");
        renderFilteredTables();
        if(state.activeIpId) renderIpDetail();
        if(!document.getElementById("tab-user-area").classList.contains("hidden")) renderUserArea();
      } catch(e) { console.error(e); }
    }
    function renderFilteredTables(){
      const {ips,nodes,deps,custs}=state.cache;
      const ipById=Object.fromEntries(ips.map(i=>[i.id,i]));
      const nodeById=Object.fromEntries(nodes.map(n=>[n.id,n]));
      const custById=Object.fromEntries(custs.map(c=>[c.id,c]));
      const q=(document.getElementById("ip-filter-q")?.value||"").trim().toLowerCase();
      const fIps=ips.filter(i=>(state.ipFilter==="all"||i.status===state.ipFilter)&&(!q||i.ip_address.includes(q)));
      document.getElementById("tbl-ips").innerHTML=fIps.map(i=>{
        const n=nodeById[i.assigned_node_id];
        const c=custById[i.assigned_customer_id];
        const lims=[
          i.bandwidth_limit_gb?`${i.bandwidth_limit_gb} GB`:null,
          i.rate_limit_mbps?`${i.rate_limit_mbps} Mbps`:null,
          i.expires_at?`Exp ${new Date(i.expires_at).toLocaleDateString()}`:null
        ].filter(Boolean).join(" · ") || "Unlimited · Never";
        const canReclaim=(i.status==="deployed"||i.status==="reserved"||i.assigned_customer_id||i.assigned_node_id);
        return `<tr>
          <td><span class="ip-pub" title="Click to open IP Management" onclick="openIpDetail('${i.id}')">${i.ip_address}</span></td>
          <td>${badge(i.status)}</td>
          <td style="font-size:0.76rem;color:var(--text-soft);">${lims}</td>
          <td>${n ? `<strong>${n.name}</strong> <span class="ip-priv">${n.tunnel_ip}</span>` : `<span style="color:var(--muted);">-</span>`}</td>
          <td>${c ? `${c.name} (${c.account_code})` : `<span style="color:var(--muted);">-</span>`}</td>
          <td><div style="display:flex;gap:6px;"><button class="btn btn-sm" onclick="openIpDetail('${i.id}')">Manage</button>${canReclaim?`<button class="btn btn-secondary btn-sm" onclick="releaseIpToStock('${i.id}','${i.ip_address}')">Reclaim</button>`:""}<button class="btn btn-secondary btn-sm" onclick="openEditModal('ip','${i.id}')">Edit</button><button class="btn btn-danger btn-sm" onclick="deleteResource('ip','${i.id}','${i.ip_address}')">Delete</button></div></td>
        </tr>`;
      }).join("");
      const fDeps=deps.filter(d=>state.depFilter==="all"||d.status===state.depFilter);
      document.getElementById("tbl-deployments").innerHTML=fDeps.map(d=>{
        const n=nodeById[d.node_id]||{};
        const ip=ipById[d.ip_id]||{};
        return `<tr>
          <td><strong>${n.name||d.node_id.slice(0,8)}</strong></td>
          <td>${ipPairHtml(n.tunnel_ip, ip.ip_address)}</td>
          <td>${badge(d.status)}</td>
          <td>${badge(d.transport_used||d.transport_requested)}</td>
          <td>${d.dry_run?"DRY":"LIVE"}</td>
          <td>${d.created_by}</td>
          <td><div style="display:flex;gap:6px;flex-wrap:wrap;"><button class="btn btn-secondary btn-sm" onclick="openEditModal('deployment','${d.id}')">Edit</button>${d.status!=="rolled_back"?`<button class="btn btn-secondary btn-sm" onclick="regenCmd('${d.id}')">Regen Cmd</button><button class="btn btn-danger btn-sm" onclick="doRollback('${d.id}')">Rollback</button>`:""}<button class="btn btn-danger btn-sm" onclick="deleteResource('deployment','${d.id}','${ip.ip_address||d.id}')">Delete</button></div></td>
        </tr>`;
      }).join("");
    }
    function closeEditModal(){ document.getElementById("edit-modal").classList.add("hidden"); state.editCtx=null; }
    function openEditModal(type, id){
      state.editCtx={type,id};
      const f=document.getElementById("edit-modal-fields");
      const t=document.getElementById("edit-modal-title");
      if(type==="provider"){
        const p=state.cache.provs.find(x=>x.id===id); if(!p)return;
        t.textContent=`Edit Provider · ${p.name}`;
        f.innerHTML=`<div><label>Name</label><input id="ed-name" value="${p.name}"/></div><div><label>Routing Mode</label><select id="ed-mode">${["routed_32","proxy_arp","bgp_anycast","gre_encap","nat_1to1"].map(m=>`<option value="${m}" ${p.routing_mode===m?"selected":""}>${m}</option>`).join("")}</select></div><div><label>MTU</label><input id="ed-mtu" type="number" min="1280" max="9000" value="${p.mtu_default}"/></div><div><label>Gateway IP</label><input id="ed-gw" value="${p.gateway_ip||""}"/></div><div><label>Uplink Interface</label><input id="ed-uplink" value="${p.uplink_interface||""}" placeholder="eth0 / bond0"/></div><div><label>Status</label><select id="ed-active"><option value="true" ${p.is_active?"selected":""}>Active</option><option value="false" ${!p.is_active?"selected":""}>Inactive</option></select></div><div style="display:flex;gap:14px;align-items:center;grid-column:1/-1;"><label style="display:flex;gap:6px;width:auto;margin:0;"><input type="checkbox" id="ed-sup-arp" style="width:auto;" ${p.supports_proxy_arp?"checked":""}/> Supports Proxy ARP</label><label style="display:flex;gap:6px;width:auto;margin:0;"><input type="checkbox" id="ed-req-arp" style="width:auto;" ${p.requires_proxy_arp?"checked":""}/> Requires Proxy ARP</label></div><div style="grid-column:1/-1;"><label>Notes</label><input id="ed-notes" value="${p.notes||""}"/></div>`;
      } else if(type==="pool"){
        const pl=state.cache.pools.find(x=>x.id===id); if(!pl)return;
        t.textContent=`Edit IP Pool · ${pl.cidr}`;
        const provOpts=(state.cache.provs||[]).map(p=>`<option value="${p.id}" ${pl.provider_id===p.id?"selected":""}>${p.name}</option>`).join("");
        f.innerHTML=`<div><label>Name</label><input id="ed-name" value="${pl.name}"/></div><div><label>Provider</label><select id="ed-prov">${provOpts}</select></div><div><label>Gateway IP</label><input id="ed-gw" value="${pl.gateway_ip||""}"/></div><div><label>Gateway NIC</label><input id="ed-iface" value="${pl.uplink_interface||"auto"}"/></div><div><label>DNS Servers</label><input id="ed-dns" value="${pl.dns_servers||"1.1.1.1,8.8.8.8"}"/></div><div><label>VLAN ID (Optional)</label><input id="ed-vlan" type="number" min="1" max="4094" value="${pl.vlan_id||""}"/></div><div><label>Status</label><select id="ed-active"><option value="true" ${pl.is_active?"selected":""}>Active</option><option value="false" ${!pl.is_active?"selected":""}>Inactive</option></select></div>`;
      } else if(type==="ip" || type==="deployment"){
        let ip=null, dep=null;
        if(type==="deployment"){
          dep=(state.cache.deps||[]).find(d=>d.id===id); if(!dep)return;
          ip=(state.cache.ips||[]).find(x=>x.id===dep.ip_id); if(!ip)return;
          t.textContent=`Edit Deployment · ${ip.ip_address}`;
        } else {
          ip=(state.cache.ips||[]).find(x=>x.id===id); if(!ip)return;
          dep=(state.cache.deps||[]).find(d=>d.ip_id===ip.id && d.status!=="rolled_back" && d.status!=="failed");
          t.textContent=`Edit IPv4 & Deployment · ${ip.ip_address}`;
        }
        if(state.user && state.user.role==="customer"){
          f.innerHTML=`<div><label>PTR / Label Notes</label><input id="ed-notes" value="${ip.allocation_notes||""}" placeholder="e.g. mc.example.com"/></div>`;
        } else {
          const node=(state.cache.nodes||[]).find(n=>n.id===(dep?.node_id||ip.assigned_node_id));
          let snap={}; try{ snap=JSON.parse(dep?.config_snapshot_json||"{}"); }catch{}
          const curIface=snap.target_interface||"auto";
          const curAdapter=snap.adapter_type||node?.adapter_type||"vps_linux";
          const curTr=dep?(dep.transport_used||dep.transport_requested):(node?.transport_mode||"tcp_tls");
          const custOpts=`<option value="">-- Unassigned --</option>`+(state.cache.custs||[]).map(c=>`<option value="${c.id}" ${ip.assigned_customer_id===c.id?"selected":""}>${c.name} (${c.account_code})</option>`).join("");
          const nodeOpts=`<option value="">-- Unassigned --</option>`+(state.cache.nodes||[]).map(n=>`<option value="${n.id}" ${(dep?.node_id||ip.assigned_node_id)===n.id?"selected":""}>${n.name} (${n.tunnel_ip})</option>`).join("");
          const blkOpts=`<option value="">-- Keep Current Block --</option><option value="32">/32 (Single IP)</option><option value="30">/30 (2 usable)</option><option value="29">/29 (6 usable)</option><option value="28">/28 (14 usable)</option><option value="27">/27 (30 usable)</option><option value="26">/26 (62 usable)</option><option value="custom">Custom CIDR...</option>`;
          f.innerHTML=`<div><label>Status</label><select id="ed-status">${["available","reserved","in_use","deployed","quarantined"].map(s=>`<option value="${s}" ${ip.status===s?"selected":""}>${s}</option>`).join("")}</select></div><div><label>Assigned VPS / Node</label><select id="ed-node">${nodeOpts}</select></div><div><label>Assigned Customer</label><select id="ed-cust">${custOpts}</select></div><div><label>Node Adapter</label><select id="ed-adapter">${["vps_linux","proxmox","kvm","docker","physical"].map(a=>`<option value="${a}" ${curAdapter===a?"selected":""}>${a}</option>`).join("")}</select></div><div><label>Tunnel Transport</label><select id="ed-trans">${["tcp_tls","auto","wireguard","prefer_tcp_tls"].map(tr=>`<option value="${tr}" ${curTr===tr?"selected":""}>${tr}</option>`).join("")}</select></div><div><label>Target Network Interface</label><input id="ed-iface" value="${curIface}" placeholder="auto, vmbr0, vmbr2, eth0..."/></div><div><label>Target Subnet Size / Block</label><select id="ed-sub-pfx" onchange="document.getElementById('ed-custom-cidr-wrap').classList.toggle('hidden',this.value!=='custom')">${blkOpts}</select></div><div id="ed-custom-cidr-wrap" class="hidden"><label>Custom Subnet CIDR</label><input id="ed-custom-cidr" placeholder="e.g. 211.193.103.16/29"/></div><div><label>Expiry (Days from now, 0 = Never)</label><input id="ed-exp-days" type="number" min="0" placeholder="Leave blank to keep"/></div><div><label>Bandwidth Quota (GB, 0 = Unlimited)</label><input id="ed-bw-gb" type="number" min="0" value="${ip.bandwidth_limit_gb||0}"/></div><div><label>Speed Limit (Mbps, 0 = Unlimited)</label><input id="ed-rate-mbps" type="number" min="0" value="${ip.rate_limit_mbps||0}"/></div><div><label>Notes / Reverse PTR</label><input id="ed-notes" value="${ip.allocation_notes||""}"/></div>`;
        }
      } else if(type==="node"){
        const n=state.cache.nodes.find(x=>x.id===id); if(!n)return;
        t.textContent=`Edit VPS / Node · ${n.name}`;
        f.innerHTML=`<div><label>Node Name</label><input id="ed-name" value="${n.name}"/></div><div><label>Hostname</label><input id="ed-host" value="${n.hostname}"/></div><div><label>Adapter Type</label><select id="ed-adapter">${["vps_linux","kvm","proxmox","docker","physical"].map(a=>`<option value="${a}" ${n.adapter_type===a?"selected":""}>${a}</option>`).join("")}</select></div><div><label>Transport Mode</label><select id="ed-trans">${["tcp_tls","auto","wireguard","prefer_tcp_tls"].map(tr=>`<option value="${tr}" ${n.transport_mode===tr?"selected":""}>${tr}</option>`).join("")}</select></div><div><label>Status</label><select id="ed-status">${["online","offline","pending","degraded"].map(s=>`<option value="${s}" ${n.status===s?"selected":""}>${s}</option>`).join("")}</select></div><div style="display:flex;align-items:flex-end;padding-bottom:6px;"><label style="display:flex;gap:6px;width:auto;margin:0;"><input type="checkbox" id="ed-dry" style="width:auto;" ${n.dry_run_only?"checked":""}/> Dry-Run Only</label></div>`;
      } else if(type==="user"){
        const u=(state.cache.users||[]).find(x=>x.id===id); if(!u)return;
        t.textContent=`Edit User · ${u.username}`;
        f.innerHTML=`<div><label>Username</label><input id="ed-username" value="${u.username}" required/></div><div><label>Email</label><input id="ed-email" type="email" value="${u.email}" required/></div><div><label>Role</label><select id="ed-role">${["customer","viewer","operator","auditor","superadmin"].map(r=>`<option value="${r}" ${u.role===r?"selected":""}>${r}</option>`).join("")}</select></div><div><label>Status</label><select id="ed-active"><option value="true" ${u.is_active?"selected":""}>active</option><option value="false" ${!u.is_active?"selected":""}>disabled</option></select></div><div><label>Full Name</label><input id="ed-name" value="${u.name||""}"/></div><div><label>Company</label><input id="ed-comp" value="${u.company||""}"/></div><div style="grid-column:1/-1;"><label>Reset Password (leave blank to keep current)</label><input id="ed-pass" type="password" placeholder="New password (min 8 chars)" minlength="8"/></div>`;
      } else if(type==="customer"){
        const c=state.cache.custs.find(x=>x.id===id); if(!c)return;
        t.textContent=`Edit Customer · ${c.name}`;
        f.innerHTML=`<div><label>Name</label><input id="ed-name" value="${c.name}"/></div><div><label>Email</label><input id="ed-email" type="email" value="${c.email}"/></div><div><label>Company</label><input id="ed-comp" value="${c.company||""}"/></div><div><label>Status</label><select id="ed-status">${["active","suspended"].map(s=>`<option value="${s}" ${c.status===s?"selected":""}>${s}</option>`).join("")}</select></div>`;
      }
      document.getElementById("edit-modal").classList.remove("hidden");
    }
    async function submitEditModal(e){
      e.preventDefault();
      if(!state.editCtx) return;
      const {type,id}=state.editCtx;
      let url="", body={};
      if(type==="provider"){ url=`/api/v1/providers/${id}`; body={name:document.getElementById("ed-name").value,routing_mode:document.getElementById("ed-mode").value,mtu_default:parseInt(document.getElementById("ed-mtu").value,10),gateway_ip:document.getElementById("ed-gw").value||null,uplink_interface:document.getElementById("ed-uplink").value||null,is_active:document.getElementById("ed-active").value==="true",supports_proxy_arp:!!document.getElementById("ed-sup-arp").checked,requires_proxy_arp:!!document.getElementById("ed-req-arp").checked,notes:document.getElementById("ed-notes").value||null}; }
      else if(type==="pool"){ url=`/api/v1/pools/${id}`; const vl=document.getElementById("ed-vlan").value; body={name:document.getElementById("ed-name").value,provider_id:document.getElementById("ed-prov").value,gateway_ip:document.getElementById("ed-gw").value||null,uplink_interface:document.getElementById("ed-iface").value||"auto",dns_servers:document.getElementById("ed-dns").value||"1.1.1.1,8.8.8.8",vlan_id:vl?parseInt(vl,10):null,is_active:document.getElementById("ed-active").value==="true"}; }
      else if(type==="ip" || type==="deployment"){
        if(state.user && state.user.role==="customer"){
          url=`/api/v1/user/my-ips/${id}`; body={allocation_notes:document.getElementById("ed-notes").value||""};
        } else {
          url=(type==="deployment")?`/api/v1/deployments/${id}`:`/api/v1/ips/${id}`;
          body={
            status:document.getElementById("ed-status").value,
            assigned_node_id:document.getElementById("ed-node").value||"",
            assigned_customer_id:document.getElementById("ed-cust").value||"",
            adapter_type:document.getElementById("ed-adapter").value,
            transport_mode:document.getElementById("ed-trans").value,
            target_interface:document.getElementById("ed-iface").value.trim()||"auto",
            bandwidth_limit_gb:parseInt(document.getElementById("ed-bw-gb").value||"0",10),
            rate_limit_mbps:parseInt(document.getElementById("ed-rate-mbps").value||"0",10),
            allocation_notes:document.getElementById("ed-notes").value||""
          };
          if(type==="deployment"){
            body.node_id=body.assigned_node_id||null; delete body.assigned_node_id;
            body.customer_id=body.assigned_customer_id||null; delete body.assigned_customer_id;
            delete body.status;
          }
          const subPfx=document.getElementById("ed-sub-pfx").value;
          if(subPfx==="custom"){ const cc=document.getElementById("ed-custom-cidr").value.trim(); if(cc) body.custom_cidr=cc; }
          else if(subPfx){ body.target_subnet_prefix=parseInt(subPfx,10); }
          const edExp=document.getElementById("ed-exp-days").value;
          if(edExp!=="") body.expiry_days=parseInt(edExp,10);
        }
      }
      else if(type==="node"){ url=`/api/v1/nodes/${id}`; body={name:document.getElementById("ed-name").value,hostname:document.getElementById("ed-host").value,adapter_type:document.getElementById("ed-adapter").value,transport_mode:document.getElementById("ed-trans").value,status:document.getElementById("ed-status").value,dry_run_only:!!document.getElementById("ed-dry").checked}; }
      else if(type==="user"){
        url=`/api/v1/auth/users/${id}`;
        body={username:document.getElementById("ed-username").value,email:document.getElementById("ed-email").value,role:document.getElementById("ed-role").value,is_active:document.getElementById("ed-active").value==="true",name:document.getElementById("ed-name").value||null,company:document.getElementById("ed-comp").value||null};
        const np=document.getElementById("ed-pass").value;
        if(np) body.password=np;
      }
      else if(type==="customer"){ url=`/api/v1/customers/${id}`; body={name:document.getElementById("ed-name").value,email:document.getElementById("ed-email").value,company:document.getElementById("ed-comp").value||null,status:document.getElementById("ed-status").value}; }
      try{ await api(url,{method:"PATCH",body:JSON.stringify(body)}); closeEditModal(); toast("Changes saved"); await refreshAll(); }catch(err){toast(err.message,true);}
    }
    async function deleteResource(type, id, label){
      if(!confirm(`Delete ${type} '${label}'? This cannot be undone.`)) return;
      const map={provider:"providers",pool:"pools",ip:"ips",node:"nodes",customer:"customers",user:"auth/users",deployment:"deployments"};
      try{ await api(`/api/v1/${map[type]}/${id}`,{method:"DELETE"}); toast(`${type} deleted`); await refreshAll(); await scanAvailableIps(false); }catch(err){toast(err.message,true);}
    }
    async function submitSettings(e){
      e.preventDefault();
      try{
        const res=await api("/api/v1/system/settings",{method:"PUT",body:JSON.stringify({
          site_name:document.getElementById("set-site-name").value,
          site_subtitle:document.getElementById("set-site-sub").value,
          public_url:document.getElementById("set-public-url").value,
          tunnel_interface_name:document.getElementById("set-tun-iface").value.trim()||"atyro-tls0",
          token_ttl_seconds:parseInt(document.getElementById("set-ttl").value,10),
          heartbeat_timeout_seconds:parseInt(document.getElementById("set-hb-timeout").value,10),
          default_transport_mode:document.getElementById("set-def-tr").value,
          default_adapter_type:document.getElementById("set-def-ad").value,
          default_target_interface:document.getElementById("set-def-iface").value.trim()||"auto",
          default_mtu:parseInt(document.getElementById("set-def-mtu").value||"1400",10),
          allow_registration:!!document.getElementById("set-allow-reg")?.checked
        })});
        applyBrandSettings(res);
        toast("Admin settings saved");
      }catch(err){toast(err.message,true);}
    }
    async function releaseIpToStock(ipId, ipAddr){
      if(!confirm(`Reclaim ${ipAddr} back to available inventory? Active tunnel for this IP will be stopped.`)) return;
      try{ await api(`/api/v1/ips/${ipId}/release`,{method:"POST"}); toast(`${ipAddr} reclaimed to inventory`); await refreshAll(); await scanAvailableIps(false); }catch(err){toast(err.message,true);}
    }
    async function scanAvailableIps(notify=false){
      const st=document.getElementById("ip-scan-status");
      if(st) st.textContent="Scanning...";
      try{
        const res=await api("/api/v1/ips/check-available");
        const list=res.available_unpingable||[];
        const opts=list.length
          ? list.map(i=>`<option value="${i.id}">${i.ip_address}</option>`).join("")
          : `<option value="">No unpingable free IPs found</option>`;
        setSelectOptions("deploy-ip", opts);
        if(st) st.textContent=`${list.length} free (${res.pingable_skipped_count} pingable skipped) · Rescan`;
        if(notify) toast(`Scan complete: ${list.length} unpingable IPs available`);
      }catch(err){
        if(st) st.textContent="Rescan";
        if(notify) toast(err.message,true);
      }
    }
    async function submitProvider(e){ e.preventDefault(); try{ await api("/api/v1/providers",{method:"POST",body:JSON.stringify({name:document.getElementById("prov-name").value,slug:document.getElementById("prov-slug").value,routing_mode:document.getElementById("prov-mode").value,supports_proxy_arp:document.getElementById("prov-sup-arp").checked,requires_proxy_arp:document.getElementById("prov-req-arp").checked,mtu_default:parseInt(document.getElementById("prov-mtu").value,10),gateway_ip:document.getElementById("prov-gw").value||null})}); e.target.reset(); toast("Provider added"); await refreshAll(); }catch(err){toast(err.message,true);} }
    async function submitPool(e){ e.preventDefault(); try{ await api("/api/v1/pools",{method:"POST",body:JSON.stringify({provider_id:document.getElementById("pool-provider").value,name:document.getElementById("pool-name").value,cidr:document.getElementById("pool-cidr").value,gateway_ip:document.getElementById("pool-gw").value||null,uplink_interface:document.getElementById("pool-iface").value||"auto",default_monthly_price_cents:0})}); e.target.reset(); toast("Pool created & scanning free IPs..."); await refreshAll(); await scanAvailableIps(false); }catch(err){toast(err.message,true);} }
    async function submitUser(e){
      e.preventDefault();
      try{
        await api("/api/v1/auth/users",{method:"POST",body:JSON.stringify({
          username:document.getElementById("usr-username").value.trim(),
          email:document.getElementById("usr-email").value.trim(),
          name:document.getElementById("usr-name").value.trim()||null,
          company:document.getElementById("usr-company").value.trim()||null,
          role:document.getElementById("usr-role").value,
          password:document.getElementById("usr-password").value
        })});
        e.target.reset();
        toast("User account created");
        await refreshAll();
      }catch(err){toast(err.message,true);}
    }
    async function loadProfile(){
      try{
        const p=await api("/api/v1/auth/profile");
        document.getElementById("prof-username").value=p.username||"";
        document.getElementById("prof-email").value=p.email||"";
        document.getElementById("prof-name").value=p.name||"";
        document.getElementById("prof-company").value=p.company||"";
        document.getElementById("prof-role-badge").textContent=p.role==="customer"?"user":p.role;
        const hasCust=!!p.customer_id;
        document.getElementById("prof-name-wrap").classList.toggle("hidden", !hasCust);
        document.getElementById("prof-comp-wrap").classList.toggle("hidden", !hasCust);
        document.getElementById("prof-vrf-meta").textContent=hasCust?`Account: ${p.account_code||"-"} · VRF-${p.isolation_vrf_id||"-"} · Assigned IPs: ${p.assigned_ips_count||0}`:`Role: ${p.role} · Last login: ${p.last_login_at?new Date(p.last_login_at).toLocaleString():"Now"}`;
      }catch(err){toast(err.message,true);}
    }
    async function submitProfile(e){
      e.preventDefault();
      try{
        const p=await api("/api/v1/auth/profile",{method:"PATCH",body:JSON.stringify({
          email:document.getElementById("prof-email").value.trim(),
          name:document.getElementById("prof-name").value.trim()||null,
          company:document.getElementById("prof-company").value.trim()||null
        })});
        toast("Profile updated");
        loadProfile();
      }catch(err){toast(err.message,true);}
    }
    async function submitPasswordChange(e){
      e.preventDefault();
      const cur=document.getElementById("prof-cur-pass").value;
      const np=document.getElementById("prof-new-pass").value;
      const cp=document.getElementById("prof-conf-pass").value;
      if(np!==cp){ toast("New passwords do not match", true); return; }
      try{
        await api("/api/v1/auth/profile",{method:"PATCH",body:JSON.stringify({current_password:cur,new_password:np})});
        e.target.reset();
        toast("Password updated successfully");
      }catch(err){toast(err.message,true);}
    }
    async function submitCustomer(e){ e.preventDefault(); try{ await api("/api/v1/customers",{method:"POST",body:JSON.stringify({name:document.getElementById("cust-name").value,email:document.getElementById("cust-email").value,account_code:document.getElementById("cust-code").value})}); e.target.reset(); toast("Customer added"); await refreshAll(); }catch(err){toast(err.message,true);} }
    function onDeployModeChange(){
      const m=document.getElementById("deploy-mode").value;
      document.getElementById("deploy-single-wrap").classList.toggle("hidden", m!=="single");
      document.getElementById("deploy-pool-wrap").classList.toggle("hidden", m==="single");
      document.getElementById("deploy-subnet-wrap").classList.toggle("hidden", m!=="pool");
      onSubnetPrefixChange();
      document.getElementById("deploy-count-wrap").classList.toggle("hidden", m!=="multi");
      document.getElementById("deploy-multi-box").classList.toggle("hidden", m!=="multi");
      if(m==="multi") renderDeployMultiList();
    }
    function onSubnetPrefixChange(){
      const m=document.getElementById("deploy-mode").value;
      const p=document.getElementById("deploy-subnet-prefix")?.value||"";
      document.getElementById("deploy-custom-cidr-wrap").classList.toggle("hidden", m!=="pool" || p!=="custom");
    }
    function onDeployAdapterChange(){
      const ad=document.getElementById("deploy-adapter").value;
      const ifEl=document.getElementById("deploy-iface");
      if(ad==="proxmox" && ifEl.value==="auto") ifEl.value="vmbr0";
      else if(ad!=="proxmox" && ifEl.value==="vmbr0") ifEl.value="auto";
    }
    function renderDeployMultiList(){
      const box=document.getElementById("deploy-multi-list");
      if(!box) return;
      const pid=document.getElementById("deploy-pool")?.value||"";
      const avail=(state.cache.ips||[]).filter(i=>i.status==="available" && (!pid || i.pool_id===pid));
      box.innerHTML=avail.length?avail.map(i=>`<label style="display:flex;align-items:center;gap:6px;margin:0;padding:4px 6px;border-radius:6px;background:var(--surface);cursor:pointer;font-size:0.78rem;"><input type="checkbox" class="dep-ip-chk" value="${i.id}" style="width:auto;" onchange="updateMultiCount()"/> <code>${i.ip_address}</code></label>`).join(""):`<div style="color:var(--muted);font-size:0.78rem;padding:6px;">No available unpingable IPs in this pool</div>`;
      updateMultiCount();
    }
    function updateMultiCount(){
      const n=document.querySelectorAll(".dep-ip-chk:checked").length;
      const el=document.getElementById("deploy-multi-cnt"); if(el) el.textContent=n;
    }
    function selectTopNIps(n){
      document.getElementById("deploy-count").value=n;
      const chks=Array.from(document.querySelectorAll(".dep-ip-chk"));
      chks.forEach((c,idx)=>{ c.checked = idx < n; });
      updateMultiCount();
    }
    function closeSplitModal(){ document.getElementById("split-modal").classList.add("hidden"); state.splitPoolId=null; }
    function openSplitModal(poolId){
      const pl=(state.cache.pools||[]).find(x=>x.id===poolId); if(!pl) return;
      state.splitPoolId=poolId;
      const pfx=parseInt((pl.cidr.split("/")[1]||"24"),10);
      document.getElementById("split-modal-title").textContent=`Split Subnet · ${pl.cidr}`;
      document.getElementById("split-modal-info").textContent=`Pool "${pl.name}" will be split into smaller subnets. Existing deployed/in-use IPs are preserved.`;
      let opts=[];
      for(let np=pfx+1; np<=30; np++){
        const cnt=Math.pow(2, np-pfx);
        if(cnt>64) break;
        const hosts=Math.max(0, Math.pow(2, 32-np)-2);
        opts.push(`<option value="${np}">/${np} — ${cnt} subnets (${hosts} usable IPs each)</option>`);
      }
      document.getElementById("split-prefix-select").innerHTML=opts.length?opts.join(""):`<option value="">Cannot split /${pfx} further</option>`;
      document.getElementById("split-modal").classList.remove("hidden");
    }
    async function submitSplitModal(e){
      e.preventDefault();
      if(!state.splitPoolId) return;
      const np=parseInt(document.getElementById("split-prefix-select").value,10);
      if(!np) return;
      try{
        const res=await api(`/api/v1/pools/${state.splitPoolId}/split`,{method:"POST",body:JSON.stringify({new_prefix:np})});
        closeSplitModal();
        toast(`Subnet split into ${res.length} pools (/${np})`);
        await refreshAll(); await scanAvailableIps(false);
      }catch(err){toast(err.message,true);}
    }
    async function submitDeploy(e){
      e.preventDefault();
      const mode=document.getElementById("deploy-mode").value;
      const nid=document.getElementById("deploy-node").value;
      const cid=document.getElementById("deploy-customer").value||null;
      const tr=document.getElementById("deploy-transport").value;
      const ad=document.getElementById("deploy-adapter").value;
      const iface=(document.getElementById("deploy-iface")?.value||"auto").trim()||"auto";
      const dry=document.getElementById("deploy-dryrun").checked;
      const conf=document.getElementById("deploy-confirm").checked;
      const expV=document.getElementById("deploy-expiry")?.value;
      const bwV=document.getElementById("deploy-bw-gb")?.value;
      const rateV=document.getElementById("deploy-rate-mbps")?.value;
      const extra={};
      if(expV) extra.expiry_days=parseInt(expV,10);
      if(bwV) extra.bandwidth_limit_gb=parseInt(bwV,10);
      if(rateV) extra.rate_limit_mbps=parseInt(rateV,10);
      try{
        let res;
        if(mode==="single"){
          res=await api("/api/v1/deployments",{method:"POST",body:JSON.stringify({ip_id:document.getElementById("deploy-ip").value,node_id:nid||null,customer_id:cid,transport_mode:tr,target_interface:iface,dry_run:dry,confirm_provider_routing:conf,...extra})});
        } else {
          const pid=document.getElementById("deploy-pool").value||null;
          const picked=Array.from(document.querySelectorAll(".dep-ip-chk:checked")).map(x=>x.value);
          const cntVal=parseInt(document.getElementById("deploy-count").value||"0",10);
          const subPfx=document.getElementById("deploy-subnet-prefix")?.value||"";
          const customCidr=(document.getElementById("deploy-custom-cidr")?.value||"").trim();
          const body={node_id:nid||null,customer_id:cid,adapter_type:ad,transport_mode:tr,target_interface:iface,dry_run:dry,confirm_provider_routing:conf,...extra};
          if(mode==="multi" && picked.length){ body.ip_ids=picked; }
          else if(mode==="pool" && subPfx==="custom"){
            if(!customCidr) throw new Error("Enter a custom subnet CIDR (e.g. 211.193.103.64/28)");
            body.subnet_cidr=customCidr;
            if(pid) body.pool_id=pid;
          }
          else if(mode==="pool" && subPfx){
            if(!pid) throw new Error("Select a source pool for subnet block deployment");
            body.pool_id=pid;
            body.subnet_prefix=parseInt(subPfx,10);
          }
          else if(pid){ body.pool_id=pid; if(mode==="multi" && cntVal>0) body.count=cntVal; }
          else if(mode==="multi" && cntVal>0){
            const avail=(state.cache.ips||[]).filter(i=>i.status==="available").slice(0,cntVal).map(i=>i.id);
            body.ip_ids=avail;
          } else { throw new Error("Select a pool, custom CIDR, or pick IPs to deploy"); }
          res=await api("/api/v1/deployments/batch",{method:"POST",body:JSON.stringify(body)});
        }
        openCmdModal(res);
        toast("Deployment token generated");
        await refreshAll(); await scanAvailableIps(false);
      }catch(err){toast(err.message,true);}
    }
    async function regenCmd(id){ try{ const res=await api(`/api/v1/deployments/${id}/regenerate-token`,{method:"POST"}); openCmdModal(res); toast("Fresh single-use token generated"); }catch(err){toast(err.message,true);} }
    async function doRollback(id){ if(!confirm("Rollback deployment & release IPv4?"))return; try{ await api(`/api/v1/deployments/${id}/rollback`,{method:"POST"}); toast("Deployment rolled back"); await refreshAll(); await scanAvailableIps(false); }catch(err){toast(err.message,true);} }
    async function rollbackNodeDeps(idsCsv){ const ids=idsCsv.split(",").filter(Boolean); if(!ids.length||!confirm(`Rollback all ${ids.length} IP deployments on this node?`))return; try{ for(const id of ids){ await api(`/api/v1/deployments/${id}/rollback`,{method:"POST"}); } toast(`Rolled back ${ids.length} deployments`); await refreshAll(); await scanAvailableIps(false); }catch(err){toast(err.message,true);} }
    function mkRing(pct, color, title, val){
      const p=Math.max(0,Math.min(100,Math.round(pct)));
      const r=18, c=2*Math.PI*r, off=c-(p/100)*c;
      return `<div class="ring-card"><svg class="ring-svg" viewBox="0 0 46 46"><circle cx="23" cy="23" r="${r}" fill="none" stroke="#201e2c" stroke-width="5"/><circle cx="23" cy="23" r="${r}" fill="none" stroke="${color}" stroke-width="5" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" stroke-linecap="round"/></svg><div><div style="font-size:0.72rem;color:var(--muted);">${title}</div><div style="font-size:0.86rem;font-weight:700;color:var(--white);">${p}% · <span style="font-weight:500;color:var(--text-soft);">${val}</span></div></div></div>`;
    }
    function openIpDetail(ipId){
      if(!ipId) return;
      state.activeIpId=ipId;
      switchTab("ip-detail");
      renderIpDetail();
    }
    function renderIpDetail(){
      const {ips=[],nodes=[],deps=[],custs=[],provs=[],pools=[],traf={}}=state.cache;
      const ip=ips.find(x=>x.id===state.activeIpId);
      if(!ip) return;
      const node=nodes.find(n=>n.id===ip.assigned_node_id);
      const cust=custs.find(c=>c.id===ip.assigned_customer_id);
      const pool=pools.find(pl=>pl.id===ip.pool_id);
      const prov=pool?provs.find(pr=>pr.id===pool.provider_id):null;
      const dep=deps.find(d=>d.ip_id===ip.id && d.status!=="rolled_back" && d.status!=="failed");
      let caps={}; try{ caps=JSON.parse(node?.capabilities_json||"{}"); }catch{}
      let snap={}; try{ snap=JSON.parse(dep?.config_snapshot_json||"{}"); }catch{}
      const tgtIface=snap.target_interface||"auto";
      const provMtu=snap.provider?.mtu||prov?.mtu||1400;

      document.getElementById("ipd-title").textContent=ip.ip_address;
      document.getElementById("ipd-status-badge").innerHTML=badge(ip.status);
      document.getElementById("ipd-subtitle").textContent=`${pool?pool.name:"Pool"} (${pool?pool.cidr:"/32"}) · ${prov?prov.name:"Provider"} · ${prov?prov.routing_mode:"routed_32"}`;
      document.getElementById("ipd-pool-cidr").textContent=pool?pool.cidr:"/32";
      document.getElementById("ipd-hero-ip").textContent=ip.ip_address;
      document.getElementById("ipd-hero-ip").onclick=()=>copyIp(ip.ip_address);
      document.getElementById("ipd-tunnel-map").innerHTML=node?ipPairHtml(node.tunnel_ip, ip.ip_address):`<span style="color:var(--muted);">Unassigned · Ready to deploy</span>`;
      document.getElementById("ipd-node-name").textContent=node?`${node.name} (${node.hostname})`:"Not assigned";
      document.getElementById("ipd-customer-name").textContent=cust?`${cust.name} (${cust.account_code})`:"Unassigned";
      document.getElementById("ipd-gw-nic").textContent=`${pool?.gateway_ip||"-"} · Uplink: ${pool?.uplink_interface||"auto"} · Target: ${tgtIface} · MTU ${provMtu}`;
      document.getElementById("ipd-notes").textContent=ip.allocation_notes||"No PTR / notes set";
      const limParts=[ip.bandwidth_limit_gb?`${ip.bandwidth_limit_gb} GB`:"Unlimited", ip.rate_limit_mbps?`${ip.rate_limit_mbps} Mbps`:"Full Speed", ip.expires_at?`Exp ${new Date(ip.expires_at).toLocaleDateString()}`:"No Expiry"];
      document.getElementById("ipd-cost").textContent=limParts.join(" · ");
      document.getElementById("ipd-deployed-date").textContent=dep?.deployed_at?`Deployed: ${new Date(dep.deployed_at).toLocaleString()}`:(ip.allocated_at?`Allocated: ${new Date(ip.allocated_at).toLocaleString()}`:(dep?`Status: ${dep.status}`:"Available in stock"));

      document.getElementById("ipd-cfg-cpu").textContent=caps.cpu_cores?`${caps.cpu_cores} vCPU`:"-";
      document.getElementById("ipd-cfg-ram").textContent=caps.ram_mb?`${Math.round(caps.ram_mb/1024*10)/10} GB`:"-";
      document.getElementById("ipd-cfg-os").textContent=node?`${node.os_family} ${node.os_version} · ${node.adapter_type}`:"-";
      document.getElementById("ipd-cfg-tr").textContent=dep?(dep.transport_used||dep.transport_requested):(node?.active_transport||"Not deployed");
      document.getElementById("ipd-node-health").textContent=node?node.status.toUpperCase():"STANDBY";

      const rxB=Number(node?.rx_bytes||0), txB=Number(node?.tx_bytes||0);
      const nodeTot=rxB+txB;
      const rxPct=nodeTot>0?Math.round((rxB/nodeTot)*100):0;
      const txPct=nodeTot>0?Math.round((txB/nodeTot)*100):0;
      const poolIps=ips.filter(x=>x.pool_id===ip.pool_id);
      const poolUsed=poolIps.filter(x=>x.status==="deployed"||x.status==="in_use").length;
      const poolPct=poolIps.length?Math.round((poolUsed/poolIps.length)*100):0;
      const hbLabel=node?(node.last_heartbeat_at?`${node.status} · ${new Date(node.last_heartbeat_at).toLocaleTimeString()}`:node.status):"unassigned";
      document.getElementById("ipd-rings").innerHTML=[
        mkRing(node?.status==="online"?100:0, "#a78bfa", "Node Status", hbLabel),
        mkRing(rxPct, "#14b8a6", "RX Share", fmtBytes(rxB)),
        mkRing(txPct, "#f59e0b", "TX Share", fmtBytes(txB)),
        mkRing(poolPct, "#ef4444", "Pool Used", `${poolUsed}/${poolIps.length||0}`)
      ].join("");

      document.getElementById("ipd-rx-total").textContent=fmtBytes(rxB);
      document.getElementById("ipd-tx-total").textContent=fmtBytes(txB);
      const hist=(traf?.history&&traf.history.length)?traf.history:[{rx_rate_bps:0,tx_rate_bps:0},{rx_rate_bps:0,tx_rate_bps:0}];
      const pts=hist.length===1?[hist[0],hist[0]]:hist;
      const maxR=Math.max(1024,...pts.map(p=>Math.max(Number(p.rx_rate_bps||0),Number(p.tx_rate_bps||0))));
      const mkSvg=(k)=>{
        const arr=pts.map((p,idx)=>[Math.round((idx/(pts.length-1))*800), Math.round(125-Math.min(1,Number(p[k]||0)/maxR)*100)]);
        const l=arr.map((p,i)=>(i===0?"M":"L")+p[0]+","+p[1]).join(" ");
        return {l, a:l+" L800,135 L0,135 Z"};
      };
      const rxS=mkSvg("rx_rate_bps"), txS=mkSvg("tx_rate_bps");
      document.getElementById("ipd-rx-line").setAttribute("d",rxS.l); document.getElementById("ipd-rx-area").setAttribute("d",rxS.a);
      document.getElementById("ipd-tx-line").setAttribute("d",txS.l); document.getElementById("ipd-tx-area").setAttribute("d",txS.a);

      const pTot=Math.max(1,poolIps.length);
      const cntSt=s=>poolIps.filter(x=>x.status===s).length;
      const bars=[["Available",cntSt("available"),"#a78bfa"],["Deployed",cntSt("deployed"),"#14b8a6"],["Reserved",cntSt("reserved"),"#f59e0b"],["In Use",cntSt("in_use"),"#ef4444"]];
      document.getElementById("ipd-pool-name").textContent=pool?pool.name:"Subnet";
      document.getElementById("ipd-hbars").innerHTML=bars.map(([lbl,cnt,col])=>`<div class="hbar-row"><span style="color:var(--text-soft);">${lbl}</span><div class="hbar-track"><div class="hbar-fill" style="width:${Math.round((cnt/pTot)*100)}%;background:${col};"></div></div><span style="text-align:right;font-weight:600;">${cnt}</span></div>`).join("");

      const bwPts=pts.slice(-14);
      const bwMax=Math.max(1024,...bwPts.map(p=>Number(p.rx_rate_bps||0)+Number(p.tx_rate_bps||0)));
      const lastBw=bwPts[bwPts.length-1]||{};
      document.getElementById("ipd-bw-badge").textContent=`${fmtBytes(Number(lastBw.rx_rate_bps||0)+Number(lastBw.tx_rate_bps||0))}/s`;
      document.getElementById("ipd-bw-bars").innerHTML=bwPts.map(p=>{
        const totR=Number(p.rx_rate_bps||0)+Number(p.tx_rate_bps||0);
        const h=totR>0?Math.max(4,Math.round((totR/bwMax)*100)):2;
        return `<div class="bw-bar" style="height:${h}%;" title="${fmtBytes(totR)}/s"></div>`;
      }).join("");

      document.getElementById("ipd-btn-copy").onclick=()=>copyIp(ip.ip_address);
      document.getElementById("ipd-btn-edit").onclick=()=>openEditModal("ip",ip.id);
      const isCust=state.user && state.user.role==="customer";
      const bRegen=document.getElementById("ipd-btn-regen"), bRoll=document.getElementById("ipd-btn-rollback"), bDep=document.getElementById("ipd-btn-deploy");
      if(dep){
        bRegen.classList.remove("hidden"); bRegen.onclick=()=>regenCmd(dep.id);
        bRoll.classList.toggle("hidden", isCust); bRoll.textContent="Reclaim to Stock"; bRoll.onclick=()=>releaseIpToStock(ip.id, ip.ip_address);
        bDep.classList.add("hidden");
      } else {
        bRegen.classList.add("hidden");
        bRoll.classList.toggle("hidden", isCust || !(ip.assigned_customer_id||ip.assigned_node_id||ip.status==="reserved"));
        bRoll.textContent="Reclaim to Stock"; bRoll.onclick=()=>releaseIpToStock(ip.id, ip.ip_address);
        bDep.classList.toggle("hidden", isCust); bDep.onclick=()=>{ switchTab("deploy"); const sel=document.getElementById("deploy-ip"); if(sel && Array.from(sel.options).some(o=>o.value===ip.id)) sel.value=ip.id; };
      }
    }
    function openUserArea(custId){
      state.activeCustomerId=custId||"";
      switchTab("user-area");
      renderUserArea();
    }
    function renderUserArea(){
      const {ips=[],nodes=[],deps=[],custs=[]}=state.cache;
      const selHtml=`<option value="">All Assigned Customers</option>`+custs.map(c=>`<option value="${c.id}">${c.name} (${c.account_code})</option>`).join("");
      setSelectOptions("ua-customer-select", selHtml);
      const selEl=document.getElementById("ua-customer-select");
      if(state.activeCustomerId && selEl && selEl.value!==state.activeCustomerId && Array.from(selEl.options).some(o=>o.value===state.activeCustomerId)) selEl.value=state.activeCustomerId;
      const cid=selEl?selEl.value:"";
      state.activeCustomerId=cid;
      const cust=custs.find(c=>c.id===cid);
      const myIps=ips.filter(i=>cid?(i.assigned_customer_id===cid):(i.assigned_customer_id||i.status==="deployed"));
      const nodeIds=new Set(myIps.map(i=>i.assigned_node_id).filter(Boolean));
      const myNodes=nodes.filter(n=>nodeIds.has(n.id));
      const totalBw=myNodes.reduce((a,n)=>a+Number(n.rx_bytes||0)+Number(n.tx_bytes||0),0);
      const limCount=myIps.filter(i=>i.expires_at||i.bandwidth_limit_gb||i.rate_limit_mbps).length;

      document.getElementById("ua-ip-count").textContent=myIps.length;
      document.getElementById("ua-node-count").textContent=myNodes.length;
      document.getElementById("ua-bw-total").textContent=fmtBytes(totalBw);
      document.getElementById("ua-mrr").textContent=limCount?`${limCount} Limited`:"Unlimited";
      document.getElementById("ua-prof-name").textContent=cust?`${cust.name} (${cust.account_code})`:"All Customer Services";
      document.getElementById("ua-prof-meta").textContent=cust?`${cust.email} · ${cust.company||"Individual"} · Tier: ${cust.billing_tier}`:`Showing ${myIps.length} active/assigned IPv4 services across ${custs.length} customers`;
      document.getElementById("ua-prof-vrf").textContent=cust?`VRF-${cust.isolation_vrf_id}`:"MULTI-TENANT";

      const isAdmin=!state.user || state.user.role!=="customer";
      document.getElementById("ua-ip-cards").innerHTML=myIps.length?myIps.map(ip=>{
        const n=nodes.find(x=>x.id===ip.assigned_node_id);
        const d=deps.find(x=>x.ip_id===ip.id && x.status!=="rolled_back" && x.status!=="failed");
        const limStr=[ip.bandwidth_limit_gb?`${ip.bandwidth_limit_gb}GB`:"Unlim", ip.rate_limit_mbps?`${ip.rate_limit_mbps}Mbps`:null, ip.expires_at?`Exp ${new Date(ip.expires_at).toLocaleDateString()}`:"No Exp"].filter(Boolean).join(" · ");
        return `<div class="user-ip-card">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
            <strong style="font-size:1.12rem;color:var(--white);">${ip.ip_address}</strong>
            ${badge(ip.status)}
          </div>
          <div style="margin-bottom:10px;">${ipPairHtml(n?.tunnel_ip, ip.ip_address)}</div>
          <div style="font-size:0.78rem;color:var(--text-soft);margin-bottom:12px;">
            VPS: <strong>${n?n.name:"Unassigned"}</strong> · <span style="color:var(--muted);">${limStr}</span><br/>
            Traffic: <span style="color:var(--green);">↓ ${fmtBytes(n?.rx_bytes||0)}</span> / <span style="color:var(--blue);">↑ ${fmtBytes(n?.tx_bytes||0)}</span>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn btn-sm" onclick="openIpDetail('${ip.id}')">Manage IP →</button>
            <button class="btn btn-secondary btn-sm" onclick="copyIp('${ip.ip_address}')">Copy</button>
            ${d?`<button class="btn btn-secondary btn-sm" onclick="regenCmd('${d.id}')">Command</button>`:""}
            ${isAdmin?`<button class="btn btn-danger btn-sm" onclick="releaseIpToStock('${ip.id}','${ip.ip_address}')">Reclaim</button>`:""}
          </div>
        </div>`;
      }).join(""):`<div style="color:var(--muted);padding:18px;">No IPv4 services assigned to this user yet.</div>`;
    }
    async function createBackup(){ try{ const b=await api("/api/v1/system/backups",{method:"POST"}); toast(`Backup created: ${b.filename}`); await refreshAll(); }catch(err){toast(err.message,true);} }
    window.addEventListener("DOMContentLoaded", async ()=>{ loadAuthConfig(); if(!state.token){showLogin();return;} try{ const me=await api("/api/v1/auth/me"); setUser(me); showApp(); switchTab(me.role==="customer"?"user-area":"overview"); }catch{showLogin();} });
  </script>
</body>
</html>"""


# =============================================================================
# 8. FASTAPI APPLICATION & REST API ROUTES
# =============================================================================


def bootstrap_controller() -> None:
    settings.ensure_runtime_keys()
    Base.metadata.create_all(bind=engine)
    # Lightweight column migrations for existing SQLite databases
    try:
        from sqlalchemy import text
        with engine.begin() as conn:
            pool_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(ip_pools)")).fetchall()}
            if "uplink_interface" not in pool_cols:
                conn.execute(text("ALTER TABLE ip_pools ADD COLUMN uplink_interface VARCHAR(64) DEFAULT 'auto'"))
            node_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(nodes)")).fetchall()}
            if "rx_bytes" not in node_cols:
                conn.execute(text("ALTER TABLE nodes ADD COLUMN rx_bytes INTEGER DEFAULT 0 NOT NULL"))
            if "tx_bytes" not in node_cols:
                conn.execute(text("ALTER TABLE nodes ADD COLUMN tx_bytes INTEGER DEFAULT 0 NOT NULL"))
            user_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(admin_users)")).fetchall()}
            if "customer_id" not in user_cols:
                conn.execute(text("ALTER TABLE admin_users ADD COLUMN customer_id VARCHAR(36)"))
            ip_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(ip_addresses)")).fetchall()}
            if "expires_at" not in ip_cols:
                conn.execute(text("ALTER TABLE ip_addresses ADD COLUMN expires_at DATETIME"))
            if "bandwidth_limit_gb" not in ip_cols:
                conn.execute(text("ALTER TABLE ip_addresses ADD COLUMN bandwidth_limit_gb INTEGER"))
            if "rate_limit_mbps" not in ip_cols:
                conn.execute(text("ALTER TABLE ip_addresses ADD COLUMN rate_limit_mbps INTEGER"))
    except Exception:
        pass
    ensure_ed25519_keypair(Path(settings.signing_private_key_path), Path(settings.signing_public_key_path))
    ensure_self_signed_tls_cert(Path(settings.tls_cert_path), Path(settings.tls_key_path))
    with SessionLocal() as db:
        saved_settings = {r.key: r.value for r in db.scalars(select(SystemSetting)).all()}
        if saved_settings.get("public_url"):
            settings.public_url = saved_settings["public_url"].rstrip("/")
        if saved_settings.get("token_ttl_seconds"):
            try:
                settings.token_ttl_seconds = int(saved_settings["token_ttl_seconds"])
            except ValueError:
                pass
        if saved_settings.get("heartbeat_timeout_seconds"):
            try:
                settings.heartbeat_timeout_seconds = int(saved_settings["heartbeat_timeout_seconds"])
            except ValueError:
                pass
        # Note: No default admin user is seeded from .env. The first registered user becomes superadmin.

        # Network changes are opt-in. A normal controller install must not alter host routing.
        if os.getenv("ATYRO_NETWORK_AUTOCONFIG", "false").strip().lower() in {"1", "true", "yes"}:
            wg_key_path = Path(settings.wg_private_key_path)
            wg_key_path.parent.mkdir(parents=True, exist_ok=True)
            if not wg_key_path.exists():
                gw_priv, _ = generate_wireguard_keypair()
                wg_key_path.write_text(gw_priv, encoding="utf-8")
            gw_mgr = WireGuardGatewayManager(settings.wg_interface, settings.wg_listen_port)
            if gw_mgr.ensure_interface(str(wg_key_path), f"{settings.wg_gateway_tunnel_ip}/16"):
                active_rows = db.execute(
                    select(Node.wg_public_key, Node.tunnel_ip, IPAddress.ip_address)
                    .join(Deployment, Deployment.node_id == Node.id)
                    .join(IPAddress, Deployment.ip_id == IPAddress.id)
                    .where(
                        Deployment.status.in_(("configuring", "active")),
                        Deployment.transport_requested.in_(("auto", "wireguard")),
                        Node.wg_public_key.is_not(None),
                    )
                ).all()
                for wg_pub, tun_ip, pub_ip in active_rows:
                    try:
                        gw_mgr.sync_peer(wg_pub, tun_ip, [pub_ip])
                    except Exception as exc:
                        logger.warning("Gateway peer sync warning: %s", exc)
        else:
            logger.info("Host network auto-configuration is disabled.")


ACTIVE_TLS_GATEWAY: Optional["Layer3TLSGateway"] = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global ACTIVE_TLS_GATEWAY
    bootstrap_controller()
    tls_task = None
    gw: Optional[Layer3TLSGateway] = None
    if os.name == "posix" and Path("/dev/net/tun").exists() and os.getenv("ATYRO_TLS_GATEWAY_ENABLED", "false").strip().lower() in {"1", "true", "yes"}:
        gw = Layer3TLSGateway(
            settings.tls_gateway_host,
            settings.tls_gateway_port,
            settings.tls_cert_path,
            settings.tls_key_path,
        )
        ACTIVE_TLS_GATEWAY = gw

        async def _run_tls_gw():
            while True:
                try:
                    await gw.start(open_tun=True)
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    logger.error(
                        "Layer-3 TLS Gateway failed on configured .env port %s (%s); retrying in 5s...",
                        settings.tls_gateway_port,
                        exc,
                    )
                    await asyncio.sleep(5)

        tls_task = asyncio.create_task(_run_tls_gw())
    yield
    if tls_task:
        tls_task.cancel()
        try:
            await tls_task
        except asyncio.CancelledError:
            pass
    if gw:
        ACTIVE_TLS_GATEWAY = None
        gw.close()


app = FastAPI(
    title="LEGITHOST ShareIPv4 Management Platform",
    version=__version__,
    lifespan=lifespan,
    docs_url="/docs" if settings.env == "development" else None,
    redoc_url="/redoc" if settings.env == "development" else None,
    openapi_url="/openapi.json" if settings.env == "development" else None,
)


# LEGITHOST ShareIPv4 API extension
from shareipv4 import install_shareipv4, expire_shareipv4_cycle, reconcile_shareipv4

install_shareipv4(
    app=app,
    Base=Base,
    get_db=get_db,
    require_role=require_role,
    get_current_admin=get_current_admin,
    AdminUser=AdminUser,
    Customer=Customer,
    record_audit=record_audit,
)

_AUTH_RATE_BUCKETS: dict[str, list[float]] = {}
_AUTH_RATE_LOCK = threading.Lock()


def _check_auth_rate_limit(bucket: str, client_ip: str, limit: int, window_sec: int, record: bool = True) -> None:
    now = time.time()
    k = f"{bucket}:{client_ip or 'unknown'}"
    with _AUTH_RATE_LOCK:
        arr = [t for t in _AUTH_RATE_BUCKETS.get(k, []) if now - t < window_sec]
        if len(arr) >= limit:
            _AUTH_RATE_BUCKETS[k] = arr
            raise HTTPException(status_code=429, detail="Too many attempts. Please wait a few minutes and try again.")
        if record:
            arr.append(now)
            _AUTH_RATE_BUCKETS[k] = arr


def _clear_auth_rate_limit(bucket: str, client_ip: str) -> None:
    with _AUTH_RATE_LOCK:
        _AUTH_RATE_BUCKETS.pop(f"{bucket}:{client_ip or 'unknown'}", None)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/", response_class=HTMLResponse)
def dashboard_index():
    return HTMLResponse(DASHBOARD_HTML)


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


def _build_user_account_out(db: Session, user: AdminUser) -> dict:
    cust = db.get(Customer, user.customer_id) if user.customer_id else None
    ip_cnt = 0
    if user.customer_id:
        ip_cnt = int(
            db.scalar(
                select(func.count()).select_from(IPAddress).where(
                    IPAddress.assigned_customer_id == user.customer_id,
                    IPAddress.status.in_(["deployed", "reserved", "in_use"]),
                )
            )
            or 0
        )
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "customer_id": user.customer_id,
        "is_active": user.is_active,
        "created_at": user.created_at,
        "last_login_at": user.last_login_at,
        "name": cust.name if cust else None,
        "company": cust.company if cust else None,
        "account_code": cust.account_code if cust else None,
        "isolation_vrf_id": cust.isolation_vrf_id if cust else None,
        "assigned_ips_count": ip_cnt,
    }


@app.post("/api/v1/auth/login")
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    _check_auth_rate_limit("login", client_ip, limit=12, window_sec=300, record=False)
    user = db.scalar(select(AdminUser).where(AdminUser.username == body.username.strip()))
    if not user or not user.is_active or not verify_password(body.password, user.password_hash):
        _check_auth_rate_limit("login", client_ip, limit=12, window_sec=300, record=True)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    _clear_auth_rate_limit("login", client_ip)
    user.last_login_at = _utcnow()
    token = create_access_token(user)
    record_audit(
        db,
        actor_type="admin" if user.role != "customer" else "customer",
        actor_id=user.id,
        actor_name=user.username,
        action="auth.login",
        resource_type="admin_user",
        resource_id=user.id,
        ip_address=client_ip,
    )
    db.commit()
    response.set_cookie(
        key="atyro_session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=(request.url.scheme == "https"),
        max_age=28800,
    )
    return {"access_token": token, "token_type": "bearer", "user": AdminUserOut.model_validate(user).model_dump()}


@app.post("/api/v1/auth/logout")
def logout(response: Response):
    response.delete_cookie("atyro_session")
    return {"status": "logged_out"}


@app.get("/api/v1/auth/config")
def auth_public_config(db: Session = Depends(get_db)):
    eff = get_effective_system_settings(db)
    user_count = int(db.scalar(select(func.count()).select_from(AdminUser)) or 0)
    return {
        "allow_registration": eff["allow_registration"],
        "needs_initial_setup": user_count == 0,
        "site_name": eff["site_name"],
        "site_subtitle": eff["site_subtitle"],
        "currency": eff["currency"],
    }


@app.post("/api/v1/auth/register")
def register_user(body: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    _check_auth_rate_limit("register", client_ip, limit=8, window_sec=600, record=True)
    eff = get_effective_system_settings(db)
    user_count = int(db.scalar(select(func.count()).select_from(AdminUser)) or 0)
    is_first_user = user_count == 0
    if not is_first_user and not eff["allow_registration"]:
        raise HTTPException(status_code=403, detail="User registration is currently disabled by administrator")
    uname = body.username.strip()
    uemail = body.email.strip()
    if db.scalar(select(AdminUser).where((AdminUser.username == uname) | (AdminUser.email == uemail))):
        raise HTTPException(status_code=409, detail="Username or email already registered")

    cust_id = None
    acct_code = None
    if not is_first_user:
        if db.scalar(select(Customer).where(Customer.email == uemail)):
            raise HTTPException(status_code=409, detail="Email already associated with an account")
        max_vrf = db.scalar(select(func.max(Customer.isolation_vrf_id))) or 1000
        acct_code = f"USR-{secrets.token_hex(3).upper()}"
        cust = Customer(
            name=(body.name or uname).strip(),
            email=uemail,
            company=body.company.strip() if body.company else None,
            account_code=acct_code,
            isolation_vrf_id=max_vrf + 1,
            billing_tier="standard",
        )
        db.add(cust)
        db.flush()
        cust_id = cust.id

    assigned_role = "superadmin" if is_first_user else "customer"
    user = AdminUser(
        username=uname,
        email=uemail,
        password_hash=hash_password(body.password),
        role=assigned_role,
        customer_id=cust_id,
        last_login_at=_utcnow(),
    )
    db.add(user)
    db.flush()
    token = create_access_token(user)
    record_audit(
        db,
        actor_type="admin" if is_first_user else "customer",
        actor_id=user.id,
        actor_name=user.username,
        action="auth.initial_admin_register" if is_first_user else "auth.register",
        resource_type="admin_user",
        resource_id=user.id,
        details={"role": assigned_role, "customer_id": cust_id, "account_code": acct_code},
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(user)
    response.set_cookie(
        key="atyro_session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=(request.url.scheme == "https"),
        max_age=28800,
    )
    return {"access_token": token, "token_type": "bearer", "user": AdminUserOut.model_validate(user).model_dump()}


@app.get("/api/v1/auth/me", response_model=AdminUserOut)
def me(current_user: AdminUser = Depends(get_current_admin)):
    return current_user


@app.get("/api/v1/auth/profile", response_model=UserAccountOut)
def get_my_profile(current_user: AdminUser = Depends(get_current_admin), db: Session = Depends(get_db)):
    return _build_user_account_out(db, current_user)


@app.patch("/api/v1/auth/profile", response_model=UserAccountOut)
def update_my_profile(
    body: UserProfileUpdate,
    request: Request,
    current_user: AdminUser = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    if body.email is not None:
        new_email = body.email.strip()
        conflict = db.scalar(select(AdminUser).where(AdminUser.email == new_email, AdminUser.id != current_user.id))
        if conflict:
            raise HTTPException(status_code=409, detail="Email already in use by another account")
        current_user.email = new_email
        if current_user.customer_id:
            cust = db.get(Customer, current_user.customer_id)
            if cust:
                cust.email = new_email
    if current_user.customer_id:
        cust = db.get(Customer, current_user.customer_id)
        if cust:
            if body.name is not None and body.name.strip():
                cust.name = body.name.strip()
            if body.company is not None:
                cust.company = body.company.strip() or None
    pw_changed = False
    if body.new_password:
        if not body.current_password or not verify_password(body.current_password, current_user.password_hash):
            raise HTTPException(status_code=400, detail="Current password is incorrect")
        current_user.password_hash = hash_password(body.new_password)
        pw_changed = True
    record_audit(
        db,
        actor_type="admin" if current_user.role != "customer" else "customer",
        actor_id=current_user.id,
        actor_name=current_user.username,
        action="auth.profile_update",
        resource_type="admin_user",
        resource_id=current_user.id,
        details={"password_changed": pw_changed, "email_updated": body.email is not None},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(current_user)
    return _build_user_account_out(db, current_user)


@app.get("/api/v1/auth/users", response_model=list[UserAccountOut])
def list_users(db: Session = Depends(get_db), _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer"))):
    users = list(db.scalars(select(AdminUser).order_by(AdminUser.created_at.desc())).all())
    return [_build_user_account_out(db, u) for u in users]


@app.post("/api/v1/auth/users", response_model=UserAccountOut, status_code=201)
def create_user(
    body: AdminUserCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin")),
):
    uname = body.username.strip()
    uemail = body.email.strip()
    if db.scalar(select(AdminUser).where((AdminUser.username == uname) | (AdminUser.email == uemail))):
        raise HTTPException(status_code=409, detail="Username or email already exists")
    cust_id = None
    if body.role == "customer":
        if db.scalar(select(Customer).where(Customer.email == uemail)):
            raise HTTPException(status_code=409, detail="Email already associated with a customer account")
        max_vrf = db.scalar(select(func.max(Customer.isolation_vrf_id))) or 1000
        cust = Customer(
            name=(body.name or uname).strip(),
            email=uemail,
            company=body.company.strip() if body.company else None,
            account_code=f"USR-{secrets.token_hex(3).upper()}",
            isolation_vrf_id=max_vrf + 1,
            billing_tier="standard",
        )
        db.add(cust)
        db.flush()
        cust_id = cust.id
    user = AdminUser(username=uname, email=uemail, password_hash=hash_password(body.password), role=body.role, customer_id=cust_id)
    db.add(user)
    db.flush()
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="admin_user.create",
        resource_type="admin_user",
        resource_id=user.id,
        details={"username": user.username, "role": user.role, "customer_id": cust_id},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(user)
    return _build_user_account_out(db, user)


@app.patch("/api/v1/auth/users/{user_id}", response_model=UserAccountOut)
def update_user(
    user_id: str,
    body: AdminUserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin")),
):
    user = db.get(AdminUser, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if body.username is not None:
        uname = body.username.strip()
        if db.scalar(select(AdminUser).where(AdminUser.username == uname, AdminUser.id != user.id)):
            raise HTTPException(status_code=409, detail="Username already exists")
        user.username = uname
    if body.email is not None:
        uemail = body.email.strip()
        if db.scalar(select(AdminUser).where(AdminUser.email == uemail, AdminUser.id != user.id)):
            raise HTTPException(status_code=409, detail="Email already exists")
        user.email = uemail
        if user.customer_id:
            cust = db.get(Customer, user.customer_id)
            if cust:
                cust.email = uemail
    if body.role is not None:
        if user.id == admin.id and body.role != "superadmin":
            raise HTTPException(status_code=400, detail="Cannot demote your own superadmin account")
        user.role = body.role
        if body.role == "customer" and not user.customer_id:
            max_vrf = db.scalar(select(func.max(Customer.isolation_vrf_id))) or 1000
            cust = Customer(
                name=(body.name or user.username).strip(),
                email=user.email,
                company=body.company.strip() if body.company else None,
                account_code=f"USR-{secrets.token_hex(3).upper()}",
                isolation_vrf_id=max_vrf + 1,
                billing_tier="standard",
            )
            db.add(cust)
            db.flush()
            user.customer_id = cust.id
    if body.is_active is not None:
        if user.id == admin.id and not body.is_active:
            raise HTTPException(status_code=400, detail="Cannot disable your own active account")
        user.is_active = body.is_active
        if user.customer_id:
            cust = db.get(Customer, user.customer_id)
            if cust:
                cust.status = "active" if body.is_active else "suspended"
    if user.customer_id:
        cust = db.get(Customer, user.customer_id)
        if cust:
            if body.name is not None and body.name.strip():
                cust.name = body.name.strip()
            if body.company is not None:
                cust.company = body.company.strip() or None
    pw_reset = False
    if body.password:
        user.password_hash = hash_password(body.password)
        pw_reset = True
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="admin_user.update",
        resource_type="admin_user",
        resource_id=user.id,
        details={"role": user.role, "is_active": user.is_active, "password_reset": pw_reset},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(user)
    return _build_user_account_out(db, user)


@app.delete("/api/v1/auth/users/{user_id}")
def delete_user(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin")),
):
    user = db.get(AdminUser, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own logged-in account")
    if user.customer_id:
        has_active_ips = db.scalar(
            select(func.count()).select_from(IPAddress).where(
                IPAddress.assigned_customer_id == user.customer_id,
                IPAddress.status.in_(["deployed", "in_use"]),
            )
        )
        if has_active_ips:
            raise HTTPException(status_code=409, detail="User still has deployed IPv4s; reclaim them before deleting")
        cust = db.get(Customer, user.customer_id)
        if cust:
            db.delete(cust)
    uname = user.username
    db.delete(user)
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="admin_user.delete",
        resource_type="admin_user",
        resource_id=user_id,
        details={"username": uname},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {"status": "deleted", "id": user_id}


@app.get("/api/v1/providers", response_model=list[ProviderOut])
def list_providers(db: Session = Depends(get_db), _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer"))):
    return list(db.scalars(select(Provider).order_by(Provider.created_at.desc())).all())


@app.post("/api/v1/providers", response_model=ProviderOut, status_code=201)
def create_provider(
    body: ProviderCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    settings.ensure_runtime_keys()
    if db.scalar(select(Provider).where((Provider.slug == body.slug) | (Provider.name == body.name))):
        raise HTTPException(status_code=409, detail="Provider name or slug already exists")
    if body.requires_proxy_arp and not body.supports_proxy_arp:
        raise HTTPException(status_code=422, detail="requires_proxy_arp=True requires supports_proxy_arp=True")
    prov = Provider(
        name=body.name,
        slug=body.slug,
        routing_mode=body.routing_mode,
        requires_proxy_arp=body.requires_proxy_arp,
        supports_proxy_arp=body.supports_proxy_arp,
        supports_bgp=body.supports_bgp,
        requires_gateway_on_subnet=body.requires_gateway_on_subnet,
        mtu_default=body.mtu_default,
        gateway_ip=body.gateway_ip,
        uplink_interface=body.uplink_interface,
        encrypted_api_secret=encrypt_secret(body.api_secret, settings.master_key) if body.api_secret else None,
        notes=body.notes,
    )
    db.add(prov)
    db.flush()
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="provider.create",
        resource_type="provider",
        resource_id=prov.id,
        details={"slug": prov.slug, "routing_mode": prov.routing_mode},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(prov)
    return prov


@app.get("/api/v1/pools", response_model=list[IPPoolOut])
def list_pools(db: Session = Depends(get_db), _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer"))):
    return list(db.scalars(select(IPPool).order_by(IPPool.created_at.desc())).all())


@app.post("/api/v1/pools", response_model=IPPoolOut, status_code=201)
def create_pool(
    body: IPPoolCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    if not db.get(Provider, body.provider_id):
        raise HTTPException(status_code=404, detail="Provider not found")
    try:
        net = ipaddress.IPv4Network(body.cidr, strict=False)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid CIDR: {exc}")
    if net.num_addresses > 4096:
        raise HTTPException(status_code=422, detail="Pool CIDR too large (max /20)")
    norm_cidr = str(net)
    if db.scalar(select(IPPool).where(IPPool.cidr == norm_cidr)):
        raise HTTPException(status_code=409, detail=f"Pool CIDR {norm_cidr} already exists")

    pool = IPPool(
        provider_id=body.provider_id,
        name=body.name,
        cidr=norm_cidr,
        gateway_ip=body.gateway_ip,
        uplink_interface=body.uplink_interface or "auto",
        dns_servers=body.dns_servers,
        vlan_id=body.vlan_id,
        default_monthly_price_cents=body.default_monthly_price_cents,
        currency=body.currency,
    )
    db.add(pool)
    db.flush()
    created_ips = 0
    in_use_ips = 0
    if body.populate_ips:
        from concurrent.futures import ThreadPoolExecutor
        hosts = list(net.hosts()) if (body.exclude_network_broadcast and net.prefixlen < 31) else list(net)
        candidate_ips = [
            str(ip_obj)
            for ip_obj in hosts
            if not (body.gateway_ip and str(ip_obj) == body.gateway_ip)
            and not db.scalar(select(IPAddress).where(IPAddress.ip_address == str(ip_obj)))
        ]
        ping_map: dict[str, bool] = {}
        if candidate_ips:
            with ThreadPoolExecutor(max_workers=min(64, len(candidate_ips))) as pool_exec:
                ping_map = dict(pool_exec.map(lambda s: (s, _is_ip_pingable(s)), candidate_ips))
        for ip_s in candidate_ips:
            is_used = ping_map.get(ip_s, False)
            if is_used:
                in_use_ips += 1
            else:
                created_ips += 1
            db.add(
                IPAddress(
                    pool_id=pool.id,
                    ip_address=ip_s,
                    status="in_use" if is_used else "available",
                    allocation_notes="Pingable externally" if is_used else None,
                    monthly_price_cents=body.default_monthly_price_cents,
                    currency=body.currency,
                )
            )
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="pool.create",
        resource_type="ip_pool",
        resource_id=pool.id,
        details={"cidr": norm_cidr, "populated_ips": created_ips},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(pool)
    return pool


@app.patch("/api/v1/providers/{provider_id}", response_model=ProviderOut)
def update_provider(
    provider_id: str,
    body: ProviderUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    prov = db.get(Provider, provider_id)
    if not prov:
        raise HTTPException(status_code=404, detail="Provider not found")
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(prov, k, v)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="provider.update", resource_type="provider", resource_id=prov.id, details=body.model_dump(exclude_none=True), ip_address=request.client.host if request.client else None)
    db.commit()
    db.refresh(prov)
    return prov


@app.delete("/api/v1/providers/{provider_id}")
def delete_provider(
    provider_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    prov = db.get(Provider, provider_id)
    if not prov:
        raise HTTPException(status_code=404, detail="Provider not found")
    db.delete(prov)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="provider.delete", resource_type="provider", resource_id=provider_id, ip_address=request.client.host if request.client else None)
    db.commit()
    return {"status": "deleted", "id": provider_id}


@app.patch("/api/v1/pools/{pool_id}", response_model=IPPoolOut)
def update_pool(
    pool_id: str,
    body: IPPoolUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    pool = db.get(IPPool, pool_id)
    if not pool:
        raise HTTPException(status_code=404, detail="Pool not found")
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(pool, k, v)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="pool.update", resource_type="ip_pool", resource_id=pool.id, details=body.model_dump(exclude_none=True), ip_address=request.client.host if request.client else None)
    db.commit()
    db.refresh(pool)
    return pool


@app.delete("/api/v1/pools/{pool_id}")
def delete_pool(
    pool_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    pool = db.get(IPPool, pool_id)
    if not pool:
        raise HTTPException(status_code=404, detail="Pool not found")
    db.delete(pool)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="pool.delete", resource_type="ip_pool", resource_id=pool_id, ip_address=request.client.host if request.client else None)
    db.commit()
    return {"status": "deleted", "id": pool_id}


@app.post("/api/v1/pools/{pool_id}/split", response_model=list[IPPoolOut])
def split_pool(
    pool_id: str,
    body: PoolSplitRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    pool = db.get(IPPool, pool_id)
    if not pool:
        raise HTTPException(status_code=404, detail="Pool not found")
    parent_net = ipaddress.ip_network(pool.cidr, strict=False)
    if body.new_prefix <= parent_net.prefixlen:
        raise HTTPException(status_code=400, detail=f"New prefix /{body.new_prefix} must be larger than /{parent_net.prefixlen}")
    if body.new_prefix > 30:
        raise HTTPException(status_code=400, detail="Cannot split smaller than /30")
    num_chunks = 2 ** (body.new_prefix - parent_net.prefixlen)
    if num_chunks > 64:
        raise HTTPException(status_code=400, detail=f"Split would create {num_chunks} pools (max 64 per split)")

    existing_ips = {ip_o.ip_address: ip_o for ip_o in db.scalars(select(IPAddress).where(IPAddress.pool_id == pool.id)).all()}
    child_pools: list[IPPool] = []
    subnets = list(parent_net.subnets(new_prefix=body.new_prefix))

    # Clear parent CIDR first by renaming temporarily so unique constraint won't collide if needed
    parent_name = pool.name
    parent_cidr = pool.cidr
    pool.cidr = f"split-{pool.id[:8]}"
    db.flush()

    gw_ip_obj = None
    if pool.gateway_ip:
        try:
            gw_ip_obj = ipaddress.ip_address(pool.gateway_ip)
        except ValueError:
            gw_ip_obj = None

    for idx, sub in enumerate(subnets, start=1):
        child_gw = str(gw_ip_obj) if (gw_ip_obj and gw_ip_obj in sub) else None
        cp = IPPool(
            provider_id=pool.provider_id,
            name=f"{parent_name}-{idx}",
            cidr=str(sub),
            gateway_ip=child_gw,
            uplink_interface=pool.uplink_interface,
            dns_servers=pool.dns_servers,
            vlan_id=pool.vlan_id,
            default_monthly_price_cents=pool.default_monthly_price_cents,
            currency=pool.currency,
            is_active=pool.is_active,
        )
        db.add(cp)
        db.flush()
        child_pools.append(cp)

        for host_ip in sub.hosts():
            ip_s = str(host_ip)
            if ip_s in existing_ips:
                existing_ips[ip_s].pool_id = cp.id
            else:
                db.add(
                    IPAddress(
                        pool_id=cp.id,
                        ip_address=ip_s,
                        status="available",
                        monthly_price_cents=pool.default_monthly_price_cents,
                    )
                )

    # Remove any leftover network/broadcast IPs from parent that are no longer host IPs in child subnets (only if not deployed)
    for ip_s, ip_o in existing_ips.items():
        if ip_o.pool_id == pool.id and ip_o.status == "available":
            db.delete(ip_o)
        elif ip_o.pool_id == pool.id:
            # Keep deployed/in_use IPs attached to the containing child subnet
            addr = ipaddress.ip_address(ip_s)
            for idx, sub in enumerate(subnets):
                if addr in sub:
                    ip_o.pool_id = child_pools[idx].id
                    break

    db.flush()
    db.delete(pool)
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="pool.split",
        resource_type="ip_pool",
        resource_id=pool_id,
        details={"old_cidr": parent_cidr, "new_prefix": body.new_prefix, "created_pools": len(child_pools)},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    for cp in child_pools:
        db.refresh(cp)
    return child_pools


@app.get("/api/v1/ips", response_model=list[IPAddressOut])
def list_ips(
    pool_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer")),
):
    stmt = select(IPAddress)
    if pool_id:
        stmt = stmt.where(IPAddress.pool_id == pool_id)
    if status_filter:
        stmt = stmt.where(IPAddress.status == status_filter)
    return list(db.scalars(stmt.order_by(IPAddress.ip_address.asc())).all())


def _is_ip_pingable(ip_str: str) -> bool:
    cmd = ["ping", "-n", "1", "-w", "600", ip_str] if os.name == "nt" else ["ping", "-c", "1", "-W", "1", ip_str]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2).returncode == 0
    except Exception:
        return False


@app.get("/api/v1/ips/check-available")
def check_available_unpingable_ips(
    db: Session = Depends(get_db),
    _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer")),
):
    """Scan free/in_use IPs: mark pingable ones as 'in_use', unpingable ones as 'available'."""
    from concurrent.futures import ThreadPoolExecutor

    candidates = list(
        db.scalars(
            select(IPAddress)
            .where(IPAddress.status.in_(("available", "released", "in_use")), IPAddress.assigned_node_id.is_(None))
            .order_by(IPAddress.ip_address.asc())
        ).all()
    )
    if not candidates:
        return {"available_unpingable": [], "pingable_skipped_count": 0, "total_checked": 0}

    with ThreadPoolExecutor(max_workers=min(64, len(candidates))) as pool_exec:
        results = list(pool_exec.map(lambda ip_o: (ip_o, _is_ip_pingable(ip_o.ip_address)), candidates))

    unpingable = []
    skipped = 0
    for ip_o, ping_ok in results:
        if ping_ok:
            skipped += 1
            if ip_o.status != "in_use":
                ip_o.status = "in_use"
                ip_o.allocation_notes = "Pingable externally"
                ip_o.version += 1
        else:
            if ip_o.status != "available":
                ip_o.status = "available"
                ip_o.allocation_notes = None
                ip_o.version += 1
            unpingable.append(IPAddressOut.model_validate(ip_o).model_dump())
    db.commit()
    return {
        "available_unpingable": unpingable,
        "pingable_skipped_count": skipped,
        "total_checked": len(candidates),
    }


def _apply_subnet_block_resize(
    db: Session,
    ip_obj: IPAddress,
    *,
    target_subnet_prefix: int | None = None,
    custom_cidr: str | None = None,
    actor_name: str = "admin",
    transport_mode: str | None = None,
    target_interface: str | None = None,
) -> dict:
    """Resize/rebalance a deployed node's IP block from the same pool to a target subnet prefix or custom CIDR."""
    if not ip_obj.assigned_node_id:
        raise HTTPException(status_code=400, detail="IP must be assigned to a node before resizing its subnet block")
    node = db.get(Node, ip_obj.assigned_node_id)
    pool = db.get(IPPool, ip_obj.pool_id)
    if not node or not pool:
        raise HTTPException(status_code=404, detail="Node or pool not found")

    if custom_cidr and custom_cidr.strip():
        try:
            target_net = ipaddress.ip_network(custom_cidr.strip(), strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid custom CIDR: {exc}")
    elif target_subnet_prefix is not None:
        target_net = ipaddress.ip_network(f"{ip_obj.ip_address}/{target_subnet_prefix}", strict=False)
    else:
        return {"added": 0, "removed": 0, "cidr": None}

    if target_net.num_addresses > 66:
        raise HTTPException(status_code=400, detail="Target subnet block cannot exceed /26 (64 usable IPs) per resize")

    if target_net.prefixlen >= 31:
        wanted_ips = {str(target_net.network_address)} if target_net.prefixlen == 32 else {str(a) for a in target_net.hosts()}
    else:
        wanted_ips = {str(a) for a in target_net.hosts()}
    wanted_ips.add(ip_obj.ip_address)

    # Find active deployment template for snapshot/transport/interface
    ref_dep = db.scalar(
        select(Deployment)
        .where(Deployment.ip_id == ip_obj.id, Deployment.status.in_(("pending_token", "configuring", "active")))
        .order_by(Deployment.created_at.desc())
    )
    eff_tr = transport_mode or (ref_dep.transport_requested if ref_dep else node.transport_mode) or "tcp_tls"
    eff_iface = target_interface or "auto"
    if ref_dep and ref_dep.config_snapshot_json and not target_interface:
        try:
            eff_iface = json.loads(ref_dep.config_snapshot_json).get("target_interface") or "auto"
        except Exception:
            pass

    pool_ips = list(db.scalars(select(IPAddress).where(IPAddress.pool_id == pool.id)).all())
    added = 0
    removed = 0
    for cand in pool_ips:
        in_block = cand.ip_address in wanted_ips
        if in_block:
            if cand.assigned_node_id is None and cand.status in ("available", "released"):
                cand.status = "deployed" if (ref_dep and ref_dep.status == "active") else "reserved"
                cand.assigned_node_id = node.id
                cand.assigned_customer_id = ip_obj.assigned_customer_id
                cand.allocated_at = _utcnow()
                cand.expires_at = ip_obj.expires_at
                cand.bandwidth_limit_gb = ip_obj.bandwidth_limit_gb
                cand.rate_limit_mbps = ip_obj.rate_limit_mbps
                cand.version += 1
                snap = {"target_interface": eff_iface, "adapter_type": node.adapter_type, "resized_cidr": str(target_net)}
                db.add(
                    Deployment(
                        ip_id=cand.id,
                        node_id=node.id,
                        customer_id=ip_obj.assigned_customer_id,
                        transport_requested=eff_tr,
                        transport_used=eff_tr,
                        status="active" if (ref_dep and ref_dep.status == "active") else "pending_token",
                        dry_run=bool(ref_dep.dry_run) if ref_dep else False,
                        config_snapshot_json=json.dumps(snap),
                        created_by=actor_name,
                        deployed_at=_utcnow() if (ref_dep and ref_dep.status == "active") else None,
                    )
                )
                added += 1
        else:
            if cand.assigned_node_id == node.id and cand.id != ip_obj.id and cand.status in ("deployed", "reserved", "in_use"):
                for dep_r in db.scalars(select(Deployment).where(Deployment.ip_id == cand.id, Deployment.status.in_(("pending_token", "configuring", "active")))).all():
                    dep_r.status = "rolled_back"
                    dep_r.rolled_back_at = _utcnow()
                cand.status = "available"
                cand.assigned_node_id = None
                cand.assigned_customer_id = None
                cand.released_at = _utcnow()
                cand.version += 1
                removed += 1
    return {"added": added, "removed": removed, "cidr": str(target_net)}


@app.patch("/api/v1/ips/{ip_id}", response_model=IPAddressOut)
def update_ip(
    ip_id: str,
    body: IPAddressUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    ip_obj = db.get(IPAddress, ip_id)
    if not ip_obj:
        raise HTTPException(status_code=404, detail="IP address not found")
    if body.monthly_price_cents is not None:
        ip_obj.monthly_price_cents = body.monthly_price_cents
    if body.status is not None:
        if ip_obj.status == "deployed" and body.status == "available":
            raise HTTPException(status_code=409, detail="Cannot mark deployed IP available without rollback")
        ip_obj.status = body.status
    if body.assigned_customer_id is not None:
        ip_obj.assigned_customer_id = body.assigned_customer_id or None
    if body.assigned_node_id is not None:
        new_nid = body.assigned_node_id or None
        if new_nid and not db.get(Node, new_nid):
            raise HTTPException(status_code=404, detail="Target node not found")
        ip_obj.assigned_node_id = new_nid
    if body.allocation_notes is not None:
        ip_obj.allocation_notes = body.allocation_notes
    if body.expiry_days is not None:
        ip_obj.expires_at = (_utcnow() + datetime.timedelta(days=body.expiry_days)) if body.expiry_days > 0 else None
    elif body.expires_at is not None:
        ip_obj.expires_at = body.expires_at
    if body.bandwidth_limit_gb is not None:
        ip_obj.bandwidth_limit_gb = body.bandwidth_limit_gb if body.bandwidth_limit_gb > 0 else None
    if body.rate_limit_mbps is not None:
        ip_obj.rate_limit_mbps = body.rate_limit_mbps if body.rate_limit_mbps > 0 else None

    if ip_obj.assigned_node_id:
        node = db.get(Node, ip_obj.assigned_node_id)
        if node:
            if body.adapter_type is not None:
                node.adapter_type = body.adapter_type
            if body.transport_mode is not None:
                node.transport_mode = body.transport_mode

    # Sync active deployment metadata for this IP
    active_dep = db.scalar(
        select(Deployment)
        .where(Deployment.ip_id == ip_obj.id, Deployment.status.in_(("pending_token", "configuring", "active")))
        .order_by(Deployment.created_at.desc())
    )
    if active_dep:
        if body.assigned_node_id is not None and body.assigned_node_id:
            active_dep.node_id = body.assigned_node_id
        if body.assigned_customer_id is not None:
            active_dep.customer_id = body.assigned_customer_id or None
        if body.transport_mode is not None:
            active_dep.transport_requested = body.transport_mode
            active_dep.transport_used = body.transport_mode
        try:
            snap = json.loads(active_dep.config_snapshot_json or "{}")
        except Exception:
            snap = {}
        if body.target_interface is not None:
            snap["target_interface"] = body.target_interface.strip() or "auto"
        if body.adapter_type is not None:
            snap["adapter_type"] = body.adapter_type
        active_dep.config_snapshot_json = json.dumps(snap)

    resize_info = None
    if body.target_subnet_prefix is not None or (body.custom_cidr and body.custom_cidr.strip()):
        resize_info = _apply_subnet_block_resize(
            db,
            ip_obj,
            target_subnet_prefix=body.target_subnet_prefix,
            custom_cidr=body.custom_cidr,
            actor_name=admin.username,
            transport_mode=body.transport_mode,
            target_interface=body.target_interface,
        )

    ip_obj.version += 1
    details = body.model_dump(exclude_none=True)
    if resize_info:
        details["subnet_resize"] = resize_info
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="ip.update",
        resource_type="ip_address",
        resource_id=ip_obj.id,
        details=details,
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(ip_obj)
    return ip_obj


@app.patch("/api/v1/deployments/{deployment_id}")
def update_deployment(
    deployment_id: str,
    body: DeploymentUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    dep = db.get(Deployment, deployment_id)
    if not dep:
        raise HTTPException(status_code=404, detail="Deployment not found")
    ip_obj = db.get(IPAddress, dep.ip_id)
    if not ip_obj:
        raise HTTPException(status_code=404, detail="Associated IP not found")
    ip_patch = IPAddressUpdate(
        assigned_node_id=body.node_id,
        assigned_customer_id=body.customer_id,
        transport_mode=body.transport_mode,
        adapter_type=body.adapter_type,
        target_interface=body.target_interface,
        target_subnet_prefix=body.target_subnet_prefix,
        custom_cidr=body.custom_cidr,
        expiry_days=body.expiry_days,
        bandwidth_limit_gb=body.bandwidth_limit_gb,
        rate_limit_mbps=body.rate_limit_mbps,
        allocation_notes=body.allocation_notes,
    )
    update_ip(ip_obj.id, ip_patch, request, db, admin)
    if body.dry_run is not None:
        dep.dry_run = body.dry_run
        db.commit()
    db.refresh(dep)
    return DeploymentOut.model_validate(dep).model_dump()


@app.post("/api/v1/ips/{ip_id}/release", response_model=IPAddressOut)
def release_ip_to_inventory(
    ip_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    """Reclaim an assigned/deployed IPv4 back into available inventory."""
    ip_obj = db.get(IPAddress, ip_id)
    if not ip_obj:
        raise HTTPException(status_code=404, detail="IP address not found")
    active_deps = list(
        db.scalars(
            select(Deployment).where(
                Deployment.ip_id == ip_obj.id,
                Deployment.status.in_(("pending_token", "enrolling", "configuring", "active")),
            )
        ).all()
    )
    for dep in active_deps:
        rollback_deployment(db, deployment_id=dep.id, admin=admin, client_ip=request.client.host if request.client else None)
    ip_obj = db.get(IPAddress, ip_id)
    ip_obj.status = "available"
    ip_obj.assigned_customer_id = None
    ip_obj.assigned_node_id = None
    ip_obj.expires_at = None
    ip_obj.released_at = _utcnow()
    ip_obj.version += 1
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="ip.release",
        resource_type="ip_address",
        resource_id=ip_obj.id,
        details={"ip_address": ip_obj.ip_address},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(ip_obj)
    return ip_obj


@app.delete("/api/v1/ips/{ip_id}")
def delete_ip(
    ip_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    ip_obj = db.get(IPAddress, ip_id)
    if not ip_obj:
        raise HTTPException(status_code=404, detail="IP address not found")
    if ip_obj.status in ("deployed", "reserved"):
        raise HTTPException(status_code=409, detail="Rollback active deployment before deleting this IP")
    db.delete(ip_obj)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="ip.delete", resource_type="ip_address", resource_id=ip_id, ip_address=request.client.host if request.client else None)
    db.commit()
    return {"status": "deleted", "id": ip_id}


@app.get("/api/v1/customers", response_model=list[CustomerOut])
def list_customers(db: Session = Depends(get_db), _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer"))):
    return list(db.scalars(select(Customer).order_by(Customer.created_at.desc())).all())


@app.post("/api/v1/customers", response_model=CustomerOut, status_code=201)
def create_customer(
    body: CustomerCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    if db.scalar(select(Customer).where((Customer.email == body.email) | (Customer.account_code == body.account_code))):
        raise HTTPException(status_code=409, detail="Customer email or account_code already exists")
    max_vrf = db.scalar(select(func.max(Customer.isolation_vrf_id))) or 1000
    cust = Customer(
        name=body.name,
        email=body.email,
        company=body.company,
        account_code=body.account_code,
        isolation_vrf_id=max_vrf + 1,
        billing_tier=body.billing_tier,
        notes=body.notes,
    )
    db.add(cust)
    db.flush()
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="customer.create",
        resource_type="customer",
        resource_id=cust.id,
        details={"account_code": cust.account_code, "vrf_id": cust.isolation_vrf_id},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(cust)
    return cust


@app.patch("/api/v1/customers/{customer_id}", response_model=CustomerOut)
def update_customer(
    customer_id: str,
    body: CustomerUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    cust = db.get(Customer, customer_id)
    if not cust:
        raise HTTPException(status_code=404, detail="Customer not found")
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(cust, k, v)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="customer.update", resource_type="customer", resource_id=cust.id, details=body.model_dump(exclude_none=True), ip_address=request.client.host if request.client else None)
    db.commit()
    db.refresh(cust)
    return cust


@app.delete("/api/v1/customers/{customer_id}")
def delete_customer(
    customer_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    cust = db.get(Customer, customer_id)
    if not cust:
        raise HTTPException(status_code=404, detail="Customer not found")
    db.delete(cust)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="customer.delete", resource_type="customer", resource_id=customer_id, ip_address=request.client.host if request.client else None)
    db.commit()
    return {"status": "deleted", "id": customer_id}


@app.get("/api/v1/nodes", response_model=list[NodeOut])
def list_nodes(db: Session = Depends(get_db), _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer"))):
    nodes = list(db.scalars(select(Node).order_by(Node.created_at.desc())).all())
    gw = ACTIVE_TLS_GATEWAY
    if gw is not None:
        for n in nodes:
            sess = gw.node_sessions.get(n.id)
            if sess is not None:
                n.rx_bytes = max(int(getattr(n, "rx_bytes", 0) or 0), int(sess.rx_bytes))
                n.tx_bytes = max(int(getattr(n, "tx_bytes", 0) or 0), int(sess.tx_bytes))
    return nodes


@app.post("/api/v1/nodes", response_model=NodeOut, status_code=201)
def create_node(
    body: NodeCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    if db.scalar(select(Node).where(Node.name == body.name)):
        raise HTTPException(status_code=409, detail="Node name already exists")
    tunnel_ip = allocate_next_tunnel_ip(db)
    node = Node(
        name=body.name,
        hostname=body.hostname,
        os_family=body.os_family,
        os_version=body.os_version,
        adapter_type=body.adapter_type,
        management_ip=body.management_ip,
        tunnel_ip=tunnel_ip,
        transport_mode=body.transport_mode,
        dry_run_only=body.dry_run_only,
    )
    db.add(node)
    db.flush()
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="node.create",
        resource_type="node",
        resource_id=node.id,
        details={"name": node.name, "adapter_type": node.adapter_type, "tunnel_ip": tunnel_ip},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(node)
    return node


@app.patch("/api/v1/nodes/{node_id}", response_model=NodeOut)
def update_node(
    node_id: str,
    body: NodeUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    node = db.get(Node, node_id)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(node, k, v)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="node.update", resource_type="node", resource_id=node.id, details=body.model_dump(exclude_none=True), ip_address=request.client.host if request.client else None)
    db.commit()
    db.refresh(node)
    return node


@app.delete("/api/v1/nodes/{node_id}")
def delete_node(
    node_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    node = db.get(Node, node_id)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    active_dep = db.scalar(select(Deployment).where(Deployment.node_id == node.id, Deployment.status.in_(("pending_token", "enrolling", "configuring", "active"))))
    if active_dep:
        raise HTTPException(status_code=409, detail="Rollback active deployment on this node before deleting")
    db.delete(node)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="node.delete", resource_type="node", resource_id=node_id, ip_address=request.client.host if request.client else None)
    db.commit()
    return {"status": "deleted", "id": node_id}


@app.get("/api/v1/deployments", response_model=list[DeploymentOut])
def list_deployments(db: Session = Depends(get_db), _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer"))):
    return list(db.scalars(select(Deployment).order_by(Deployment.created_at.desc())).all())


@app.post("/api/v1/deployments")
def deploy_ip(
    body: DeployRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    res = create_deployment_and_token(
        db,
        ip_id=body.ip_id,
        node_id=body.node_id,
        customer_id=body.customer_id,
        transport_mode=body.transport_mode,
        target_interface=body.target_interface,
        dry_run=body.dry_run,
        confirm_provider_routing=body.confirm_provider_routing,
        token_ttl_seconds=body.token_ttl_seconds,
        admin=admin,
        client_ip=request.client.host if request.client else None,
        base_url=str(request.base_url).rstrip("/"),
    )
    if body.expiry_days or body.bandwidth_limit_gb or body.rate_limit_mbps:
        ip_obj = db.get(IPAddress, body.ip_id)
        if ip_obj:
            if body.expiry_days:
                ip_obj.expires_at = _utcnow() + datetime.timedelta(days=body.expiry_days)
            if body.bandwidth_limit_gb:
                ip_obj.bandwidth_limit_gb = body.bandwidth_limit_gb
            if body.rate_limit_mbps:
                ip_obj.rate_limit_mbps = body.rate_limit_mbps
            db.commit()
    return res


@app.post("/api/v1/deployments/batch")
def create_batch_deployment(
    body: BatchDeployRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    ip_list: list[IPAddress] = []
    if body.ip_ids:
        ip_list = list(db.scalars(select(IPAddress).where(IPAddress.id.in_(body.ip_ids)).order_by(IPAddress.ip_address.asc())).all())
        if len(ip_list) != len(set(body.ip_ids)):
            raise HTTPException(status_code=404, detail="One or more selected IP IDs not found")
    elif body.subnet_cidr:
        try:
            sub_net = ipaddress.ip_network(body.subnet_cidr.strip(), strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid subnet CIDR: {exc}")
        target_ips = [str(sub_net.network_address)] if sub_net.prefixlen == 32 else [str(h) for h in sub_net.hosts()]
        if not target_ips:
            target_ips = [str(sub_net.network_address)]
        q = select(IPAddress).where(IPAddress.ip_address.in_(target_ips), IPAddress.status == "available")
        if body.pool_id:
            q = q.where(IPAddress.pool_id == body.pool_id)
        ip_list = list(db.scalars(q.order_by(IPAddress.ip_address.asc())).all())
    elif body.pool_id and body.subnet_prefix:
        pool = db.get(IPPool, body.pool_id)
        if not pool:
            raise HTTPException(status_code=404, detail="Pool not found")
        parent_net = ipaddress.ip_network(pool.cidr, strict=False)
        if body.subnet_prefix < parent_net.prefixlen:
            raise HTTPException(status_code=400, detail=f"Target /{body.subnet_prefix} cannot be larger than pool /{parent_net.prefixlen}")
        pool_ips_by_addr = {ip_o.ip_address: ip_o for ip_o in db.scalars(select(IPAddress).where(IPAddress.pool_id == pool.id)).all()}
        chosen_ips: list[IPAddress] = []
        for sub in parent_net.subnets(new_prefix=body.subnet_prefix):
            hosts = [str(sub.network_address)] if sub.prefixlen == 32 else [str(h) for h in sub.hosts()]
            if hosts and all((h in pool_ips_by_addr and pool_ips_by_addr[h].status == "available") for h in hosts):
                chosen_ips = [pool_ips_by_addr[h] for h in hosts]
                break
        if not chosen_ips:
            raise HTTPException(status_code=409, detail=f"No completely free /{body.subnet_prefix} block available in {pool.cidr}")
        ip_list = chosen_ips
    elif body.pool_id:
        stmt = select(IPAddress).where(IPAddress.pool_id == body.pool_id, IPAddress.status == "available").order_by(IPAddress.ip_address.asc())
        if body.count:
            stmt = stmt.limit(body.count)
        ip_list = list(db.scalars(stmt).all())
    else:
        raise HTTPException(status_code=400, detail="Provide ip_ids, subnet_cidr, or pool_id")

    if not ip_list:
        raise HTTPException(status_code=409, detail="No available unpingable IPv4s found for batch deployment")
    for ip_o in ip_list:
        if ip_o.status not in ("available", "released"):
            raise HTTPException(status_code=409, detail=f"IP {ip_o.ip_address} is '{ip_o.status}' (must be available)")

    first_res = create_deployment_and_token(
        db,
        ip_id=ip_list[0].id,
        node_id=body.node_id,
        customer_id=body.customer_id,
        transport_mode=body.transport_mode,
        target_interface=body.target_interface,
        dry_run=body.dry_run,
        confirm_provider_routing=body.confirm_provider_routing,
        token_ttl_seconds=body.token_ttl_seconds,
        admin=admin,
        client_ip=request.client.host if request.client else None,
        base_url=str(request.base_url).rstrip("/"),
    )
    node = db.get(Node, first_res["node_id"])
    old_adapter = node.adapter_type if node else "vps_linux"
    if node and (not body.node_id or body.node_id == "auto"):
        node.adapter_type = body.adapter_type

    deployed_ips = [ip_list[0].ip_address]
    first_dep = db.get(Deployment, first_res["deployment_id"])
    snap_json = first_dep.config_snapshot_json if first_dep else "{}"
    for extra_ip in ip_list[1:]:
        extra_ip.status = "deployed"
        extra_ip.assigned_node_id = node.id
        extra_ip.assigned_customer_id = body.customer_id
        extra_ip.version += 1
        dep_extra = Deployment(
            ip_id=extra_ip.id,
            node_id=node.id,
            customer_id=body.customer_id,
            status="pending_token",
            transport_requested=body.transport_mode,
            wg_endpoint=first_dep.wg_endpoint if first_dep else settings.wg_public_endpoint,
            tls_endpoint=first_dep.tls_endpoint if first_dep else settings.tls_gateway_public_endpoint,
            config_snapshot_json=snap_json,
            dry_run=body.dry_run,
            created_by=admin.username,
        )
        db.add(dep_extra)
        deployed_ips.append(extra_ip.ip_address)

    if node:
        first_res["install_command"] = first_res["install_command"].replace(
            f"--adapter {old_adapter}",
            f"--adapter {body.adapter_type}",
        )
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="deployment.batch_create",
        resource_type="node",
        resource_id=node.id if node else first_res["node_id"],
        details={"ip_addresses": deployed_ips, "count": len(deployed_ips), "target_interface": body.target_interface},
        ip_address=request.client.host if request.client else None,
    )
    for ip_o in ip_list:
        if body.expiry_days:
            ip_o.expires_at = _utcnow() + datetime.timedelta(days=body.expiry_days)
        if body.bandwidth_limit_gb:
            ip_o.bandwidth_limit_gb = body.bandwidth_limit_gb
        if body.rate_limit_mbps:
            ip_o.rate_limit_mbps = body.rate_limit_mbps
    db.commit()
    first_res["ip_addresses"] = deployed_ips
    first_res["ip_address"] = f"{deployed_ips[0]} (+{len(deployed_ips)-1} more)" if len(deployed_ips) > 1 else deployed_ips[0]
    first_res["count"] = len(deployed_ips)
    return first_res


@app.post("/api/v1/deployments/{deployment_id}/rollback", response_model=DeploymentOut)
def rollback_ip_deployment(
    deployment_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator", "customer")),
):
    if admin.role == "customer":
        dep = db.get(Deployment, deployment_id)
        if not dep or dep.customer_id != admin.customer_id:
            raise HTTPException(status_code=403, detail="You can only rollback your own IP deployments")
    return rollback_deployment(db, deployment_id=deployment_id, admin=admin, client_ip=request.client.host if request.client else None)


@app.delete("/api/v1/deployments/{deployment_id}")
def delete_deployment(
    deployment_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    dep = db.get(Deployment, deployment_id)
    if not dep:
        raise HTTPException(status_code=404, detail="Deployment not found")
    if dep.status in ("configuring", "active"):
        raise HTTPException(status_code=409, detail="Rollback active deployment before deleting")
    db.delete(dep)
    record_audit(db, actor_type="admin", actor_id=admin.id, actor_name=admin.username, action="deployment.delete", resource_type="deployment", resource_id=deployment_id, ip_address=request.client.host if request.client else None)
    db.commit()
    return {"status": "deleted", "id": deployment_id}


@app.post("/api/v1/deployments/{deployment_id}/regenerate-token")
def regenerate_deployment_token(
    deployment_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator", "customer")),
):
    deployment = db.get(Deployment, deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")
    if admin.role == "customer" and deployment.customer_id != admin.customer_id:
        raise HTTPException(status_code=403, detail="You can only manage your own deployments")
    if deployment.status == "rolled_back":
        raise HTTPException(status_code=400, detail="Cannot regenerate token for a rolled-back deployment")
    node = db.get(Node, deployment.node_id)
    ip_obj = db.get(IPAddress, deployment.ip_id)
    if not node or not ip_obj:
        raise HTTPException(status_code=404, detail="Node or IP missing")

    now = _utcnow()
    for old_tok in deployment.tokens:
        if old_tok.used_at is None and old_tok.revoked_at is None:
            old_tok.revoked_at = now

    raw_token, token_prefix, token_hash = generate_enrollment_token()
    expires_at = now + datetime.timedelta(seconds=settings.token_ttl_seconds)
    base_url = str(request.base_url).rstrip("/")
    effective_url = (
        base_url
        if (base_url and ("localhost" in settings.public_url or "controller.atyro.cloud" in settings.public_url))
        else settings.public_url.rstrip("/")
    )
    priv_key, _ = ensure_ed25519_keypair(Path(settings.signing_private_key_path), Path(settings.signing_public_key_path))
    manifest = {
        "deployment_id": deployment.id,
        "node_id": node.id,
        "ip_address": ip_obj.ip_address,
        "token_prefix": token_prefix,
        "expires_at": expires_at.isoformat(),
        "controller_url": effective_url,
    }
    signature = sign_payload(json.dumps(manifest, sort_keys=True).encode("utf-8"), priv_key)
    db.add(
        EnrollmentToken(
            token_hash=token_hash,
            token_prefix=token_prefix,
            deployment_id=deployment.id,
            node_id=node.id,
            ip_id=ip_obj.id,
            expires_at=expires_at,
            package_signature=signature,
            created_by=admin.username,
        )
    )
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="token.regenerate",
        resource_type="deployment",
        resource_id=deployment.id,
        details={"ip_address": ip_obj.ip_address, "token_prefix": token_prefix},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()

    cfg_snap = json.loads(deployment.config_snapshot_json or "{}")
    tgt_iface = cfg_snap.get("target_interface", "auto")
    dry_flag = " --dry-run" if deployment.dry_run else ""
    iface_flag = f" --iface {tgt_iface}" if (tgt_iface and tgt_iface != "auto") else ""
    install_cmd = (
        f"curl -fsSL {effective_url}/api/v1/deployments/{deployment.id}/install.sh | "
        f"sudo bash -s -- --controller {effective_url} "
        f"--token {raw_token} --adapter {node.adapter_type}{iface_flag}{dry_flag}"
    )
    return {
        "deployment_id": deployment.id,
        "ip_address": ip_obj.ip_address,
        "node_name": node.name,
        "token_prefix": token_prefix,
        "expires_at": expires_at.isoformat(),
        "install_command": install_cmd,
    }


@app.post("/api/v1/tokens/{token_id}/revoke")
def revoke_token(
    token_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    tok = db.get(EnrollmentToken, token_id)
    if not tok:
        raise HTTPException(status_code=404, detail="Enrollment token not found")
    if tok.revoked_at is None:
        tok.revoked_at = _utcnow()
        record_audit(
            db,
            actor_type="admin",
            actor_id=admin.id,
            actor_name=admin.username,
            action="token.revoke",
            resource_type="enrollment_token",
            resource_id=tok.id,
            details={"token_prefix": tok.token_prefix},
            ip_address=request.client.host if request.client else None,
        )
        db.commit()
    return {"status": "revoked", "token_id": tok.id}


@app.get("/api/v1/agent/download/main.py", response_class=PlainTextResponse)
def download_agent_main(_: AdminUser = Depends(require_role("superadmin"))):
    return PlainTextResponse(Path(__file__).read_text(encoding="utf-8"), media_type="text/x-python")


@app.get("/api/v1/deployments/{deployment_id}/install.sh", response_class=PlainTextResponse)
def get_install_script(deployment_id: str, db: Session = Depends(get_db)):
    if not db.get(Deployment, deployment_id):
        raise HTTPException(status_code=404, detail="Deployment not found")
    return PlainTextResponse(
        """#!/usr/bin/env bash
set -euo pipefail

# Atyro Cloud Pure-Bash Client VPS Installer (No Python required on client VPS)
CONTROLLER=""; TOKEN=""; ADAPTER="vps_linux"; CLI_IFACE=""; DRY_RUN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --controller) CONTROLLER="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --adapter) ADAPTER="$2"; shift 2 ;;
    --iface) CLI_IFACE="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done
[[ -z "$CONTROLLER" || -z "$TOKEN" ]] && { echo "Missing --controller or --token" >&2; exit 1; }
[[ $EUID -ne 0 ]] && { echo "Run as root (sudo)." >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
echo "[Atyro] Installing WireGuard, iproute2, nftables, curl..."
apt-get update -qq
apt-get install -y -qq wireguard-tools iproute2 nftables curl ca-certificates >/dev/null

# 1. Generate local WireGuard X25519 keypair and auto-detect VPS A-to-Z details
WG_PRIV=$(wg genkey)
WG_PUB=$(printf '%s' "$WG_PRIV" | wg pubkey)
HOSTNAME_VAL=$(hostname -f 2>/dev/null || hostname)
OS_FAM="linux"; OS_VER="unknown"
if [[ -f /etc/os-release ]]; then
  . /etc/os-release
  OS_FAM="${ID:-linux}"; OS_VER="${VERSION_ID:-unknown}"
fi
MGMT_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1 || true)
DETECTED_ADAPTER="$ADAPTER"
if [[ "$ADAPTER" == "vps_linux" || "$ADAPTER" == "auto" ]]; then
  if [[ -d /etc/pve ]]; then DETECTED_ADAPTER="proxmox"
  elif command -v virsh >/dev/null 2>&1; then DETECTED_ADAPTER="kvm"
  elif command -v docker >/dev/null 2>&1; then DETECTED_ADAPTER="docker"
  else DETECTED_ADAPTER="vps_linux"; fi
fi
CPU_CORES=$(nproc 2>/dev/null || echo 1)
RAM_MB=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
KERNEL_REL=$(uname -r 2>/dev/null || echo unknown)
IFACE_LIST=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -v '^lo$' | paste -sd ',' - || true)
PRIMARY_IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)

# 2. Enroll with Controller via pure curl and load shell variables
echo "[Atyro] Enrolling node '$HOSTNAME_VAL' ($OS_FAM $OS_VER | $DETECTED_ADAPTER | $MGMT_IP) with $CONTROLLER..."
ENV_CFG=$(curl -fsSL -X POST "$CONTROLLER/api/v1/agent/enroll-sh" \\
  -H "Content-Type: application/json" \\
  -d "{\\"enrollment_token\\":\\"$TOKEN\\",\\"wg_public_key\\":\\"$WG_PUB\\",\\"hostname\\":\\"$HOSTNAME_VAL\\",\\"os_family\\":\\"$OS_FAM\\",\\"os_version\\":\\"$OS_VER\\",\\"adapter_type\\":\\"$DETECTED_ADAPTER\\",\\"management_ip\\":\\"$MGMT_IP\\",\\"capabilities\\":{\\"cpu_cores\\":$CPU_CORES,\\"ram_mb\\":$RAM_MB,\\"kernel\\":\\"$KERNEL_REL\\",\\"interfaces\\":\\"$IFACE_LIST\\",\\"primary_iface\\":\\"$PRIMARY_IFACE\\"}}")

eval "$ENV_CFG"
TARGET_IFACE="${CLI_IFACE:-${ATYRO_TARGET_IFACE:-auto}}"
echo "[Atyro] Enrolled! Assigned IP: $ATYRO_ASSIGNED_IP | Tunnel IP: $ATYRO_TUNNEL_IP | Target Iface: $TARGET_IFACE | VRF: $ATYRO_VRF_ID"

if [[ "$DRY_RUN" == "1" || "$ATYRO_DRY_RUN" == "1" ]]; then
  echo "[Atyro] DRY-RUN mode: skipping network/firewall changes."
  curl -fsSL -X POST "$CONTROLLER/api/v1/agent/status" -H "Content-Type: application/json" \\
    -d "{\\"node_id\\":\\"$ATYRO_NODE_ID\\",\\"deployment_id\\":\\"$ATYRO_DEPLOYMENT_ID\\",\\"tunnel_secret\\":\\"$ATYRO_TUNNEL_SECRET\\",\\"status\\":\\"active\\",\\"transport_used\\":\\"wireguard\\"}" >/dev/null
  exit 0
fi

# 3. Configure Layer-3 Tunnel (TCP/TLS 443 Only when ATYRO_TRANSPORT_MODE=tcp_tls, else WireGuard)
mkdir -p /etc/atyro
if [[ "$ATYRO_TRANSPORT_MODE" == "tcp_tls" || "$ATYRO_TRANSPORT_MODE" == "prefer_tcp_tls" ]]; then
  TRANSPORT_USED="tcp_tls"
  TUN_IFACE="${ATYRO_TUN_IFACE:-atyro-tls0}"
  wg-quick down wg-atyro 2>/dev/null || true
  ip link del wg-atyro 2>/dev/null || true

  cat > /usr/local/bin/atyro-tls-tunnel <<'TLSCLIENT'
#!/usr/bin/env python3
import fcntl, json, os, select, socket, ssl, struct, subprocess, sys, time

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000
endpoint, node_id, secret, tun_ip, pub_ips_arg, mtu = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
gw_tun_ip = sys.argv[7] if len(sys.argv) > 7 else "10.250.0.1"
vrf_id = int(sys.argv[8]) if len(sys.argv) > 8 else 100
bind_iface = sys.argv[9] if len(sys.argv) > 9 else "atyro-tls0"
tun_name = sys.argv[10] if len(sys.argv) > 10 else "atyro-tls0"
pub_ips = [x.strip() for x in pub_ips_arg.split(",") if x.strip()]
host, port_s = endpoint.rsplit(":", 1)
port = int(port_s)

fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", tun_name.encode("ascii")[:15], IFF_TUN | IFF_NO_PI))
subprocess.run(["ip", "link", "set", "dev", tun_name, "mtu", str(min(mtu, 1380)), "up"], check=True)
subprocess.run(["ip", "address", "replace", f"{tun_ip}/32", "dev", tun_name], check=True)
if not os.path.exists(f"/sys/class/net/{bind_iface}"):
    if bind_iface.startswith(("vmbr", "br")):
        subprocess.run(["ip", "link", "add", "name", bind_iface, "type", "bridge"], check=False)
        subprocess.run(["ip", "link", "set", "dev", bind_iface, "up"], check=False)
    else:
        bind_iface = tun_name
is_bridge = bind_iface.startswith(("vmbr", "br"))
if is_bridge:
    brif_dir = f"/sys/class/net/{bind_iface}/brif"
    ports = os.listdir(brif_dir) if os.path.isdir(brif_dir) else []
    if not ports:
        dum = f"atyro-{bind_iface}"[:15]
        subprocess.run(["ip", "link", "add", "name", dum, "type", "dummy"], stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["ip", "link", "set", "dev", dum, "master", bind_iface, "up"], stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["ip", "link", "set", "dev", bind_iface, "up"], stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["ip", "address", "replace", f"{tun_ip}/32", "dev", bind_iface], check=False)
    for sc in ("net.ipv4.ip_forward=1", f"net.ipv4.conf.{bind_iface}.forwarding=1", f"net.ipv4.conf.{bind_iface}.proxy_arp=1", f"net.ipv4.conf.{bind_iface}.proxy_arp_pvlan=0", f"net.ipv4.conf.{bind_iface}.rp_filter=0"):
        subprocess.run(["sysctl", "-w", sc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
subprocess.run(["ip", "route", "replace", f"{gw_tun_ip}/32", "dev", tun_name], check=False)
subprocess.run(["ip", "route", "replace", "default", "dev", tun_name, "table", str(vrf_id)], check=False)
for pip in pub_ips:
    if is_bridge:
        # Proxmox/Linux VM bridge: route /32 into bridge so VMs own the static IP (never bind locally on host vmbr)
        subprocess.run(["ip", "address", "del", f"{pip}/32", "dev", bind_iface], stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["ip", "route", "replace", f"{pip}/32", "dev", bind_iface], check=False)
        subprocess.run(["ip", "route", "replace", f"{pip}/32", "dev", bind_iface, "table", str(vrf_id)], check=False)
    else:
        subprocess.run(["ip", "address", "replace", f"{pip}/32", "dev", bind_iface], check=True)
    subprocess.run(["ip", "rule", "del", "from", f"{pip}/32", "lookup", str(vrf_id)], stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["ip", "rule", "add", "from", f"{pip}/32", "lookup", str(vrf_id), "priority", str(1000 + (vrf_id % 500))], check=False)
subprocess.run(["sysctl", "-w", f"net.ipv4.conf.{tun_name}.rp_filter=0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
if bind_iface != tun_name:
    subprocess.run(["sysctl", "-w", f"net.ipv4.conf.{bind_iface}.rp_filter=0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
os.set_blocking(fd, False)

ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

def pack_frame(ftype, payload):
    return struct.pack("!BH", ftype, len(payload)) + payload

def cleanup_single_ip(target_ip):
    subprocess.run(["ip", "rule", "del", "from", f"{target_ip}/32", "lookup", str(vrf_id)], stderr=subprocess.DEVNULL, check=False)
    if is_bridge:
        subprocess.run(["ip", "route", "del", f"{target_ip}/32", "dev", bind_iface], stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["ip", "route", "del", f"{target_ip}/32", "dev", bind_iface, "table", str(vrf_id)], stderr=subprocess.DEVNULL, check=False)
    else:
        subprocess.run(["ip", "address", "del", f"{target_ip}/32", "dev", bind_iface], stderr=subprocess.DEVNULL, check=False)
    if target_ip in pub_ips:
        pub_ips.remove(target_ip)
    if not pub_ips:
        subprocess.run(["systemctl", "disable", "--now", "atyro-tls.service", "atyro-agent.service"], stderr=subprocess.DEVNULL, check=False)
        sys.exit(0)

while True:
    tls = None
    try:
        raw = socket.create_connection((host, port), timeout=10)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_QUICKACK"):
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        tls = ctx.wrap_socket(raw, server_hostname=host)
        tls.settimeout(10)
        tls.sendall(pack_frame(0x02, json.dumps({"node_id": node_id, "tunnel_secret": secret}).encode()))
        buf = bytearray()
        last_ping = time.monotonic()
        last_pong = time.monotonic()
        while True:
            r, _, _ = select.select([fd, tls], [], [], 2.0)
            if fd in r:
                while True:
                    try:
                        pkt = os.read(fd, 65535)
                        tls.sendall(pack_frame(0x01, pkt))
                    except BlockingIOError:
                        break
            if tls in r:
                if hasattr(socket, "TCP_QUICKACK"):
                    try:
                        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
                    except OSError:
                        pass
                while True:
                    chunk = tls.recv(65535)
                    if not chunk:
                        raise ConnectionError("TLS EOF")
                    last_pong = time.monotonic()
                    buf.extend(chunk)
                    while len(buf) >= 3:
                        ft, ln = struct.unpack("!BH", buf[:3])
                        if len(buf) < 3 + ln:
                            break
                        pl = bytes(buf[3:3+ln])
                        del buf[:3+ln]
                        if ft == 0x01:
                            os.write(fd, pl)
                        elif ft == 0x04:
                            raise PermissionError(pl.decode())
                        elif ft == 0x06:
                            last_pong = time.monotonic()
                        elif ft == 0x07:
                            msg = json.loads(pl.decode())
                            rm_ip = msg.get("ip")
                            if msg.get("action") == "remove_ip" and rm_ip in pub_ips:
                                print(f"[atyro-tls0] IP {rm_ip} rolled back by controller; removing.", flush=True)
                                cleanup_single_ip(rm_ip)
                    if tls.pending() == 0:
                        break
            now = time.monotonic()
            if now - last_ping >= 10:
                tls.sendall(pack_frame(0x05, struct.pack("!d", now)))
                last_ping = now
            if now - last_pong >= 30:
                raise TimeoutError("TLS tunnel keepalive timeout")
    except Exception as exc:
        print(f"[atyro-tls0] reconnect in 2s: {exc}", flush=True)
        if tls is not None:
            try:
                tls.close()
            except Exception:
                pass
        time.sleep(2)
TLSCLIENT
  chmod +x /usr/local/bin/atyro-tls-tunnel

  if [[ "$TARGET_IFACE" == "primary" && -n "$PRIMARY_IFACE" ]]; then
    BIND_IFACE="$PRIMARY_IFACE"
  elif [[ "$TARGET_IFACE" == vmbr* || "$TARGET_IFACE" == br* ]]; then
    if [[ ! -d "/sys/class/net/$TARGET_IFACE" ]]; then
      echo "[Atyro] Creating Linux bridge $TARGET_IFACE..."
      ip link add name "$TARGET_IFACE" type bridge 2>/dev/null || true
      ip link set dev "$TARGET_IFACE" up 2>/dev/null || true
    fi
    BIND_IFACE="$TARGET_IFACE"
  elif [[ "$TARGET_IFACE" != "auto" && -n "$TARGET_IFACE" && -d "/sys/class/net/$TARGET_IFACE" ]]; then
    BIND_IFACE="$TARGET_IFACE"
  else
    BIND_IFACE="$TUN_IFACE"
  fi

  cat > /etc/systemd/system/atyro-tls.service <<EOF
[Unit]
Description=Atyro Cloud TCP/TLS 443 Layer-3 Tunnel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/atyro-tls-tunnel ${ATYRO_TLS_ENDPOINT} ${ATYRO_NODE_ID} ${ATYRO_TUNNEL_SECRET} ${ATYRO_TUNNEL_IP} ${ATYRO_ASSIGNED_IPS:-$ATYRO_ASSIGNED_IP} ${ATYRO_MTU} ${ATYRO_GW_TUNNEL_IP} ${ATYRO_VRF_ID} ${BIND_IFACE} ${TUN_IFACE}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  mkdir -p /dev/net
  [[ -e /dev/net/tun ]] || mknod /dev/net/tun c 10 200 2>/dev/null || true
  systemctl daemon-reload
  systemctl enable atyro-tls.service
  systemctl restart atyro-tls.service
  for _ in $(seq 1 20); do
    ip link show "$TUN_IFACE" >/dev/null 2>&1 && break
    sleep 0.5
  done
  if ! ip link show "$TUN_IFACE" >/dev/null 2>&1; then
    echo "[Atyro] ERROR: $TUN_IFACE did not come up (check /dev/net/tun in LXC/container). Service logs:" >&2
    journalctl -u atyro-tls --no-pager -n 20 >&2 || true
    exit 1
  fi
else
  mkdir -p /etc/wireguard
  cat > /etc/wireguard/wg-atyro.conf <<EOF
[Interface]
PrivateKey = $WG_PRIV
Address = ${ATYRO_TUNNEL_IP}/32
MTU = ${ATYRO_MTU}
Table = off

[Peer]
PublicKey = ${ATYRO_WG_GW_PUB}
Endpoint = ${ATYRO_WG_ENDPOINT}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 20
EOF
  chmod 600 /etc/wireguard/wg-atyro.conf

  wg-quick down wg-atyro 2>/dev/null || true
  ip link del wg-atyro 2>/dev/null || true

  TRANSPORT_USED="wireguard"
  TUN_IFACE="wg-atyro"
  if ! wg-quick up wg-atyro 2>/tmp/atyro-wg.err; then
    echo "[Atyro] wg-quick failed ($(cat /tmp/atyro-wg.err)); trying direct ip+wg setup..."
    ip link add dev wg-atyro type wireguard
    wg set wg-atyro private-key <(printf '%s' "$WG_PRIV") peer "${ATYRO_WG_GW_PUB}" endpoint "${ATYRO_WG_ENDPOINT}" allowed-ips 0.0.0.0/0 persistent-keepalive 20
    ip address replace "${ATYRO_TUNNEL_IP}/32" dev wg-atyro
    ip link set dev wg-atyro mtu "${ATYRO_MTU}" up
  fi
fi

# 4. Resolve Bind Interface & Apply /32 IP + policy routing (never touches default host route, SSH, Docker, or Tailscale)
if [[ -z "${BIND_IFACE:-}" ]]; then
  if [[ "$TARGET_IFACE" == "primary" && -n "$PRIMARY_IFACE" ]]; then
    BIND_IFACE="$PRIMARY_IFACE"
  elif [[ "$TARGET_IFACE" == vmbr* || "$TARGET_IFACE" == br* ]]; then
    if [[ ! -d "/sys/class/net/$TARGET_IFACE" ]]; then
      echo "[Atyro] Creating Linux bridge $TARGET_IFACE..."
      ip link add name "$TARGET_IFACE" type bridge 2>/dev/null || true
      ip link set dev "$TARGET_IFACE" up 2>/dev/null || true
    fi
    BIND_IFACE="$TARGET_IFACE"
  elif [[ "$TARGET_IFACE" != "auto" && -n "$TARGET_IFACE" && -d "/sys/class/net/$TARGET_IFACE" ]]; then
    BIND_IFACE="$TARGET_IFACE"
  else
    BIND_IFACE="$TUN_IFACE"
  fi
fi
ip route replace "${ATYRO_GW_TUNNEL_IP}/32" dev "$TUN_IFACE"
ip route replace default dev "$TUN_IFACE" table "${ATYRO_VRF_ID}"
ALL_IPS_CSV="${ATYRO_ASSIGNED_IPS:-$ATYRO_ASSIGNED_IP}"
IFS=',' read -ra ASSIGNED_ARR <<< "$ALL_IPS_CSV"
IS_BRIDGE=0
if [[ "$BIND_IFACE" == vmbr* || "$BIND_IFACE" == br* || "$ADAPTER" == "proxmox" ]]; then
  IS_BRIDGE=1
  ip link set dev "$BIND_IFACE" up 2>/dev/null || true
  if [[ -z "$(ls -A "/sys/class/net/${BIND_IFACE}/brif" 2>/dev/null)" ]]; then
    DUM_PORT="atyro-${BIND_IFACE}"
    DUM_PORT="${DUM_PORT:0:15}"
    ip link add name "$DUM_PORT" type dummy 2>/dev/null || true
    ip link set dev "$DUM_PORT" master "$BIND_IFACE" up 2>/dev/null || true
  fi
  ip address replace "${ATYRO_TUNNEL_IP}/32" dev "$BIND_IFACE" 2>/dev/null || true
  sysctl -w net.ipv4.ip_forward=1 >/dev/null || true
  sysctl -w "net.ipv4.conf.${BIND_IFACE}.forwarding=1" >/dev/null || true
  sysctl -w "net.ipv4.conf.${BIND_IFACE}.proxy_arp=1" >/dev/null || true
  sysctl -w "net.ipv4.conf.${BIND_IFACE}.proxy_arp_pvlan=0" >/dev/null || true
  sysctl -w "net.ipv4.conf.${BIND_IFACE}.rp_filter=0" >/dev/null || true
fi
for ONE_IP in "${ASSIGNED_ARR[@]}"; do
  [[ -z "$ONE_IP" ]] && continue
  if [[ "$IS_BRIDGE" == "1" ]]; then
    # Route public /32 into bridge so Proxmox VMs own the static IP directly
    ip address del "${ONE_IP}/32" dev "$BIND_IFACE" 2>/dev/null || true
    ip route replace "${ONE_IP}/32" dev "$BIND_IFACE"
    ip route replace "${ONE_IP}/32" dev "$BIND_IFACE" table "${ATYRO_VRF_ID}"
  else
    ip address replace "${ONE_IP}/32" dev "$BIND_IFACE"
  fi
  ip rule del from "${ONE_IP}/32" lookup "${ATYRO_VRF_ID}" 2>/dev/null || true
  ip rule add from "${ONE_IP}/32" lookup "${ATYRO_VRF_ID}" priority $((1000 + (ATYRO_VRF_ID % 500)))
done
sysctl -w "net.ipv4.ip_forward=1" >/dev/null || true
sysctl -w "net.ipv4.conf.all.rp_filter=0" >/dev/null || true
sysctl -w "net.ipv4.conf.default.rp_filter=0" >/dev/null || true
sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=0" >/dev/null || true
sysctl -w "net.ipv4.conf.${BIND_IFACE}.rp_filter=0" >/dev/null || true

# Connection-mark policy routing so Docker, Podman, KVM, and Proxmox VMs reply via the tunnel (TCP & UDP)
ip rule del fwmark 0x100 lookup "${ATYRO_VRF_ID}" 2>/dev/null || true
ip rule add fwmark 0x100 lookup "${ATYRO_VRF_ID}" priority 900
if [[ "${ATYRO_RATE_LIMIT_MBPS:-0}" -gt 0 ]] && command -v tc >/dev/null 2>&1; then
  tc qdisc replace dev "$TUN_IFACE" root tbf rate "${ATYRO_RATE_LIMIT_MBPS}mbit" burst 64kbit latency 50ms 2>/dev/null || true
fi

# 5. Non-destructive firewall, Docker/VM forwarding & CONNMARK (never flushes host rules; preserves SSH, Docker, Tailscale)
ALLOWED_SET_CSV="${ALL_IPS_CSV}, ${ATYRO_TUNNEL_IP}"
if command -v nft >/dev/null 2>&1; then
  nft add table inet atyro_isolation 2>/dev/null || true
  nft flush table inet atyro_isolation 2>/dev/null || true
  nft add chain inet atyro_isolation atyro_prerouting '{ type filter hook prerouting priority -150 ; policy accept ; }' 2>/dev/null || true
  nft add chain inet atyro_isolation atyro_input '{ type filter hook input priority 10 ; policy accept ; }' 2>/dev/null || true
  nft add chain inet atyro_isolation atyro_forward '{ type filter hook forward priority -10 ; policy accept ; }' 2>/dev/null || true
  nft add chain inet atyro_isolation atyro_output '{ type filter hook output priority -150 ; policy accept ; }' 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_prerouting iifname "$TUN_IFACE" ct mark set 0x100 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_prerouting iifname != "$TUN_IFACE" ct mark 0x100 meta mark set 0x100 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_output ct mark 0x100 meta mark set 0x100 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_forward iifname "$TUN_IFACE" accept 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_forward oifname "$TUN_IFACE" accept 2>/dev/null || true
  if [[ "$IS_BRIDGE" == "1" ]]; then
    nft add rule inet atyro_isolation atyro_forward iifname "$BIND_IFACE" accept 2>/dev/null || true
    nft add rule inet atyro_isolation atyro_forward oifname "$BIND_IFACE" accept 2>/dev/null || true
    nft add rule inet atyro_isolation atyro_forward tcp flags syn / syn,rst tcp option maxseg size set rt mtu 2>/dev/null || true
  fi
  nft add rule inet atyro_isolation atyro_input tcp dport 22 accept 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_input iifname "tailscale0" accept 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_input iifname "docker0" accept 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_input iifname "$TUN_IFACE" ip daddr != "{ ${ALLOWED_SET_CSV} }" drop 2>/dev/null || true
  nft add rule inet atyro_isolation atyro_output oifname "$TUN_IFACE" ip saddr != "{ ${ALLOWED_SET_CSV} }" drop 2>/dev/null || true
fi
if command -v iptables >/dev/null 2>&1; then
  iptables -t mangle -C PREROUTING -i "$TUN_IFACE" -j CONNMARK --set-mark 0x100 2>/dev/null || \
    iptables -t mangle -A PREROUTING -i "$TUN_IFACE" -j CONNMARK --set-mark 0x100 2>/dev/null || true
  iptables -t mangle -C PREROUTING ! -i "$TUN_IFACE" -m connmark --mark 0x100 -j CONNMARK --restore-mark 2>/dev/null || \
    iptables -t mangle -A PREROUTING ! -i "$TUN_IFACE" -m connmark --mark 0x100 -j CONNMARK --restore-mark 2>/dev/null || true
  iptables -t mangle -C OUTPUT -m connmark --mark 0x100 -j CONNMARK --restore-mark 2>/dev/null || \
    iptables -t mangle -A OUTPUT -m connmark --mark 0x100 -j CONNMARK --restore-mark 2>/dev/null || true
  iptables -t mangle -C FORWARD -i "$TUN_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
    iptables -t mangle -A FORWARD -i "$TUN_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
  iptables -t mangle -C FORWARD -o "$TUN_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
    iptables -t mangle -A FORWARD -o "$TUN_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
  if iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    iptables -C DOCKER-USER -i "$TUN_IFACE" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i "$TUN_IFACE" -j ACCEPT 2>/dev/null || true
    iptables -C DOCKER-USER -o "$TUN_IFACE" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -o "$TUN_IFACE" -j ACCEPT 2>/dev/null || true
    if [[ "$IS_BRIDGE" == "1" ]]; then
      iptables -C DOCKER-USER -i "$BIND_IFACE" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i "$BIND_IFACE" -j ACCEPT 2>/dev/null || true
      iptables -C DOCKER-USER -o "$BIND_IFACE" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -o "$BIND_IFACE" -j ACCEPT 2>/dev/null || true
    fi
  fi
  iptables -C FORWARD -i "$TUN_IFACE" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$TUN_IFACE" -j ACCEPT 2>/dev/null || true
  iptables -C FORWARD -o "$TUN_IFACE" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o "$TUN_IFACE" -j ACCEPT 2>/dev/null || true
  if [[ "$IS_BRIDGE" == "1" ]]; then
    iptables -C FORWARD -i "$BIND_IFACE" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$BIND_IFACE" -j ACCEPT 2>/dev/null || true
    iptables -C FORWARD -o "$BIND_IFACE" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o "$BIND_IFACE" -j ACCEPT 2>/dev/null || true
  fi
fi

# 6. Install pure-Bash heartbeat & reboot persistence systemd service
cat > /etc/atyro/agent.env <<EOF
CONTROLLER="$CONTROLLER"
NODE_ID="$ATYRO_NODE_ID"
TUNNEL_SECRET="$ATYRO_TUNNEL_SECRET"
ASSIGNED_IP="$ATYRO_ASSIGNED_IP"
TUN_IFACE="$TUN_IFACE"
BIND_IFACE="$BIND_IFACE"
TRANSPORT_USED="$TRANSPORT_USED"
EOF
chmod 600 /etc/atyro/agent.env

cat > /usr/local/bin/atyro-heartbeat.sh <<'HBSCRIPT'
#!/usr/bin/env bash
source /etc/atyro/agent.env
TR="${TRANSPORT_USED:-tcp_tls}"
BIF="${BIND_IFACE:-$TUN_IFACE}"
while true; do
  STAT_IF="$TUN_IFACE"
  [[ ! -r "/sys/class/net/${STAT_IF}/statistics/rx_bytes" && -r "/sys/class/net/${BIF}/statistics/rx_bytes" ]] && STAT_IF="$BIF"
  RX_B=$(cat "/sys/class/net/${STAT_IF}/statistics/rx_bytes" 2>/dev/null || echo 0)
  TX_B=$(cat "/sys/class/net/${STAT_IF}/statistics/tx_bytes" 2>/dev/null || echo 0)
  [[ "$RX_B" =~ ^[0-9]+$ ]] || RX_B=0
  [[ "$TX_B" =~ ^[0-9]+$ ]] || TX_B=0
  RESP=$(curl -fsSL -X POST "$CONTROLLER/api/v1/agent/heartbeat" -H "Content-Type: application/json" \
    -d "{\"node_id\":\"$NODE_ID\",\"tunnel_secret\":\"$TUNNEL_SECRET\",\"active_transport\":\"$TR\",\"assigned_ips_verified\":[\"$ASSIGNED_IP\"],\"rx_bytes\":$RX_B,\"tx_bytes\":$TX_B}" 2>/dev/null || true)
  if [[ -n "$RESP" && "$RESP" == *"\"assigned_ips\""* && "$RESP" != *"\"$ASSIGNED_IP\""* ]]; then
    echo "[Atyro] IP $ASSIGNED_IP was rolled back in Control Plane; removing from VPS..."
    ip rule del from "${ASSIGNED_IP}/32" lookup 100 2>/dev/null || true
    ip route del "${ASSIGNED_IP}/32" dev "$BIF" 2>/dev/null || true
    ip address del "${ASSIGNED_IP}/32" dev "$BIF" 2>/dev/null || true
    ip address del "${ASSIGNED_IP}/32" dev "$TUN_IFACE" 2>/dev/null || true
    wg-quick down wg-atyro 2>/dev/null || true
    systemctl disable --now atyro-tls.service atyro-agent.service 2>/dev/null || true
    exit 0
  fi
  sleep 15
done
HBSCRIPT
chmod +x /usr/local/bin/atyro-heartbeat.sh

cat > /etc/systemd/system/atyro-agent.service <<EOF
[Unit]
Description=Atyro Cloud IPv4 Pure-Bash Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/atyro-heartbeat.sh
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wg-quick@wg-atyro 2>/dev/null || true
systemctl enable --now atyro-agent.service

# 7. Report active status to Controller
curl -fsSL -X POST "$CONTROLLER/api/v1/agent/status" -H "Content-Type: application/json" \\
  -d "{\\"node_id\\":\\"$ATYRO_NODE_ID\\",\\"deployment_id\\":\\"$ATYRO_DEPLOYMENT_ID\\",\\"tunnel_secret\\":\\"$ATYRO_TUNNEL_SECRET\\",\\"status\\":\\"active\\",\\"transport_used\\":\\"$TRANSPORT_USED\\"}" >/dev/null

echo "[Atyro] SUCCESS! Public IPv4 ${ATYRO_ASSIGNED_IP}/32 is active on ${BIND_IFACE} (tunnel: ${TUN_IFACE})."
if [[ "$IS_BRIDGE" == "1" ]]; then
  echo "[Atyro] Proxmox Bridge ${BIND_IFACE} ready! Attach your VM NIC to '${BIND_IFACE}' and set inside VM:"
  echo "        Static IP: ${ATYRO_ASSIGNED_IPS:-$ATYRO_ASSIGNED_IP} (netmask /32) | Gateway: ${ATYRO_TUNNEL_IP} | DNS: 1.1.1.1"
fi
""",
        media_type="text/x-shellscript",
    )


@app.post("/api/v1/agent/enroll-sh", response_class=PlainTextResponse)
def agent_enroll_sh(body: NodeEnrollRequest, request: Request, db: Session = Depends(get_db)):
    """Shell-friendly enrollment endpoint returning safe KEY='VALUE' lines for pure-Bash clients."""
    import shlex

    res = enroll_node_with_token(
        db,
        raw_token=body.enrollment_token,
        wg_public_key=body.wg_public_key,
        hostname=body.hostname,
        os_family=body.os_family,
        os_version=body.os_version,
        adapter_type=body.adapter_type,
        management_ip=body.management_ip,
        capabilities=body.capabilities,
        agent_version=body.agent_version,
        client_ip=request.client.host if request.client else None,
    )
    b = res["bundle"]
    net = b.get("network_config", {})
    prov = net.get("provider", {})
    eff_set = get_effective_system_settings(db)
    tun_iface_name = eff_set.get("tunnel_interface_name") or "atyro-tls0"
    ip_row = db.scalar(select(IPAddress).where(IPAddress.ip_address == b["assigned_ip"]))
    pool_row = db.get(IPPool, ip_row.pool_id) if ip_row else None
    pool_prefix = f"/{pool_row.cidr.split('/')[1]}" if pool_row and "/" in pool_row.cidr else "/24"
    pool_gw = (pool_row.gateway_ip or "") if pool_row else ""
    rate_mbps = int(ip_row.rate_limit_mbps or 0) if ip_row else 0
    all_ips = b.get("assigned_ips") or [b["assigned_ip"]]
    lines = [
        f"ATYRO_DEPLOYMENT_ID={shlex.quote(str(b['deployment_id']))}",
        f"ATYRO_NODE_ID={shlex.quote(str(b['node_id']))}",
        f"ATYRO_TUNNEL_SECRET={shlex.quote(str(b['tunnel_secret']))}",
        f"ATYRO_ASSIGNED_IP={shlex.quote(str(b['assigned_ip']))}",
        f"ATYRO_ASSIGNED_IPS={shlex.quote(','.join(all_ips))}",
        f"ATYRO_POOL_PREFIX={shlex.quote(pool_prefix)}",
        f"ATYRO_POOL_GATEWAY={shlex.quote(pool_gw)}",
        f"ATYRO_TUN_IFACE={shlex.quote(str(tun_iface_name))}",
        f"ATYRO_RATE_LIMIT_MBPS={rate_mbps}",
        f"ATYRO_TUNNEL_IP={shlex.quote(str(b['tunnel_ip']))}",
        f"ATYRO_GW_TUNNEL_IP={shlex.quote(str(b['gateway_tunnel_ip']))}",
        f"ATYRO_WG_GW_PUB={shlex.quote(str(b['wg_gateway_public_key']))}",
        f"ATYRO_WG_ENDPOINT={shlex.quote(str(b['wg_endpoint']))}",
        f"ATYRO_TLS_ENDPOINT={shlex.quote(str(b['tls_endpoint']))}",
        f"ATYRO_MTU={int(prov.get('mtu', 1400))}",
        f"ATYRO_VRF_ID={int(net.get('customer_vrf_id', 100))}",
        f"ATYRO_TRANSPORT_MODE={shlex.quote(str(b.get('transport_mode', 'tcp_tls')))}",
        f"ATYRO_TARGET_IFACE={shlex.quote(str(net.get('target_interface', 'auto')))}",
        f"ATYRO_DRY_RUN={1 if b.get('dry_run') else 0}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


@app.post("/api/v1/agent/enroll")
def agent_enroll(body: NodeEnrollRequest, request: Request, db: Session = Depends(get_db)):
    return enroll_node_with_token(
        db,
        raw_token=body.enrollment_token,
        wg_public_key=body.wg_public_key,
        hostname=body.hostname,
        os_family=body.os_family,
        os_version=body.os_version,
        adapter_type=body.adapter_type,
        management_ip=body.management_ip,
        capabilities=body.capabilities,
        agent_version=body.agent_version,
        client_ip=request.client.host if request.client else None,
    )


@app.post("/api/v1/agent/status")
def agent_report_status(body: NodeStatusReportRequest, request: Request, db: Session = Depends(get_db)):
    node = db.get(Node, body.node_id)
    if not node or not verify_node_secret(node, body.tunnel_secret):
        raise HTTPException(status_code=401, detail="Invalid node credentials")
    deployment = db.get(Deployment, body.deployment_id)
    if not deployment or deployment.node_id != node.id:
        raise HTTPException(status_code=404, detail="Deployment not found for node")

    now = _utcnow()
    deployment.status = body.status
    deployment.transport_used = body.transport_used
    deployment.error_message = body.error_message
    if body.rollback_snapshot is not None:
        deployment.rollback_snapshot_json = json.dumps(body.rollback_snapshot)

    ip_obj = db.get(IPAddress, deployment.ip_id)
    if body.status == "active":
        deployment.deployed_at = now
        node.active_transport = body.transport_used
        node.status = "online"
        node.last_heartbeat_at = now
        if ip_obj:
            ip_obj.status = "deployed"
            ip_obj.version += 1
        for sib in db.scalars(select(Deployment).where(Deployment.node_id == node.id, Deployment.id != deployment.id, Deployment.status.in_(("configuring", "pending_token")))).all():
            sib.status = "active"
            sib.deployed_at = now
            sib.transport_used = body.transport_used
            sib_ip = db.get(IPAddress, sib.ip_id)
            if sib_ip:
                sib_ip.status = "deployed"
                sib_ip.version += 1
    elif body.status in ("failed", "rolled_back"):
        if ip_obj and ip_obj.assigned_node_id == node.id:
            ip_obj.status = "available"
            ip_obj.assigned_node_id = None
            ip_obj.version += 1

    record_audit(
        db,
        actor_type="node",
        actor_id=node.id,
        actor_name=node.name,
        action=f"deployment.{body.status}",
        resource_type="deployment",
        resource_id=deployment.id,
        details={"transport_used": body.transport_used, "error": body.error_message},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {"status": "recorded", "deployment_status": deployment.status}


@app.post("/api/v1/agent/heartbeat")
def agent_heartbeat(body: NodeHeartbeatRequest, db: Session = Depends(get_db)):
    node = db.get(Node, body.node_id)
    if not node or not verify_node_secret(node, body.tunnel_secret):
        raise HTTPException(status_code=401, detail="Invalid node credentials")
    now = _utcnow()
    node.last_heartbeat_at = now
    tr = body.active_transport or "tcp_tls"
    node.active_transport = tr
    node.status = "degraded" if tr == "none" else "online"
    if body.rx_bytes is not None:
        node.rx_bytes = max(int(node.rx_bytes or 0), int(body.rx_bytes))
    if body.tx_bytes is not None:
        node.tx_bytes = max(int(node.tx_bytes or 0), int(body.tx_bytes))
    if (body.rx_bytes or 0) > 0 or (body.tx_bytes or 0) > 0:
        prev = TRAFFIC_HISTORY[-1] if TRAFFIC_HISTORY else {"rx_bytes": 0, "tx_bytes": 0}
        rx_now = max(int(node.rx_bytes or 0), int(prev.get("rx_bytes", 0)))
        tx_now = max(int(node.tx_bytes or 0), int(prev.get("tx_bytes", 0)))
        TRAFFIC_HISTORY.append({
            "ts": now.strftime("%H:%M:%S"),
            "rx_bytes": rx_now,
            "tx_bytes": tx_now,
            "rx_rate_bps": round(max(0, rx_now - int(prev.get("rx_bytes", 0))) / 15.0, 1),
            "tx_rate_bps": round(max(0, tx_now - int(prev.get("tx_bytes", 0))) / 15.0, 1),
        })
    active_ips = list(
        db.scalars(
            select(IPAddress.ip_address)
            .join(Deployment, Deployment.ip_id == IPAddress.id)
            .where(Deployment.node_id == node.id, Deployment.status.in_(("configuring", "active")))
        ).all()
    )
    db.commit()
    return {"status": "ok", "server_time": now.isoformat(), "node_status": node.status, "assigned_ips": active_ips}


@app.get("/api/v1/system/health")
def healthcheck():
    return {"status": "healthy", "service": "atyro-ipv4-controller"}


DEFAULT_SYSTEM_SETTINGS: Dict[str, Any] = {
    "site_name": "LEGITHOST",
    "site_subtitle": "ShareIPv4 Management & Gateway",
    "public_url": settings.public_url,
    "token_ttl_seconds": settings.token_ttl_seconds,
    "heartbeat_timeout_seconds": settings.heartbeat_timeout_seconds,
    "default_ip_price_cents": 0,
    "currency": "USD",
    "allow_registration": False,
    "tunnel_interface_name": "atyro-tls0",
    "default_transport_mode": "tcp_tls",
    "default_adapter_type": "vps_linux",
    "default_target_interface": "auto",
    "default_mtu": 1400,
}


def get_effective_system_settings(db: Session) -> Dict[str, Any]:
    rows = {r.key: r.value for r in db.scalars(select(SystemSetting)).all()}
    allow_reg_raw = rows.get("allow_registration", "false").strip().lower()
    return {
        "site_name": rows.get("site_name") or DEFAULT_SYSTEM_SETTINGS["site_name"],
        "site_subtitle": rows.get("site_subtitle") or DEFAULT_SYSTEM_SETTINGS["site_subtitle"],
        "public_url": rows.get("public_url") or settings.public_url,
        "token_ttl_seconds": int(rows.get("token_ttl_seconds") or settings.token_ttl_seconds),
        "heartbeat_timeout_seconds": int(rows.get("heartbeat_timeout_seconds") or settings.heartbeat_timeout_seconds),
        "default_ip_price_cents": int(rows.get("default_ip_price_cents") or DEFAULT_SYSTEM_SETTINGS["default_ip_price_cents"]),
        "currency": rows.get("currency") or DEFAULT_SYSTEM_SETTINGS["currency"],
        "allow_registration": allow_reg_raw in ("true", "1", "yes", "on"),
        "tunnel_interface_name": rows.get("tunnel_interface_name") or DEFAULT_SYSTEM_SETTINGS["tunnel_interface_name"],
        "default_transport_mode": rows.get("default_transport_mode") or DEFAULT_SYSTEM_SETTINGS["default_transport_mode"],
        "default_adapter_type": rows.get("default_adapter_type") or DEFAULT_SYSTEM_SETTINGS["default_adapter_type"],
        "default_target_interface": rows.get("default_target_interface") or DEFAULT_SYSTEM_SETTINGS["default_target_interface"],
        "default_mtu": int(rows.get("default_mtu") or DEFAULT_SYSTEM_SETTINGS["default_mtu"]),
        "tls_gateway_port": settings.tls_gateway_port,
        "wg_gateway_port": settings.wg_listen_port,
    }


@app.get("/api/v1/system/settings")
def get_system_settings(db: Session = Depends(get_db), user: AdminUser = Depends(require_role("viewer", "operator", "superadmin", "customer"))):
    eff = get_effective_system_settings(db)
    if user.role == "customer":
        return {
            "site_name": eff["site_name"],
            "site_subtitle": eff["site_subtitle"],
            "allow_registration": eff["allow_registration"],
            "currency": eff["currency"],
        }
    return eff


@app.put("/api/v1/system/settings")
def update_system_settings(body: SystemSettingsUpdate, request: Request, db: Session = Depends(get_db), user: AdminUser = Depends(require_role("superadmin"))):
    updates = body.model_dump(exclude_unset=True)
    for k, v in updates.items():
        if v is None:
            continue
        row = db.get(SystemSetting, k)
        val_str = ("true" if v else "false") if isinstance(v, bool) else str(v)
        if row:
            row.value = val_str
            row.updated_at = _utcnow()
        else:
            db.add(SystemSetting(key=k, value=val_str, updated_at=_utcnow()))
    if "public_url" in updates and updates["public_url"]:
        settings.public_url = str(updates["public_url"]).rstrip("/")
    if "token_ttl_seconds" in updates and updates["token_ttl_seconds"] is not None:
        settings.token_ttl_seconds = int(updates["token_ttl_seconds"])
    if "heartbeat_timeout_seconds" in updates and updates["heartbeat_timeout_seconds"] is not None:
        settings.heartbeat_timeout_seconds = int(updates["heartbeat_timeout_seconds"])
    record_audit(db, actor_type="admin", actor_id=user.id, actor_name=user.username, action="system_settings.update", resource_type="system", resource_id="settings", details=updates, ip_address=request.client.host if request.client else None)
    db.commit()
    return get_effective_system_settings(db)


@app.get("/api/v1/system/traffic")
def get_system_traffic(db: Session = Depends(get_db), user: AdminUser = Depends(require_role("viewer", "operator", "superadmin", "customer"))):
    nodes = list(db.scalars(select(Node)).all())
    if user.role == "customer":
        my_node_ids = set(db.scalars(select(IPAddress.assigned_node_id).where(IPAddress.assigned_customer_id == user.customer_id, IPAddress.assigned_node_id.is_not(None))).all())
        nodes = [n for n in nodes if n.id in my_node_ids]
    gw = ACTIVE_TLS_GATEWAY or getattr(app.state, "tls_gateway", None)
    node_rows = []
    total_rx = 0
    total_tx = 0
    for n in nodes:
        rx_b = int(getattr(n, "rx_bytes", 0) or 0)
        tx_b = int(getattr(n, "tx_bytes", 0) or 0)
        if gw is not None and (sess := gw.node_sessions.get(n.id)):
            rx_b = max(rx_b, int(sess.rx_bytes))
            tx_b = max(tx_b, int(sess.tx_bytes))
        total_rx += rx_b
        total_tx += tx_b
        node_rows.append({
            "id": n.id,
            "name": n.name,
            "hostname": n.hostname,
            "status": n.status,
            "rx_bytes": rx_b,
            "tx_bytes": tx_b,
        })
    gw_rx = int(getattr(gw, "total_rx_bytes", 0) or 0) if gw else 0
    gw_tx = int(getattr(gw, "total_tx_bytes", 0) or 0) if gw else 0
    if os.name == "posix" and gw_rx == 0 and gw_tx == 0:
        try:
            tun_name = gw.tun_name if gw else "atyro-tls-gw"
            rx_p = Path(f"/sys/class/net/{tun_name}/statistics/rx_bytes")
            tx_p = Path(f"/sys/class/net/{tun_name}/statistics/tx_bytes")
            if rx_p.exists() and tx_p.exists():
                gw_tx = int(rx_p.read_text().strip() or 0)
                gw_rx = int(tx_p.read_text().strip() or 0)
        except Exception:
            pass
    history = list(TRAFFIC_HISTORY) if user.role != "customer" else []
    if not history:
        now_lbl = _utcnow().strftime("%H:%M:%S")
        rx_val = total_rx if user.role == "customer" else max(total_rx, gw_rx)
        tx_val = total_tx if user.role == "customer" else max(total_tx, gw_tx)
        history = [{"ts": now_lbl, "rx_bytes": rx_val, "tx_bytes": tx_val, "rx_rate_bps": 0, "tx_rate_bps": 0}]
    return {
        "total_rx_bytes": max(total_rx, gw_rx) if user.role != "customer" else total_rx,
        "total_tx_bytes": max(total_tx, gw_tx) if user.role != "customer" else total_tx,
        "gateway_rx_bytes": gw_rx if user.role != "customer" else total_rx,
        "gateway_tx_bytes": gw_tx if user.role != "customer" else total_tx,
        "history": history,
        "nodes": node_rows,
    }


@app.patch("/api/v1/user/my-ips/{ip_id}", response_model=IPAddressOut)
def user_update_my_ip(
    ip_id: str,
    body: IPAddressUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: AdminUser = Depends(require_role("customer", "operator", "superadmin")),
):
    ip_obj = db.get(IPAddress, ip_id)
    if not ip_obj:
        raise HTTPException(status_code=404, detail="IP address not found")
    if user.role == "customer" and ip_obj.assigned_customer_id != user.customer_id:
        raise HTTPException(status_code=403, detail="You can only manage your own assigned IPv4s")
    if body.allocation_notes is not None:
        ip_obj.allocation_notes = body.allocation_notes
    ip_obj.version += 1
    record_audit(
        db,
        actor_type=user.role,
        actor_id=user.id,
        actor_name=user.username,
        action="user.ip_update",
        resource_type="ip_address",
        resource_id=ip_obj.id,
        details={"allocation_notes": body.allocation_notes},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    db.refresh(ip_obj)
    return ip_obj


@app.post("/api/v1/deployments/batch")
def create_batch_deployment(
    body: BatchDeployRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(require_role("superadmin", "operator")),
):
    ip_list: list[IPAddress] = []
    if body.ip_ids:
        ip_list = list(db.scalars(select(IPAddress).where(IPAddress.id.in_(body.ip_ids)).order_by(IPAddress.ip_address.asc())).all())
        if len(ip_list) != len(set(body.ip_ids)):
            raise HTTPException(status_code=404, detail="One or more selected IP IDs not found")
    elif body.subnet_cidr:
        try:
            sub_net = ipaddress.ip_network(body.subnet_cidr.strip(), strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid subnet CIDR: {exc}")
        target_ips = [str(sub_net.network_address)] if sub_net.prefixlen == 32 else [str(h) for h in sub_net.hosts()]
        if not target_ips:
            target_ips = [str(sub_net.network_address)]
        q = select(IPAddress).where(IPAddress.ip_address.in_(target_ips), IPAddress.status == "available")
        if body.pool_id:
            q = q.where(IPAddress.pool_id == body.pool_id)
        ip_list = list(db.scalars(q.order_by(IPAddress.ip_address.asc())).all())
    elif body.pool_id and body.subnet_prefix:
        pool = db.get(IPPool, body.pool_id)
        if not pool:
            raise HTTPException(status_code=404, detail="Pool not found")
        parent_net = ipaddress.ip_network(pool.cidr, strict=False)
        if body.subnet_prefix < parent_net.prefixlen:
            raise HTTPException(status_code=400, detail=f"Target /{body.subnet_prefix} cannot be larger than pool /{parent_net.prefixlen}")
        pool_ips_by_addr = {ip_o.ip_address: ip_o for ip_o in db.scalars(select(IPAddress).where(IPAddress.pool_id == pool.id)).all()}
        chosen_ips: list[IPAddress] = []
        for sub in parent_net.subnets(new_prefix=body.subnet_prefix):
            hosts = [str(sub.network_address)] if sub.prefixlen == 32 else [str(h) for h in sub.hosts()]
            if hosts and all((h in pool_ips_by_addr and pool_ips_by_addr[h].status == "available") for h in hosts):
                chosen_ips = [pool_ips_by_addr[h] for h in hosts]
                break
        if not chosen_ips:
            raise HTTPException(status_code=409, detail=f"No completely free /{body.subnet_prefix} block available in {pool.cidr}")
        ip_list = chosen_ips
    elif body.pool_id:
        stmt = select(IPAddress).where(IPAddress.pool_id == body.pool_id, IPAddress.status == "available").order_by(IPAddress.ip_address.asc())
        if body.count:
            stmt = stmt.limit(body.count)
        ip_list = list(db.scalars(stmt).all())
    else:
        raise HTTPException(status_code=400, detail="Provide ip_ids, subnet_cidr, or pool_id")

    if not ip_list:
        raise HTTPException(status_code=409, detail="No available unpingable IPv4s found for batch deployment")
    for ip_o in ip_list:
        if ip_o.status not in ("available", "released"):
            raise HTTPException(status_code=409, detail=f"IP {ip_o.ip_address} is '{ip_o.status}' (must be available)")

    first_res = create_deployment_and_token(
        db,
        ip_id=ip_list[0].id,
        node_id=body.node_id,
        customer_id=body.customer_id,
        transport_mode=body.transport_mode,
        target_interface=body.target_interface,
        dry_run=body.dry_run,
        confirm_provider_routing=body.confirm_provider_routing,
        token_ttl_seconds=body.token_ttl_seconds,
        admin=admin,
        client_ip=request.client.host if request.client else None,
        base_url=str(request.base_url).rstrip("/"),
    )
    node = db.get(Node, first_res["node_id"])
    old_adapter = node.adapter_type if node else "vps_linux"
    if node and (not body.node_id or body.node_id == "auto"):
        node.adapter_type = body.adapter_type

    deployed_ips = [ip_list[0].ip_address]
    first_dep = db.get(Deployment, first_res["deployment_id"])
    snap_json = first_dep.config_snapshot_json if first_dep else "{}"
    for extra_ip in ip_list[1:]:
        extra_ip.status = "deployed"
        extra_ip.assigned_node_id = node.id
        extra_ip.assigned_customer_id = body.customer_id
        extra_ip.version += 1
        dep_extra = Deployment(
            ip_id=extra_ip.id,
            node_id=node.id,
            customer_id=body.customer_id,
            status="pending_token",
            transport_requested=body.transport_mode,
            wg_endpoint=first_dep.wg_endpoint if first_dep else settings.wg_public_endpoint,
            tls_endpoint=first_dep.tls_endpoint if first_dep else settings.tls_gateway_public_endpoint,
            config_snapshot_json=snap_json,
            dry_run=body.dry_run,
            created_by=admin.username,
        )
        db.add(dep_extra)
        deployed_ips.append(extra_ip.ip_address)

    if node:
        first_res["install_command"] = first_res["install_command"].replace(
            f"--adapter {old_adapter}",
            f"--adapter {body.adapter_type}",
        )
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="deployment.batch_create",
        resource_type="node",
        resource_id=node.id if node else first_res["node_id"],
        details={"ip_addresses": deployed_ips, "count": len(deployed_ips), "target_interface": body.target_interface},
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    first_res["ip_addresses"] = deployed_ips
    first_res["ip_address"] = f"{deployed_ips[0]} (+{len(deployed_ips)-1} more)" if len(deployed_ips) > 1 else deployed_ips[0]
    first_res["count"] = len(deployed_ips)
    return first_res


@app.get("/api/v1/user/my-ips")
def user_my_ips(db: Session = Depends(get_db), user: AdminUser = Depends(require_role("customer", "viewer", "operator", "superadmin"))):
    cust = db.get(Customer, user.customer_id) if user.customer_id else None
    if user.role == "customer" and not cust:
        raise HTTPException(status_code=404, detail="Customer profile not found")
    ip_q = select(IPAddress)
    dep_q = select(Deployment)
    if user.role == "customer":
        ip_q = ip_q.where(IPAddress.assigned_customer_id == cust.id)
        dep_q = dep_q.where(Deployment.customer_id == cust.id)
    ips = list(db.scalars(ip_q.order_by(IPAddress.ip_address.asc())).all())
    deps = list(db.scalars(dep_q.order_by(Deployment.created_at.desc())).all())
    node_ids = {i.assigned_node_id for i in ips if i.assigned_node_id} | {d.node_id for d in deps if d.node_id}
    nodes = list(db.scalars(select(Node).where(Node.id.in_(node_ids))).all()) if node_ids else []
    gw = ACTIVE_TLS_GATEWAY
    if gw is not None:
        for n in nodes:
            if sess := gw.node_sessions.get(n.id):
                n.rx_bytes = max(int(getattr(n, "rx_bytes", 0) or 0), int(sess.rx_bytes))
                n.tx_bytes = max(int(getattr(n, "tx_bytes", 0) or 0), int(sess.tx_bytes))
    pools = list(db.scalars(select(IPPool)).all())
    provs = list(db.scalars(select(Provider)).all())
    return {
        "customer": CustomerOut.model_validate(cust).model_dump() if cust else None,
        "ips": [IPAddressOut.model_validate(i).model_dump() for i in ips],
        "nodes": [NodeOut.model_validate(n).model_dump() for n in nodes],
        "deployments": [DeploymentOut.model_validate(d).model_dump() for d in deps],
        "pools": [IPPoolOut.model_validate(p).model_dump() for p in pools],
        "providers": [ProviderOut.model_validate(pr).model_dump() for pr in provs],
    }


@app.get("/api/v1/system/interfaces")
def list_gateway_interfaces(_: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer"))):
    """Return live network interfaces on the Gateway/Controller VPS for pool uplink selection."""
    if os.name != "posix" or not shutil.which("ip"):
        return []
    try:
        out = subprocess.check_output(["ip", "-j", "-4", "addr", "show"], text=True)
        raw = json.loads(out)
        ifaces = []
        for item in raw:
            name = item.get("ifname", "")
            if not name or name in ("lo", "atyro-tls-gw", "wg-atyro-gw"):
                continue
            ips = [f"{a['local']}/{a['prefixlen']}" for a in item.get("addr_info", []) if a.get("family") == "inet"]
            ifaces.append({"name": name, "state": item.get("operstate", "UNKNOWN"), "ips": ips})
        return ifaces
    except Exception:
        return []


@app.get("/api/v1/system/summary")
def dashboard_summary(db: Session = Depends(get_db), _: AdminUser = Depends(require_role("superadmin", "operator", "auditor", "viewer"))):
    return {
        "total_ips": db.scalar(select(func.count(IPAddress.id))) or 0,
        "available_ips": db.scalar(select(func.count(IPAddress.id)).where(IPAddress.status == "available")) or 0,
        "deployed_ips": db.scalar(select(func.count(IPAddress.id)).where(IPAddress.status == "deployed")) or 0,
        "reserved_ips": db.scalar(select(func.count(IPAddress.id)).where(IPAddress.status == "reserved")) or 0,
        "providers": db.scalar(select(func.count(Provider.id))) or 0,
        "pools": db.scalar(select(func.count(IPPool.id))) or 0,
        "customers": db.scalar(select(func.count(Customer.id))) or 0,
        "nodes_total": db.scalar(select(func.count(Node.id))) or 0,
        "nodes_online": db.scalar(select(func.count(Node.id)).where(Node.status == "online")) or 0,
        "deployments_active": db.scalar(select(func.count(Deployment.id)).where(Deployment.status == "active")) or 0,
        "monthly_revenue_cents": db.scalar(select(func.sum(IPAddress.monthly_price_cents)).where(IPAddress.status == "deployed")) or 0,
    }


@app.get("/api/v1/system/audit-logs")
def list_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    _: AdminUser = Depends(require_role("superadmin", "operator", "auditor")),
):
    logs = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(min(limit, 500))).all()
    return [
        {
            "id": l.id,
            "actor_type": l.actor_type,
            "actor_name": l.actor_name,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "details": json.loads(l.details_json or "{}"),
            "ip_address": l.ip_address,
            "created_at": l.created_at.isoformat(),
        }
        for l in logs
    ]


@app.get("/api/v1/system/backups")
def list_backups(db: Session = Depends(get_db), _: AdminUser = Depends(require_role("superadmin", "auditor"))):
    rows = db.scalars(select(SystemBackup).order_by(SystemBackup.created_at.desc())).all()
    return [
        {"id": b.id, "filename": b.filename, "size_bytes": b.size_bytes, "sha256": b.sha256, "encrypted": b.encrypted, "created_at": b.created_at.isoformat()}
        for b in rows
    ]


@app.post("/api/v1/system/backups")
def trigger_backup(db: Session = Depends(get_db), admin: AdminUser = Depends(require_role("superadmin"))):
    rec = create_encrypted_backup(db, created_by=admin.username)
    record_audit(
        db,
        actor_type="admin",
        actor_id=admin.id,
        actor_name=admin.username,
        action="system.backup",
        resource_type="system_backup",
        resource_id=rec.id,
        details={"filename": rec.filename, "sha256": rec.sha256},
    )
    db.commit()
    return {"id": rec.id, "filename": rec.filename, "size_bytes": rec.size_bytes, "sha256": rec.sha256, "created_at": rec.created_at.isoformat()}


# =============================================================================
# 9. BACKGROUND WORKER
# =============================================================================


def run_worker_cycle(db: Session) -> dict[str, int]:
    now = _utcnow()
    try:
        expire_shareipv4_cycle(db)
    except Exception as exc:
        logger.warning("ShareIPv4 expiry cycle failed: %s", exc)
    cutoff = now - datetime.timedelta(seconds=settings.heartbeat_timeout_seconds)
    stale_nodes = 0
    for node in db.scalars(select(Node).where(Node.status == "online")).all():
        hb = node.last_heartbeat_at
        if hb is None:
            continue
        if hb.tzinfo is None:
            hb = hb.replace(tzinfo=datetime.timezone.utc)
        if hb < cutoff:
            node.status = "offline"
            stale_nodes += 1
            record_audit(
                db,
                actor_type="system",
                actor_id="worker",
                actor_name="atyro-worker",
                action="node.heartbeat_timeout",
                resource_type="node",
                resource_id=node.id,
                details={"last_heartbeat_at": hb.isoformat()},
            )

    expired_tokens = 0
    for tok in db.scalars(select(EnrollmentToken).where(EnrollmentToken.used_at.is_(None), EnrollmentToken.revoked_at.is_(None))).all():
        exp = tok.expires_at if tok.expires_at.tzinfo else tok.expires_at.replace(tzinfo=datetime.timezone.utc)
        if now > exp:
            tok.revoked_at = now
            expired_tokens += 1
            if tok.deployment and tok.deployment.status == "pending_token":
                tok.deployment.status = "failed"
                tok.deployment.error_message = "Enrollment token expired"
                ip_obj = db.get(IPAddress, tok.ip_id)
                if ip_obj and ip_obj.status == "reserved":
                    ip_obj.status = "available"
                    ip_obj.assigned_node_id = None
                    ip_obj.version += 1
    # Auto-expire IPs & enforce bandwidth quota
    expired_or_over = 0
    for ip_o in db.scalars(select(IPAddress).where(IPAddress.status.in_(("deployed", "reserved")))).all():
        reason = None
        if ip_o.expires_at:
            exp_t = ip_o.expires_at if ip_o.expires_at.tzinfo else ip_o.expires_at.replace(tzinfo=datetime.timezone.utc)
            if now > exp_t:
                reason = "IP expired"
        if not reason and ip_o.bandwidth_limit_gb and ip_o.assigned_node_id:
            nd = db.get(Node, ip_o.assigned_node_id)
            if nd and ((nd.rx_bytes or 0) + (nd.tx_bytes or 0)) >= ip_o.bandwidth_limit_gb * (1024 ** 3):
                reason = f"Bandwidth quota ({ip_o.bandwidth_limit_gb} GB) exceeded"
        if reason:
            expired_or_over += 1
            for old_rb in db.scalars(select(Deployment).where(Deployment.ip_id == ip_o.id, Deployment.status == "rolled_back")).all():
                db.delete(old_rb)
            db.flush()
            for dep in db.scalars(select(Deployment).where(Deployment.ip_id == ip_o.id, Deployment.status.in_(("pending_token", "enrolling", "configuring", "active")))).all():
                dep.status = "rolled_back"
                dep.rolled_back_at = now
                dep.error_message = reason
                if ACTIVE_TLS_GATEWAY is not None:
                    ACTIVE_TLS_GATEWAY.revoke_ip(dep.node_id, ip_o.ip_address)
            ip_o.status = "available"
            ip_o.assigned_customer_id = None
            ip_o.assigned_node_id = None
            ip_o.expires_at = None
            ip_o.released_at = now
            ip_o.version += 1
    db.commit()
    # Reconcile only after the worker transaction is committed. The reconciler uses
    # a ruleset signature to avoid rewriting nftables when nothing has changed.
    try:
        reconcile_shareipv4(db)
    except Exception as exc:
        logger.warning("ShareIPv4 gateway reconciliation failed: %s", exc)
    return {"stale_nodes_marked": stale_nodes, "expired_tokens_cleaned": expired_tokens, "expired_or_quota_released": expired_or_over}


# =============================================================================
# 10. GATEWAY LAYER-3 TUNNELING (WIREGUARD + TCP/TLS 1.3 TUN SERVER)
# =============================================================================

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


def open_linux_tun(ifname: str, mtu: int = 1380) -> int:
    import fcntl

    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    ifr = struct.pack("16sH", ifname.encode("ascii"), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    subprocess.run(["ip", "link", "set", "dev", ifname, "mtu", str(mtu), "up"], check=True)
    subprocess.run(["ip", "address", "replace", f"{settings.wg_gateway_tunnel_ip}/16", "dev", ifname], check=False)
    subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], capture_output=True)
    subprocess.run(["sysctl", "-w", f"net.ipv4.conf.{ifname}.rp_filter=2"], capture_output=True)
    if shutil.which("iptables"):
        if subprocess.run(["iptables", "-t", "mangle", "-C", "FORWARD", "-o", ifname, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"], capture_output=True).returncode != 0:
            subprocess.run(["iptables", "-t", "mangle", "-A", "FORWARD", "-o", ifname, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"], capture_output=True)
        if subprocess.run(["iptables", "-t", "mangle", "-C", "FORWARD", "-i", ifname, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"], capture_output=True).returncode != 0:
            subprocess.run(["iptables", "-t", "mangle", "-A", "FORWARD", "-i", ifname, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"], capture_output=True)
    # Allow forwarding for the TUN gateway even when Docker/UFW/nftables sets FORWARD policy to DROP
    if shutil.which("iptables"):
        for args in (["-i", ifname, "-j", "ACCEPT"], ["-o", ifname, "-j", "ACCEPT"]):
            if subprocess.run(["iptables", "-C", "FORWARD", *args], capture_output=True).returncode != 0:
                subprocess.run(["iptables", "-I", "FORWARD", "1", *args], capture_output=True)
    if shutil.which("nft"):
        subprocess.run(["nft", "add", "table", "inet", "atyro_gw"], capture_output=True)
        subprocess.run(["nft", "flush", "table", "inet", "atyro_gw"], capture_output=True)
        subprocess.run(["nft", "add", "chain", "inet", "atyro_gw", "forward", "{ type filter hook forward priority -10 ; policy accept ; }"], capture_output=True)
        subprocess.run(["nft", "add", "rule", "inet", "atyro_gw", "forward", "iifname", ifname, "accept"], capture_output=True)
        subprocess.run(["nft", "add", "rule", "inet", "atyro_gw", "forward", "oifname", ifname, "accept"], capture_output=True)
    return fd


class WireGuardGatewayManager:
    def __init__(self, interface: str = "wg-atyro-gw", listen_port: int = 51820, dry_run: bool = False):
        self.interface = interface
        self.listen_port = listen_port
        self.dry_run = dry_run

    def _run(self, cmd: List[str]) -> str:
        if self.dry_run:
            return f"[DRY-RUN] {' '.join(cmd)}"
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()

    def ensure_interface(self, private_key_path: str, gateway_tunnel_ip: str = "10.250.0.1/16") -> bool:
        if os.name != "posix" or not shutil.which("wg"):
            return False
        try:
            if not Path(f"/sys/class/net/{self.interface}").exists():
                res = subprocess.run(["ip", "link", "add", "dev", self.interface, "type", "wireguard"], capture_output=True, text=True)
                if res.returncode != 0 and not Path(f"/sys/class/net/{self.interface}").exists():
                    logger.info("WireGuard kernel interface %s unavailable (%s); TCP/TLS 443 gateway active.", self.interface, res.stderr.strip())
                    return False
            self._run(["wg", "set", self.interface, "listen-port", str(self.listen_port), "private-key", private_key_path])
            self._run(["ip", "address", "replace", gateway_tunnel_ip, "dev", self.interface])
            self._run(["ip", "link", "set", "up", "dev", self.interface])
            subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], capture_output=True)
            return True
        except Exception as exc:
            logger.info("Gateway WG interface skipped (%s); TCP/TLS 443 gateway active.", exc)
            return False

    def sync_peer(self, wg_public_key: str, tunnel_ip: str, assigned_public_ips: List[str]) -> List[str]:
        if os.name != "posix" or not shutil.which("wg") or not Path(f"/sys/class/net/{self.interface}").exists():
            return []
        allowed_ips = ",".join([f"{tunnel_ip}/32"] + [f"{ip}/32" for ip in assigned_public_ips])
        out = [self._run(["wg", "set", self.interface, "peer", wg_public_key, "allowed-ips", allowed_ips])]
        for pub_ip in assigned_public_ips:
            out.append(self._run(["ip", "route", "replace", f"{pub_ip}/32", "dev", self.interface]))
        return out

    def remove_peer(self, wg_public_key: str | None, assigned_public_ips: List[str]) -> None:
        if os.name != "posix" or not shutil.which("wg"):
            return
        for pub_ip in assigned_public_ips:
            subprocess.run(["ip", "route", "del", f"{pub_ip}/32", "dev", self.interface], capture_output=True)
        if wg_public_key:
            subprocess.run(["wg", "set", self.interface, "peer", wg_public_key, "remove"], capture_output=True)


TRAFFIC_HISTORY: deque = deque(maxlen=30)


class ClientSession:
    def __init__(self, node_id: str, allowed_ips: set[str], writer: asyncio.StreamWriter):
        self.node_id = node_id
        self.allowed_ips = allowed_ips
        self.writer = writer
        self.rx_bytes: int = 0
        self.tx_bytes: int = 0

    def send_frame(self, frame: TunnelFrame) -> None:
        self.writer.write(frame.encode())


class Layer3TLSGateway:
    def __init__(self, host: str = "0.0.0.0", port: int = 443, cert_path: str = "./data/certs/server.crt", key_path: str = "./data/certs/server.key", tun_name: str = "atyro-tls-gw"):
        self.host = host
        self.port = port
        self.cert_path = cert_path
        self.key_path = key_path
        self.tun_name = tun_name
        self.tun_fd: Optional[int] = None
        self.ip_to_session: Dict[str, ClientSession] = {}
        self.node_sessions: Dict[str, ClientSession] = {}
        self.total_rx_bytes: int = 0
        self.total_tx_bytes: int = 0
        self._last_sample_rx: int = 0
        self._last_sample_tx: int = 0
        self._last_sample_ts: float = time.monotonic()

    def _authenticate_node(self, node_id: str, tunnel_secret: str) -> set[str] | None:
        with SessionLocal() as db:
            node = db.get(Node, node_id)
            if not node or node.status == "revoked" or not verify_node_secret(node, tunnel_secret):
                return None
            rows = db.scalars(
                select(IPAddress.ip_address)
                .join(Deployment, Deployment.ip_id == IPAddress.id)
                .where(Deployment.node_id == node.id, Deployment.status.in_(("configuring", "active")))
            ).all()
            allowed = set(rows)
            allowed.add(node.tunnel_ip)
            node.status = "online"
            node.active_transport = "tcp_tls"
            node.last_heartbeat_at = _utcnow()
            db.commit()
            return allowed

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if hasattr(socket, "TCP_QUICKACK"):
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
            except OSError:
                pass
        buf = bytearray()
        session: Optional[ClientSession] = None
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                if sock is not None and hasattr(socket, "TCP_QUICKACK"):
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
                    except OSError:
                        pass
                buf.extend(chunk)
                while True:
                    frame = TunnelFrame.decode_from_buffer(buf)
                    if frame is None:
                        break
                    if session is None:
                        if frame.frame_type != FrameType.AUTH:
                            writer.write(make_json_frame(FrameType.AUTH_ERR, {"error": "AUTH required"}).encode())
                            await writer.drain()
                            return
                        auth_data = json.loads(frame.payload.decode("utf-8"))
                        allowed_ips = self._authenticate_node(auth_data.get("node_id", ""), auth_data.get("tunnel_secret", ""))
                        if allowed_ips is None:
                            writer.write(make_json_frame(FrameType.AUTH_ERR, {"error": "Unauthorized"}).encode())
                            await writer.drain()
                            return
                        session = ClientSession(auth_data["node_id"], allowed_ips, writer)
                        self.node_sessions[session.node_id] = session
                        for ip_s in allowed_ips:
                            self.ip_to_session[ip_s] = session
                            if self.tun_fd is not None and ip_s != settings.wg_gateway_tunnel_ip:
                                subprocess.run(["ip", "route", "replace", f"{ip_s}/32", "dev", self.tun_name], check=False)
                                self._sync_pool_uplink(ip_s, add=True)
                        writer.write(make_json_frame(FrameType.AUTH_OK, {"node_id": session.node_id, "allowed_ips": sorted(allowed_ips)}).encode())
                        await writer.drain()
                    elif frame.frame_type == FrameType.PING:
                        writer.write(TunnelFrame(FrameType.PONG, frame.payload).encode())
                        await writer.drain()
                    elif frame.frame_type == FrameType.DATA:
                        if is_packet_allowed_for_node(frame.payload, session.allowed_ips, "egress") and self.tun_fd is not None:
                            try:
                                os.write(self.tun_fd, frame.payload)
                                pkt_len = len(frame.payload)
                                session.tx_bytes += pkt_len
                                self.total_tx_bytes += pkt_len
                            except BlockingIOError:
                                pass
        except Exception as exc:
            logger.debug("TLS L3 client error: %s", exc)
        finally:
            if session:
                if self.node_sessions.get(session.node_id) is session:
                    self.node_sessions.pop(session.node_id, None)
                for ip_s in list(session.allowed_ips):
                    if self.ip_to_session.get(ip_s) is session:
                        self.ip_to_session.pop(ip_s, None)
            writer.close()

    def _sync_pool_uplink(self, ip_address: str, add: bool = True) -> None:
        if os.name != "posix":
            return
        with SessionLocal() as db:
            ip_obj = db.scalar(select(IPAddress).where(IPAddress.ip_address == ip_address))
            iface = ip_obj.pool.uplink_interface if (ip_obj and ip_obj.pool) else "auto"
            if not iface or iface == "auto":
                try:
                    out = subprocess.check_output(["ip", "-4", "route", "show", "default"], text=True)
                    parts = out.split()
                    if "dev" in parts:
                        iface = parts[parts.index("dev") + 1]
                except Exception:
                    iface = None
            if add:
                # Ensure table 250 overrides 'local' (pref 0 -> pref 100) so IPs bound on Gateway NICs still route into atyro-tls-gw
                rules_out = subprocess.run(["ip", "rule", "show"], capture_output=True, text=True).stdout
                if "0:\tfrom all lookup local" in rules_out or "0:      from all lookup local" in rules_out:
                    subprocess.run(["ip", "rule", "add", "pref", "100", "lookup", "local"], capture_output=True)
                    subprocess.run(["ip", "rule", "del", "pref", "0", "lookup", "local"], capture_output=True)
                subprocess.run(["ip", "route", "replace", f"{ip_address}/32", "dev", self.tun_name, "table", "250"], capture_output=True)
                subprocess.run(["ip", "rule", "del", "pref", "50", "to", f"{ip_address}/32", "lookup", "250"], capture_output=True)
                subprocess.run(["ip", "rule", "add", "pref", "50", "to", f"{ip_address}/32", "lookup", "250"], capture_output=True)
                if iface and iface != "auto":
                    subprocess.run(["sysctl", "-w", f"net.ipv4.conf.{iface}.rp_filter=2"], capture_output=True)
                    subprocess.run(["sysctl", "-w", f"net.ipv4.conf.{iface}.proxy_arp=1"], capture_output=True)
                    subprocess.run(["ip", "neigh", "replace", "proxy", ip_address, "dev", iface], capture_output=True)
            else:
                subprocess.run(["ip", "rule", "del", "pref", "50", "to", f"{ip_address}/32", "lookup", "250"], capture_output=True)
                subprocess.run(["ip", "route", "del", f"{ip_address}/32", "dev", self.tun_name, "table", "250"], capture_output=True)
                if iface and iface != "auto":
                    subprocess.run(["ip", "neigh", "del", "proxy", ip_address, "dev", iface], capture_output=True)

    def revoke_ip(self, node_id: str, ip_address: str) -> None:
        """Immediately revoke an IP from active TLS session and kernel route on rollback."""
        if os.name == "posix":
            subprocess.run(["ip", "route", "del", f"{ip_address}/32", "dev", self.tun_name], capture_output=True)
            self._sync_pool_uplink(ip_address, add=False)
        session = self.node_sessions.get(node_id)
        if session:
            session.allowed_ips.discard(ip_address)
            if self.ip_to_session.get(ip_address) is session:
                self.ip_to_session.pop(ip_address, None)
            try:
                session.send_frame(make_json_frame(FrameType.ROUTE_SYNC, {"action": "remove_ip", "ip": ip_address}))
            except Exception:
                pass

    def _on_tun_readable(self) -> None:
        if self.tun_fd is None:
            return
        while True:
            try:
                pkt = os.read(self.tun_fd, 65535)
            except BlockingIOError:
                break
            parsed = parse_ipv4_packet_ips(pkt)
            if parsed and (session := self.ip_to_session.get(parsed[1])):
                if is_packet_allowed_for_node(pkt, session.allowed_ips, "ingress"):
                    try:
                        session.send_frame(TunnelFrame(FrameType.DATA, pkt))
                        pkt_len = len(pkt)
                        session.rx_bytes += pkt_len
                        self.total_rx_bytes += pkt_len
                    except Exception:
                        pass

    async def _traffic_sampler_loop(self) -> None:
        while True:
            await asyncio.sleep(5)
            now_mono = time.monotonic()
            dt = max(1.0, now_mono - self._last_sample_ts)
            rx_now = self.total_rx_bytes
            tx_now = self.total_tx_bytes
            rx_rate = max(0.0, (rx_now - self._last_sample_rx) / dt)
            tx_rate = max(0.0, (tx_now - self._last_sample_tx) / dt)
            self._last_sample_rx = rx_now
            self._last_sample_tx = tx_now
            self._last_sample_ts = now_mono
            TRAFFIC_HISTORY.append({
                "ts": _utcnow().strftime("%H:%M:%S"),
                "rx_bytes": rx_now,
                "tx_bytes": tx_now,
                "rx_rate_bps": round(rx_rate, 1),
                "tx_rate_bps": round(tx_rate, 1),
            })
            if self.node_sessions:
                try:
                    with SessionLocal() as db:
                        changed = False
                        for nid, sess in list(self.node_sessions.items()):
                            if sess.rx_bytes > 0 or sess.tx_bytes > 0:
                                node = db.get(Node, nid)
                                if node:
                                    if sess.rx_bytes > (node.rx_bytes or 0):
                                        node.rx_bytes = sess.rx_bytes
                                        changed = True
                                    if sess.tx_bytes > (node.tx_bytes or 0):
                                        node.tx_bytes = sess.tx_bytes
                                        changed = True
                        if changed:
                            db.commit()
                except Exception:
                    pass

    async def start(self, open_tun: bool = True) -> None:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_ctx.load_cert_chain(certfile=self.cert_path, keyfile=self.key_path)
        if open_tun and os.name == "posix" and Path("/dev/net/tun").exists():
            if self.tun_fd is None:
                self.tun_fd = open_linux_tun(self.tun_name)
                asyncio.get_running_loop().add_reader(self.tun_fd, self._on_tun_readable)
            with SessionLocal() as db:
                active_ips = db.scalars(
                    select(IPAddress.ip_address)
                    .join(Deployment, Deployment.ip_id == IPAddress.id)
                    .where(Deployment.status.in_(("configuring", "active")))
                ).all()
                for ip_s in active_ips:
                    subprocess.run(["ip", "route", "replace", f"{ip_s}/32", "dev", self.tun_name], check=False)
                    self._sync_pool_uplink(ip_s, add=True)
        sampler_task = asyncio.create_task(self._traffic_sampler_loop())
        server = await asyncio.start_server(self.handle_client, self.host, self.port, ssl=ssl_ctx, reuse_address=True)
        logger.info("Atyro Layer-3 TLS Gateway listening on %s:%s", self.host, self.port)
        try:
            async with server:
                await server.serve_forever()
        finally:
            sampler_task.cancel()
            self.close()

    def close(self) -> None:
        if self.tun_fd is not None:
            try:
                asyncio.get_running_loop().remove_reader(self.tun_fd)
            except Exception:
                pass
            try:
                os.close(self.tun_fd)
            except OSError:
                pass
            self.tun_fd = None


# =============================================================================
# 11. NODE AGENT: FIREWALL SAFETY, ADAPTERS, TRANSPORT MANAGER & DIAGNOSTICS
# =============================================================================


@dataclass
class FirewallPlan:
    backend: str
    commands: List[List[str]] = field(default_factory=list)
    rollback_commands: List[List[str]] = field(default_factory=list)


class SafeFirewallManager:
    TABLE_NAME = "atyro_isolation"

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.backend = "nft" if shutil.which("nft") else "iptables"

    def build_plan(self, *, assigned_ip: str, tunnel_iface: str, customer_vrf_id: int, ssh_port: int = 22) -> FirewallPlan:
        if self.backend == "nft":
            cmds = [
                ["nft", "add", "table", "inet", self.TABLE_NAME],
                ["nft", "add", "chain", "inet", self.TABLE_NAME, "atyro_input", "{ type filter hook input priority 10 ; policy accept ; }"],
                ["nft", "add", "chain", "inet", self.TABLE_NAME, "atyro_output", "{ type filter hook output priority 10 ; policy accept ; }"],
                ["nft", "add", "rule", "inet", self.TABLE_NAME, "atyro_input", "tcp", "dport", str(ssh_port), "accept"],
                ["nft", "add", "rule", "inet", self.TABLE_NAME, "atyro_input", "iifname", "tailscale0", "accept"],
                ["nft", "add", "rule", "inet", self.TABLE_NAME, "atyro_input", "iifname", "docker0", "accept"],
                ["nft", "add", "rule", "inet", self.TABLE_NAME, "atyro_input", "iifname", tunnel_iface, "ip", "daddr", "!=", assigned_ip, "drop"],
                ["nft", "add", "rule", "inet", self.TABLE_NAME, "atyro_output", "oifname", tunnel_iface, "ip", "saddr", "!=", assigned_ip, "drop"],
                ["nft", "add", "rule", "inet", self.TABLE_NAME, "atyro_output", "oifname", tunnel_iface, "meta", "mark", "set", str(customer_vrf_id)],
            ]
            return FirewallPlan(backend="nft", commands=cmds, rollback_commands=[["nft", "delete", "table", "inet", self.TABLE_NAME]])

        cmds = [
            ["iptables", "-N", "ATYRO_INPUT"],
            ["iptables", "-N", "ATYRO_OUTPUT"],
            ["iptables", "-C", "INPUT", "-j", "ATYRO_INPUT"],
            ["iptables", "-C", "OUTPUT", "-j", "ATYRO_OUTPUT"],
            ["iptables", "-A", "ATYRO_INPUT", "-p", "tcp", "--dport", str(ssh_port), "-j", "ACCEPT"],
            ["iptables", "-A", "ATYRO_INPUT", "-i", "tailscale0", "-j", "ACCEPT"],
            ["iptables", "-A", "ATYRO_INPUT", "-i", "docker0", "-j", "ACCEPT"],
            ["iptables", "-A", "ATYRO_INPUT", "-i", tunnel_iface, "!", "-d", f"{assigned_ip}/32", "-j", "DROP"],
            ["iptables", "-A", "ATYRO_OUTPUT", "-o", tunnel_iface, "!", "-s", f"{assigned_ip}/32", "-j", "DROP"],
        ]
        rollback = [
            ["iptables", "-D", "INPUT", "-j", "ATYRO_INPUT"],
            ["iptables", "-D", "OUTPUT", "-j", "ATYRO_OUTPUT"],
            ["iptables", "-F", "ATYRO_INPUT"],
            ["iptables", "-F", "ATYRO_OUTPUT"],
            ["iptables", "-X", "ATYRO_INPUT"],
            ["iptables", "-X", "ATYRO_OUTPUT"],
        ]
        return FirewallPlan(backend="iptables", commands=cmds, rollback_commands=rollback)

    def apply(self, plan: FirewallPlan) -> List[str]:
        executed = []
        for cmd in plan.commands:
            cmd_str = " ".join(cmd)
            assert "flush ruleset" not in cmd_str and "iptables -F\n" not in cmd_str
            if self.dry_run:
                executed.append(f"[DRY-RUN] {cmd_str}")
                continue
            if self.backend == "iptables" and cmd[1] == "-C":
                if subprocess.run(cmd, capture_output=True).returncode != 0:
                    subprocess.run([cmd[0], "-I", cmd[2], "1", "-j", cmd[4]], check=False)
                executed.append(cmd_str)
                continue
            subprocess.run(cmd, capture_output=True, check=False)
            executed.append(cmd_str)
        return executed


@dataclass
class NetworkApplyResult:
    success: bool
    commands_executed: List[str] = field(default_factory=list)
    rollback_commands: List[List[str]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    error: str | None = None


class BaseAdapter(ABC):
    adapter_name: str = "base"

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run

    def _exec(self, cmd: List[str]) -> str:
        cmd_str = " ".join(cmd)
        if self.dry_run:
            return f"[DRY-RUN] {cmd_str}"
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()

    @abstractmethod
    def pre_flight_checks(self, network_config: Dict[str, Any]) -> List[str]:
        ...

    @abstractmethod
    def build_network_commands(
        self, *, assigned_ip: str, tunnel_iface: str, gateway_tunnel_ip: str, network_config: Dict[str, Any]
    ) -> tuple[List[List[str]], List[List[str]]]:
        ...

    def apply_network(
        self, *, assigned_ip: str, tunnel_iface: str, gateway_tunnel_ip: str, network_config: Dict[str, Any]
    ) -> NetworkApplyResult:
        warnings = self.pre_flight_checks(network_config)
        apply_cmds, rollback_cmds = self.build_network_commands(
            assigned_ip=assigned_ip, tunnel_iface=tunnel_iface, gateway_tunnel_ip=gateway_tunnel_ip, network_config=network_config
        )
        executed = []
        try:
            for cmd in apply_cmds:
                executed.append(self._exec(cmd))
            return NetworkApplyResult(success=True, commands_executed=executed, rollback_commands=rollback_cmds, warnings=warnings)
        except Exception as exc:
            return NetworkApplyResult(success=False, commands_executed=executed, rollback_commands=rollback_cmds, warnings=warnings, error=str(exc))


class LinuxVPSAdapter(BaseAdapter):
    adapter_name = "vps_linux"

    def pre_flight_checks(self, network_config: Dict[str, Any]) -> List[str]:
        if not self.dry_run and not shutil.which("ip"):
            raise RuntimeError("iproute2 ('ip') is required.")
        prov = network_config.get("provider", {})
        if prov.get("requires_proxy_arp") and not prov.get("supports_proxy_arp"):
            raise ValueError("Provider requires proxy_arp but supports_proxy_arp is False.")
        return []

    def build_network_commands(
        self, *, assigned_ip: str, tunnel_iface: str, gateway_tunnel_ip: str, network_config: Dict[str, Any]
    ) -> tuple[List[List[str]], List[List[str]]]:
        vrf = int(network_config.get("customer_vrf_id", 100))
        prov = network_config.get("provider", {})
        mtu = int(prov.get("mtu", 1420))
        apply_cmds = [
            ["ip", "link", "set", "dev", tunnel_iface, "mtu", str(mtu)],
            ["ip", "address", "replace", f"{assigned_ip}/32", "dev", tunnel_iface],
            ["ip", "route", "replace", f"{gateway_tunnel_ip}/32", "dev", tunnel_iface],
            ["ip", "route", "replace", "default", "dev", tunnel_iface, "table", str(vrf)],
            ["ip", "rule", "add", "from", f"{assigned_ip}/32", "lookup", str(vrf), "priority", str(1000 + (vrf % 500))],
            ["sysctl", "-w", f"net.ipv4.conf.{tunnel_iface}.rp_filter=2"],
        ]
        if prov.get("supports_proxy_arp") and prov.get("requires_proxy_arp"):
            apply_cmds.append(["sysctl", "-w", f"net.ipv4.conf.{tunnel_iface}.proxy_arp=1"])
        rollback_cmds = [
            ["ip", "rule", "del", "from", f"{assigned_ip}/32", "lookup", str(vrf)],
            ["ip", "route", "flush", "table", str(vrf)],
            ["ip", "address", "del", f"{assigned_ip}/32", "dev", tunnel_iface],
        ]
        return apply_cmds, rollback_cmds


class KVMLibvirtAdapter(LinuxVPSAdapter):
    adapter_name = "kvm"

    def build_network_commands(self, *, assigned_ip: str, tunnel_iface: str, gateway_tunnel_ip: str, network_config: Dict[str, Any]) -> tuple[List[List[str]], List[List[str]]]:
        apply_cmds, rollback_cmds = super().build_network_commands(
            assigned_ip=assigned_ip, tunnel_iface=tunnel_iface, gateway_tunnel_ip=gateway_tunnel_ip, network_config=network_config
        )
        bridge = network_config.get("kvm_bridge", "virbr0")
        apply_cmds.extend([["sysctl", "-w", "net.ipv4.ip_forward=1"], ["ip", "route", "replace", f"{assigned_ip}/32", "dev", bridge]])
        rollback_cmds.insert(0, ["ip", "route", "del", f"{assigned_ip}/32", "dev", bridge])
        return apply_cmds, rollback_cmds


class ProxmoxAdapter(LinuxVPSAdapter):
    adapter_name = "proxmox"

    def build_network_commands(self, *, assigned_ip: str, tunnel_iface: str, gateway_tunnel_ip: str, network_config: Dict[str, Any]) -> tuple[List[List[str]], List[List[str]]]:
        apply_cmds, rollback_cmds = super().build_network_commands(
            assigned_ip=assigned_ip, tunnel_iface=tunnel_iface, gateway_tunnel_ip=gateway_tunnel_ip, network_config=network_config
        )
        vmbr = network_config.get("proxmox_bridge", "vmbr0")
        apply_cmds.extend([["sysctl", "-w", "net.ipv4.ip_forward=1"], ["ip", "route", "replace", f"{assigned_ip}/32", "dev", vmbr]])
        rollback_cmds.insert(0, ["ip", "route", "del", f"{assigned_ip}/32", "dev", vmbr])
        return apply_cmds, rollback_cmds


class DockerAdapter(LinuxVPSAdapter):
    adapter_name = "docker"


class PhysicalServerAdapter(LinuxVPSAdapter):
    adapter_name = "physical"


ADAPTER_REGISTRY: dict[str, type[BaseAdapter]] = {
    "vps_linux": LinuxVPSAdapter,
    "kvm": KVMLibvirtAdapter,
    "proxmox": ProxmoxAdapter,
    "docker": DockerAdapter,
    "physical": PhysicalServerAdapter,
}


def get_adapter(adapter_type: str, dry_run: bool = False) -> BaseAdapter:
    if adapter_type not in ADAPTER_REGISTRY:
        raise ValueError(f"Unsupported adapter: {adapter_type}")
    return ADAPTER_REGISTRY[adapter_type](dry_run=dry_run)


def parse_host_port(endpoint: str, default_port: int) -> tuple[str, int]:
    if ":" in endpoint:
        host, port_s = endpoint.rsplit(":", 1)
        return host.strip("[]"), int(port_s)
    return endpoint, default_port


def probe_wireguard_udp(endpoint: str, timeout: float = 2.0) -> bool:
    host, port = parse_host_port(endpoint, 51820)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.send(b"\x01\x00\x00\x00" + os.urandom(144))
        try:
            sock.recv(256)
        except socket.timeout:
            pass
        sock.close()
        return True
    except OSError:
        return False


def probe_tcp_tls(endpoint: str, timeout: float = 3.0) -> tuple[bool, float | None]:
    host, port = parse_host_port(endpoint, 443)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host):
                return True, round((time.monotonic() - start) * 1000.0, 2)
    except OSError:
        return False, None


class WireGuardNodeClient:
    def __init__(self, interface: str = "wg-atyro", dry_run: bool = False):
        self.interface = interface
        self.dry_run = dry_run

    def write_config(self, *, private_key: str, tunnel_ip: str, gateway_public_key: str, wg_endpoint: str, mtu: int = 1420, config_dir: Path = Path("/etc/wireguard")) -> Path:
        conf = (
            f"[Interface]\nPrivateKey = {private_key}\nAddress = {tunnel_ip}/32\nMTU = {mtu}\nTable = off\n\n"
            f"[Peer]\nPublicKey = {gateway_public_key}\nEndpoint = {wg_endpoint}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 20\n"
        )
        if self.dry_run:
            return config_dir / f"{self.interface}.conf"
        config_dir.mkdir(parents=True, exist_ok=True)
        p = config_dir / f"{self.interface}.conf"
        p.write_text(conf, encoding="utf-8")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return p

    def up(self) -> str:
        if self.dry_run:
            return f"[DRY-RUN] wg-quick up {self.interface}"
        subprocess.run(["wg-quick", "up", self.interface], check=True, capture_output=True, text=True)
        return f"wg-quick up {self.interface}"

    def get_latest_handshake_age(self) -> Optional[int]:
        if self.dry_run:
            return 5
        try:
            out = subprocess.check_output(["wg", "show", self.interface, "latest-handshakes"], text=True).strip()
            ts = int(out.split()[-1])
            return None if ts == 0 else max(0, int(time.time()) - ts)
        except Exception:
            return None


@dataclass
class TransportSelection:
    selected_transport: str
    tunnel_interface: str
    wg_udp_reachable: bool
    tcp_tls_reachable: bool
    tcp_tls_rtt_ms: Optional[float]


class TransportManager:
    def __init__(self, *, mode: str = "auto", wg_endpoint: str, tls_endpoint: str, wg_interface: str = "wg-atyro", tls_interface: str = "atyro-tls0"):
        self.mode = mode
        self.wg_endpoint = wg_endpoint
        self.tls_endpoint = tls_endpoint
        self.wg_interface = wg_interface
        self.tls_interface = tls_interface
        self.active_transport: Optional[str] = None
        self.consecutive_wg_failures: int = 0

    def detect_best_transport(self, *, udp_probe_fn=probe_wireguard_udp, tls_probe_fn=probe_tcp_tls) -> TransportSelection:
        wg_ok = udp_probe_fn(self.wg_endpoint)
        tls_ok, tls_rtt = tls_probe_fn(self.tls_endpoint)
        if self.mode == "wireguard":
            selected = "wireguard"
        elif self.mode == "tcp_tls":
            selected = "tcp_tls"
        elif self.mode == "prefer_tcp_tls":
            selected = "tcp_tls" if tls_ok else ("wireguard" if wg_ok else "tcp_tls")
        else:
            selected = "wireguard" if wg_ok else ("tcp_tls" if tls_ok else "wireguard")
        self.active_transport = selected
        return TransportSelection(
            selected_transport=selected,
            tunnel_interface=self.wg_interface if selected == "wireguard" else self.tls_interface,
            wg_udp_reachable=wg_ok,
            tcp_tls_reachable=tls_ok,
            tcp_tls_rtt_ms=tls_rtt,
        )

    def evaluate_failover_or_recovery(self, *, wg_handshake_age: Optional[int], udp_probe_fn=probe_wireguard_udp, tls_probe_fn=probe_tcp_tls) -> str:
        if self.mode in ("wireguard", "tcp_tls"):
            return self.active_transport or self.mode
        if self.active_transport == "wireguard":
            self.consecutive_wg_failures = self.consecutive_wg_failures + 1 if (wg_handshake_age is None or wg_handshake_age > 65) else 0
            if self.consecutive_wg_failures >= 3 and tls_probe_fn(self.tls_endpoint)[0]:
                self.active_transport = "tcp_tls"
                self.consecutive_wg_failures = 0
        elif self.active_transport == "tcp_tls" and self.mode == "auto" and udp_probe_fn(self.wg_endpoint):
            self.active_transport = "wireguard"
            self.consecutive_wg_failures = 0
        return self.active_transport or "wireguard"


def verify_signed_bundle(resp_data: dict) -> dict:
    pub_key = serialization.load_pem_public_key(resp_data["signing_public_key_pem"].encode("utf-8"))
    assert isinstance(pub_key, ed25519.Ed25519PublicKey)
    bundle = resp_data["bundle"]
    if not verify_signature(json.dumps(bundle, sort_keys=True).encode("utf-8"), resp_data["signature"], pub_key):
        raise RuntimeError("Controller bundle Ed25519 signature verification FAILED!")
    return bundle


def cmd_agent_enroll(args: argparse.Namespace) -> int:
    wg_priv, wg_pub = generate_wireguard_keypair()
    payload = {
        "enrollment_token": args.token,
        "wg_public_key": wg_pub,
        "hostname": socket.gethostname(),
        "os_family": "debian",
        "os_version": platform.release(),
        "capabilities": {"os": platform.system(), "has_tun": Path("/dev/net/tun").exists()},
        "agent_version": __version__,
    }
    with httpx.Client(verify=not args.insecure, timeout=20.0) as client:
        r = client.post(f"{args.controller.rstrip('/')}/api/v1/agent/enroll", json=payload)
        r.raise_for_status()
        bundle = verify_signed_bundle(r.json())

    dry_run = bool(args.dry_run or bundle.get("dry_run", False))
    tm = TransportManager(mode=bundle["transport_mode"], wg_endpoint=bundle["wg_endpoint"], tls_endpoint=bundle["tls_endpoint"])
    sel = tm.detect_best_transport()
    adapter = get_adapter(args.adapter or bundle["adapter_type"], dry_run=dry_run)
    fw = SafeFirewallManager(dry_run=dry_run)
    net_cfg = bundle["network_config"]
    fw_plan = fw.build_plan(assigned_ip=bundle["assigned_ip"], tunnel_iface=sel.tunnel_interface, customer_vrf_id=int(net_cfg.get("customer_vrf_id", 100)))

    if not dry_run and not args.yes:
        if input(f"Confirm IP {bundle['assigned_ip']} on {sel.tunnel_interface}? [y/N]: ").strip().lower() not in ("y", "yes"):
            return 1

    wg_client = WireGuardNodeClient(dry_run=dry_run)
    wg_client.write_config(
        private_key=wg_priv,
        tunnel_ip=bundle["tunnel_ip"],
        gateway_public_key=bundle["wg_gateway_public_key"],
        wg_endpoint=bundle["wg_endpoint"],
        mtu=int(net_cfg.get("provider", {}).get("mtu", 1420)),
    )
    if sel.selected_transport == "wireguard":
        wg_client.up()

    apply_res = adapter.apply_network(assigned_ip=bundle["assigned_ip"], tunnel_iface=sel.tunnel_interface, gateway_tunnel_ip=bundle["gateway_tunnel_ip"], network_config=net_cfg)
    fw_cmds = fw.apply(fw_plan)

    if not dry_run:
        sf = Path(args.state_file)
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.write_text(json.dumps({"controller_url": args.controller.rstrip("/"), "bundle": bundle, "wg_private_key": wg_priv, "active_transport": sel.selected_transport}, indent=2), encoding="utf-8")

    with httpx.Client(verify=not args.insecure, timeout=15.0) as client:
        client.post(
            f"{args.controller.rstrip('/')}/api/v1/agent/status",
            json={
                "node_id": bundle["node_id"],
                "deployment_id": bundle["deployment_id"],
                "tunnel_secret": bundle["tunnel_secret"],
                "status": "active" if apply_res.success else "failed",
                "transport_used": sel.selected_transport,
                "rollback_snapshot": {"commands": apply_res.rollback_commands, "firewall": fw_cmds},
                "error_message": apply_res.error,
            },
        ).raise_for_status()
    return 0 if apply_res.success else 1


def run_diagnostics(wg_endpoint: str | None = None, tls_endpoint: str | None = None) -> dict:
    report: dict[str, Any] = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "tun_device_present": Path("/dev/net/tun").exists(),
        "binaries": {b: shutil.which(b) is not None for b in ("ip", "wg", "wg-quick", "nft", "iptables", "docker", "tailscale", "virsh")},
        "transports": {},
        "interfaces": [],
    }
    if wg_endpoint:
        report["transports"]["wireguard_udp"] = probe_wireguard_udp(wg_endpoint)
    if tls_endpoint:
        ok, rtt = probe_tcp_tls(tls_endpoint)
        report["transports"]["tcp_tls_l3"] = {"reachable": ok, "rtt_ms": rtt}
    if os.name == "posix" and shutil.which("ip"):
        try:
            report["interfaces"] = [l.strip() for l in subprocess.check_output(["ip", "-brief", "addr"], text=True).splitlines() if l.strip()]
        except Exception as exc:
            report["interfaces_error"] = str(exc)
    return report


# =============================================================================
# 12. UNIFIED CLI ENTRYPOINT
# =============================================================================


def cli() -> None:
    parser = argparse.ArgumentParser(prog="main.py", description="Atyro Cloud Public IPv4 Platform")
    sub = parser.add_subparsers(dest="mode", required=False)

    sub.add_parser("controller", help="Run Controller API & Dark Admin Dashboard (default)")
    sub.add_parser("worker", help="Run Background Heartbeat & Token Expiry Worker")
    sub.add_parser("tls-gateway", help="Run Layer-3 TCP/TLS 443 TUN Gateway")

    diag_p = sub.add_parser("diag", help="Run network & transport diagnostics")
    diag_p.add_argument("--wg-endpoint", default=None)
    diag_p.add_argument("--tls-endpoint", default=None)

    agent_p = sub.add_parser("agent", help="Node agent commands")
    agent_sub = agent_p.add_subparsers(dest="agent_cmd", required=True)
    enr = agent_sub.add_parser("enroll", help="Enroll node with single-use token")
    enr.add_argument("--controller", required=True)
    enr.add_argument("--token", required=True)
    enr.add_argument("--adapter", default=None)
    enr.add_argument("--dry-run", action="store_true")
    enr.add_argument("--yes", "-y", action="store_true")
    enr.add_argument("--insecure", action="store_true")
    enr.add_argument("--state-file", default="/etc/atyro/agent_state.json")

    run_p = agent_sub.add_parser("run", help="Run persistent node heartbeat & failover daemon")
    run_p.add_argument("--insecure", action="store_true")
    run_p.add_argument("--state-file", default="/etc/atyro/agent_state.json")

    args = parser.parse_args()
    mode = args.mode or "controller"
    if mode == "controller":
        bootstrap_controller()
        uv_kwargs: dict[str, Any] = {"host": settings.host, "port": settings.port}
        if settings.use_tls:
            uv_kwargs["ssl_certfile"] = settings.tls_cert_path
            uv_kwargs["ssl_keyfile"] = settings.tls_key_path
        uvicorn.run("main:app", **uv_kwargs)
    elif mode == "worker":
        while True:
            try:
                with SessionLocal() as db:
                    run_worker_cycle(db)
            except Exception as exc:
                logger.exception("Worker error: %s", exc)
            time.sleep(30)
    elif mode == "tls-gateway":
        asyncio.run(Layer3TLSGateway(settings.tls_gateway_host, settings.tls_gateway_port, settings.tls_cert_path, settings.tls_key_path).start())
    elif mode == "diag":
        print(json.dumps(run_diagnostics(args.wg_endpoint, args.tls_endpoint), indent=2))
    elif mode == "agent":
        if args.agent_cmd == "enroll":
            sys.exit(cmd_agent_enroll(args))
        elif args.agent_cmd == "run":
            state = json.loads(Path(args.state_file).read_text(encoding="utf-8"))
            bundle = state["bundle"]
            tm = TransportManager(mode=bundle["transport_mode"], wg_endpoint=bundle["wg_endpoint"], tls_endpoint=bundle["tls_endpoint"])
            tm.active_transport = state.get("active_transport", "wireguard")
            wg = WireGuardNodeClient()
            while True:
                try:
                    age = wg.get_latest_handshake_age() if tm.active_transport == "wireguard" else None
                    new_tr = tm.evaluate_failover_or_recovery(wg_handshake_age=age)
                    with httpx.Client(verify=not args.insecure, timeout=10.0) as client:
                        client.post(f"{state['controller_url']}/api/v1/agent/heartbeat", json={"node_id": bundle["node_id"], "tunnel_secret": bundle["tunnel_secret"], "active_transport": new_tr, "wg_handshake_age_seconds": age, "assigned_ips_verified": [bundle["assigned_ip"]]})
                except Exception as exc:
                    logger.warning("Heartbeat error: %s", exc)
                time.sleep(20)


if __name__ == "__main__":
    cli()
