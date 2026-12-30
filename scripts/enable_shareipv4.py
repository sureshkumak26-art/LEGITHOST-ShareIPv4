#!/usr/bin/env python3
"""Safely wire ShareIPv4 into the existing single-file controller."""
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "main.py"
if not MAIN.is_file():
    raise SystemExit("ERROR: main.py not found beside this script")

source = MAIN.read_text(encoding="utf-8")
backup = MAIN.with_name("main.py.pre-shareipv4.bak")
if "install_shareipv4(" in source and "expire_shareipv4_cycle(db)" in source:
    print("ShareIPv4 is already integrated; no changes made.")
    raise SystemExit(0)

app_marker = "\n_AUTH_RATE_BUCKETS: dict[str, list[float]] = {}\n"
if "install_shareipv4(" not in source:
    if app_marker not in source:
        raise SystemExit("ERROR: expected FastAPI app insertion point not found; no changes made")
    bootstrap = """
# LEGITHOST ShareIPv4 API extension
from shareipv4 import install_shareipv4, expire_shareipv4_cycle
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
"""
    source = source.replace(app_marker, "\n" + bootstrap + app_marker, 1)

worker_marker = "def run_worker_cycle(db: Session) -> dict[str, int]:\n    now = _utcnow()\n"
if "expire_shareipv4_cycle(db)" not in source:
    if worker_marker not in source:
        raise SystemExit("ERROR: worker insertion point not found; no changes made")
    worker_hook = worker_marker + """    try:
        expire_shareipv4_cycle(db)
    except Exception as exc:
        logger.warning("ShareIPv4 expiry/reconcile cycle failed: %s", exc)
"""
    source = source.replace(worker_marker, worker_hook, 1)

if not backup.exists():
    shutil.copy2(MAIN, backup)
tmp = MAIN.with_suffix(".py.tmp")
tmp.write_text(source, encoding="utf-8")
tmp.replace(MAIN)
print("ShareIPv4 integration added to main.py.")
print(f"Backup: {backup}")
print("Next: python3 -m py_compile main.py shareipv4.py")
