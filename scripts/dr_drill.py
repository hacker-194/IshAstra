#!/usr/bin/env python3
"""End-to-end warm-standby drill with measured RTO.

Seeds a signed-scope demo database with an audit chain and an admin key,
writes a backup, promotes that backup into a fresh database (verify, restore,
lease, readiness), and asserts the chain survived. Exits non-zero on failure.

Usage:
    python3 scripts/dr_drill.py --out docs/benchmarks/dr-drill.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ishastra.audit import AuditChain  # noqa: E402
from ishastra.cli import _prepare_demo_environment  # noqa: E402
from ishastra.config import get_settings, reset_settings  # noqa: E402
from ishastra.core import standby, store  # noqa: E402


def _seed_database(*, chain_entries: int) -> int:
    """Migrate, install an admin key, append sealed audit entries; return entries."""

    async def run() -> None:
        db = await store.get_database()
        await db.migrate()

        from ishastra.api.security import api_keys

        settings = get_settings()
        await api_keys.adopt_async("admin", "unlimited", settings.api_key)

        chain = AuditChain(persistent=True, hmac_key=settings.audit_hmac_key)
        for index in range(chain_entries):
            await chain.append_async({"event": "dr_drill_seed", "index": index})

        await store.close_database()

    asyncio.run(run())

    with sqlite3.connect(get_settings().db_path) as conn:
        return conn.execute("SELECT COUNT(*) FROM audit_chain").fetchone()[0]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", default=None, help="scratch directory (default: temporary)")
    parser.add_argument("--out", default=None, help="write the JSON report here")
    parser.add_argument("--chain-entries", type=int, default=25)
    args = parser.parse_args()

    work = Path(args.work_dir or tempfile.mkdtemp(prefix="ishastra-dr-")).resolve()
    os.environ.update(_prepare_demo_environment(work))
    reset_settings()
    settings = get_settings()
    store.configure(settings.db_path)

    started = time.time()
    seeded_entries = _seed_database(chain_entries=args.chain_entries)

    backups = work / "backups"
    target = work / "promoted.db"
    backup = standby.create_backup(settings.db_path, backups)
    result = asyncio.run(
        standby.promote_standby(
            backups,
            target,
            scope_file=settings.scope_file,
            timeout=30.0,
        )
    )
    elapsed_ms = round((time.time() - started) * 1000, 1)

    restored_entries = result["readiness"]["audit_chain_entries"]
    checks = {
        "promotion_ok": result["ok"] is True,
        "chain_preserved": restored_entries == seeded_entries and seeded_entries > 0,
        "schema_present": result["readiness"].get("schema_version", 0) > 0,
        "scope_loaded": result["readiness"]["scope"]["ok"] is True,
        "admin_key_present": result["readiness"]["api_keys"]["ok"] is True,
    }
    report = {
        "ok": all(checks.values()),
        "checks": checks,
        "rto_ms": result["rto_ms"],
        "drill_elapsed_ms": elapsed_ms,
        "timings_ms": result["timings_ms"],
        "backup_bytes": backup["size_bytes"],
        "audit_chain_entries": restored_entries,
        "backend": backup["backend"],
    }

    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
    print(text, end="")

    if not report["ok"]:
        print(f"DR drill failed: {checks}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
