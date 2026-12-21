#!/usr/bin/env python3
import asyncio
import os
import sys

os.environ.setdefault("PYTHONPATH", "src")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ishastra.core.store import configure, get_database, _detect_db_type
from ishastra.config import get_settings as _g

env_dsn = os.environ.get("ISHASTRA_PG_DSN") or os.environ.get("ISHASTRA_DB")
print("ISHASTRA_PG_DSN:", bool(os.environ.get("ISHASTRA_PG_DSN")))
print("ISHASTRA_DB:", bool(os.environ.get("ISHASTRA_DB")))
print("db_type from dsn:", _detect_db_type(env_dsn or ""), "dsn_len:", len(env_dsn or ""))

s = _g()
print("settings.db_path:", repr(s.db_path))

if not env_dsn:
    print("No ISHASTRA_PG_DSN or ISHASTRA_DB set; aborting")
    raise SystemExit(1)

configure(env_dsn)

async def main() -> None:
    db = await get_database()
    try:
        await db.execute("SELECT 1")
        await db.execute("CREATE TABLE IF NOT EXISTS _ishastra_check (id INT)")
        await db.execute("DELETE FROM _ishastra_check")
    except Exception as exc:
        print("ERROR:", type(exc).__name__, exc)
        raise SystemExit(1)
    print("reachable_and_writable:", type(db))

asyncio.run(main())
