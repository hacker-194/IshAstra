#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

if [ -f "$ROOT/.env" ]; then
  set -a
  . "$ROOT/.env"
  set +a
fi

SUPABASE_DSN="${ISHASTRA_PG_DSN:-}"
if [ -z "$SUPABASE_DSN" ]; then
  echo "No ISHASTRA_PG_DSN in .env." >&2
  exit 1
fi

export ISHASTRA_DB="$SUPABASE_DSN"
export ISHASTRA_PG_DSN="$SUPABASE_DSN"
export ISHASTRA_AUDIT_HMAC_KEY="$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
export ISHASTRA_ENCRYPTION_KEY="$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"

python3 - <<'PY_CHECK' || { echo "Supabase check failed" >&2; exit 1; }
import os, sys
from ishastra.core.store import configure, get_database
from ishastra.config import get_settings as _g
s = _g()
configure(s.db_path or "")
async def _check():
    db = await get_database()
    await db.execute("SELECT 1")
    print("Supabase reachable")
import asyncio
asyncio.run(_check())
PY_CHECK
