#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

# Load the local Supabase DSN from .env.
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
export ISHASTRA_DATABASE_URL="$SUPABASE_DSN"
export ISHASTRA_ENV=development
export ISHASTRA_API_KEY="demo_supabase_$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
export ISHASTRA_AUDIT_HMAC_KEY="$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
export ISHASTRA_ENCRYPTION_KEY="$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
export ISHASTRA_SCOPE_JWKS="$ROOT/.demo/scope-jwks.json"
export ISHASTRA_WORKERS=0
export ISHASTRA_SKIP_REDIS_INIT=1

DEMO_DIR="$ROOT/.demo"
mkdir -p "$DEMO_DIR"
rm -f "$DEMO_DIR/scope.json" "$DEMO_DIR/scope-signing-key.pem" "$DEMO_DIR/scope-jwks.json"

cd "$DEMO_DIR"
python3 -m ishastra scope-keygen --kid demo --key scope-signing-key.pem --jwks scope-jwks.json >/dev/null
cat > scope.json <<EOF
{"version":2,"program":"Local Demo","authorized_by":"Demo Operator","authorization_ref":"DEMO-1","include":["127.0.0.1"],"authorized_networks":["127.0.0.0/8"],"allowed_ports":[8765],"allow_broad_networks":false,"expires_at":"2099-12-31T23:59:59Z"}
EOF
python3 -m ishastra scope-sign --scope scope.json --key scope-signing-key.pem --kid demo >/dev/null

echo "=== Supabase Postgres check ==="
python3 - <<'PY' || { echo "Supabase check failed" >&2; exit 1; }
import os
from ishastra.core.store import configure, get_database
from ishastra.config import get_settings as _g
s = _g()
configure(s.db_path or "")
async def _check():
    db = await get_database()
    await db.execute("SELECT 1")
    print("Supabase reachable and writable")
import asyncio
asyncio.run(_check())
PY

echo "=== Start lab target ==="
python3 -m ishastra.lab.target --port 8765 > "$DEMO_DIR/lab.log" 2>&1 &
LAB_PID=$!
for _ in $(seq 1 20); do
  curl -sf "http://127.0.0.1:8765/" >/dev/null 2>&1 && break
  sleep 0.5
done

echo "=== Start API ==="
python3 -m uvicorn ishastra.api.app:create_app --host 127.0.0.1 --port 8000 --factory \
  > "$DEMO_DIR/api.log" 2>&1 &
API_PID=$!
for _ in $(seq 1 60); do
  curl -sf "http://127.0.0.1:8000/api/health" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -sf "http://127.0.0.1:8000/api/health" >/dev/null || { echo "API did not start; see $DEMO_DIR/api.log" >&2; exit 1; }

echo "=== Submit assessment ==="
curl -sf -X POST "http://127.0.0.1:8000/api/assess" \
  -H "Authorization: Bearer $ISHASTRA_API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"target\":\"http://127.0.0.1:8765/\",\"profile\":\"web\"}" > "$DEMO_DIR/assess_response.json"
cat "$DEMO_DIR/assess_response.json"

echo "=== Wait for job completion ==="
JOB_ID="$(python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); print(j["id"])' "$DEMO_DIR/assess_response.json")"
for _ in $(seq 1 120); do
  STATE="$(curl -sf "http://127.0.0.1:8000/api/assess/$JOB_ID" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("state","?"))')"
  if [ "$STATE" = "completed" ]; then
    break
  fi
  sleep 2
done
echo "Final state: $STATE"
curl -sf "http://127.0.0.1:8000/api/assess/$JOB_ID" | python3 -m json.tool > "$DEMO_DIR/job.json"

echo "=== Findings on Supabase ==="
python3 - <<'PY'
import os
os.environ["PYTHONPATH"]="src"
import sys
sys.path.insert(0,"src")
from ishastra.core.store import configure, get_database
from ishastra.config import get_settings as _g
s = _g()
configure(s.db_path or "")
async def show():
    db = await get_database()
    rows = await db.fetchall("SELECT id, target, profile, state, created_at, completed_at, findings_count FROM jobs ORDER BY created_at DESC LIMIT 5")
    for row in rows:
        print(dict(row))
    print("Findings tables present:",
          await db.fetchall("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_name IN ('findings','audit_log','api_keys','jobs') ORDER BY table_name"))
import asyncio
asyncio.run(show())
PY

echo "=== Cleanup ==="
kill "$LAB_PID" 2>/dev/null || true
kill "$API_PID" 2>/dev/null || true
wait 2>/dev/null || true
