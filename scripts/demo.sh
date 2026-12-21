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

PORT="${ISHASTRA_DEMO_PORT:-8000}"
LAB_PORT=8765
DEMO_DIR="$ROOT/.demo"
mkdir -p "$DEMO_DIR"

cleanup() {
  [ -n "${LAB_PID:-}" ] && kill "$LAB_PID" 2>/dev/null || true
  [ -n "${API_PID:-}" ] && kill "$API_PID" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

SUPABASE_DSN="${ISHASTRA_PG_DSN:-}"
if [ -z "$SUPABASE_DSN" ]; then
  echo "No ISHASTRA_PG_DSN in .env. Create a Supabase project and add the Postgres DSN first." >&2
  exit 1
fi

export ISHASTRA_PG_DSN="$SUPABASE_DSN"
export ISHASTRA_DB="$SUPABASE_DSN"
export ISHASTRA_DATABASE_URL="$SUPABASE_DSN"

scripts/check_supabase.sh

python3 -m ishastra.lab.target --port "$LAB_PORT" > "$DEMO_DIR/lab.log" 2>&1 &
LAB_PID=$!
for _ in $(seq 1 20); do
  curl -sf "http://127.0.0.1:$LAB_PORT/" >/dev/null 2>&1 && break
  sleep 0.5
done

cd "$DEMO_DIR"
rm -f ishastra.db scope-signing-key.pem scope-jwks.json scope.json
cat > scope.json <<EOF
{"version":2,"program":"Local Demo","authorized_by":"Demo Operator","authorization_ref":"DEMO-1","include":["127.0.0.1"],"authorized_networks":["127.0.0.0/8"],"allowed_ports":[$LAB_PORT],"allow_broad_networks":false,"expires_at":"2099-12-31T23:59:59Z"}
EOF
python3 -m ishastra scope-keygen --kid demo --key scope-signing-key.pem --jwks scope-jwks.json >/dev/null
python3 -m ishastra scope-sign --scope scope.json --key scope-signing-key.pem --kid demo >/dev/null
python3 scripts/fix_jwks.py scope-jwks.json

API_KEY="$(python3 -c 'import secrets; print("demo_" + secrets.token_hex(20))')"
printf '%s\n' "$API_KEY" > "$DEMO_DIR/api-key.txt"

export ISHASTRA_ENV=development
export ISHASTRA_API_KEY="$API_KEY"
export ISHASTRA_AUDIT_HMAC_KEY="$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
export ISHASTRA_ENCRYPTION_KEY="$(python3 -c 'import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')"
export ISHASTRA_SCOPE_FILE="$DEMO_DIR/scope.json"
export ISHASTRA_SCOPE_JWKS="$DEMO_DIR/scope-jwks.json"
export ISHASTRA_WORKERS=0
export ISHASTRA_SKIP_REDIS_INIT=1

cd "$ROOT"
python3 -m uvicorn ishastra.api.app:create_app --host 127.0.0.1 --port "$PORT" --factory \
  > "$DEMO_DIR/api.log" 2>&1 &
API_PID=$!
for _ in $(seq 1 60); do
  curl -sf "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -sf "http://127.0.0.1:$PORT/api/health" >/dev/null || { echo "API did not start; see $DEMO_DIR/api.log" >&2; exit 1; }

cat <<'OUT'
IshAstra demo is running, backed by Supabase Postgres.

  UI:        http://127.0.0.1:$PORT/
  API key:   $API_KEY  (saved in .demo/api-key.txt)
  Lab target: http://127.0.0.1:$LAB_PORT/  (in scope, port $LAB_PORT)
  Database:  Supabase Postgres (via ISHASTRA_PG_DSN)

Try it:
  1. Open the UI and sign in with the API key above.
  2. Submit an assessment for http://127.0.0.1:$LAB_PORT/ with profile "web".
  3. A target outside the signed scope (for example http://example.com/) is refused.

Or from another terminal:
  export ISHASTRA_SCOPE_JWKS=$DEMO_DIR/scope-jwks.json
  python3 -m ishastra assess run --target http://127.0.0.1:$LAB_PORT/ \
    --scope $DEMO_DIR/scope.json --profile web --output result.sarif

Press Ctrl+C to stop.
OUT

wait "$API_PID"
