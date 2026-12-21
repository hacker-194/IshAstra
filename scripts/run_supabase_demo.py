#!/usr/bin/env python3
import asyncio
import base64
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("PYTHONPATH", "src")
_root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_root / "src"))

from ishastra.core.store import configure, get_database
from ishastra.config import get_settings as _g, reset_settings

DEMO_DIR = Path("/tmp/ishastra_supabase_run")
DEMO_DIR.mkdir(parents=True, exist_ok=True)

# Seed env early so settings sees it.
os.environ["ISHASTRA_AUDIT_HMAC_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()
os.environ["ISHASTRA_ENCRYPTION_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()

_waiter = _g()
if not (_waiter.db_path or "").startswith("postgresql://"):
    raise SystemExit("run this script with ISHASTRA_PG_DSN/ISHASTRA_DB set to the Supabase DSN")
configure(_waiter.db_path or "")

_get_settings = _g

def reload_settings() -> None:
    reset_settings()
    return _g()


async def main() -> None:
    db = await get_database()
    await db.execute("SELECT 1")
    print("Supabase reachable")

    scope = {
        "version": 2,
        "program": "Local Demo",
        "authorized_by": "Demo Operator",
        "authorization_ref": "DEMO-1",
        "include": ["127.0.0.1"],
        "authorized_networks": ["127.0.0.0/8"],
        "allowed_ports": [8765],
        "allow_broad_networks": False,
        "expires_at": "2099-12-31T23:59:59Z",
    }
    scope_path = DEMO_DIR / "scope.json"
    scope_path.write_text(json.dumps(scope))

    from ishastra.core import scope_signing

    signing_key_path = DEMO_DIR / "scope-signing-key.pem"
    jwks_path = DEMO_DIR / "scope-jwks.json"
    if not signing_key_path.exists():
        pem, jwk = scope_signing.generate_keypair(kid="demo")
        signing_key_path.write_bytes(pem if isinstance(pem, bytes) else pem.encode())
        jwks_path.write_text(json.dumps({jwk["kid"]: jwk}))
    from scripts.fix_jwks import rewrap as rewrap_jwks
    rewrap_jwks(jwks_path)
    key = scope_signing.load_private_key_file(str(signing_key_path))
    signed = scope_signing.sign_document(scope, key, kid="demo")
    print("signed scope written:", type(signed).__name__, len(signed))
    print("signed scope sample keys:", list(signed.keys())[:5])

    api_key_env = "demo_supabase_" + secrets.token_hex(8)
    os.environ["ISHASTRA_API_KEY"] = api_key_env
    os.environ["ISHASTRA_AUDIT_HMAC_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()
    os.environ["ISHASTRA_ENCRYPTION_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()
    os.environ["ISHASTRA_SCOPE_FILE"] = str(scope_path)
    os.environ["ISHASTRA_SCOPE_JWKS"] = str(jwks_path)
    os.environ["ISHASTRA_DB"] = os.environ.get("ISHASTRA_PG_DSN", "")
    os.environ["ISHASTRA_WORKERS"] = "0"
    os.environ["ISHASTRA_SKIP_REDIS_INIT"] = "1"
    os.environ["ISHASTRA_ENV"] = "development"

    reload_settings()
    s2 = _g()
    print("api_key set:", bool(s2.api_key))
    print("audit_hmac_key set:", bool(s2.audit_hmac_key))
    print("encryption_key set:", bool(s2.encryption_key))
    print("scope_mode:", s2.scope_mode)
    print("scope_file:", s2.scope_file)
    print("scope_jwks:", s2.scope_jwks)

    import httpx
    import uvicorn

    config = uvicorn.Config("ishastra.api.app:create_app", host="127.0.0.1", port=8000, factory=True, log_level="warning", limit_concurrency=100, backlog=50)
    server = uvicorn.Server(config)
    api_task = asyncio.create_task(server.serve())
    for _ in range(60):
        await asyncio.sleep(0.5)
        try:
            r = await httpx.get("http://127.0.0.1:8000/api/health", timeout=2.0)
            if r.status_code == 200:
                print("API up")
                break
        except Exception:
            pass
    else:
        print("API did not start")
        return

    lab = subprocess.Popen([sys.executable, "-m", "ishastra.lab.target", "--port", "8765"], stdout=DEMO_DIR / "lab.log", stderr=subprocess.STDOUT)
    for _ in range(20):
        await asyncio.sleep(0.5)
        try:
            if (await httpx.get("http://127.0.0.1:8765/", timeout=2.0)).status_code == 200:
                print("lab up")
                break
        except Exception:
            pass
    else:
        print("lab did not start")
        return

    auth = {"Authorization": f"Bearer {api_key_env}", "Content-Type": "application/json"}
    body = {"target": "http://127.0.0.1:8765/", "profile": "web"}
    r = await httpx.post("http://127.0.0.1:8000/api/assess", headers=auth, json=body, timeout=20.0)
    print("submit:", r.status_code, r.json().get("state"))
    if r.status_code not in (200, 201, 202):
        print("submit body:", r.text)
        return
    job = r.json()
    job_id = job["id"]

    for _ in range(120):
        await asyncio.sleep(2)
        jr = await httpx.get(f"http://127.0.0.1:8000/api/jobs/{job_id}", timeout=5.0)
        state = jr.json().get("state")
        print("state:", state)
        if state == "completed":
            break
    print("FINAL:", state)

    db2 = await get_database()
    rows = await db2.fetchall("SELECT id, target, profile, state, created_at, completed_at, findings_count FROM jobs ORDER BY created_at DESC LIMIT 5")
    for row in rows:
        print("JOB:", dict(row))
    findings = await db2.fetchall("SELECT COUNT(*) AS c FROM findings")
    print("findings_count_table:", dict(findings))

    server.should_exit = True
    api_task.cancel()
    lab.terminate()
    try:
        lab.wait(timeout=5)
    except subprocess.TimeoutExpired:
        lab.kill()


if __name__ == "__main__":
    asyncio.run(main())
