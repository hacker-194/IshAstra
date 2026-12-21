#!/usr/bin/env python3
import asyncio, base64, json, os, secrets, subprocess, sys, time, urllib.request, urllib.error
from pathlib import Path

os.environ.setdefault("PYTHONPATH", "src")
_root = Path(".").resolve()
sys.path.insert(0, str(_root / "src"))

from ishastra.core.store import configure, get_database
from ishastra.config import get_settings as _get_settings, reset_settings

DOTENV = Path(".env")
if DOTENV.exists():
    for line in DOTENV.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            os.environ[k.strip()] = v.strip()
            if k.startswith("ISHASTRA_"):
                if k == "ISHASTRA_PG_DSN":
                    os.environ.setdefault("ISHASTRA_DB", v.strip())
                    os.environ.setdefault("ISHASTRA_DATABASE_URL", v.strip())
                elif k == "ISHASTRA_DB":
                    os.environ.setdefault("ISHASTRA_PG_DSN", v.strip())
                    os.environ.setdefault("ISHASTRA_DATABASE_URL", v.strip())
                elif k == "ISHASTRA_DATABASE_URL":
                    os.environ.setdefault("ISHASTRA_DB", v.strip())
                    os.environ.setdefault("ISHASTRA_PG_DSN", v.strip())

DSN = os.environ.get("ISHASTRA_PG_DSN", "") or os.environ.get("ISHASTRA_DB", "")
if not DSN:
    print("No ISHASTRA_PG_DSN/ISHASTRA_DB in env or .env")
    sys.exit(0)

os.environ["ISHASTRA_DB"] = DSN
os.environ["ISHASTRA_PG_DSN"] = DSN
os.environ["ISHASTRA_DATABASE_URL"] = DSN
os.environ["ISHASTRA_AUDIT_HMAC_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()
os.environ["ISHASTRA_ENCRYPTION_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()

DEMO_DIR = Path("/tmp/ishastra_supabase_run")
DEMO_DIR.mkdir(parents=True, exist_ok=True)
LOG = DEMO_DIR / "demo.log"

def log_line(msg: str) -> None:
    line = msg + "\n"
    LOG.write_text((LOG.read_text() if LOG.exists() else "") + line, encoding="utf-8")

log_line("=== demo start ===")
log_line("dsn set: %s" % bool(DSN))

s = _get_settings()
if not (s.db_path or "").startswith("postgresql://"):
    log_line("db_path not postgresql; expected ISHASTRA_PG_DSN set")
    sys.exit(0)
configure(s.db_path or "")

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
signing_key_path = DEMO_DIR / "scope-signing-key.pem"
jwks_path = DEMO_DIR / "scope-jwks.json"
if not signing_key_path.exists():
    from ishastra.core.scope_signing import generate_keypair, load_private_key_file, sign_document
    pem, jwk = generate_keypair(kid="demo")
    signing_key_path.write_bytes(pem if isinstance(pem, bytes) else pem.encode())
    jwks_path.write_text(json.dumps({jwk["kid"]: jwk}))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fix_jwks import rewrap as rewrap_jwks
rewrap_jwks(jwks_path)

from ishastra.core.scope_signing import load_private_key_file, sign_document
key = load_private_key_file(str(signing_key_path))
signed = sign_document(scope, key, kid="demo")
scope_path.write_text(json.dumps(signed, indent=2))
log_line("signed scope written to %s" % scope_path)
log_line("has signature: %s" % ("signature" in signed))

api_key_env = "demo_supabase_api_key_test1234567890123456"
os.environ["ISHASTRA_API_KEY"] = api_key_env
os.environ["ISHASTRA_AUDIT_HMAC_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()
os.environ["ISHASTRA_ENCRYPTION_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()
os.environ["ISHASTRA_SCOPE_FILE"] = str(scope_path)
os.environ["ISHASTRA_SCOPE_JWKS"] = str(jwks_path)
os.environ["ISHASTRA_SCOPE_MODE"] = "auto"
os.environ["ISHASTRA_WORKERS"] = "0"
os.environ["ISHASTRA_SKIP_REDIS_INIT"] = "1"
os.environ["ISHASTRA_ENV"] = "development"

reset_settings()
s2 = _get_settings()
log_line("api_key set: %s" % bool(s2.api_key))
log_line("audit_hmac_key set: %s" % bool(s2.audit_hmac_key))
log_line("encryption_key set: %s" % bool(s2.encryption_key))
log_line("scope_mode: %s" % s2.scope_mode)
log_line("scope_file: %s" % s2.scope_file)
log_line("scope_jwks: %s" % s2.scope_jwks)

log_line("clearing stale audit chain rows so a fresh chain can start")
log_line("clearing stale jobs rows so the demo assessment is easy to spot")
try:
    async def _clear_stale():
        db = await get_database()
        for tbl in ("audit_chain", "jobs", "findings", "reports", "scans", "assets", "tenants", "policy_assignments", "ownership_challenges"):
            try:
                await db.execute("DELETE FROM %s" % tbl)
            except Exception as exc:
                log_line("delete from %s failed: %s" % (tbl, exc))
    asyncio.run(_clear_stale())
    log_line("stale rows cleared")
except Exception as exc:
    log_line("stale cleanup failed: %s" % exc)

log_line("adopting demo key before uvicorn starts")
try:
    async def _adopt_before_start():
        from ishastra.api.security import api_keys
        try:
            await api_keys.adopt_async("demo", "unlimited", api_key_env, admin=False)
        except Exception as exc:
            if "duplicate key" not in str(exc).lower() and "unique" not in str(exc).lower():
                raise
            log_line("demo key already exists; skipping duplicate adopt")
        log_line("demo key present before uvicorn")
    asyncio.run(_adopt_before_start())
except Exception as exc:
    log_line("pre-start adopt failed: %s" % exc)

lab = subprocess.Popen(
    [sys.executable, "-m", "ishastra.lab.target", "--port", "8765"],
    stdout=(DEMO_DIR / "lab.log").open("wb"),
    stderr=subprocess.STDOUT,
)

uvicorn_proc = subprocess.Popen(
    [sys.executable, str(Path(__file__).resolve().parent / "run_supabase_uvicorn.py")],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)

print("Starting uvicorn now...")
print("API should be at http://127.0.0.1:8000/")

async def main() -> None:
    async def reachable():
        db = await get_database()
        await db.execute("SELECT 1")
        log_line("Supabase reachable")

    await reachable()

    for _ in range(60):
        await asyncio.sleep(0.5)
        try:
            if urllib.request.urlopen("http://127.0.0.1:8000/api/health", timeout=2).status == 200:
                log_line("API up")
                print("API up")
                break
        except Exception as exc:
            log_line("health probe failed: %s" % exc)
            print("health probe failed:", exc)
    else:
        log_line("API did not start")
        log_line("uvicorn stdout:\n%s" % uvicorn_proc.stdout.read())
        print("API did not start")
        print("uvicorn stdout:")
        print(uvicorn_proc.stdout.read())
        return

    for _ in range(20):
        try:
            if urllib.request.urlopen("http://127.0.0.1:8765/", timeout=2).status == 200:
                log_line("lab up")
                print("lab up")
                break
        except Exception:
            time.sleep(0.5)
    else:
        log_line("lab did not start")
        print("lab did not start")

    auth = {"Authorization": f"Bearer {api_key_env}", "Content-Type": "application/json"}
    body = {"target": "http://127.0.0.1:8765/", "profile": "web"}
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8000/api/assess",
            data=json.dumps(body).encode(),
            headers=auth,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            job = json.loads(resp.read())
            log_line("submit: %s %s" % (resp.status, job.get("state")))
            print("submit:", resp.status, job.get("state"))
            job_id = job["id"]
        for _ in range(120):
            await asyncio.sleep(2)
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:8000/api/assess/{job_id}", timeout=5) as jr:
                    state = json.loads(jr.read()).get("state")
                    log_line("state: %s" % state)
                    print("state:", state)
                    if state == "completed":
                        break
            except Exception as exc:
                log_line("job poll failed: %s" % exc)
                print("job poll failed:", exc)
        log_line("FINAL: %s" % state)
        print("FINAL:", state)
    except Exception as exc:
        log_line("assessment failed: %s" % exc)
        print("assessment failed:", exc)

    lab.terminate()
    try:
        lab.wait(timeout=5)
    except subprocess.TimeoutExpired:
        lab.kill()

    uvicorn_proc.terminate()
    try:
        uvicorn_proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        uvicorn_proc.kill()

    log_line("done")
    print("done")

if __name__ == "__main__":
    asyncio.run(main())
    print("demo log:", LOG)
