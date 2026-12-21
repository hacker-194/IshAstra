#!/usr/bin/env python3
import asyncio, os, sys
from pathlib import Path

os.environ.setdefault("PYTHONPATH", "src")
_root = Path(".").resolve()
sys.path.insert(0, str(_root / "src"))

import uvicorn
from ishastra.config import get_settings as _g

s = _g()
if not (s.db_path or "").startswith("postgresql://"):
    print("db_path not postgresql; expected ISHASTRA_PG_DSN set")
    sys.exit(0)

config = uvicorn.Config(
    "ishastra.api.app:create_app",
    host="127.0.0.1",
    port=8000,
    factory=True,
    log_level="warning",
    limit_concurrency=50,
    backlog=25,
)
server = uvicorn.Server(config)

async def run() -> None:
    await server.serve()

if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        server.should_exit = True
        asyncio.get_event_loop().run_until_complete(server.serve())
        asyncio.get_event_loop().run_until_complete(server.shutdown())
