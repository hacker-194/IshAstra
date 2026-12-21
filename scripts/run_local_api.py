#!/usr/bin/env python3
import os
import sys
from pathlib import Path

os.environ.setdefault("PYTHONPATH", "src")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import asyncio
import uvicorn


async def run_api(host: str = "127.0.0.1", port: int = 8000) -> None:
    config = uvicorn.Config("ishastra.api.app:create_app", host=host, port=port, factory=True, log_level="warning")
    server = uvicorn.Server(config)
    await server.serve()


def main() -> None:
    asyncio.run(run_api())


if __name__ == "__main__":
    main()
