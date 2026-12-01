"""Generated secrets must survive a PostgreSQL DSN and a Compose env file."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from urllib.parse import urlsplit


def _module():
    path = Path(__file__).resolve().parents[2] / "scripts" / "generate-secrets.py"
    spec = importlib.util.spec_from_file_location("generate_secrets", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_password_is_safe_in_urls_and_compose_env() -> None:
    password = _module().generate_password(32)
    assert len(password) == 32
    assert re.fullmatch(r"[A-Za-z0-9_-]{32}", password)


def test_generated_database_url_keeps_the_password_intact() -> None:
    module = _module()
    password = module.generate_password(32)
    dsn = module.generate_database_url("db.internal", 5432, "ishastra", password, "ishastra")
    assert urlsplit(dsn).password == password
