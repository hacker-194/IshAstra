import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

_db_fd, _db_path = tempfile.mkstemp(suffix=".db")
os.close(_db_fd)

os.environ.setdefault("ISHASTRA_RATE_LIMIT_DISABLED", "1")
os.environ.setdefault("ISHASTRA_SKIP_REDIS_INIT", "1")
os.environ.setdefault("ISHASTRA_DB", _db_path)
os.environ.setdefault("ISHASTRA_SCOPE_FILE", os.path.join(tempfile.gettempdir(), "scope.json"))
os.environ.setdefault("ISHASTRA_API_KEY", "test-key-12345678901234567890123456789012")
os.environ.setdefault("ISHASTRA_ENCRYPTION_KEY", "i2q1RZNk5PGHI2AiS4waZgbfgwivSD+BEy14nBdumzQ=")
os.environ.setdefault("ISHASTRA_AUDIT_HMAC_KEY", "dGVzdC1hdWQtaG1hYy1rZXktMzJieXRlcw==")
os.environ.setdefault("ISHASTRA_WORKERS", "1")


@pytest.fixture(scope="session")
def base_url() -> str:
    return os.environ.get("ISHASTRA_E2E_BASE_URL", "http://localhost:8000")


def pytest_collection_modifyitems(config, items) -> None:
    if os.environ.get("ISHASTRA_E2E_BASE_URL"):
        return
    skip = pytest.mark.skip(reason="ISHASTRA_E2E_BASE_URL not set; e2e tests need a running API")
    for item in items:
        if "tests/e2e" in str(item.fspath):
            item.add_marker(skip)


@pytest.fixture
def api_key() -> str:
    return "test-key-12345678901234567890123456789012"


@pytest.fixture
def auth_headers(api_key: str) -> dict:
    return {"Authorization": f"Bearer {api_key}"}


@pytest.fixture(scope="session", autouse=True)
def cleanup_db():
    yield
    from pathlib import Path

    Path(_db_path).unlink(missing_ok=True)
    Path(_db_path + "-shm").unlink(missing_ok=True)
    Path(_db_path + "-wal").unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def reset_store_per_test():
    yield


STUB_TARGET_PORT = 8080


class _StubTargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        body = b"<!doctype html><title>ishastra e2e target</title><h1>ok</h1>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture(scope="session")
def target_url() -> str:
    server = ThreadingHTTPServer(("127.0.0.1", STUB_TARGET_PORT), _StubTargetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{STUB_TARGET_PORT}"
    finally:
        server.shutdown()
        server.server_close()
