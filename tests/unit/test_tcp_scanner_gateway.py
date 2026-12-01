"""The TCP scanner must reach targets only through the egress gateway."""

from __future__ import annotations

import importlib.util
import socket
import sys
import threading
from pathlib import Path

import pytest

PLUGIN_PATH = Path(__file__).resolve().parents[2] / "src" / "ishastra" / "plugins" / "tcp_port_scanner.py"


def _load_plugin():
    spec = importlib.util.spec_from_file_location("tcp_port_scanner_under_test", PLUGIN_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FakeGateway:
    """Minimal HTTP CONNECT endpoint that records requests."""

    def __init__(self, status: str = "200 Connection Established"):
        self.status = status
        self.requests: list[str] = []
        self._server = socket.socket()
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", 0))
        self._server.listen(8)
        self.port = self._server.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                self.requests.append(data.decode("latin-1"))
                conn.sendall(f"HTTP/1.1 {self.status}\r\n\r\n".encode())

    def close(self) -> None:
        self._server.close()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _assess(module, target_port: int, gateway: FakeGateway):
    adapter = module.TCPScannerAdapter()
    return adapter.assess(
        f"http://127.0.0.1:{target_port}",
        timeout=10,
        cancel=threading.Event(),
        context={"gateway_url": gateway.url, "ports": [target_port]},
    )


def test_open_port_is_reached_through_connect_tunnel() -> None:
    """A closed target port opens only because the gateway says it is open."""
    module = _load_plugin()
    gateway = FakeGateway("200 Connection Established")
    closed_port = _free_port()
    try:
        result = _assess(module, closed_port, gateway)
    finally:
        gateway.close()

    assert len(result.findings) == 1
    assert result.findings[0].category == "open_tcp_port"
    assert gateway.requests, "the adapter did not contact the gateway"
    assert gateway.requests[0].startswith(f"CONNECT 127.0.0.1:{closed_port} ")


def test_gateway_denial_is_not_bypassed() -> None:
    """A directly reachable port stays closed when the gateway refuses it."""
    module = _load_plugin()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    gateway = FakeGateway("403 Forbidden")
    try:
        result = _assess(module, port, gateway)
    finally:
        gateway.close()
        listener.close()

    assert result.findings == []
    assert "No open ports found" in result.notes


def test_unreachable_gateway_fails_instead_of_reporting_clean() -> None:
    module = _load_plugin()
    adapter = module.TCPScannerAdapter()
    with pytest.raises(RuntimeError, match="gateway .* unreachable"):
        adapter.assess(
            f"http://127.0.0.1:{_free_port()}",
            timeout=5,
            cancel=threading.Event(),
            context={"gateway_url": f"http://127.0.0.1:{_free_port()}", "ports": [80]},
        )


def test_missing_gateway_still_fails_closed() -> None:
    module = _load_plugin()
    adapter = module.TCPScannerAdapter()
    with pytest.raises(RuntimeError, match="egress gateway required"):
        adapter.assess(
            f"http://127.0.0.1:{_free_port()}",
            timeout=5,
            cancel=threading.Event(),
            context={"ports": [80]},
        )
