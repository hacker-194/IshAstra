from __future__ import annotations

from starlette.testclient import TestClient

from ishastra.api.app import create_app

GZIP = {"accept-encoding": "gzip"}


def test_static_bundle_is_gzipped() -> None:
    app = create_app()
    with TestClient(app) as client:
        script = client.get("/static/app.js", headers=GZIP)
        index = client.get("/", headers=GZIP)

    assert script.status_code == 200
    assert script.headers.get("content-encoding") == "gzip"
    assert script.text.startswith("/**")
    assert index.headers.get("content-encoding") == "gzip"
    assert "<!doctype html>" in index.text.lower()


def test_api_json_is_gzipped_and_intact() -> None:
    app = create_app()
    with TestClient(app) as client:
        response = client.get("/api/health", headers=GZIP)

    assert response.status_code == 200
    assert response.headers.get("content-encoding") == "gzip"
    assert response.json()["status"] == "healthy"
