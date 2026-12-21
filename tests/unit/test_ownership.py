from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from ishastra.core.ownership import (
    CHALLENGE_PREFIX,
    generate_challenge,
    is_local_host,
    normalize_host,
    verify_ownership,
)


class TestOwnershipValidation:
    def test_generate_challenge_is_random_and_clean(self):
        first = generate_challenge()
        second = generate_challenge()
        assert first != second
        assert first and not any(ch.isspace() for ch in first)

    @pytest.mark.parametrize(
        "host",
        [
            "https://example.com/path",
            "user@example.com",
            "example.com/path",
            "exa mple.com",
            "[::1]",
            "",
        ],
    )
    def test_invalid_hosts_rejected(self, host):
        with pytest.raises(ValueError):
            normalize_host(host)

    def test_normalize_host_lowercases_and_strips_dot(self):
        assert normalize_host("Example.COM.") == "example.com"

    @pytest.mark.parametrize("host", ["localhost", "app.local", "10.0.0.5", "127.0.0.1", "::1"])
    def test_local_targets_need_no_proof(self, host):
        assert is_local_host(host)

    def test_public_ipv6_is_not_local(self):
        assert is_local_host("2606:4700:4700::1111") is False


class TestOwnershipVerification:
    def test_local_target_bypasses_network(self):
        with patch("ishastra.core.ownership.httpx.get") as get:
            ok, detail = verify_ownership("localhost", "token", method="dns")
        assert ok is True
        assert "local target" in detail
        get.assert_not_called()

    def test_dns_txt_success(self):
        response = Mock(status_code=200)
        response.json.return_value = {"Answer": [{"type": 16, "data": f'"{CHALLENGE_PREFIX}abc123"'}]}
        with patch("ishastra.core.ownership.httpx.get", return_value=response) as get:
            ok, detail = verify_ownership("example.com", "abc123", method="dns")
        assert ok is True
        assert "DNS TXT" in detail
        assert get.call_args.kwargs["params"]["name"] == "_ishastra-challenge.example.com"

    def test_dns_txt_wrong_token_fails(self):
        response = Mock(status_code=200)
        response.json.return_value = {"Answer": [{"type": 16, "data": '"wrong"'}]}
        with patch("ishastra.core.ownership.httpx.get", return_value=response):
            ok, detail = verify_ownership("example.com", "abc123", method="dns")
        assert ok is False
        assert "not found" in detail

    def test_http_file_success(self):
        response = Mock(status_code=200, text=f"{CHALLENGE_PREFIX}abc123\n")
        client = MagicMock()
        client.__enter__.return_value = client
        client.get.return_value = response
        with (
            patch("ishastra.core.ownership.resolve_sync", return_value=["1.1.1.1"]),
            patch("ishastra.core.ownership.httpx.Client", return_value=client) as client_cls,
        ):
            ok, detail = verify_ownership("example.com", "abc123", method="http")
        assert ok is True
        assert "HTTP file" in detail
        assert client_cls.call_args.kwargs["trust_env"] is False
        assert client_cls.call_args.kwargs["follow_redirects"] is False
        assert client.get.call_args.args[0] == "https://1.1.1.1/.well-known/ishastra-verification.txt"
        assert client.get.call_args.kwargs["headers"]["Host"] == "example.com"
        assert client.get.call_args.kwargs["extensions"]["sni_hostname"] == "example.com"

    def test_http_file_wrong_body_fails(self):
        response = Mock(status_code=200, text="other-token")
        client = MagicMock()
        client.__enter__.return_value = client
        client.get.return_value = response
        with (
            patch("ishastra.core.ownership.resolve_sync", return_value=["1.1.1.1"]),
            patch("ishastra.core.ownership.httpx.Client", return_value=client),
        ):
            ok, detail = verify_ownership("example.com", "abc123", method="http")
        assert ok is False
        assert "does not match" in detail

    def test_http_rejects_private_resolution_without_request(self):
        with (
            patch("ishastra.core.ownership.resolve_sync", return_value=["127.0.0.1"]),
            patch("ishastra.core.ownership.httpx.Client") as client,
        ):
            ok, detail = verify_ownership("example.com", "abc123", method="http")
        assert ok is False
        assert "public address" in detail
        client.assert_not_called()

    def test_http_rejects_mixed_private_resolution(self):
        with (
            patch("ishastra.core.ownership.resolve_sync", return_value=["1.1.1.1", "10.0.0.5"]),
            patch("ishastra.core.ownership.httpx.Client") as client,
        ):
            ok, detail = verify_ownership("example.com", "abc123", method="http")
        assert ok is False
        assert "public address" in detail
        client.assert_not_called()

    def test_network_error_fails_closed(self):
        import httpx

        client = MagicMock()
        client.__enter__.return_value = client
        client.get.side_effect = httpx.ConnectError("no route")
        with (
            patch("ishastra.core.ownership.resolve_sync", return_value=["1.1.1.1"]),
            patch("ishastra.core.ownership.httpx.Client", return_value=client),
        ):
            ok, detail = verify_ownership("example.com", "abc123", method="http")
        assert ok is False
        assert "ConnectError" in detail

    def test_invalid_method_rejected(self):
        with pytest.raises(ValueError, match="method"):
            verify_ownership("example.com", "abc123", method="ftp")


class TestOwnershipAPI:
    @pytest.fixture
    def client(self):
        from fastapi import FastAPI

        from ishastra.api.routers import ownership as ownership_router

        app = FastAPI()
        app.include_router(ownership_router.router)

        async def mock_require_auth():
            return {"tenant_id": "tenant-1", "tier": "standard", "admin": False}

        app.dependency_overrides[ownership_router.require_auth] = mock_require_auth
        app.dependency_overrides[ownership_router.validate_csrf_token] = lambda: True
        with TestClient(app) as test_client:
            yield test_client

    def test_create_challenge(self, client):
        with (
            patch(
                "ishastra.api.routers.ownership.store.save_ownership_challenge",
                new_callable=AsyncMock,
            ) as save,
            patch("ishastra.api.routers.ownership.audit_async", new_callable=AsyncMock),
        ):
            response = client.post("/api/ownership/challenges", json={"host": "Example.COM."})
        assert response.status_code == 200
        data = response.json()
        assert data["host"] == "example.com"
        assert data["record_name"] == "_ishastra-challenge.example.com"
        assert data["record_value"] == f"{CHALLENGE_PREFIX}{data['token']}"
        assert data["http_url"] == "https://example.com/.well-known/ishastra-verification.txt"
        assert save.await_args.kwargs["tenant_id"] == "tenant-1"

    def test_create_challenge_for_local_host_is_rejected(self, client):
        response = client.post("/api/ownership/challenges", json={"host": "localhost"})
        assert response.status_code == 400

    def test_verify_success_marks_host_verified(self, client):
        challenge = {"host": "example.com", "token": "token-1", "verified": False}
        with (
            patch(
                "ishastra.api.routers.ownership.store.get_ownership_challenge",
                new_callable=AsyncMock,
                return_value=challenge,
            ),
            patch(
                "ishastra.api.routers.ownership.verify_ownership",
                return_value=(True, "DNS TXT challenge matched"),
            ),
            patch(
                "ishastra.api.routers.ownership.store.mark_ownership_verified",
                new_callable=AsyncMock,
                return_value=True,
            ) as mark,
            patch("ishastra.api.routers.ownership.audit_async", new_callable=AsyncMock),
        ):
            response = client.post("/api/ownership/verify", json={"host": "example.com", "method": "dns"})
        assert response.status_code == 200
        assert response.json()["verified"] is True
        mark.assert_awaited_once()
        assert mark.await_args.kwargs["host"] == "example.com"
        assert mark.await_args.kwargs["method"] == "dns"

    def test_verify_mismatch_does_not_mark_verified(self, client):
        challenge = {"host": "example.com", "token": "token-1", "verified": False}
        with (
            patch(
                "ishastra.api.routers.ownership.store.get_ownership_challenge",
                new_callable=AsyncMock,
                return_value=challenge,
            ),
            patch(
                "ishastra.api.routers.ownership.verify_ownership",
                return_value=(False, "HTTP file challenge does not match"),
            ),
            patch(
                "ishastra.api.routers.ownership.store.mark_ownership_verified",
                new_callable=AsyncMock,
            ) as mark,
        ):
            response = client.post("/api/ownership/verify", json={"host": "example.com", "method": "http"})
        assert response.status_code == 200
        assert response.json()["verified"] is False
        mark.assert_not_awaited()

    def test_verify_without_challenge_returns_404(self, client):
        with patch(
            "ishastra.api.routers.ownership.store.get_ownership_challenge",
            new_callable=AsyncMock,
            return_value=None,
        ):
            response = client.post("/api/ownership/verify", json={"host": "example.com"})
        assert response.status_code == 404

    def test_list_ownership(self, client):
        rows = [
            {
                "host": "example.com",
                "token": "token-1",
                "method": "dns",
                "verified": 1,
                "created_at": 1.0,
                "verified_at": 2.0,
            }
        ]
        with patch(
            "ishastra.api.routers.ownership.store.list_ownership_challenges",
            new_callable=AsyncMock,
            return_value=rows,
        ):
            response = client.get("/api/ownership")
        assert response.status_code == 200
        data = response.json()
        assert data["count"] == 1
        assert data["items"][0]["verified"] is True


class TestOwnershipEnforcement:
    @pytest.mark.asyncio
    async def test_unverified_non_local_target_is_denied(self, monkeypatch):
        from ishastra.api.deps import require_target_ownership

        monkeypatch.setattr(
            "ishastra.api.deps.get_settings",
            lambda: SimpleNamespace(target_ownership="all"),
        )
        with (
            patch(
                "ishastra.core.store.is_host_ownership_verified",
                new_callable=AsyncMock,
                return_value=False,
            ),
            patch("ishastra.api.deps.audit_async", new_callable=AsyncMock),
            pytest.raises(HTTPException) as exc,
        ):
            await require_target_ownership("https://example.com/", {"tenant_id": "tenant-1"})
        assert exc.value.status_code == 403
        assert "not verified" in exc.value.detail

    @pytest.mark.asyncio
    async def test_verified_target_is_allowed(self, monkeypatch):
        from ishastra.api.deps import require_target_ownership

        monkeypatch.setattr(
            "ishastra.api.deps.get_settings",
            lambda: SimpleNamespace(target_ownership="all"),
        )
        with patch(
            "ishastra.core.store.is_host_ownership_verified",
            new_callable=AsyncMock,
            return_value=True,
        ) as check:
            await require_target_ownership("https://example.com/", {"tenant_id": "tenant-1"})
        check.assert_awaited_once_with("tenant-1", "example.com")

    @pytest.mark.asyncio
    async def test_local_target_skips_ownership_check(self, monkeypatch):
        from ishastra.api.deps import require_target_ownership

        monkeypatch.setattr(
            "ishastra.api.deps.get_settings",
            lambda: SimpleNamespace(target_ownership="all"),
        )
        with patch(
            "ishastra.core.store.is_host_ownership_verified",
            new_callable=AsyncMock,
        ) as check:
            await require_target_ownership("http://127.0.0.1:8000/", {"tenant_id": "tenant-1"})
        check.assert_not_awaited()
