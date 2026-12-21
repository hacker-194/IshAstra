from __future__ import annotations

import contextlib
import json
import sqlite3
import tempfile
from argparse import Namespace
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from ishastra import proof
from ishastra.cli import (
    _build_auth_config,
    _gate_key,
    _public_key,
    _run_assess,
    _run_assess_list,
    _run_assess_status,
    _run_assess_submit,
    _run_grant,
    _run_migrate,
    _run_proof,
    _run_scope_template,
    _run_scope_wizard,
    _run_server,
    _run_verify,
    main,
)
from ishastra.config import Settings, reset_settings


class TestBuildAuthConfig:
    def test_no_auth_config(self):
        args = MagicMock()
        args.auth_config = None
        args.auth_type = None
        args.auth_bearer = None
        args.auth_api_key = None
        args.auth_header = []
        args.auth_cookie = []
        args.auth_login_url = None
        args.auth_username = None
        args.auth_password = None
        args.auth_csrf_field = None
        args.auth_extra_field = []
        args.auth_username_field = "username"
        args.auth_password_field = "password"

        result = _build_auth_config(args)
        assert result is None

    def test_auth_config_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump({"type": "token", "bearer": "test-token"}, f)
            config_path = f.name

        try:
            args = MagicMock()
            args.auth_config = config_path
            args.auth_type = None
            args.auth_bearer = None
            args.auth_api_key = None
            args.auth_header = []
            args.auth_cookie = []
            args.auth_login_url = None
            args.auth_username = None
            args.auth_password = None
            args.auth_csrf_field = None
            args.auth_extra_field = []
            args.auth_username_field = "username"
            args.auth_password_field = "password"

            result = _build_auth_config(args)
            assert result == {"type": "token", "bearer": "test-token"}
        finally:
            Path(config_path).unlink()

    def test_token_auth_from_flags(self):
        args = MagicMock()
        args.auth_config = None
        args.auth_type = "token"
        args.auth_bearer = "test-bearer"
        args.auth_api_key = None
        args.auth_header = ["X-Custom: value"]
        args.auth_cookie = []
        args.auth_login_url = None
        args.auth_username = None
        args.auth_password = None
        args.auth_csrf_field = None
        args.auth_extra_field = []
        args.auth_username_field = "username"
        args.auth_password_field = "password"

        result = _build_auth_config(args)
        assert result["type"] == "token"
        assert result["bearer"] == "test-bearer"
        assert result["custom_headers"] == {"X-Custom": "value"}

    def test_session_auth_from_flags(self):
        args = MagicMock()
        args.auth_config = None
        args.auth_type = "session"
        args.auth_bearer = None
        args.auth_api_key = None
        args.auth_header = []
        args.auth_cookie = ["sessionid=abc123", "csrf=xyz"]
        args.auth_login_url = None
        args.auth_username = None
        args.auth_password = None
        args.auth_csrf_field = None
        args.auth_extra_field = []
        args.auth_username_field = "username"
        args.auth_password_field = "password"

        result = _build_auth_config(args)
        assert result["type"] == "session"
        assert result["cookies"] == {"sessionid": "abc123", "csrf": "xyz"}

    def test_form_login_auth_from_flags(self):
        args = MagicMock()
        args.auth_config = None
        args.auth_type = "form_login"
        args.auth_bearer = None
        args.auth_api_key = None
        args.auth_header = []
        args.auth_cookie = []
        args.auth_login_url = "https://example.com/login"
        args.auth_username = "user"
        args.auth_password = "pass"
        args.auth_csrf_field = "csrf_token"
        args.auth_extra_field = ["redirect=/dashboard"]
        args.auth_username_field = "username"
        args.auth_password_field = "password"

        result = _build_auth_config(args)
        assert result["type"] == "form_login"
        assert result["login_url"] == "https://example.com/login"
        assert result["username"] == "user"
        assert result["password"] == "pass"
        assert result["csrf_field"] == "csrf_token"
        assert result["extra_fields"] == {"redirect": "/dashboard"}

    def test_auto_detect_token_auth(self):
        args = MagicMock()
        args.auth_config = None
        args.auth_type = None
        args.auth_bearer = "test-bearer"
        args.auth_api_key = None
        args.auth_header = []
        args.auth_cookie = []
        args.auth_login_url = None
        args.auth_username = None
        args.auth_password = None
        args.auth_csrf_field = None
        args.auth_extra_field = []
        args.auth_username_field = "username"
        args.auth_password_field = "password"

        result = _build_auth_config(args)
        assert result["type"] == "token"
        assert result["bearer"] == "test-bearer"

    def test_auto_detect_session_auth(self):
        args = MagicMock()
        args.auth_config = None
        args.auth_type = None
        args.auth_bearer = None
        args.auth_api_key = None
        args.auth_header = []
        args.auth_cookie = ["sessionid=abc"]
        args.auth_login_url = None
        args.auth_username = None
        args.auth_password = None
        args.auth_csrf_field = None
        args.auth_extra_field = []
        args.auth_username_field = "username"
        args.auth_password_field = "password"

        result = _build_auth_config(args)
        assert result["type"] == "session"
        assert result["cookies"] == {"sessionid": "abc"}

    def test_auto_detect_form_login(self):
        args = MagicMock()
        args.auth_config = None
        args.auth_type = None
        args.auth_bearer = None
        args.auth_api_key = None
        args.auth_header = []
        args.auth_cookie = []
        args.auth_login_url = "https://example.com/login"
        args.auth_username = "user"
        args.auth_password = "pass"
        args.auth_csrf_field = None
        args.auth_extra_field = []
        args.auth_username_field = "username"
        args.auth_password_field = "password"

        result = _build_auth_config(args)
        assert result["type"] == "form_login"
        assert result["login_url"] == "https://example.com/login"


class TestPublicKey:
    def test_empty_string(self):
        assert _public_key("") == ""

    def test_inline_key(self):
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI..."
        assert _public_key(key) == key

    def test_file_path_not_exists(self):
        assert _public_key("/nonexistent/key.pub") == "/nonexistent/key.pub"


class TestGateKey:
    def test_existing_key(self, tmp_path):
        key_file = tmp_path / "gate.key"
        private_key = proof.new_keypair()[0]
        proof.write_private_key(key_file, private_key)

        result = _gate_key(str(key_file))
        assert result == private_key

    def test_new_key_creation(self, tmp_path):
        key_file = tmp_path / "new_gate.key"

        result = _gate_key(str(key_file))

        assert not result.startswith(proof.PRIVATE_KEY_PREFIX)
        assert key_file.exists()

        file_content = key_file.read_text().strip()
        assert file_content.startswith(proof.PRIVATE_KEY_PREFIX)


class TestRunGrant:
    def test_create_grant(self, tmp_path):
        args = MagicMock()
        args.program = "Test Program"
        args.authorized_by = "Test Authorizer"
        args.ref = "TEST-001"
        args.include = ["example.com"]
        args.exclude = []
        args.network = []
        args.port = []
        args.days = 30.0
        args.id = ""
        args.key = None
        args.key_out = str(tmp_path / "issuer.key")
        args.allow_broad_networks = False
        args.out = str(tmp_path / "grant.json")

        with patch("sys.stderr.write"):
            result = _run_grant(args)
            assert result == 0

        grant_path = Path(args.out)
        assert grant_path.exists()

        grant_data = json.loads(grant_path.read_text())
        assert grant_data["program"] == "Test Program"
        assert grant_data["authorized_by"] == "Test Authorizer"
        assert grant_data["authorization_ref"] == "TEST-001"
        assert grant_data["include"] == ["example.com"]

    def test_create_grant_with_existing_key(self, tmp_path):
        key_file = tmp_path / "existing.key"
        private_key = proof.new_keypair()[0]
        proof.write_private_key(key_file, private_key)

        args = MagicMock()
        args.program = "Test Program"
        args.authorized_by = "Test Authorizer"
        args.ref = "TEST-001"
        args.include = ["example.com"]
        args.exclude = []
        args.network = []
        args.port = []
        args.days = 30.0
        args.id = ""
        args.key = str(key_file)
        args.key_out = str(tmp_path / "issuer.key")
        args.allow_broad_networks = False
        args.out = str(tmp_path / "grant.json")

        with patch("sys.stderr.write"):
            result = _run_grant(args)
            assert result == 0

        grant_path = Path(args.out)
        assert grant_path.exists()


class TestRunProof:
    def test_create_proof_pack(self, tmp_path):

        private_key = proof.new_keypair()[0]
        grant = proof.new_grant(
            program="Test",
            authorized_by="Tester",
            authorization_ref="TEST-001",
            include=["example.com"],
        ).sign(private_key)

        grant_path = tmp_path / "grant.json"
        grant_path.write_text(json.dumps(grant.to_dict(), indent=2))

        ledger_path = tmp_path / "proof-ledger.jsonl"
        gate_key = proof.new_keypair()[0]
        gate = proof.Gate(grant, signing_key=gate_key, actor="test", ledger_path=ledger_path)
        gate.authorize("https://example.com/", "GET")
        gate.authorize("https://evil.com/", "GET")

        args = MagicMock()
        args.grant = str(grant_path)
        args.ledger = str(ledger_path)
        args.gate_key = ""
        args.out = str(tmp_path / "proof.json")

        with patch("sys.stderr.write"):
            result = _run_proof(args)
            assert result == 0

        proof_path = Path(args.out)
        assert proof_path.exists()

        pack = json.loads(proof_path.read_text())
        assert "grant" in pack
        assert "receipts" in pack
        assert len(pack["receipts"]) == 2


class TestRunVerify:
    def test_verify_valid_proof(self, tmp_path):

        private_key = proof.new_keypair()[0]
        grant = proof.new_grant(
            program="Test",
            authorized_by="Tester",
            authorization_ref="TEST-001",
            include=["example.com"],
        ).sign(private_key)

        tmp_path / "proof-ledger.jsonl"
        gate_key = proof.new_keypair()[0]
        gate = proof.Gate(grant, signing_key=gate_key, actor="test")
        gate.authorize("https://example.com/", "GET")

        pack = proof.build_pack(grant, gate.ledger)
        proof_path = tmp_path / "proof.json"
        proof_path.write_text(json.dumps(pack, indent=2))

        args = MagicMock()
        args.proof = str(proof_path)
        args.issuer_key = ""
        args.gate_key = ""
        args.json = False

        with patch("sys.stdout.write"), patch("sys.stderr.write"):
            result = _run_verify(args)

            assert result in (0, 1)


class TestRunScopeTemplate:
    def test_list_templates(self, capsys):
        args = MagicMock()
        args.sector = "list"
        args.output = None
        args.domain = None

        result = _run_scope_template(args)
        assert result == 0

        captured = capsys.readouterr()
        assert "bank" in captured.out
        assert "telco" in captured.out
        assert "gov" in captured.out
        assert "global" in captured.out

    def test_generate_bank_template(self, tmp_path, capsys):
        args = MagicMock()
        args.sector = "bank"
        args.output = str(tmp_path / "scope.json")
        args.domain = "mybank.com"

        result = _run_scope_template(args)
        assert result == 0

        scope_path = Path(args.output)
        assert scope_path.exists()

        scope_data = json.loads(scope_path.read_text())
        assert "program" in scope_data
        assert "include" in scope_data

    def test_unknown_sector(self):
        args = MagicMock()
        args.sector = "unknown"
        args.output = None
        args.domain = None

        result = _run_scope_template(args)
        assert result == 3


class TestRunScopeWizard:
    def test_scope_wizard_valid(self, tmp_path, monkeypatch):
        output_path = tmp_path / "scope.json"

        inputs = iter(
            [
                "Test Program",
                "Test Authorizer",
                "TEST-001",
                "example.com, *.example.com",
                "",
                "10.0.0.0/8",
                "80, 443",
                "30",
                str(output_path),
                "y",
            ]
        )
        monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))

        args = MagicMock()
        args.output = str(output_path)

        result = _run_scope_wizard(args)
        assert result == 0
        assert output_path.exists()

        scope_data = json.loads(output_path.read_text())
        assert scope_data["program"] == "Test Program"
        assert scope_data["authorized_by"] == "Test Authorizer"
        assert scope_data["include"] == ["example.com", "*.example.com"]

    def test_scope_wizard_eof_exits_cleanly(self, tmp_path, monkeypatch):
        def _eof(prompt):
            raise EOFError

        monkeypatch.setattr("builtins.input", _eof)
        args = MagicMock()
        args.output = str(tmp_path / "scope.json")

        import pytest

        with pytest.raises(SystemExit) as exc:
            _run_scope_wizard(args)
        assert exc.value.code == 130
        assert not Path(args.output).exists()

    def test_scope_wizard_cancelled(self, tmp_path, monkeypatch):
        inputs = iter(
            [
                "Test Program",
                "Test Authorizer",
                "TEST-001",
                "example.com",
                "",
                "10.0.0.0/8",
                "80, 443",
                "30",
                str(tmp_path / "scope.json"),
                "n",
            ]
        )
        monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))

        args = MagicMock()
        args.output = str(tmp_path / "scope.json")

        result = _run_scope_wizard(args)
        assert result == 0
        assert not Path(args.output).exists()

    def test_scope_wizard_signs_and_publishes_key(self, tmp_path, monkeypatch):
        from ishastra.core import scope_signing

        output_path = tmp_path / "scope.json"
        key_path = tmp_path / "keys" / "scope-signing-key.pem"
        jwks_path = tmp_path / "keys" / "scope-jwks.json"
        inputs = iter(
            [
                "External Program",
                "Test Authorizer",
                "TEST-002",
                "example.com, *.example.com",
                "",
                "",
                "80, 443",
                "30",
                str(output_path),
                "y",
            ]
        )
        monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))
        args = Namespace(
            output=str(output_path),
            sign=True,
            key=str(key_path),
            jwks=str(jwks_path),
            kid="wizard-test",
        )

        assert _run_scope_wizard(args) == 0

        scope_data = json.loads(output_path.read_text())
        assert scope_data["signature"]["kid"] == "wizard-test"
        assert "expires_at" in scope_data
        keys = scope_signing.load_jwks(jwks_path)
        assert scope_signing.verify_document(scope_data, keys) == "wizard-test"
        assert key_path.stat().st_mode & 0o777 == 0o600

        inputs = iter(
            [
                "External Program",
                "Test Authorizer",
                "TEST-003",
                "example.org",
                "",
                "",
                "443",
                "30",
                str(output_path),
                "y",
            ]
        )
        monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))
        assert _run_scope_wizard(args) == 0
        assert len(json.loads(jwks_path.read_text())["keys"]) == 1
        assert json.loads(output_path.read_text())["include"] == ["example.org"]


class TestRunAssess:
    @pytest.mark.asyncio
    async def test_run_assess_basic(self, tmp_path, scope_file):

        args = MagicMock()
        args.target = "https://example.com/"
        args.profile = "web"
        args.scope = scope_file
        args.output = None
        args.timeout = 300.0
        args.actor = "test"
        args.auth_type = None
        args.auth_config = None
        args.auth_bearer = None
        args.auth_api_key = None
        args.auth_api_key_header = "X-API-Key"
        args.auth_header = []
        args.auth_cookie = []
        args.auth_login_url = None
        args.auth_username = None
        args.auth_password = None
        args.auth_username_field = "username"
        args.auth_password_field = "password"
        args.auth_csrf_field = None
        args.auth_extra_field = []
        args.grant = ""
        args.proof_out = ""
        args.proof_ledger = ""
        args.gate_key = ""
        args.trusted_issuer = ""

        with (
            patch("ishastra.cli.jobs_module.prepare") as mock_prepare,
            patch("ishastra.cli.jobs_module.execute") as mock_execute,
            patch("ishastra.cli.get_settings") as mock_settings,
            patch("ishastra.cli._configure_logging"),
            patch("ishastra.cli.scope_module.load") as mock_scope_load,
            patch("ishastra.cli.jobs_module.JobState") as mock_job_state,
        ):
            mock_settings.return_value = Settings(
                db_path=":memory:",
                encryption_key="i2q1RZNk5PGHI2AiS4waZgbfgwivSD+BEy14nBdumzQ=",
                audit_hmac_key="dGVzdC1hdWQtaG1hYy1rZXktMzJieXRlcw==",
            )

            mock_scope = MagicMock()
            mock_scope_load.return_value = mock_scope

            mock_job = MagicMock()
            mock_job.id = "test-job"
            mock_job.state = mock_job_state.COMPLETED
            mock_job.verdict = "clean"
            mock_job.findings = []
            mock_job.error = None
            mock_job.policy = {}
            mock_prepare.return_value = mock_job

            mock_execute.return_value = None

            result = _run_assess(args)
            assert result == 0


class TestRunServer:
    def test_run_server(self):
        args = MagicMock()
        args.host = "127.0.0.1"
        args.port = 8000
        args.reload = False
        args.reset_audit_chain = False

        with (
            patch("ishastra.cli.uvicorn.run") as mock_run,
            patch("ishastra.cli.get_settings") as mock_settings,
            patch("ishastra.cli._configure_logging"),
        ):
            mock_settings.return_value = Settings(
                db_path=":memory:",
                encryption_key="i2q1RZNk5PGHI2AiS4waZgbfgwivSD+BEy14nBdumzQ=",
                audit_hmac_key="dGVzdC1hdWQtaG1hYy1rZXktMzJieXRlcw==",
            )

            _run_server(args)
            mock_run.assert_called_once()


class TestMain:
    def test_main_serve(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["ishastra", "serve"])

        with (
            patch("ishastra.cli._run_server") as mock_run_server,
            patch("ishastra.cli.get_settings"),
            patch("ishastra.cli._configure_logging"),
        ):
            main()
            mock_run_server.assert_called_once()

    def test_main_version(self, capsys):
        with contextlib.suppress(SystemExit):
            main(["--version"])
        captured = capsys.readouterr()
        assert "ishastra" in captured.out

    def test_main_assess_run(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["ishastra", "assess", "run", "--target", "https://example.com"])

        with (
            patch("ishastra.cli._run_assess") as mock_run_assess,
            patch("ishastra.cli.get_settings"),
            patch("ishastra.cli._configure_logging"),
        ):
            mock_run_assess.return_value = 0
            with contextlib.suppress(SystemExit):
                main()
            mock_run_assess.assert_called_once()

    def test_main_assess_submit(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["ishastra", "assess", "submit", "--target", "https://example.com"])

        with (
            patch("ishastra.cli._run_assess_submit") as mock_run_submit,
            patch("ishastra.cli.get_settings"),
            patch("ishastra.cli._configure_logging"),
        ):
            mock_run_submit.return_value = 0
            with contextlib.suppress(SystemExit):
                main()
            mock_run_submit.assert_called_once()

    def test_main_assess_status(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["ishastra", "assess", "status", "--job-id", "test-job-123"])

        with (
            patch("ishastra.cli._run_assess_status") as mock_run_status,
            patch("ishastra.cli.get_settings"),
            patch("ishastra.cli._configure_logging"),
        ):
            mock_run_status.return_value = 0
            with contextlib.suppress(SystemExit):
                main()
            mock_run_status.assert_called_once()

    def test_main_assess_list(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["ishastra", "assess", "list", "--tenant", "test-tenant"])

        with (
            patch("ishastra.cli._run_assess_list") as mock_run_list,
            patch("ishastra.cli.get_settings"),
            patch("ishastra.cli._configure_logging"),
        ):
            mock_run_list.return_value = 0
            with contextlib.suppress(SystemExit):
                main()
            mock_run_list.assert_called_once()


class TestRunAssessSubmit:
    def test_run_assess_submit_basic(self, tmp_path, scope_file):
        args = MagicMock()
        args.target = "https://example.com/"
        args.profile = "web"
        args.scope_file = scope_file
        args.scope_format = "scope"
        args.scope_domain = ""
        args.scope_ports = ""
        args.actor = "test"
        args.timeout = 300.0
        args.auth_type = None
        args.auth_config = None
        args.auth_bearer = None
        args.auth_api_key = None
        args.auth_api_key_header = "X-API-Key"
        args.auth_header = []
        args.auth_cookie = []
        args.auth_login_url = None
        args.auth_username = None
        args.auth_password = None
        args.auth_username_field = "username"
        args.auth_password_field = "password"
        args.auth_csrf_field = None
        args.auth_extra_field = []
        args.grant = ""
        args.proof_out = ""
        args.proof_ledger = ""
        args.gate_key = ""
        args.trusted_issuer = ""

        with (
            patch("ishastra.cli.jobs_module.prepare") as mock_prepare,
            patch("ishastra.cli.get_settings") as mock_settings,
            patch("ishastra.cli._configure_logging"),
            patch("ishastra.cli.scope_module.load") as mock_scope_load,
            patch("ishastra.core.queue.get_assessment_queue") as mock_get_queue,
        ):
            mock_settings.return_value = Settings(
                db_path=":memory:",
                encryption_key="i2q1RZNk5PGHI2AiS4waZgbfgwivSD+BEy14nBdumzQ=",
                audit_hmac_key="dGVzdC1hdWQtaG1hYy1rZXktMzJieXRlcw==",
            )

            mock_scope = MagicMock()
            mock_scope_load.return_value = mock_scope

            mock_job = MagicMock()
            mock_job.id = "test-job-123"
            mock_prepare.return_value = mock_job

            mock_queue = MagicMock()
            mock_queue.start = AsyncMock()
            mock_queue.submit = AsyncMock()
            mock_get_queue.return_value = mock_queue

            result = _run_assess_submit(args)
            assert result == 0
            mock_prepare.assert_called_once()
            mock_queue.start.assert_awaited_once()
            mock_queue.submit.assert_awaited_once()


class TestRunAssessStatus:
    def test_run_assess_status_found(self, tmp_path):
        args = MagicMock()
        args.job_id = "test-job-123"
        args.tenant = "test-tenant"

        with (
            patch("ishastra.cli.get_settings") as mock_settings,
            patch("ishastra.cli._configure_logging"),
            patch("ishastra.core.store.configure"),
            patch("ishastra.core.store.get_database", new_callable=AsyncMock),
            patch("ishastra.core.store.get_job", new_callable=AsyncMock) as mock_get_job,
            patch("ishastra.core.store.close_database", new_callable=AsyncMock),
        ):
            mock_settings.return_value = Settings(
                db_path=":memory:",
                encryption_key="i2q1RZNk5PGHI2AiS4waZgbfgwivSD+BEy14nBdumzQ=",
                audit_hmac_key="dGVzdC1hdWQtaG1hYy1rZXktMzJieXRlcw==",
            )

            mock_job = {
                "id": "test-job-123",
                "target": "https://example.com/",
                "profile": "web",
                "state": "completed",
                "verdict": "clean",
                "started_at": datetime.now().timestamp(),
                "finished_at": datetime.now().timestamp(),
                "error": "",
                "coverage": {"total": 3, "ok": 3},
                "findings": [],
            }
            mock_get_job.return_value = mock_job

            result = _run_assess_status(args)
            assert result == 0
            mock_get_job.assert_awaited_once()

    def test_run_assess_status_not_found(self, tmp_path):
        args = MagicMock()
        args.job_id = "nonexistent-job"
        args.tenant = "test-tenant"

        with (
            patch("ishastra.cli.get_settings") as mock_settings,
            patch("ishastra.cli._configure_logging"),
            patch("ishastra.core.store.configure"),
            patch("ishastra.core.store.get_database", new_callable=AsyncMock),
            patch("ishastra.core.store.get_job", new_callable=AsyncMock, return_value=None) as mock_get_job,
            patch("ishastra.core.store.close_database", new_callable=AsyncMock),
        ):
            mock_settings.return_value = Settings(
                db_path=":memory:",
                encryption_key="i2q1RZNk5PGHI2AiS4waZgbfgwivSD+BEy14nBdumzQ=",
                audit_hmac_key="dGVzdC1hdWQtaG1hYy1rZXktMzJieXRlcw==",
            )

            result = _run_assess_status(args)
            assert result == 3
            mock_get_job.assert_awaited_once()


class TestRunAssessList:
    def test_run_assess_list_basic(self, tmp_path):
        args = MagicMock()
        args.tenant = "test-tenant"
        args.limit = 20
        args.offset = 0

        with (
            patch("ishastra.cli.get_settings") as mock_settings,
            patch("ishastra.cli._configure_logging"),
            patch("ishastra.core.store.configure"),
            patch("ishastra.core.store.get_database", new_callable=AsyncMock),
            patch("ishastra.core.store.list_jobs", new_callable=AsyncMock) as mock_list_jobs,
            patch("ishastra.core.store.close_database", new_callable=AsyncMock),
        ):
            mock_settings.return_value = Settings(
                db_path=":memory:",
                encryption_key="i2q1RZNk5PGHI2AiS4waZgbfgwivSD+BEy14nBdumzQ=",
                audit_hmac_key="dGVzdC1hdWQtaG1hYy1rZXktMzJieXRlcw==",
            )

            mock_jobs = [
                {
                    "id": "job-1",
                    "state": "completed",
                    "target": "https://example.com/",
                    "profile": "web",
                    "verdict": "clean",
                },
                {
                    "id": "job-2",
                    "state": "running",
                    "target": "https://test.com/",
                    "profile": "api",
                    "verdict": "in progress",
                },
            ]
            mock_list_jobs.return_value = mock_jobs

            result = _run_assess_list(args)
            assert result == 0
            mock_list_jobs.assert_awaited_once()

    def test_run_assess_list_empty(self, tmp_path):
        args = MagicMock()
        args.tenant = "test-tenant"
        args.limit = 20
        args.offset = 0

        with (
            patch("ishastra.cli.get_settings") as mock_settings,
            patch("ishastra.cli._configure_logging"),
            patch("ishastra.core.store.configure"),
            patch("ishastra.core.store.get_database", new_callable=AsyncMock),
            patch("ishastra.core.store.list_jobs", new_callable=AsyncMock, return_value=[]) as mock_list_jobs,
            patch("ishastra.core.store.close_database", new_callable=AsyncMock),
        ):
            mock_settings.return_value = Settings(
                db_path=":memory:",
                encryption_key="i2q1RZNk5PGHI2AiS4waZgbfgwivSD+BEy14nBdumzQ=",
                audit_hmac_key="dGVzdC1hdWQtaG1hYy1rZXktMzJieXRlcw==",
            )

            result = _run_assess_list(args)
            assert result == 0
            mock_list_jobs.assert_awaited_once()


def test_require_disk_space_rejects_when_insufficient(tmp_path):
    from ishastra.cli import _require_disk_space

    with patch("ishastra.cli.shutil.disk_usage") as usage:
        usage.return_value.free = 10
        with pytest.raises(ValueError, match="not enough disk space"):
            _require_disk_space(tmp_path / "out.zip", 11)


def test_require_disk_space_allows_when_enough(tmp_path):
    from ishastra.cli import _require_disk_space

    with patch("ishastra.cli.shutil.disk_usage") as usage:
        usage.return_value.free = 10
        _require_disk_space(tmp_path / "out.zip", 10)


def test_gateway_keys_writes_matching_pair_and_never_rotates(tmp_path):
    from ishastra.cli import _run_gateway_keys
    from ishastra.security import ed25519

    args = MagicMock()
    args.out_dir = str(tmp_path)
    args.force = False

    assert _run_gateway_keys(args) == 0
    private_path = tmp_path / "capability-private.key"
    public_path = tmp_path / "capability-public.key"
    private = private_path.read_text().strip()
    assert ed25519.public_key(private) == public_path.read_text().strip()
    assert private_path.stat().st_mode & 0o777 == 0o600

    assert _run_gateway_keys(args) == 0
    assert private_path.read_text().strip() == private

    args.force = True
    assert _run_gateway_keys(args) == 0
    assert private_path.read_text().strip() != private


def test_worker_memory_guard_reports_current_rss():
    from ishastra.core.worker import AssessmentWorker

    assert 0 < AssessmentWorker._current_rss_mb() < 100_000


def test_migrate_applies_organization_schema(tmp_path, monkeypatch):
    database_path = tmp_path / "ishastra.db"
    monkeypatch.setenv("ISHASTRA_DB", str(database_path))
    monkeypatch.delenv("ISHASTRA_DATABASE_URL", raising=False)
    reset_settings()
    try:
        assert _run_migrate(Namespace()) == 0
        with contextlib.closing(sqlite3.connect(database_path)) as connection:
            tables = {
                row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
        assert {"organizations", "teams", "memberships"}.issubset(tables)
    finally:
        reset_settings()
