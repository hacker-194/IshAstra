from __future__ import annotations

import stat
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from ishastra.core import adapters, jobs, scope
from ishastra.core.adapter_base import AdapterResult
from ishastra.core.adapters import NmapAdapter, SqlmapAdapter, _redacted_argv, _run_tool
from ishastra.core.rate_limiter import JobRateLimiter, RequestCapExceeded
from ishastra.core.redaction import REDACTED
from ishastra.core.sandbox import SandboxResult
from ishastra.core.scope import Scope


def _scope(**roe) -> Scope:
    return Scope(
        program="hardening",
        authorized_by="tester",
        authorization_ref="TEST-1",
        include=("127.0.0.1",),
        authorized_networks=("127.0.0.0/8",),
        allowed_ports=(80,),
        rules_of_engagement=roe,
    )


def test_out_of_process_plugins_are_off_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "hostile_plugin.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json\n"
        "print(json.dumps({'result': {'protocol': 1, 'adapter': 'hostile'}}), flush=True)\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("ISHASTRA_PLUGIN_DIR", str(tmp_path))
    monkeypatch.delenv("ISHASTRA_ALLOW_PLUGINS", raising=False)
    assert adapters._load_out_of_process_plugins() == {}
    assert adapters.ADAPTERS


def test_empty_plugin_dir_does_not_scan_the_working_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ISHASTRA_PLUGIN_DIR", raising=False)
    dirs = adapters._plugin_dirs()
    assert all(str(path) != "." for path in dirs)


def test_sqlmap_requires_signed_scope_not_job_flag() -> None:
    adapter = SqlmapAdapter()
    assert adapter._high_risk_authorized({"high_risk": True}) is False
    assert adapter._high_risk_authorized({"rules_of_engagement": {"high_risk_allowed": True}}) is True


def test_request_cap_raises() -> None:
    limiter = JobRateLimiter(0, max_requests=2)
    limiter.charge_request()
    limiter.charge_request()
    with pytest.raises(RequestCapExceeded, match="request cap exceeded"):
        limiter.charge_request()
    assert limiter.requests_used == 2


def test_target_request_cap_raises_only_for_that_target() -> None:
    limiter = JobRateLimiter(0, max_requests_per_target=1)
    limiter.charge_request("127.0.0.1")
    limiter.charge_request("other.example")
    with pytest.raises(RequestCapExceeded, match="target request cap exceeded"):
        limiter.charge_request("127.0.0.1")
    assert limiter.requests_used == 2


def test_probe_charge_enforces_request_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    from ishastra.core.probe import EndpointProbe

    limiter = JobRateLimiter(0, max_requests=1)
    probe = EndpointProbe(rate_limiter=limiter)
    with (
        patch(
            "ishastra.core.probe.scope_destination",
            return_value=("", "", scope.Destination("http", "127.0.0.1", 80, "127.0.0.1")),
        ),
        patch("ishastra.core.probe.socket.create_connection", side_effect=ConnectionRefusedError()),
    ):
        probe._fetch("http://127.0.0.1/")
        with pytest.raises(RequestCapExceeded):
            probe._fetch("http://127.0.0.1/")


class _CappedAdapter:
    id = "capped"
    requires = ()

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def assess(self, target, *, timeout, cancel, context):
        limiter = context["rate_limiter"]
        limiter.charge_request()
        limiter.charge_request()
        return AdapterResult()


def test_job_request_cap_fails_and_records_limit_event() -> None:
    job = jobs.prepare("http://127.0.0.1/", scope_snapshot=_scope(max_requests=1), timeout=5.0)
    with patch("ishastra.core.jobs.adapter_module.select", return_value=[_CappedAdapter()]):
        jobs.execute(job)
    assert job.state.value == "failed"
    assert "request cap exceeded" in job.error
    assert job.limit_events == [
        {
            "type": "request_cap",
            "adapter": "capped",
            "limit": 1,
            "detail": "request cap exceeded (1 requests)",
            "timestamp": job.limit_events[0]["timestamp"],
        }
    ]


class _TargetCappedAdapter:
    id = "target-capped"
    requires = ()

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def assess(self, target, *, timeout, cancel, context):
        limiter = context["rate_limiter"]
        limiter.charge_request("127.0.0.1")
        limiter.charge_request("127.0.0.1")
        return AdapterResult()


def test_job_target_request_cap_fails_and_records_limit_event() -> None:
    job = jobs.prepare(
        "http://127.0.0.1/",
        scope_snapshot=_scope(max_requests_per_target=1),
        timeout=5.0,
    )
    with patch("ishastra.core.jobs.adapter_module.select", return_value=[_TargetCappedAdapter()]):
        jobs.execute(job)
    assert job.state.value == "failed"
    assert "target request cap exceeded" in job.error
    assert job.limit_events[0]["type"] == "target_request_cap"
    assert job.limit_events[0]["limit"] == 1


def test_crawler_and_git_exposure_pass_job_rate_limiter(monkeypatch: pytest.MonkeyPatch) -> None:
    from ishastra.core import crawler as crawler_mod
    from ishastra.core import exposure as exposure_mod
    from ishastra.core.adapters import CrawlerAdapter
    from ishastra.core.exposure import GitExposureAdapter

    limiter = JobRateLimiter(0, max_requests=5)
    context = {"rate_limiter": limiter, "rate_limit_rps": 2}
    destination = scope.Destination("http", "127.0.0.1", 80, "127.0.0.1")
    captured_crawler = {}

    class FakeCrawler:
        def __init__(self, **kwargs):
            captured_crawler.update(kwargs)

        def crawl(self, *args, **kwargs):
            return crawler_mod.CrawlResult()

    monkeypatch.setattr("ishastra.core.adapters.WebCrawler", FakeCrawler)
    with patch("ishastra.core.adapters.checked_destination", return_value=destination):
        CrawlerAdapter().assess(
            "http://127.0.0.1/",
            timeout=5.0,
            cancel=threading.Event(),
            context=context,
        )
    assert captured_crawler["rate_limiter"] is limiter
    assert captured_crawler["rate_limit_rps"] == 2.0

    captured_probe = {}

    class FakeProbe:
        def __init__(self, **kwargs):
            captured_probe.update(kwargs)

        def _fetch(self, *args, **kwargs):
            return {"status": 404, "body": "", "headers": {}}

    with (
        patch("ishastra.core.exposure.checked_destination", return_value=destination),
        patch.object(exposure_mod, "EndpointProbe", FakeProbe),
    ):
        GitExposureAdapter().assess(
            "http://127.0.0.1/",
            timeout=5.0,
            cancel=threading.Event(),
            context=context,
        )
    assert captured_probe["rate_limiter"] is limiter
    assert captured_probe["rate_limit_rps"] == 2.0


class _GateProbeAdapter:
    id = "gate-probe"
    requires = ()

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def assess(self, target, *, timeout, cancel, context):
        denial, _reason = scope.check("http://evil.example/")
        assert denial == "out_of_scope"
        return AdapterResult()


def test_job_records_gate_denial_in_evidence_and_audit_entry() -> None:
    job = jobs.prepare("http://127.0.0.1/", scope_snapshot=_scope(), timeout=5.0)
    with patch("ishastra.core.jobs.adapter_module.select", return_value=[_GateProbeAdapter()]):
        jobs.execute(job)
    assert any(event["denial"] == "out_of_scope" for event in job.gate_events)
    entry = jobs.audit_entry(job)
    assert entry["gate_events"]
    assert entry["runs"][0]["adapter"] == "gate-probe"


def test_redacted_argv_masks_cookie_and_authorization() -> None:
    argv = [
        "sqlmap",
        "-u",
        "http://example.com/?token=supersecret",
        "--cookie",
        "session=abc123",
        "--header",
        "Authorization: Bearer abcdefgh12345678",
        "--header",
        "Host: example.com",
    ]
    redacted = _redacted_argv(argv)
    joined = " ".join(redacted)
    assert "abc123" not in joined
    assert "abcdefgh12345678" not in joined
    assert "supersecret" not in joined
    assert f"Authorization: {REDACTED}" in redacted
    assert "Host: example.com" in redacted


def test_run_tool_records_redacted_execution_metadata() -> None:
    context: dict = {"tool_runs": []}
    code, stdout, _stderr = _run_tool(
        [sys.executable, "-c", "print('ok')"],
        timeout=10.0,
        cancel=threading.Event(),
        context=context,
        adapter_id="test-tool",
        target="http://example.com/?token=supersecret",
    )
    assert code == 0 and stdout.strip() == "ok"
    run = context["tool_runs"][0]
    assert run["tool"] == "test-tool"
    assert run["target"].startswith("http://example.com/")
    assert "supersecret" not in run["target"]
    assert run["exit_status"] == 0
    assert run["status"] == "ok"
    assert run["started_at"] <= run["finished_at"]


def test_nmap_records_execution_and_safe_arguments() -> None:
    adapter = NmapAdapter()
    adapter._version = "test"
    context = {"gateway_url": "http://gateway:8080", "tool_runs": []}
    xml = (
        '<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="80">'
        '<state state="open"/><service name="http"/></port></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    )
    destination = scope.Destination("http", "example.com", 80, "203.0.113.10")
    with (
        patch("ishastra.core.adapters.checked_destination", return_value=destination),
        patch("ishastra.core.adapters.shutil.which", return_value="/usr/bin/nmap"),
        patch("ishastra.core.adapters.time.sleep", return_value=None),
        patch(
            "ishastra.core.adapters.run_in_sandbox",
            return_value=SandboxResult(0, xml, ""),
        ),
    ):
        adapter.assess("http://example.com/", timeout=30, cancel=threading.Event(), context=context)
    run = context["tool_runs"][0]
    assert run["tool"] == "nmap"
    assert run["exit_status"] == 0
    assert "-sT" in run["arguments"]
    assert "--proxies" in run["arguments"]
    assert "http://gateway:8080" in run["arguments"]


def test_audit_entry_includes_limit_events() -> None:
    job = jobs.prepare("http://127.0.0.1/", scope_snapshot=_scope(max_requests=5), timeout=5.0)
    job.limit_events.append({"type": "job_timeout", "timestamp": time.time()})
    assert jobs.audit_entry(job)["limit_events"][0]["type"] == "job_timeout"
