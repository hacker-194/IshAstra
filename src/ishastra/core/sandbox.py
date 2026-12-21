from __future__ import annotations

import contextlib
import logging
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)


MAX_TOOL_OUTPUT_BYTES = 16 * 1024 * 1024


_SANDBOX_ENABLED = os.environ.get("ISHASTRA_SANDBOX_ENABLED", "false").lower() in {"1", "true", "yes"}
_SANDBOX_REQUIRED = os.environ.get("ISHASTRA_SANDBOX_REQUIRED", "false").lower() in {"1", "true", "yes"}
_SECCOMP_PROFILE = os.environ.get("ISHASTRA_SECCOMP_PROFILE", "runtime/default")


@dataclass
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    output_limit_exceeded: bool = False


class SandboxError(RuntimeError):
    pass


class SandboxTimeout(SandboxError):
    pass


class SandboxCancelled(SandboxError):
    pass


class SandboxOutputLimitExceeded(SandboxError):
    pass


class SandboxUnavailable(SandboxError):
    pass


def _kill_tree(proc: subprocess.Popen) -> None:
    killpg = getattr(os, "killpg", None)
    if killpg is not None:
        with contextlib.suppress(OSError):
            killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        proc.kill()


def _drain_channel(
    channel: str, pipe, captured: dict[str, list[bytes]], sizes: dict[str, int], overflow: dict[str, bool]
) -> None:
    try:
        while True:
            chunk = pipe.read1(8192)
            if not chunk:
                break
            available = MAX_TOOL_OUTPUT_BYTES - sizes[channel]
            if available > 0:
                captured[channel].append(chunk[:available])
                sizes[channel] += min(len(chunk), available)
            if len(chunk) > max(0, available):
                overflow[channel] = True
    except (OSError, ValueError):
        pass
    finally:
        with contextlib.suppress(OSError):
            pipe.close()


def run_in_sandbox(
    argv: list[str],
    *,
    timeout: float,
    cancel: threading.Event,
    cwd: str | Path | None = None,
    env_extra: dict[str, str] | None = None,
    seccomp_profile: str | None = None,
) -> SandboxResult:
    if cancel.is_set():
        raise SandboxCancelled(f"{Path(argv[0]).name} cancelled before start")

    if _SANDBOX_REQUIRED and not _SANDBOX_ENABLED:
        raise SandboxUnavailable("ISHASTRA_SANDBOX_REQUIRED=1 but sandbox isolation is disabled")
    if _SANDBOX_REQUIRED and (seccomp_profile or _SECCOMP_PROFILE) == "runtime/default":
        raise SandboxUnavailable("sandbox isolation is required but no kernel/seccomp profile is configured")

    env = {
        "PATH": os.environ.get("PATH", ""),
        "LC_ALL": "C",
        "HOME": os.environ.get("HOME", ""),
        "HTTP_PROXY": os.environ.get("HTTP_PROXY", ""),
        "HTTPS_PROXY": os.environ.get("HTTPS_PROXY", ""),
        "NO_PROXY": os.environ.get("NO_PROXY", ""),
    }
    if env_extra:
        env.update(env_extra)

    profile = seccomp_profile or _SECCOMP_PROFILE
    if _SANDBOX_ENABLED and profile != "runtime/default":
        log.debug("Sandbox mode: would use seccomp profile %s for %s", profile, argv[0])

    try:
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=False,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
            start_new_session=True,
        )
    except OSError as exc:
        log.warning("cannot execute %s: %s", argv[0], exc)
        raise SandboxError(f"cannot execute {Path(argv[0]).name}") from exc

    captured: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
    sizes = {"stdout": 0, "stderr": 0}
    overflow = {"stdout": False, "stderr": False}

    assert proc.stdout is not None and proc.stderr is not None
    out_thread = threading.Thread(
        target=_drain_channel,
        args=("stdout", proc.stdout, captured, sizes, overflow),
        daemon=True,
        name="ishastra-sandbox-stdout",
    )
    err_thread = threading.Thread(
        target=_drain_channel,
        args=("stderr", proc.stderr, captured, sizes, overflow),
        daemon=True,
        name="ishastra-sandbox-stderr",
    )
    out_thread.start()
    err_thread.start()

    deadline = time.monotonic() + max(0.01, timeout)
    failure: str | None = None

    while True:
        if cancel.is_set():
            failure = "cancelled"
            break
        if time.monotonic() >= deadline:
            failure = "timeout"
            break
        if overflow["stdout"] or overflow["stderr"]:
            failure = "output_limit"
            break
        if proc.poll() is not None:
            break
        time.sleep(0.02)

    if proc.poll() is None:
        _kill_tree(proc)

    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        proc.wait()

    out_thread.join(timeout=2.0)
    err_thread.join(timeout=2.0)

    if failure == "cancelled":
        raise SandboxCancelled(f"{Path(argv[0]).name} cancelled")
    if failure == "timeout":
        raise SandboxTimeout(f"{Path(argv[0]).name} exceeded {timeout:g}s")
    if failure == "output_limit" or overflow["stdout"] or overflow["stderr"]:
        raise SandboxOutputLimitExceeded(
            f"{Path(argv[0]).name} output exceeded {MAX_TOOL_OUTPUT_BYTES} bytes per stream"
        )
    if out_thread.is_alive() or err_thread.is_alive():
        raise SandboxError(f"{Path(argv[0]).name} output streams did not close")

    stdout = b"".join(captured["stdout"]).decode("utf-8", errors="replace")
    stderr = b"".join(captured["stderr"]).decode("utf-8", errors="replace")

    return SandboxResult(
        returncode=proc.returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=(failure == "timeout"),
        cancelled=(failure == "cancelled"),
        output_limit_exceeded=(failure == "output_limit"),
    )
