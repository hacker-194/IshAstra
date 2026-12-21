from __future__ import annotations

import ipaddress
import re
import secrets
from typing import Any

import httpx

from ishastra.security.authorization.scope import INTERNAL_SUFFIXES, is_special_use, resolve_sync

CHALLENGE_PREFIX = "ishastra-verification="
_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_DNS_ENDPOINT = "https://cloudflare-dns.com/dns-query"
_HTTP_PATH = "/.well-known/ishastra-verification.txt"


def generate_challenge() -> str:
    return secrets.token_urlsafe(24)


def normalize_host(host: str) -> str:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty hostname")
    value = host.strip().rstrip(".").lower()
    if len(value) > 253 or value.startswith("[") or ":" in value or "/" in value or "@" in value:
        raise ValueError("host must be a plain DNS hostname, not a URL or IP address")
    labels = value.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        raise ValueError("host is not a valid DNS hostname")
    return value


def is_local_host(host: str) -> bool:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty hostname")
    raw = host.strip().strip("[]")
    try:
        address: Any = ipaddress.ip_address(raw)
    except ValueError:
        value = normalize_host(raw)
        return value == "localhost" or value.endswith(INTERNAL_SUFFIXES)
    return bool(is_special_use(address))


def _pinned_public_ip(host: str) -> str | None:
    addresses = resolve_sync(host, 443)
    if not addresses:
        return None
    for address in addresses:
        try:
            parsed = ipaddress.ip_address(address.split("%")[0])
        except ValueError:
            return None
        if is_special_use(parsed):
            return None
    return addresses[0].split("%")[0]


def _txt_values(payload: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for answer in payload.get("Answer", []) or []:
        if answer.get("type") == 16 and isinstance(answer.get("data"), str):
            values.append(answer["data"].replace('" "', "").strip('"'))
    return values


def verify_ownership(
    host: str,
    token: str,
    *,
    method: str = "dns",
    timeout: float = 10.0,
) -> tuple[bool, str]:
    if method not in {"dns", "http"}:
        raise ValueError("method must be 'dns' or 'http'")
    if not isinstance(token, str) or not token.strip() or any(ch.isspace() for ch in token):
        raise ValueError("token must be a non-empty string without whitespace")
    if is_local_host(host):
        return True, "local target; ownership verification is not required"
    value = normalize_host(host)
    expected = f"{CHALLENGE_PREFIX}{token}"
    try:
        if method == "dns":
            response = httpx.get(
                _DNS_ENDPOINT,
                params={"name": f"_ishastra-challenge.{value}", "type": "TXT"},
                headers={"Accept": "application/dns-json"},
                timeout=timeout,
                follow_redirects=False,
            )
            if response.status_code != 200:
                return False, f"DNS lookup failed with HTTP {response.status_code}"
            values = _txt_values(response.json())
            if expected in values:
                return True, "DNS TXT challenge matched"
            return False, "DNS TXT challenge record not found or does not match"
        pinned_ip = _pinned_public_ip(value)
        if pinned_ip is None:
            return False, "HTTP challenge host did not resolve to a public address"
        url_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
        with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
            response = client.get(
                f"https://{url_host}{_HTTP_PATH}",
                headers={"Accept": "text/plain", "Host": value},
                extensions={"sni_hostname": value},
            )
        if response.status_code != 200:
            return False, f"HTTP challenge failed with status {response.status_code}"
        body = response.text.strip()
        if body in {token, expected}:
            return True, "HTTP file challenge matched"
        return False, "HTTP file challenge does not match"
    except (httpx.HTTPError, ValueError) as exc:
        return False, f"ownership verification failed: {type(exc).__name__}"
