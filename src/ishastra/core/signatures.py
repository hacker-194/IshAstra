from __future__ import annotations

import re
from urllib.parse import unquote

from ishastra.core.urls import parse_url

_PATTERNS: dict[str, re.Pattern[str]] = {
    "xss": re.compile(r"<!--|--!?>|<\s*script", re.IGNORECASE),
    "sqli": re.compile(r"\b(?:OR|AND|UNION|SELECT|DROP)\b", re.IGNORECASE),
    "secret": re.compile(r"(?:api[_-]?key|secret|password|token)\s*[:=]\s*\S+", re.IGNORECASE),
    "open_redirect": re.compile(r"(?:redirect|url)\s*=\s*https?://", re.IGNORECASE),
    "path_traversal": re.compile(r"(?:\.\./)+|(?:\.\.\\)+"),
    "ssrf": re.compile(
        r"[?&](?:url|redirect|next|to)=[^&]*?(?:localhost|127\.0\.0\.1|0\.0\.0\.0)",
        re.IGNORECASE,
    ),
}


def match_url_signatures(url: str) -> list[str]:
    parsed = parse_url(url)
    if parsed is None or parsed.scheme not in ("http", "https") or not parsed.netloc:
        return []
    decoded = unquote(url)
    return [name for name, pattern in _PATTERNS.items() if pattern.search(decoded)]
