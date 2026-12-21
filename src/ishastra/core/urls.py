from __future__ import annotations

from urllib.parse import ParseResult, urlparse


def parse_url(url: str) -> ParseResult | None:
    try:
        parsed = urlparse(url)
        _ = (parsed.port, parsed.hostname)
    except ValueError:
        return None
    return parsed
