"""The no-build SPA is plain files, so nothing compiles a broken reference away."""

from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / "src" / "ishastra" / "api" / "static"


def _read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_every_sidebar_view_has_a_panel() -> None:
    html = _read("index.html")
    views = set(re.findall(r'data-view="([a-z-]+)"', html))
    panels = set(re.findall(r'id="view-([a-z-]+)"', html))
    assert views == panels


def test_organization_screens_use_the_org_api() -> None:
    html = _read("index.html")
    js = _read("app.js")

    assert 'data-view="organizations"' in html
    for modal in ("modal-org", "modal-team", "modal-member"):
        assert f'id="{modal}"' in html, modal

    for path in ("/api/v2/orgs", "/teams?limit=100", "/members?limit=100", "/my/orgs/"):
        assert path in js, path
