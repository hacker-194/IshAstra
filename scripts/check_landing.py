"""Fail if the landing page overflows, logs errors, or has broken anchors.

Runs in CI (see .github/workflows/docs.yml) and locally with:
    python scripts/check_landing.py
"""

from __future__ import annotations

import pathlib
import sys

from playwright.sync_api import sync_playwright

PAGE = pathlib.Path(__file__).resolve().parent.parent / "landing" / "index.html"
VIEWPORTS = ((320, 800), (390, 844), (768, 1024), (1440, 900))
SCHEMES = ("light", "dark")

BROKEN_ANCHORS = """() => [...document.querySelectorAll('a[href^="#"]')]
    .map(a => a.getAttribute('href')).filter(h => h.length > 1)
    .filter(h => !document.querySelector(h))"""


def main() -> int:
    if not PAGE.is_file():
        print(f"missing landing page: {PAGE}")
        return 1

    failures: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for scheme in SCHEMES:
            for width, height in VIEWPORTS:
                where = f"{scheme} {width}x{height}"
                page = browser.new_page(viewport={"width": width, "height": height}, color_scheme=scheme)
                errors: list[str] = []
                page.on(
                    "console",
                    lambda m, sink=errors: sink.append(m.text) if m.type == "error" else None,
                )
                page.on("pageerror", lambda exc, sink=errors: sink.append(str(exc)))
                page.goto(PAGE.as_uri(), wait_until="load")

                overflow = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                if overflow > 0:
                    failures.append(f"{where}: horizontal overflow of {overflow}px")
                if page.locator("h1").count() != 1:
                    failures.append(f"{where}: expected exactly one h1")
                missing = page.evaluate(BROKEN_ANCHORS)
                if missing:
                    failures.append(f"{where}: broken in-page anchors {missing}")
                if errors:
                    failures.append(f"{where}: console errors {errors}")
                page.close()
        browser.close()

    if failures:
        print("\n".join(failures))
        return 1
    print(f"landing page ok: {len(VIEWPORTS)} viewports x {len(SCHEMES)} schemes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
