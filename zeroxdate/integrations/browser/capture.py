"""Playwright browser capture: dynamically loaded JS + observed API calls.

Used by the JS engine (dynamic analysis) and available to other engines.
The target URL MUST be scope-checked by the caller before capture.
"""

from __future__ import annotations

from typing import Any, Optional
from urllib.parse import urlsplit

from zeroxdate.logger import get_logger

log = get_logger("browser")


def browser_available() -> tuple[bool, str]:
    """Check playwright package + chromium browser presence."""
    try:
        import playwright  # noqa: F401
    except ImportError:
        return False, "playwright python package not installed (pip install playwright && playwright install chromium)"
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            browser.close()
        return True, "chromium ready"
    except Exception as exc:  # noqa: BLE001
        return False, f"chromium launch failed: {exc} (run: playwright install chromium)"


async def capture_browser(
    target_url: str,
    *,
    nav_timeout_ms: int = 45_000,
    settle_ms: int = 5_000,
    max_api_calls: int = 500,
) -> dict[str, Any]:
    """Load target_url headless; capture JS responses and XHR/fetch API calls.

    Returns {"js_urls": [...], "api_calls": [{"url", "method"}], "error": ""}.
    """
    result: dict[str, Any] = {"js_urls": [], "api_calls": [], "error": ""}
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        result["error"] = "playwright python package not installed"
        return result

    js_urls: list[str] = []
    api_calls: list[dict[str, str]] = []

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()

            def on_response(resp: Any) -> None:
                try:
                    ct = (resp.headers or {}).get("content-type", "")
                    u = resp.url
                    if ".js" in urlsplit(u).path.lower() or "javascript" in ct.lower():
                        js_urls.append(u)
                except Exception:  # noqa: BLE001
                    pass

            def on_request(req: Any) -> None:
                try:
                    if req.resource_type in ("xhr", "fetch") and len(api_calls) < max_api_calls:
                        api_calls.append({"url": req.url, "method": req.method})
                except Exception:  # noqa: BLE001
                    pass

            page.on("response", on_response)
            page.on("request", on_request)
            await page.goto(target_url, wait_until="domcontentloaded", timeout=nav_timeout_ms)
            await page.wait_for_timeout(settle_ms)
            await browser.close()
    except Exception as exc:  # noqa: BLE001 - browser failures must not kill engines
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    # Dedupe preserving order.
    seen_js: set[str] = set()
    result["js_urls"] = [u for u in js_urls if not (u in seen_js or seen_js.add(u))]
    seen_api: set[tuple[str, str]] = set()
    result["api_calls"] = [
        c for c in api_calls
        if not ((c["url"], c["method"]) in seen_api or seen_api.add((c["url"], c["method"])))
    ]
    return result