"""Burp Suite data import.

Burp Suite is a GUI tool; 0xDATE does not control the GUI and never claims
to. Supported import workflows (all operator-initiated, file-based):

  1. XML issue reports  - Burp -> Scan report -> "XML" export (or
     "Save selected issues" XML). Parsed into Finding leads.
  2. Saved HTTP messages - Burp -> right-click -> "Save item" / copy as raw
     HTTP requests. Parsed into Endpoint inventory entries.
  3. (Documented limitation) Burp Pro REST/Montoya API: controlling a running
     Burp instance requires the Montoya API extender + an API key. An adapter
     interface is reserved (BurpApiAdapter) but no automated client is
     implemented; operators can export data via the workflows above.

The XML format varies slightly between Burp versions, so parsing is
defensive: unknown elements are ignored, missing severity defaults to medium
with a note.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urljoin
import xml.etree.ElementTree as ET

from zeroxdate.core import result_normalizer as rn
from zeroxdate.logger import get_logger
from zeroxdate.models import Endpoint, Finding, SourceTool

log = get_logger("burp")

_REQUEST_LINE_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE)\s+(\S+)\s+HTTP/[\d.]+$"
)


def import_burp_report(text: str) -> list[Finding]:
    """Parse a Burp XML issue report into Finding leads."""
    try:
        return rn.parse_burp_xml(text)
    except Exception as exc:  # noqa: BLE001 - defensive: never crash the engine
        log.debug("burp XML parse failed: %s", exc)
        return []


def import_burp_messages(text: str) -> list[Endpoint]:
    """Parse saved raw HTTP request messages into endpoint inventory entries."""
    endpoints: list[Endpoint] = []
    current_method: Optional[str] = None
    current_url: Optional[str] = None

    def flush() -> None:
        nonlocal current_method, current_url
        if current_method and current_url:
            endpoints.append(Endpoint(
                url=current_url, method=current_method,
                sources=[SourceTool.BURP],
                discovery_notes="imported from Burp saved HTTP message",
                is_api="/api" in current_url.lower() or current_url.lower().endswith((".json", ".graphql")),
            ))
        current_method = None
        current_url = None

    for line in text.splitlines():
        m = _REQUEST_LINE_RE.match(line.strip())
        if m:
            flush()
            current_method = m.group(1)
            url = m.group(2)
            if url.startswith("/"):
                # Relative path: host comes from a following Host header.
                current_url = url  # resolved after Host header seen
            else:
                current_url = url
        elif current_url and current_url.startswith("/") and line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            scheme = "https"
            current_url = f"{scheme}://{host}{current_url}"
    flush()
    return [ep for ep in endpoints if ep.url.startswith(("http://", "https://"))]


class BurpApiAdapter:
    """Reserved adapter for Burp Pro + Montoya API (documented limitation).

    To enable: run Burp Pro with an extender providing the Montoya API,
    configure an API key, and implement the REST client here. 0xDATE does not
    ship credentials or automated GUI control.
    """

    def __init__(self, base_url: str = "http://127.0.0.1:1337", api_key: str = ""):
        self.base_url = base_url
        self.api_key = api_key
        self.available = False

    def status(self) -> dict[str, str]:
        return {
            "adapter": "burp-montoya-api",
            "available": str(self.available),
            "note": "Requires Burp Suite Professional with the Montoya API extender "
                    "and an operator-provided API key. Use XML report import instead "
                    "for standard workflows.",
        }