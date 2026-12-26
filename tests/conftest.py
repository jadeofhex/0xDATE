"""Shared pytest fixtures for the 0xDATE test suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Ensure the project root is importable when running pytest from anywhere.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.mockapp.server import MockApp  # noqa: E402


@pytest.fixture()
def mock_app():
    """A running local mock web application (127.0.0.1, ephemeral port)."""
    app = MockApp().start()
    try:
        yield app
    finally:
        app.stop()


@pytest.fixture()
def state(tmp_path):
    """Isolated StateManager backed by a temp SQLite database."""
    from zeroxdate.core.state_manager import StateManager

    sm = StateManager(db_path=tmp_path / "test.db")
    try:
        yield sm
    finally:
        sm.close()


@pytest.fixture()
def scope_for_mock(mock_app):
    """ScopeManager explicitly allowing the mock app host."""
    from zeroxdate.core.scope_manager import ScopeManager

    return ScopeManager.from_target(mock_app.base_url, allow_private=True)


@pytest.fixture()
def scan_config(tmp_path, mock_app):
    """ScanConfig pointed at the mock app with conservative limits."""
    from zeroxdate.config import EngineToggles, ScanConfig
    from zeroxdate.models import TestingProfile

    cfg = ScanConfig(
        targets=[mock_app.base_url],
        profile=TestingProfile.SAFE,
        engines=EngineToggles(js=True, endpoint=True, api=True, web=True),
        scope_in=[mock_app.host],
        concurrency=8,
        rate_limit=50.0,
        request_timeout=8.0,
        tool_timeout=60.0,
        max_duration_s=180.0,
        max_requests=600,
        output_dir=str(tmp_path / "results"),
        browser=False,
        subdomain_scan=False,
        offline=True,  # deterministic E2E: no external advisory API calls
        skip_tools=["gau", "waybackurls", "waymore", "katana", "nuclei", "subfinder",
                    "dnsx", "httpx", "wafw00f", "sqlmap", "dalfox", "arjun", "x8",
                    "retire", "gitleaks", "osv_scanner", "trivy", "syft", "jsluice",
                    "ffuf", "nikto", "whatweb", "amass", "assetfinder", "findomain",
                    "theHarvester", "naabu", "rustscan", "nmap", "gobuster",
                    "feroxbuster", "dirsearch", "dirb", "wfuzz", "corsy", "newman"],
        # v0.4: param fuzz needs ffuf (skipped above) - disable for speed;
        # injection probe is built-in (no tool) so it runs with a small
        # budget: real detection coverage against the mock app, fast E2E.
        param_fuzz=False,
        injection_probe=True,
        injection_probe_budget=40,
        injection_probe_max_endpoints=5,
        wordlists_max_entries=2000,  # merge-path coverage without 32k-line writes
    )
    return cfg