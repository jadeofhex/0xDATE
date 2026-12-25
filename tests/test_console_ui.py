"""Tests for the monarch-edition terminal UI (banner, live printers)."""

from __future__ import annotations

from zeroxdate.console_ui import BANNER_ART, ConsoleUI, render_banner
from zeroxdate.models import Finding, FindingStatus, Severity


class TestBanner:
    def test_banner_contains_identity(self):
        banner = render_banner()
        assert "jadeofhex" in banner
        # "M O N A R C H" is spaced in the banner; normalize before matching.
        assert "MONARCH" in "".join(banner.upper().split())
        assert "0xDATE" in banner

    def test_banner_art_rows_aligned(self):
        # Every art row must have the same character width (fixed letter slots).
        rows = BANNER_ART.splitlines()
        assert len(rows) == 6
        widths = {len(r) for r in rows}
        assert len(widths) == 1, f"misaligned banner rows: {widths}"

    def test_crown_present(self):
        assert "♛" in render_banner()


class TestFindingPrinter:
    def _finding(self, status=FindingStatus.LEAD, severity=Severity.MEDIUM):
        return Finding(
            title="Test finding", category="cors_misconfiguration",
            severity=severity, status=status, asset="x.com",
            endpoint="https://x.com/api",
        )

    def test_lead_and_confirmed_print(self, capsys):
        ui = ConsoleUI(quiet=False)
        ui.finding(self._finding(FindingStatus.LEAD))
        ui.finding(self._finding(FindingStatus.CONFIRMED, Severity.HIGH))
        out = capsys.readouterr().out
        assert "LEAD" in out
        assert "CONFIRMED" in out
        assert "cors_misconfiguration" in out
        assert ui.findings_shown == 2

    def test_dedupe_by_id_and_status(self, capsys):
        ui = ConsoleUI(quiet=False)
        f = self._finding()
        ui.finding(f)
        ui.finding(f)  # same id+status -> suppressed
        assert ui.findings_shown == 1
        # Status change -> printed again
        f2 = f.model_copy()
        f2.status = FindingStatus.CONFIRMED
        ui.finding(f2)
        assert ui.findings_shown == 2

    def test_quiet_suppresses(self, capsys):
        ui = ConsoleUI(quiet=True)
        ui.finding(self._finding())
        ui.banner()
        ui.tool_start("katana", ["-u", "x"])
        ui.tool_done("katana", True, 1.0)
        out = capsys.readouterr().out
        assert out == ""
        assert ui.findings_shown == 0


class TestToolPrinter:
    def test_start_and_done(self, capsys):
        ui = ConsoleUI(quiet=False)
        ui.tool_start("sqlmap", ["-u", "https://x.com/api?id=1", "--batch"])
        ui.tool_done("sqlmap", False, 12.3, "exit code 1", returncode=1)
        out = capsys.readouterr().out
        assert "sqlmap" in out
        assert "running" in out
        assert "12.3s" in out

    def test_skipped(self, capsys):
        ui = ConsoleUI(quiet=False)
        ui.tool_skipped("nuclei", "disabled by config (skip_tools)")
        out = capsys.readouterr().out
        assert "nuclei" in out
        assert "skipped" in out

    def test_engine_transitions(self, capsys):
        ui = ConsoleUI(quiet=False)
        ui.engine("web", "start")
        ui.engine("web", "done", "9 tasks ok, 0 failed")
        out = capsys.readouterr().out
        assert "engine web" in out
        assert "9 tasks ok" in out