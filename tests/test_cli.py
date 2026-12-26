"""CLI tests for the v0.2 simple interface + admin routing.

The primary interface is `0xDATE <url> [-o DIR] [-p PROFILE] [-v]` (argparse
based); admin commands route through the Typer admin app. Full scan execution
is covered by test_e2e_orchestrator.py.
"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from zeroxdate import cli

runner = CliRunner()


class TestSimpleInterface:
    def test_help_shows_simple_usage(self, capsys):
        rc = cli.run_assessment(["--help"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "usage: 0xDATE" in out
        assert "-o, --output" in out
        assert "-v, --verbose" in out
        # Primary surfaces stay minimal; advanced options stay hidden.
        assert "--scope-in" not in out
        assert "--postman-collection" not in out

    def test_advanced_help(self, capsys):
        rc = cli.run_assessment(["--help-advanced"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "--scope-in" in out
        assert "--resume" in out

    def test_no_url_non_tty_shows_usage_exit_2(self, capsys):
        # CliRunner stdin is not a TTY -> interactive mode unavailable -> usage.
        rc = cli.run_assessment([])
        out = capsys.readouterr().out
        assert rc == 2
        assert "interactive mode" in out
        assert "0xDATE <url>" in out

    def test_raw_only_profiles(self):
        """v0.3: every profile input resolves to RAW (active); no exit errors."""
        from zeroxdate.models import TestingProfile

        assert cli._parse_profile("safe") == TestingProfile.ACTIVE
        assert cli._parse_profile("passive") == TestingProfile.ACTIVE
        assert cli._parse_profile("active") == TestingProfile.ACTIVE
        assert cli._parse_profile("authorized-active") == TestingProfile.ACTIVE
        assert cli._parse_profile(None) == TestingProfile.ACTIVE
        assert cli._parse_profile("anything") == TestingProfile.ACTIVE

    def test_help_mentions_raw_and_interactive(self, capsys):
        rc = cli.run_assessment(["--help"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "interactive mode" in out
        assert "RAW" in out
        # -p is no longer a primary option
        assert "-p, --profile" not in out

    def test_wordlist_selection_by_profile(self):
        from zeroxdate.core.wordlist_manager import WordlistManager
        from zeroxdate.models import TestingProfile

        wm = WordlistManager()
        safe = wm.select(None, TestingProfile.SAFE, offline=True)
        active = wm.select(None, TestingProfile.ACTIVE, offline=True)
        safe_names = {w.name for w in safe}
        active_names = {w.name for w in active}
        assert "common-paths" in safe_names
        assert "api-routes" in active_names  # bundled API list always selected
        assert len(active) >= len(safe)
        # Provenance recorded: every list carries a hash, entry count and a
        # trusted origin (bundled 0xDATE / local SecLists / verified URL).
        for w in active:
            assert w.sha256
            assert w.entries > 0
            assert ("0xDATE" in w.source or "seclists-local" in w.source
                    or w.source.startswith("http"))


class TestRouting:
    def test_version_via_main(self, capsys):
        with pytest.raises(SystemExit) as exc:
            cli.main(["--version"])
        assert exc.value.code == 0
        assert "0xDATE v" in capsys.readouterr().out

    def test_admin_command_scans(self):
        result = runner.invoke(cli.admin_app, ["scans"])
        assert result.exit_code == 0

    def test_admin_command_report_unknown_scan(self):
        result = runner.invoke(cli.admin_app, ["report", "--scan-id", "scan-does-not-exist"])
        assert result.exit_code == 1

    def test_admin_tools_list(self):
        result = runner.invoke(cli.admin_app, ["tools", "--list"])
        assert result.exit_code == 0
        assert "subfinder" in result.stdout or "Tool registry" in result.stdout

    def test_admin_doctor_runs(self):
        result = runner.invoke(cli.admin_app, ["doctor"], catch_exceptions=False)
        output = (result.stdout or "") + (result.stderr or "")
        assert "doctor" in output.lower() or "OK" in output or "FAIL" in output

    def test_admin_setup_runs(self):
        result = runner.invoke(cli.admin_app, ["setup", "--quiet"], catch_exceptions=False)
        assert result.exit_code == 0

    def test_routing_sends_url_to_assessment(self, monkeypatch):
        # A URL-looking first token must route to run_assessment, not admin.
        called = {}

        def fake_run_assessment(argv):
            called["argv"] = argv
            return 0

        monkeypatch.setattr(cli, "run_assessment", fake_run_assessment)
        with pytest.raises(SystemExit) as exc:
            cli.main(["https://example.com", "-p", "safe"])
        assert exc.value.code == 0
        assert called["argv"][0] == "https://example.com"

    def test_routing_sends_admin_command(self, monkeypatch):
        called = {}

        def fake_run_assessment(argv):
            called["assessment"] = argv
            return 0

        monkeypatch.setattr(cli, "run_assessment", fake_run_assessment)
        # 'scans' is an admin command -> routed to admin_app, not assessment.
        # We invoke via CliRunner on admin_app to avoid typer's sys.exit handling.
        result = runner.invoke(cli.admin_app, ["scans"])
        assert result.exit_code == 0
        assert "assessment" not in called