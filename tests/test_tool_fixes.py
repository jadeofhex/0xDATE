"""Regression tests for tool-integration fixes (v0.3.1):

1. httpx venv shadowing — tool resolution must prefer non-venv PATH locations
   (Python's `httpx` CLI in .venv/bin shadows projectdiscovery's `httpx`).
2. nuclei templates directory discovery (~/.local/nuclei-templates included;
   explicit -t passing).
3. gitleaks secret-leads attachment — absolute report paths must match
   scan-relative JS record paths.
4. arjun/x8 param-discovery output parsing + silent-failure fallback.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from zeroxdate.core.tool_manager import ToolManager
from zeroxdate.core.tool_registry import ToolRegistry


# ---------------------------------------------------------------------------
# 1. venv shadowing
# ---------------------------------------------------------------------------


class TestVenvShadowResolution:
    def test_venv_bin_deprioritized(self, tmp_path, monkeypatch):
        fake_venv_bin = tmp_path / "venv_bin"
        fake_venv_bin.mkdir()
        good_bin = tmp_path / "good_bin"
        good_bin.mkdir()

        # A fake broken "httpx" in the (simulated) venv bin.
        shadow = fake_venv_bin / "httpx"
        shadow.write_text("#!/bin/sh\necho 'deps not installed'\nexit 1\n")
        shadow.chmod(shadow.stat().st_mode | stat.S_IEXEC)
        # The real one elsewhere on PATH.
        real = good_bin / "httpx"
        real.write_text("#!/bin/sh\necho ok\n")
        real.chmod(real.stat().st_mode | stat.S_IEXEC)

        monkeypatch.setenv("PATH", f"{fake_venv_bin}{os.pathsep}{good_bin}")
        monkeypatch.setattr(ToolManager, "_venv_bin_dirs",
                            classmethod(lambda cls: {str(fake_venv_bin.resolve())}))

        from zeroxdate.core.tool_registry import ToolSpec

        registry = ToolRegistry.__new__(ToolRegistry)
        registry.tools = {"httpx": ToolSpec(tool_id="httpx", binary="httpx")}
        tm = ToolManager(registry)
        resolved = tm._resolve_binary(registry.tools["httpx"])
        assert resolved is not None
        assert str(fake_venv_bin) not in resolved, "venv shadow was selected"
        assert resolved == str(real.resolve()) or resolved.endswith("good_bin/httpx")

    def test_falls_back_to_venv_when_nothing_else(self, tmp_path, monkeypatch):
        only_venv_bin = tmp_path / "venv_bin"
        only_venv_bin.mkdir()
        tool = only_venv_bin / "weirdtool"
        tool.write_text("#!/bin/sh\necho ok\n")
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)

        monkeypatch.setenv("PATH", str(only_venv_bin))
        monkeypatch.setattr(ToolManager, "_venv_bin_dirs",
                            classmethod(lambda cls: {str(only_venv_bin.resolve())}))

        from zeroxdate.core.tool_registry import ToolSpec

        registry = ToolRegistry.__new__(ToolRegistry)
        registry.tools = {"weirdtool": ToolSpec(tool_id="weirdtool", binary="weirdtool")}
        tm = ToolManager(registry)
        resolved = tm._resolve_binary(registry.tools["weirdtool"])
        # Unfiltered fallback pass must still find venv-only tools.
        assert resolved is not None

    def test_no_filtering_outside_venv(self, monkeypatch, tmp_path):
        # When sys.prefix == base_prefix (not a venv), no dirs are filtered.
        monkeypatch.setattr("sys.prefix", "/usr")
        monkeypatch.setattr("sys.base_prefix", "/usr", raising=False)
        assert ToolManager._venv_bin_dirs() == set()


# ---------------------------------------------------------------------------
# 2. nuclei templates discovery
# ---------------------------------------------------------------------------


class TestNucleiTemplates:
    def test_finds_local_templates_dir(self, tmp_path, monkeypatch):
        from zeroxdate.core import exploit_intel

        fake_home = tmp_path / "home"
        (fake_home / ".local" / "nuclei-templates").mkdir(parents=True)
        monkeypatch.setenv("HOME", str(fake_home))
        # expanduser caches nothing, but be explicit about env.
        monkeypatch.setattr(os.path, "expanduser",
                            lambda p: p.replace("~", str(fake_home), 1))
        found = exploit_intel.find_nuclei_templates_dir()
        assert found is not None
        assert found.name == "nuclei-templates"
        assert ".local" in str(found)

    def test_none_when_missing(self, tmp_path, monkeypatch):
        from zeroxdate.core import exploit_intel

        fake_home = tmp_path / "empty_home"
        fake_home.mkdir()
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setattr(os.path, "expanduser",
                            lambda p: p.replace("~", str(fake_home), 1))
        monkeypatch.delenv("NUCLEI_TEMPLATES_DIR", raising=False)
        assert exploit_intel.find_nuclei_templates_dir() is None


# ---------------------------------------------------------------------------
# 3. gitleaks attachment matching
# ---------------------------------------------------------------------------


class TestGitleaksAttachment:
    def test_absolute_report_path_matches_relative_record(self):
        from zeroxdate.engines.js_engine import gitleaks_lead_matches
        from zeroxdate.models import SecretLead

        lead = SecretLead(kind="aws", file_url="/abs/results/s1/javascript/raw/abc-app.js",
                          local_path="/abs/results/s1/javascript/raw/abc-app.js",
                          value_hash="h1")
        assert gitleaks_lead_matches(
            lead,
            js_url="http://x/static/app.js",
            local_path="javascript/raw/abc-app.js",
        )

    def test_basename_match(self):
        from zeroxdate.engines.js_engine import gitleaks_lead_matches
        from zeroxdate.models import SecretLead

        lead = SecretLead(kind="jwt", local_path="some/other/prefix/xyz-app.js",
                          value_hash="h2")
        assert gitleaks_lead_matches(lead, js_url="u", local_path="javascript/raw/xyz-app.js")

    def test_url_match(self):
        from zeroxdate.engines.js_engine import gitleaks_lead_matches
        from zeroxdate.models import SecretLead

        lead = SecretLead(kind="k", file_url="http://x/static/app.js", value_hash="h3")
        assert gitleaks_lead_matches(lead, js_url="http://x/static/app.js",
                                     local_path="javascript/raw/q.js")

    def test_no_match_other_file(self):
        from zeroxdate.engines.js_engine import gitleaks_lead_matches
        from zeroxdate.models import SecretLead

        lead = SecretLead(kind="k", local_path="/a/other-file.js", value_hash="h4")
        assert not gitleaks_lead_matches(lead, js_url="http://x/static/app.js",
                                         local_path="javascript/raw/abc-app.js")

    def test_empty_lead_attributes(self):
        from zeroxdate.engines.js_engine import gitleaks_lead_matches
        from zeroxdate.models import SecretLead

        lead = SecretLead(kind="k", value_hash="h5")
        assert gitleaks_lead_matches(lead, js_url="http://x/a.js",
                                     local_path="javascript/raw/a.js")


# ---------------------------------------------------------------------------
# 4. param discovery parsing + fallback
# ---------------------------------------------------------------------------


class TestParamDiscoveryParsing:
    def test_arjun_found_parameters_line(self):
        from zeroxdate.engines.endpoint_engine import extract_param_names_from_line

        names = extract_param_names_from_line(
            "[+] http://x/search - Found parameters: id, name, category")
        assert names == ["id", "name", "category"]

    def test_arjun_found_colon_line(self):
        from zeroxdate.engines.endpoint_engine import extract_param_names_from_line

        assert extract_param_names_from_line("[PARAMS] found: debug, q") == ["debug", "q"]

    def test_word_parameters_not_harvested(self):
        from zeroxdate.engines.endpoint_engine import extract_param_names_from_line

        assert "parameters" not in extract_param_names_from_line(
            "Found parameters: user_id")

    def test_no_match_line(self):
        from zeroxdate.engines.endpoint_engine import extract_param_names_from_line

        assert extract_param_names_from_line("[*] Scanning 0/1: http://x") == []

    def test_x8_fallback_only_when_x8_available(self):
        # Static guard: the fallback condition references is_available("x8").
        import inspect

        from zeroxdate.engines import endpoint_engine

        src = inspect.getsource(endpoint_engine.EndpointEngine.param_discovery)
        assert 'is_available("x8")' in src
        assert "arjun_empty_runs >= 2" in src


# ---------------------------------------------------------------------------
# 5. tool cache invalidation (stale venv-shadowed resolutions)
# ---------------------------------------------------------------------------


class TestToolCacheInvalidation:
    def test_version_error_entries_rejected(self, tmp_path):
        cache = tmp_path / "tool_cache.json"
        cache.write_text(__import__("json").dumps({
            "httpx": {"tool_id": "httpx", "binary": "httpx", "available": True,
                      "path": "/usr/bin/httpx", "version": "",
                      "version_error": "exit code 1", "checked_at": 0.0,
                      "from_cache": False},
        }))
        from zeroxdate.core.tool_manager import ToolManager

        tm = ToolManager(cache_path=cache)
        assert "httpx" not in tm._cache, "broken cached entry must be rejected"

    def test_venv_path_entries_rejected(self, tmp_path, monkeypatch):
        import json
        import sys
        from pathlib import Path as P

        venv_bin = str(P(sys.prefix).resolve() / "bin") if sys.prefix != sys.base_prefix else ""
        if not venv_bin:
            pytest.skip("not running inside a venv")
        cache = tmp_path / "tool_cache.json"
        cache.write_text(json.dumps({
            "httpx": {"tool_id": "httpx", "binary": "httpx", "available": True,
                      "path": f"{venv_bin}/httpx", "version": "v1.2.3",
                      "version_error": "", "checked_at": 0.0, "from_cache": False},
        }))
        # checked_at=0 is beyond TTL; use a fresh timestamp instead.
        import time as _time

        cache.write_text(json.dumps({
            "httpx": {"tool_id": "httpx", "binary": "httpx", "available": True,
                      "path": f"{venv_bin}/httpx", "version": "v1.2.3",
                      "version_error": "", "checked_at": _time.time(),
                      "from_cache": False},
        }))
        from zeroxdate.core.tool_manager import ToolManager

        tm = ToolManager(cache_path=cache)
        assert "httpx" not in tm._cache, "venv-shadowed cached path must be rejected"


# ---------------------------------------------------------------------------
# 6. ok_returncodes semantics (gitleaks exit 1 = leaks found)
# ---------------------------------------------------------------------------


class TestOkReturncodes:
    def test_exit1_ok_for_gitleaks(self):
        from zeroxdate.core.executor import ExecResult

        r = ExecResult(tool="gitleaks", returncode=1, error="exit code 1",
                       ok_returncodes=(0, 1))
        assert r.ok

    def test_exit2_still_fails(self):
        from zeroxdate.core.executor import ExecResult

        r = ExecResult(tool="x", returncode=2, error="exit code 2")
        assert not r.ok

    def test_timeout_never_ok(self):
        from zeroxdate.core.executor import ExecResult

        r = ExecResult(tool="x", returncode=None, timed_out=True,
                       error="timed out", ok_returncodes=(0, 1))
        assert not r.ok

    def test_run_tool_forwards_ok_returncodes(self):
        import inspect

        from zeroxdate.engines import base as engine_base

        src = inspect.getsource(engine_base.BaseEngine.run_tool)
        assert "ok_returncodes=ok_returncodes" in src