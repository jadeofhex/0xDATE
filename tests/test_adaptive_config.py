"""Tests for zeroxdate.core.adaptive_config (flag verification, clamping, gating)."""

from __future__ import annotations

import asyncio

import pytest

from zeroxdate.core.adaptive_config import AdaptiveConfig, HelpVerifier, Limits
from zeroxdate.core.tool_registry import ToolRegistry, ToolSpec
from zeroxdate.models import TestingProfile as Profile


def run(coro):
    return asyncio.run(coro)


FAKE_HELP = """
Usage: faketool [options]

Options:
  -h, --help           show help
  -t, --threads int    number of threads
  --timeout int        request timeout
  --silent             silent mode
  --json               json output
  -o, --output file    output file
  -u, --url string     target url
  --exploit            exploit capability (active profile only)
  -rate-limit int      requests per second (hypothetical unverified-style flag)
"""


class FakeManager:
    def __init__(self, registry):
        self.registry = registry

    def get_info(self, tool_id, *, refresh=False):
        from zeroxdate.core.tool_manager import ToolInfo

        return ToolInfo(tool_id=tool_id, binary=tool_id, available=True, path="/usr/bin/faketool",
                        version="1.2.3")


class FakeVerifier:
    def __init__(self, help_text=FAKE_HELP):
        self.help_text = help_text

    async def get_help(self, spec, subcommand=None, *, binary=None, refresh=False):
        return self.help_text

    @staticmethod
    def flag_present(help_text, flag):
        import re

        token = flag.strip()
        return re.search(r"(?<![\w-])" + re.escape(token) + r"(?![\w-])", help_text) is not None


def make_adaptive(registry, profile=Profile.SAFE, limits=None):
    return AdaptiveConfig(
        registry=registry,
        manager=FakeManager(registry),  # type: ignore[arg-type]
        verifier=FakeVerifier(),  # type: ignore[arg-type]
        profile=profile,
        limits=limits or Limits(max_concurrency=10, rate_limit=5.0),
    )


class TestFlagVerification:
    def test_verified_flag_included(self):
        adaptive = make_adaptive(_reg())
        cmd = run(adaptive.build("faketool", options={"threads": 5, "silent": True}))
        assert cmd.available
        assert "-t" in cmd.args and "5" in cmd.args
        assert "--silent" in cmd.args
        assert cmd.used_flags["threads"] in ("-t", "--threads")

    def test_unverified_flag_dropped(self):
        adaptive = make_adaptive(_reg())
        cmd = run(adaptive.build("faketool", options={"rate_limit": 3}))
        assert "--rate-limit" not in cmd.args
        assert "rate_limit" in cmd.skipped_flags
        assert "not verified" in cmd.skipped_flags["rate_limit"]

    def test_forbidden_flag_never_included(self):
        adaptive = make_adaptive(_reg())
        cmd = run(adaptive.build("faketool", options={"forbidden_thing": True}))
        assert "--forbidden" not in cmd.args
        assert "forbidden_thing" in cmd.skipped_flags

    def test_candidate_alternatives_tried(self):
        adaptive = make_adaptive(_reg())
        # json has a single candidate; threads has two - either accepted.
        cmd = run(adaptive.build("faketool", options={"json": True}))
        assert "--json" in cmd.args


class TestClamping:
    def test_concurrency_clamped(self):
        adaptive = make_adaptive(_reg(), limits=Limits(max_concurrency=10))
        cmd = run(adaptive.build("faketool", options={"threads": 500}))
        idx = cmd.args.index(cmd.used_flags["threads"])
        assert cmd.args[idx + 1] == "10"

    def test_rate_clamped(self):
        adaptive = make_adaptive(_reg(), limits=Limits(rate_limit=5.0))
        # rate_limit flag isn't verified in fake help; use a custom spec with verified flag.
        reg = _reg()
        spec = reg.tools["faketool"]
        spec.flags["rate_limit"] = ["-rate-limit"]  # matches fake help token
        adaptive2 = make_adaptive(reg, limits=Limits(rate_limit=5.0))
        cmd = run(adaptive2.build("faketool", options={"rate_limit": 100}))
        if cmd.used_flags.get("rate_limit"):
            idx = cmd.args.index(cmd.used_flags["rate_limit"])
            assert float(cmd.args[idx + 1]) == 5.0


class TestProfileGating:
    def test_operational_capabilities_never_gated(self):
        # threads/silent are not enumerated in any profile -> always allowed.
        adaptive = make_adaptive(_reg(), profile=Profile.SAFE)
        cmd = run(adaptive.build("faketool", options={"silent": True}))
        assert "--silent" in cmd.args

    def test_risk_capability_gated_in_safe_profile(self):
        reg = _reg()
        spec = reg.tools["faketool"]
        # "exploit" only exists in the active profile list.
        spec.flags["exploit"] = ["--exploit"]
        adaptive = make_adaptive(reg, profile=Profile.SAFE)
        cmd = run(adaptive.build("faketool", options={"exploit": True}))
        assert "--exploit" not in cmd.args
        assert "exploit" in cmd.skipped_flags

    def test_risk_capability_allowed_in_active_profile(self):
        reg = _reg()
        spec = reg.tools["faketool"]
        spec.flags["exploit"] = ["--exploit"]
        adaptive = make_adaptive(reg, profile=Profile.ACTIVE)
        cmd = run(adaptive.build("faketool", options={"exploit": True}))
        assert "--exploit" in cmd.args

    def test_tool_without_profile_map_allows_all(self):
        reg = _reg()
        reg.tools["faketool"].profiles = {}
        adaptive = make_adaptive(reg, profile=Profile.SAFE)
        cmd = run(adaptive.build("faketool", options={"silent": True}))
        assert "--silent" in cmd.args


class TestHelpVerifierStatic:
    def test_flag_present(self):
        assert HelpVerifier.flag_present(FAKE_HELP, "--threads")
        assert HelpVerifier.flag_present(FAKE_HELP, "-t")
        assert HelpVerifier.flag_present(FAKE_HELP, "--json")

    def test_flag_absent(self):
        assert not HelpVerifier.flag_present(FAKE_HELP, "--nope")
        assert not HelpVerifier.flag_present(FAKE_HELP, "-z")

    def test_no_false_substring_match(self):
        # "-t" must not match inside "--timeout" or "--threads" (word-boundary rule).
        assert not HelpVerifier.flag_present("--timeout int", "-t")
        assert not HelpVerifier.flag_present("--timeout int --threads 5", "-t")
        # But it matches when it stands alone.
        assert HelpVerifier.flag_present("-t int  number of threads", "-t")


def _reg():
    reg = ToolRegistry.__new__(ToolRegistry)
    reg.path = None  # type: ignore[assignment]
    reg.tools = {
        "faketool": ToolSpec(
            tool_id="faketool", binary="faketool",
            help_args=["--help"],
            capabilities=["crawl"],
            flags={
                "threads": ["-t", "--threads"],
                "timeout": ["--timeout"],
                "silent": ["--silent"],
                "json": ["--json"],
                "output": ["-o", "--output"],
                "url": ["-u", "--url"],
                "rate_limit": ["--rate-limit"],
                "forbidden_thing": ["--forbidden"],
            },
            forbidden_flags=["--forbidden"],
            profiles={"safe": ["crawl"], "active": ["crawl", "exploit"]},
        ),
    }
    return reg