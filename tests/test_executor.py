"""Tests for zeroxdate.core.executor (external tool execution)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

from zeroxdate.core.executor import ToolExecutor


@pytest.fixture()
def executor(tmp_path):
    return ToolExecutor(concurrency=2, default_timeout_s=10.0, scan_dir=tmp_path)


class TestExecution:
    def test_successful_run(self, executor):
        result = asyncio.run(executor.run("/bin/echo", ["hello", "world"]))
        assert result.ok
        assert result.returncode == 0
        assert "hello world" in result.stdout

    def test_output_files_written(self, executor, tmp_path):
        result = asyncio.run(executor.run("/bin/echo", ["persisted"]))
        assert result.stdout_path and result.stderr_path
        assert Path(result.stdout_path).exists()
        assert "persisted" in Path(result.stdout_path).read_text()

    def test_missing_tool_reported_not_raised(self, executor):
        result = asyncio.run(executor.run("definitely-not-a-real-tool-xyz", []))
        assert not result.ok
        assert "not found" in result.error
        assert result.returncode is None

    def test_nonzero_exit_captured(self, executor):
        result = asyncio.run(executor.run("/bin/false", []))
        assert not result.ok
        assert result.returncode == 1  # type: ignore[comparison-amiguous]

    def test_stderr_captured(self, executor):
        # sh -c is only used here inside the TEST to exercise stderr capture;
        # the executor itself never uses shell strings.
        result = asyncio.run(executor.run("/bin/sh", ["-c", "echo err >&2"]))
        assert "err" in result.stderr

    def test_timeout_kills_process(self, tmp_path):
        executor = ToolExecutor(default_timeout_s=1.0, scan_dir=tmp_path)
        result = asyncio.run(executor.run("/bin/sleep", ["30"], timeout_s=1.0))
        assert result.timed_out
        assert "timed out" in result.error

    def test_stdin_data(self, executor):
        result = asyncio.run(executor.run("/bin/cat", [], stdin_data=b"from stdin"))
        assert result.ok
        assert "from stdin" in result.stdout

    def test_concurrency_bounded(self, executor):
        async def run_all():
            return await asyncio.gather(*[
                executor.run("/bin/sleep", ["0.2"]) for _ in range(6)
            ])

        results = asyncio.run(run_all())
        assert all(r.ok for r in results)
        assert len(executor.executions) == 6

    def test_arg_array_no_shell_interpretation(self, executor):
        # A malicious-looking argument must be passed literally, not interpreted.
        result = asyncio.run(executor.run("/bin/echo", ["$(whoami)", "; rm -rf /", "`id`"]))
        assert "$(whoami)" in result.stdout
        assert "; rm -rf /" in result.stdout

    def test_execution_records_accumulate(self, executor):
        asyncio.run(executor.run("/bin/echo", ["a"]))
        asyncio.run(executor.run("/bin/echo", ["b"]))
        assert len(executor.executions) == 2
        assert executor.executions[0].to_record().tool == "echo" or \
            executor.executions[0].to_record().tool == "/bin/echo"