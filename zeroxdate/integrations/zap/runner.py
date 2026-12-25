"""OWASP ZAP CLI integration.

ZAP is primarily a GUI tool. 0xDATE uses only documented, supported CLI
workflows:

  1. Quick scan (passive baseline):  zap.sh -cmd -quickurl <url> -quickout <file>
     Runs ZAP headless against a single URL with its default (passive) scan
     configuration and writes a report. 0xDATE prefers JSON output and falls
     back to keeping the HTML report as evidence with a clear note.
  2. Report import: ZAP "Save full report" JSON files are parsed by
     zeroxdate.core.result_normalizer.parse_zap_report into Finding leads.

GUI-only features (manual spidering, active scan config, context setup) are
documented limitations, not automated.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Callable, Optional

from zeroxdate.core.executor import ToolExecutor
from zeroxdate.logger import get_logger

log = get_logger("zap")

_ZAP_CANDIDATES = (
    "zap.sh",
    "/usr/bin/zap.sh",
    "/usr/share/zaproxy/zap.sh",
    "/opt/zaproxy/zap.sh",
    "/usr/local/bin/zap.sh",
)


def find_zap_binary() -> Optional[str]:
    for candidate in _ZAP_CANDIDATES:
        if "/" in candidate:
            if Path(candidate).exists():
                return candidate
        else:
            path = shutil.which(candidate)
            if path:
                return path
    return None


class ZapRunner:
    """Headless ZAP quick-scan runner.

    Args:
        executor: ToolExecutor used to run zap.sh (timeouts, evidence capture).
        scan_dir: scan results directory (report written under evidence/).
        target_url: scope-checked target URL for the quick scan.
        note: optional callback for engine notes.
        timeout_s: hard timeout for the ZAP process (default 15 min).
    """

    def __init__(
        self,
        executor: ToolExecutor,
        scan_dir: Path,
        target_url: str,
        *,
        note: Optional[Callable[[str], None]] = None,
        timeout_s: float = 900.0,
    ):
        self.executor = executor
        self.scan_dir = Path(scan_dir)
        self.target_url = target_url
        self.note = note or (lambda m: None)
        self.timeout_s = timeout_s

    async def quick_scan(self) -> Optional[str]:
        """Run a ZAP headless quick scan; return JSON report path or None."""
        zap = find_zap_binary()
        if not zap:
            self.note("zap.sh not found; ZAP integration unavailable "
                       "(install zaproxy; see docs/limitations)")
            return None

        report_path = self.scan_dir / "evidence" / "zap-report.json"
        result = await self.executor.run(
            zap,
            ["-cmd", "-quickurl", self.target_url, "-quickout", str(report_path)],
            timeout_s=self.timeout_s,
            label="zap-quickscan",
        )
        if result is None or result.error.startswith("tool not found"):
            self.note("ZAP quick scan failed to start")
            return None

        if report_path.exists():
            head = report_path.read_text(encoding="utf-8", errors="replace")[:200].lstrip()
            if head.startswith(("{", "[")):
                self.note(f"ZAP quick scan JSON report: {report_path}")
                return str(report_path)
            # ZAP wrote HTML (default for some versions): keep as evidence.
            html_path = self.scan_dir / "evidence" / "zap-report.html"
            try:
                html_path.write_text(
                    report_path.read_text(encoding="utf-8", errors="replace"),
                    encoding="utf-8")
                report_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.note("ZAP quick scan produced an HTML report (saved as evidence). "
                      "For structured alerts, import a ZAP JSON full report via --zap-report.")
            return None

        self.note("ZAP quick scan produced no report file "
                  "(version/flag differences; see docs/limitations)")
        return None