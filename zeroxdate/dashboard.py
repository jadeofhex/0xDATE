"""Live terminal dashboard (Rich).

Reflects REAL execution state only: scan metadata from StateManager, engine
status callbacks from the orchestrator, and periodic counter refreshes.
No simulated progress - if a value isn't known, it shows as pending.

Interactive mode: rich Live layout, refreshed ~1/s.
Non-interactive mode (--quiet, non-TTY, or no-dashboard): a single summary
line per engine transition on stderr.
"""

from __future__ import annotations

import asyncio
import sys
import time
from dataclasses import dataclass, field
from typing import Optional

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from zeroxdate.core.state_manager import ScanStats, StateManager
from zeroxdate.logger import get_logger
from zeroxdate.models import EngineName, ScanStatus, TestingProfile

log = get_logger("dashboard")

BANNER = r"""
     _   _  ___  ___ _____ ___
    /_\ \ / / _ \|   \_   _/ _ \
   / _ \ V / (_) | |) || || (_) |
  /_/ \_\_/ \___/|___/ \_/ \___/   Autonomous Web App Sec Research
"""

ENGINE_ICONS = {
    "pending": "[dim]○[/]",
    "running": "[yellow]◐[/]",
    "completed": "[green]●[/]",
    "failed": "[red]✗[/]",
    "skipped": "[dim]–[/]",
}


@dataclass
class EngineView:
    name: str
    status: str = "pending"
    tasks_ok: int = 0
    tasks_failed: int = 0
    detail: str = ""


class ScanDashboard:
    def __init__(self, state: StateManager, *, enabled: bool = True):
        self.state = state
        self.enabled = enabled and sys.stdout.isatty()
        self.console = Console(stderr=not self.enabled)
        self.scan_id = ""
        self.target = ""
        self.profile = ""
        self.scope_desc = ""
        self.started_at = time.time()
        self.engines: dict[str, EngineView] = {
            e.value: EngineView(name=e.value) for e in EngineName
        }
        self.stats = ScanStats()
        self.status_text = "starting"
        self._live: Optional[Live] = None
        self._task: Optional[asyncio.Task[None]] = None

    # -- lifecycle -------------------------------------------------------------------

    def scan_started(self, scan_id: str, target: str, profile: str, scope_desc: str = "") -> None:
        self.scan_id = scan_id
        self.target = target
        self.profile = profile
        self.scope_desc = scope_desc
        self.started_at = time.time()

    def engine_started(self, name: str) -> None:
        view = self.engines.get(name)
        if view:
            view.status = "running"
        self._line(f"engine {name} started")

    def engine_finished(self, name: str, result: object) -> None:
        view = self.engines.get(name)
        ok = getattr(result, "tasks_ok", []) or []
        failed = getattr(result, "tasks_failed", {}) or {}
        if view:
            view.status = "failed" if failed and not ok else "completed"
            view.tasks_ok = len(ok)
            view.tasks_failed = len(failed)
            notes = getattr(result, "notes", []) or []
            view.detail = notes[-1][:80] if notes else ""
        self._line(f"engine {name} finished: {len(ok)} tasks ok, {len(failed)} failed")

    def stopping(self) -> None:
        self.status_text = "STOPPING (resumable)"
        self._line("interrupt received - finishing current task, then stopping")

    def scan_finished(self, scan_id: str, status: ScanStatus, stats: ScanStats) -> None:
        self.stats = stats
        self.status_text = status.value.upper()
        self._stop_live()
        summary = (
            f"scan {scan_id} {status.value}: "
            f"endpoints={stats.endpoints} js={stats.js_files} "
            f"leads={stats.leads} confirmed={stats.confirmed} requests={stats.requests}"
        )
        self._line(summary)

    # -- rendering ---------------------------------------------------------------------

    def _line(self, message: str) -> None:
        if not self.enabled:
            self.consolestderr_print(message)

    def consolestderr_print(self, message: str) -> None:
        print(f"[0xDATE] {message}", file=sys.stderr)

    async def run_async(self) -> None:
        """Start the live dashboard as a background asyncio task."""
        if not self.enabled:
            return
        self._live = Live(self._render(), console=Console(), refresh_per_second=2, transient=False)
        self._live.start()
        self._task = asyncio.create_task(self._refresh_loop())

    async def _refresh_loop(self) -> None:
        try:
            while self._live is not None:
                self.stats = self.state.stats(self.scan_id) if self.scan_id else self.stats
                self._live.update(self._render())
                await asyncio.sleep(1.0)
        except asyncio.CancelledError:
            pass
        except Exception as exc:  # noqa: BLE001 - dashboard must never crash the scan
            log.debug("dashboard refresh error: %s", exc)

    def _stop_live(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None
        if self._live:
            try:
                self._live.update(self._render())
                self._live.stop()
            except Exception:  # noqa: BLE001
                pass
            self._live = None

    def _render(self) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(Panel(self._header(), title="0xDATE", border_style="cyan"), name="header", size=7),
            Layout(name="body"),
            Layout(Panel(self._footer(), border_style="dim"), name="footer", size=3),
        )
        layout["body"].split_row(
            Layout(Panel(self._engines_table(), title="Engines", border_style="blue")),
            Layout(Panel(self._stats_table(), title="Discovery & Findings", border_style="magenta")),
        )
        return layout

    def _header(self) -> Text:
        duration = int(time.time() - self.started_at)
        text = Text()
        text.append("target: ", style="bold")
        text.append(self.target or "-", style="cyan")
        text.append("   scan: ", style="bold")
        text.append(self.scan_id or "-", style="yellow")
        text.append("\nprofile: ", style="bold")
        text.append(self.profile or "-", style="green")
        text.append("   scope: ", style="bold")
        text.append(self.scope_desc or "-", style="white")
        text.append(f"\nstatus: ", style="bold")
        text.append(self.status_text, style="bold red" if "STOP" in self.status_text else "bold green")
        text.append(f"   duration: {duration // 60}m {duration % 60}s", style="dim")
        return text

    def _engines_table(self) -> Table:
        table = Table(grid_style="dim", pad_edge=False, expand=True)
        table.add_column("Engine", style="bold")
        table.add_column("State")
        table.add_column("Tasks", justify="right")
        for view in self.engines.values():
            icon = ENGINE_ICONS.get(view.status, "")
            tasks = f"{view.tasks_ok}✓" + (f"/{view.tasks_failed}✗" if view.tasks_failed else "")
            table.add_row(view.name, f"{icon} {view.status}", tasks or "-")
        return table

    def _stats_table(self) -> Table:
        table = Table(grid_style="dim", pad_edge=False, expand=True)
        table.add_column("Metric", style="bold")
        table.add_column("Value", justify="right", style="cyan")
        s = self.stats
        rows = [
            ("Subdomains", s.subdomains),
            ("Live hosts", s.hosts),
            ("Endpoints", s.endpoints),
            ("API endpoints", s.api_endpoints),
            ("JS files", s.js_files),
            ("Potential leads", s.leads),
            ("Confirmed findings", s.confirmed),
            ("HTTP requests", s.requests),
            ("Tasks done/total", f"{s.tasks_done}/{s.tasks_total}"),
        ]
        for label, value in rows:
            table.add_row(label, str(value))
        return table

    def _footer(self) -> Text:
        text = Text()
        text.append("Ctrl-C: graceful stop (scan is resumable with --resume SCAN_ID)", style="dim")
        return text


def dashboard_enabled(quiet: bool = False, no_dashboard: bool = False) -> bool:
    if no_dashboard or quiet:
        return False
    return sys.stdout.isatty()