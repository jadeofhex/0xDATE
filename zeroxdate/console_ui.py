"""Terminal UI: monarch-style banner, live tool printer, live finding printer.

0xDATE v0.3 runs RAW by default: every non-destructive check is enabled and
every tool invocation is visible in the terminal as it starts and finishes.
Findings (leads AND confirmed) print the moment they are discovered.

All printers are quiet-aware: --quiet suppresses them entirely.
"""

from __future__ import annotations

import time
from typing import Optional

from rich.console import Console
from rich.text import Text

from zeroxdate.models import Finding, FindingStatus, Severity

# ---------------------------------------------------------------------------
# Monarch banner (hand-built block art; every letter slot is fixed-width so
# rows always align regardless of terminal font).
# ---------------------------------------------------------------------------

_CROWN = "♛"

_LETTER_ROWS = [
    #        0          x          D          A          T          E
    (" ██████╗ ", "██╗  ██╗", "██████╗ ", " █████╗ ", "████████╗", "███████╗"),
    ("██╔═══██╗", "╚██╗██╔╝", "██╔══██╗", "██╔══██╗", "╚══██╔══╝", "██╔════╝"),
    ("██║   ██║", " ╚███╔╝ ", "██║  ██║", "███████║", "   ██║   ", "█████╗  "),
    ("██║   ██║", " ██╔██╗ ", "██║  ██║", "██╔══██║", "   ██║   ", "██╔══╝  "),
    ("╚██████╔╝", "██╔╝ ██╗", "██████╔╝", "██║  ██║", "   ██║   ", "███████╗"),
    (" ╚═════╝ ", "╚═╝  ╚═╝", "╚═════╝ ", "╚═╝  ╚═╝", "   ╚═╝   ", "╚══════╝"),
]

BANNER_ART = "\n".join("  ".join(row) for row in _LETTER_ROWS)

BANNER_FRAME_WIDTH = 66

_FRAME_TOP = "╔" + "═" * (BANNER_FRAME_WIDTH - 2) + "╗"
_FRAME_BOTTOM = "╚" + "═" * (BANNER_FRAME_WIDTH - 2) + "╝"


def _centered(text: str, width: int = BANNER_FRAME_WIDTH - 2) -> str:
    text = text.strip()
    pad = max(0, width - len(text))
    left = pad // 2
    return " " * left + text + " " * (width - len(text) - left)


def render_banner() -> str:
    """The full monarch-edition banner as a plain string."""
    lines = [
        f"{'':>{(BANNER_FRAME_WIDTH + len(_CROWN)) // 2 - 2}}{_CROWN}  {_CROWN}  {_CROWN}",
        "   " + _FRAME_TOP,
        "   ║" + _centered("M O N A R C H   E D I T I O N") + "║",
        "   ║" + _centered("raw web application security assessment") + "║",
        "   " + _FRAME_BOTTOM,
        "",
    ]
    for art_line in BANNER_ART.splitlines():
        lines.append("   " + art_line)
    lines += [
        "",
        "   0xDATE — reconnaissance · vulnerability scanning · attack-surface analysis",
        "   developer: jadeofhex   ·   instagram: @jadeofhex",
        "   " + "─" * (BANNER_FRAME_WIDTH - 6),
        "   authorized targets only · scope enforced on every request · raw mode",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Severity/status styling
# ---------------------------------------------------------------------------

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
    Severity.NONE: "dim",
}


class ConsoleUI:
    """Live terminal interface: banner, tool activity, findings, stage flow."""

    def __init__(self, *, quiet: bool = False, verbose: bool = False):
        self.quiet = quiet
        self.verbose = verbose
        self.console = Console(no_color=False) if not quiet else None
        self._shown_findings: set[tuple[str, str]] = set()
        self._tool_start_times: dict[str, float] = {}
        self._tool_counter = 0
        self.findings_shown = 0

    # -- banner ---------------------------------------------------------------

    def banner(self) -> None:
        if self.console is None:
            return
        art = Text()
        for i, line in enumerate(render_banner().splitlines()):
            if i < 5:
                art.append(line + "\n", style="magenta" if i == 0 else "dim magenta")
            elif line.startswith("   ") and ("█" in line or "╔" in line or "╚" in line):
                art.append(line + "\n", style="bold #d4af37")  # gold
            elif "jadeofhex" in line:
                art.append(line + "\n", style="bold cyan")
            else:
                art.append(line + "\n", style="white")
        self.console.print(art)

    # -- tool activity -----------------------------------------------------------

    def tool_start(self, tool: str, args: list[str]) -> None:
        if self.console is None:
            return
        self._tool_counter += 1
        key = f"{self._tool_counter}:{tool}"
        self._tool_start_times[key] = time.monotonic()
        cmd = " ".join(args)
        if len(cmd) > 150:
            cmd = cmd[:147] + "..."
        line = Text()
        line.append("  ⚙ ", style="bold cyan")
        line.append(f"[{tool}] ", style="bold white")
        line.append("running: ", style="dim")
        line.append(cmd, style="cyan")
        self.console.print(line)

    def tool_done(self, tool: str, result_ok: bool, duration_s: float,
                   detail: str = "", returncode: Optional[int] = None) -> None:
        if self.console is None:
            return
        icon = "✓" if result_ok else "✗"
        style = "green" if result_ok else "red"
        line = Text()
        line.append("  ", style=style)
        line.append(f"{icon} [{tool}] ", style=f"bold {style}")
        rc = f"exit {returncode}" if returncode is not None else "—"
        line.append(f"{duration_s:.1f}s · {rc}", style="dim")
        if detail:
            line.append(f" · {detail[:120]}", style="dim")
        self.console.print(line)

    def tool_skipped(self, tool: str, reason: str) -> None:
        if self.console is None:
            return
        line = Text()
        line.append("  ⚠ ", style="yellow")
        line.append(f"[{tool}] ", style="bold yellow")
        line.append(f"skipped: {reason[:100]}", style="dim")
        self.console.print(line)

    # -- findings -------------------------------------------------------------------

    def finding(self, f: Finding) -> None:
        """Print a finding the moment it is discovered (deduped by id+status)."""
        if self.console is None:
            return
        key = (f.id, f.status.value)
        if key in self._shown_findings:
            return
        self._shown_findings.add(key)
        self.findings_shown += 1

        if f.status == FindingStatus.CONFIRMED:
            status_text = Text("CONFIRMED", style="bold white on green")
        else:
            status_text = Text("LEAD", style="bold black on yellow")

        sev_style = _SEVERITY_STYLE.get(f.severity, "dim")
        line = Text()
        line.append("  ⚑ ", style="bold magenta")
        line.append(status_text)
        line.append(" ")
        line.append(f.severity.value.upper(), style=sev_style)
        line.append(f" {f.category}", style="bold")
        line.append(" — ", style="dim")
        title = f.title if len(f.title) <= 110 else f.title[:107] + "..."
        line.append(title, style="white")
        self.console.print(line)
        if f.endpoint and self.verbose:
            self.console.print(f"      └─ {f.endpoint}", style="dim")

    # -- stage flow --------------------------------------------------------------------

    def engine(self, name: str, status: str, detail: str = "") -> None:
        if self.console is None:
            return
        if status == "start":
            line = Text()
            line.append("\n  ▶ ", style="bold cyan")
            line.append(f"engine {name}", style="bold white")
            line.append(" starting", style="dim")
            self.console.print(line)
        else:
            icon, style = ("✓", "green") if status == "done" else ("✗", "red")
            line = Text()
            line.append("  ", style=style)
            line.append(f"{icon} engine {name} ", style=f"bold {style}")
            line.append(detail[:120], style="dim")
            self.console.print(line)

    def info(self, message: str) -> None:
        if self.console is None:
            return
        self.console.print(f"  · {message}", style="dim")

    def warn(self, message: str) -> None:
        if self.console is None:
            return
        self.console.print(f"  ⚠ {message}", style="yellow")

    def error(self, message: str) -> None:
        if self.console is None:
            return
        self.console.print(f"  ✗ {message}", style="bold red")

    def blank(self) -> None:
        if self.console is not None:
            self.console.print()