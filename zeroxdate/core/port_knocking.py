"""Port-knocking assessment module (operator-supplied sequences ONLY).

Hard rules (from the 0xDATE spec):
  - NEVER guess, brute-force, or enumerate secret knocking sequences
  - NEVER use port knocking as a stealth or access-control evasion mechanism
  - only execute sequences the operator explicitly configured and is authorized
    to use; record the execution and resulting service availability

Sequences come from configuration (never from CLI, never from target data):

    scan:
      port_knocking:
        - name: "lab-daemon"
          host: "127.0.0.1"          # must pass scope rules
          sequence:
            - {port: 7000, protocol: tcp, delay_ms: 100}
            - {port: 8000, protocol: tcp, delay_ms: 100}
            - {port: 9000, protocol: udp, delay_ms: 0}
          expect_open: 4444           # port expected to open after a correct knock
          timeout_s: 30

Every execution is recorded (pre-state, sequence, post-state) as evidence and
an informational finding. Service availability changes are reported as facts,
not interpreted as vulnerabilities.
"""

from __future__ import annotations

import asyncio
import socket
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from zeroxdate.core.scope_manager import ScopeManager
from zeroxdate.logger import get_logger
from zeroxdate.models import (
    Confidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    Severity,
    SourceTool,
)

log = get_logger("port-knocking")


@dataclass
class KnockStep:
    port: int
    protocol: str = "tcp"  # tcp | udp
    delay_ms: int = 0


@dataclass
class KnockSequence:
    name: str
    host: str
    sequence: list[KnockStep]
    expect_open: Optional[int] = None
    timeout_s: float = 30.0

    @classmethod
    def from_config(cls, d: dict[str, Any]) -> "KnockSequence":
        steps = [
            KnockStep(
                port=int(s.get("port", 0)),
                protocol=str(s.get("protocol", "tcp")).lower(),
                delay_ms=int(s.get("delay_ms", 0)),
            )
            for s in (d.get("sequence") or [])
            if isinstance(s, dict)
        ]
        return cls(
            name=str(d.get("name", "unnamed")),
            host=str(d.get("host", "")),
            sequence=steps,
            expect_open=int(d["expect_open"]) if d.get("expect_open") is not None else None,
            timeout_s=float(d.get("timeout_s", 30.0)),
        )


@dataclass
class KnockResult:
    name: str
    host: str
    steps_executed: list[dict] = field(default_factory=list)
    pre_state: dict[str, bool] = field(default_factory=dict)
    post_state: dict[str, bool] = field(default_factory=dict)
    service_opened: bool = False
    error: str = ""
    duration_s: float = 0.0


class PortKnockingAssessor:
    def __init__(self, scope: ScopeManager, *, connect_timeout_s: float = 3.0):
        self.scope = scope
        self.connect_timeout_s = connect_timeout_s

    # -- availability probe ------------------------------------------------------------

    def _probe_port(self, host: str, port: int, protocol: str = "tcp") -> bool:
        """Check whether a port is currently reachable (TCP connect / UDP send)."""
        if protocol == "udp":
            # UDP "open" cannot be confirmed by connect(); we record reachability
            # of the host:port via a single zero-length datagram (best effort).
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(self.connect_timeout_s)
                    s.sendto(b"", (host, port))
                return True  # sent; delivery unverifiable (recorded as such)
            except OSError:
                return False
        try:
            with socket.create_connection((host, port), timeout=self.connect_timeout_s):
                return True
        except OSError:
            return False

    # -- execution -------------------------------------------------------------------------

    async def run_sequence(self, seq: KnockSequence) -> KnockResult:
        result = KnockResult(name=seq.name, host=seq.host)
        t0 = time.monotonic()

        # Scope check: the knock target must be in scope (host-level rule).
        probe_url = f"http://{seq.host}/"
        self.scope.check_url(probe_url)

        watch_ports: list[int] = [s.port for s in seq.sequence]
        if seq.expect_open is not None and seq.expect_open not in watch_ports:
            watch_ports.append(seq.expect_open)

        result.pre_state = {str(p): self._probe_port(seq.host, p) for p in watch_ports}

        for step in seq.sequence:
            if step.delay_ms:
                await asyncio.sleep(step.delay_ms / 1000.0)
            opened = await asyncio.to_thread(self._probe_port_and_knock, seq.host, step)
            result.steps_executed.append({
                "port": step.port, "protocol": step.protocol,
                "delay_ms": step.delay_ms, "sent": True,
            })

        await asyncio.sleep(0.5)  # give knock daemons a moment
        result.post_state = {str(p): self._probe_port(seq.host, p) for p in watch_ports}
        if seq.expect_open is not None:
            result.service_opened = result.post_state.get(str(seq.expect_open), False)
        result.duration_s = time.monotonic() - t0
        return result

    def _probe_port_and_knock(self, host: str, step: KnockStep) -> bool:
        """Send the knock packet. TCP: connect+close. UDP: single zero byte."""
        try:
            if step.protocol == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(self.connect_timeout_s)
                    s.sendto(b"\x00", (host, step.port))
            else:
                with socket.create_connection((host, step.port), timeout=self.connect_timeout_s):
                    pass
            return True
        except OSError:
            # A closed knock port is normal (knock daemons listen on filtered ports);
            # record the attempt either way.
            return False

    # -- findings ----------------------------------------------------------------------------

    def build_finding(self, result: KnockResult, scan_id: str) -> Finding:
        opened = [p for p, v in result.post_state.items() if v and not result.pre_state.get(p, False)]
        title = (
            f"Port-knocking sequence '{result.name}' executed: "
            f"{'service opened on ' + ', '.join(opened) if opened else 'no availability change observed'}"
        )
        return Finding(
            title=title,
            category="port_knocking",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            status=FindingStatus.LEAD,  # factual record; interpretation is human work
            asset=result.host,
            endpoint=f"http://{result.host}/",
            description=(
                "Operator-configured port-knocking sequence executed and service availability "
                "recorded. 0xDATE never guesses or enumerates knocking sequences and never uses "
                "knocking for evasion."
            ),
            technical_details=(
                f"steps={result.steps_executed}; pre={result.pre_state}; post={result.post_state}; "
                f"duration={result.duration_s:.2f}s; error={result.error or 'none'}"
            ),
            repro_steps=["Review the configured sequence and the recorded pre/post state in evidence."],
            expected_behavior="N/A (informational record of an authorized, operator-configured action).",
            observed_behavior=f"service_opened={result.service_opened}; opened_ports={opened}",
            source_tool=SourceTool.BUILT_IN,
        )