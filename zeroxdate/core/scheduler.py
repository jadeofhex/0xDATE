"""Scan scheduling policy: engine ordering, stop conditions, budget checks.

The orchestrator owns execution; the scheduler owns *policy* - which engines
run in which order and when the scan must stop (max duration, request budget,
cancellation, scope violations).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from zeroxdate.config import EngineToggles
from zeroxdate.core.state_manager import StateManager
from zeroxdate.logger import get_logger
from zeroxdate.models import EngineName, ScanStatus, TestingProfile

log = get_logger("scheduler")

# Dependency-driven order:
#   web      - fingerprint + infra context first (drives adaptive tool selection)
#   js       - JS intelligence feeds the endpoint inventory
#   endpoint - full endpoint inventory (consumes JS results)
#   api      - API testing last (consumes endpoint inventory)
ENGINE_ORDER: list[EngineName] = [
    EngineName.WEB,
    EngineName.JS,
    EngineName.ENDPOINT,
    EngineName.API,
]


@dataclass
class ScanPolicy:
    max_duration_s: float = 0.0  # 0 = unlimited
    max_requests: int = 0  # 0 = unlimited
    started_at: float = field(default_factory=time.time)

    def time_exceeded(self) -> bool:
        return bool(self.max_duration_s) and (time.time() - self.started_at) > self.max_duration_s

    def requests_exceeded(self, request_count: int) -> bool:
        return bool(self.max_requests) and request_count >= self.max_requests


class ScanScheduler:
    def __init__(
        self,
        policy: ScanPolicy,
        state: StateManager,
        scan_id: str,
        *,
        stop_event=None,
    ):
        import asyncio

        self.policy = policy
        self.state = state
        self.scan_id = scan_id
        self.stop_event = stop_event or asyncio.Event()

    def engine_order(self, toggles: EngineToggles, profile: TestingProfile) -> list[EngineName]:
        enabled = {
            EngineName.WEB: toggles.web,
            EngineName.JS: toggles.js,
            EngineName.ENDPOINT: toggles.endpoint,
            EngineName.API: toggles.api,
        }
        order = [e for e in ENGINE_ORDER if enabled.get(e, True)]
        if profile == TestingProfile.SAFE:
            # API engine still runs (safe checks only); nothing removed here.
            pass
        return order

    def should_continue(self, request_count: int = 0) -> tuple[bool, str]:
        """Returns (continue?, reason_if_stopped)."""
        if self.stop_event.is_set():
            return False, "cancelled/stop condition reached"
        if self.policy.time_exceeded():
            return False, f"max duration {self.policy.max_duration_s}s exceeded"
        if self.policy.requests_exceeded(request_count):
            return False, f"request budget {self.policy.max_requests} exhausted"
        return True, ""

    def record_stop(self, reason: str) -> None:
        self.state.add_event(self.scan_id, f"scan stop: {reason}", "warning")
        log.info("scan %s stopping: %s", self.scan_id, reason)