"""Scoped HTTP client shared by every 0xDATE engine.

Guarantees:
  - every request URL passes ScopeManager.check_url (per redirect hop)
  - global token-bucket rate limiting (conservative default)
  - hard request budget (max_requests) -> raises BudgetExceeded
  - timeouts, bounded retries on connection errors only
  - redirects are NOT followed automatically; each hop is scope-checked
  - TLS verification is configurable (default off: pentest targets often have
    self-signed certs; set tls_verify=True to enforce)
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

import httpx

from zeroxdate.core.scope_manager import ScopeManager, ScopeViolation
from zeroxdate.logger import get_logger
from zeroxdate.models import HTTPExchange

log = get_logger("http")


class BudgetExceeded(Exception):
    """Raised when the configured maximum request count is reached."""


class AsyncRateLimiter:
    """Simple async token bucket."""

    def __init__(self, rate_per_second: float, burst: Optional[int] = None):
        self.rate = max(0.1, rate_per_second)
        self.burst = burst if burst is not None else max(1, int(self.rate))
        self._tokens = float(self.burst)
        self._last = time.monotonic()
        self._lock = asyncio.Lock()
        self._waited_total = 0.0

    async def acquire(self) -> float:
        async with self._lock:
            while True:
                now = time.monotonic()
                self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
                self._last = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return 0.0
                need = (1.0 - self._tokens) / self.rate
                wait_s = min(need, 1.0)
                self._waited_total += wait_s
                await asyncio.sleep(wait_s)


@dataclass
class HTTPResult:
    url: str  # final URL after redirects
    status: Optional[int] = None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    history: list[str] = field(default_factory=list)  # redirect chain
    elapsed_s: float = 0.0
    error: str = ""
    exchange: Optional[HTTPExchange] = None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def is_redirect(self) -> bool:
        return self.status is not None and 300 <= self.status < 400

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


class ScopedHTTPClient:
    def __init__(
        self,
        scope: ScopeManager,
        *,
        rate_limiter: Optional[AsyncRateLimiter] = None,
        timeout_s: float = 15.0,
        max_redirects: int = 5,
        max_requests: int = 0,
        tls_verify: bool = False,
        retries: int = 2,
        user_agent: str = "0xDATE/0.1 (authorized security assessment)",
        concurrency: int = 10,
    ):
        self.scope = scope
        self.rate = rate_limiter or AsyncRateLimiter(10.0)
        self.timeout_s = timeout_s
        self.max_redirects = max_redirects
        self.max_requests = max_requests
        self.tls_verify = tls_verify
        self.request_count = 0
        self.retries = retries
        self.user_agent = user_agent
        self._client: Optional[httpx.AsyncClient] = None
        self._sem = asyncio.Semaphore(max(1, concurrency))
        self._closed = False

    def _make_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout_s),
            follow_redirects=False,
            verify=self.tls_verify,  # default False: pentest targets often self-signed
            headers={"User-Agent": self.user_agent},
        )

    async def __aenter__(self) -> "ScopedHTTPClient":
        self._client = self._make_client()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def close(self) -> None:
        if self._client is not None and not self._closed:
            await self._client.aclose()
            self._client = None
            self._closed = True

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None or self._closed:
            self._client = self._make_client()
            self._closed = False
        return self._client

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        body: Optional[bytes | str] = None,
        json_body: object = None,
        follow_redirects: bool = True,
        capture_evidence: bool = False,
        allow_cookies: bool = False,
    ) -> HTTPResult:
        """Perform a scope-checked request. Raises ScopeViolation / BudgetExceeded."""
        client = self._ensure_client()
        current = url
        history: list[str] = []
        elapsed = 0.0
        last_result: Optional[HTTPResult] = None

        for _hop in range(self.max_redirects + 1):
            self.scope.check_url(current)
            await self.rate.acquire()
            if self.max_requests and self.request_count >= self.max_requests:
                raise BudgetExceeded(f"request budget of {self.max_requests} exhausted")

            attempt = 0
            while True:
                self.request_count += 1
                t0 = time.monotonic()
                try:
                    async with self._sem:
                        resp = await client.request(
                            method,
                            current,
                            headers=headers or None,
                            content=body,
                            json=json_body,  # type: ignore[arg-type]
                        )
                    elapsed += time.monotonic() - t0
                    break
                except (httpx.ConnectError, httpx.ReadTimeout, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
                    elapsed += time.monotonic() - t0
                    attempt += 1
                    if attempt > self.retries:
                        return HTTPResult(url=current, error=f"{type(exc).__name__}: {exc}", elapsed_s=elapsed)
                    await asyncio.sleep(0.5 * attempt)
                except httpx.HTTPError as exc:
                    return HTTPResult(url=current, error=f"{type(exc).__name__}: {exc}", elapsed_s=elapsed)

            result = HTTPResult(
                url=current,
                status=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                body=resp.content,
                history=list(history),
                elapsed_s=elapsed,
            )
            if capture_evidence:
                snippet = result.text[:4000]
                result.exchange = HTTPExchange(
                    method=method,
                    url=current,
                    request_headers=dict(headers or {}),
                    request_body=body.decode("utf-8", errors="replace")[:2000] if isinstance(body, bytes) else (body or "")[:2000] if isinstance(body, str) else "",
                    status=resp.status_code,
                    response_headers=result.headers,
                    response_body_snippet=snippet,
                )
            last_result = result

            if result.is_redirect and follow_redirects:
                location = result.header("location")
                if not location:
                    return result
                try:
                    nxt = self.scope.check_redirect(current, location)
                except ScopeViolation as exc:
                    log.warning("redirect out of scope blocked: %s -> %s", current, location)
                    result.error = f"redirect blocked: {exc.reason}"
                    return result
                history.append(current)
                current = nxt
                continue

            return result

        # Too many redirects.
        if last_result is not None:
            last_result.error = "too many redirects"
        return last_result or HTTPResult(url=url, error="too many redirects")

    async def get(self, url: str, **kwargs: object) -> HTTPResult:
        return await self.request("GET", url, **kwargs)  # type: ignore[arg-type]

    async def head(self, url: str, **kwargs: object) -> HTTPResult:
        return await self.request("HEAD", url, **kwargs)  # type: ignore[arg-type]

    async def options(self, url: str, **kwargs: object) -> HTTPResult:
        return await self.request("OPTIONS", url, **kwargs)  # type: ignore[arg-type]


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()