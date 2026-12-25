"""Tests for zeroxdate.core.http_client (scoped HTTP with rate limiting)."""

from __future__ import annotations

import asyncio

import pytest

from zeroxdate.core.http_client import AsyncRateLimiter, BudgetExceeded, ScopedHTTPClient
from zeroxdate.core.scope_manager import ScopeManager, ScopeViolation


def run(coro):
    return asyncio.run(coro)


class TestScopedRequests:
    def test_in_scope_request_works(self, mock_app, scope_for_mock):
        async def go():
            async with ScopedHTTPClient(scope_for_mock, rate_limiter=AsyncRateLimiter(100)) as client:
                return await client.get(f"{mock_app.base_url}/")
        result = run(go())
        assert result.status == 200
        assert b"MockApp" in result.body

    def test_out_of_scope_request_blocked(self, mock_app, scope_for_mock):
        async def go():
            async with ScopedHTTPClient(scope_for_mock) as client:
                return await client.get("https://evil.example.com/")
        with pytest.raises(ScopeViolation):
            run(go())

    def test_redirect_within_scope_followed(self, mock_app, scope_for_mock):
        async def go():
            async with ScopedHTTPClient(scope_for_mock, rate_limiter=AsyncRateLimiter(100)) as client:
                return await client.get(f"{mock_app.base_url}/redirect", follow_redirects=True)
        result = run(go())
        assert result.status == 200
        assert result.url.endswith("/")

    def test_redirect_out_of_scope_blocked(self, mock_app, scope_for_mock):
        async def go():
            async with ScopedHTTPClient(scope_for_mock, rate_limiter=AsyncRateLimiter(100)) as client:
                return await client.get(f"{mock_app.base_url}/redirect-out", follow_redirects=True)
        result = run(go())
        # The redirect is NOT followed; error records the block.
        assert result.error.startswith("redirect blocked")
        assert "evil.example.com" not in result.url or result.status in (302, None)

    def test_request_budget_enforced(self, mock_app, scope_for_mock):
        async def go():
            async with ScopedHTTPClient(scope_for_mock, rate_limiter=AsyncRateLimiter(100),
                                        max_requests=2) as client:
                await client.get(f"{mock_app.base_url}/")
                await client.get(f"{mock_app.base_url}/")
                return await client.get(f"{mock_app.base_url}/")
        with pytest.raises(BudgetExceeded):
            run(go())

    def test_evidence_capture(self, mock_app, scope_for_mock):
        async def go():
            async with ScopedHTTPClient(scope_for_mock, rate_limiter=AsyncRateLimiter(100)) as client:
                return await client.get(f"{mock_app.base_url}/", capture_evidence=True)
        result = run(go())
        assert result.exchange is not None
        rendered = result.exchange.render()
        assert "GET" in rendered
        assert "200" in rendered

    def test_headers_lowercased(self, mock_app, scope_for_mock):
        async def go():
            async with ScopedHTTPClient(scope_for_mock, rate_limiter=AsyncRateLimiter(100)) as client:
                return await client.get(f"{mock_app.base_url}/secure-headers")
        result = run(go())
        assert "strict-transport-security" in result.headers
        assert result.header("X-Content-Type-Options") == "nosniff"


class TestRateLimiter:
    def test_limiter_allows_burst_then_throttles(self):
        async def go():
            limiter = AsyncRateLimiter(rate_per_second=20.0, burst=2)
            t0 = asyncio.get_event_loop().time()
            for _ in range(5):
                await limiter.acquire()
            return asyncio.get_event_loop().time() - t0
        elapsed = run(go())
        # 5 requests at 20 rps with burst 2: at least ~0.15s of waiting expected.
        assert elapsed >= 0.1

    def test_limiter_counts(self):
        async def go():
            limiter = AsyncRateLimiter(1000.0, burst=10)
            for _ in range(10):
                await limiter.acquire()
            return True
        assert run(go())