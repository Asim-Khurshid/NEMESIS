"""Tests for utils.resilience."""

import asyncio

import pytest

from core.exceptions import CircuitOpenError
from utils.resilience import CircuitBreaker, CircuitBreakerRegistry, CircuitState, TokenBucketRateLimiter


@pytest.mark.asyncio
async def test_token_bucket_allows_burst_up_to_capacity():
    limiter = TokenBucketRateLimiter(rate=1000, burst=5)
    start = asyncio.get_event_loop().time()
    for _ in range(5):
        await limiter.acquire()
    elapsed = asyncio.get_event_loop().time() - start
    # 5 tokens available immediately (burst), should not have to wait meaningfully.
    assert elapsed < 0.2


@pytest.mark.asyncio
async def test_token_bucket_throttles_beyond_rate():
    limiter = TokenBucketRateLimiter(rate=50, burst=1)
    await limiter.acquire()  # consume the only burst token
    start = asyncio.get_event_loop().time()
    await limiter.acquire()  # must wait ~1/50s for refill
    elapsed = asyncio.get_event_loop().time() - start
    assert elapsed >= 0.01


@pytest.mark.asyncio
async def test_token_bucket_context_manager():
    limiter = TokenBucketRateLimiter(rate=100, burst=10)
    async with limiter:
        pass  # should not raise


@pytest.mark.asyncio
async def test_circuit_breaker_opens_after_threshold_failures():
    breaker = CircuitBreaker(name="test", failure_threshold=3, reset_timeout=60)

    async def always_fails():
        raise RuntimeError("boom")

    for _ in range(3):
        with pytest.raises(RuntimeError):
            await breaker.call(always_fails)

    assert breaker.state == CircuitState.OPEN

    async def would_succeed():
        return "ok"

    with pytest.raises(CircuitOpenError):
        await breaker.call(would_succeed)


@pytest.mark.asyncio
async def test_circuit_breaker_closes_on_success():
    breaker = CircuitBreaker(name="test2", failure_threshold=5, reset_timeout=60)

    async def succeeds():
        return "ok"

    result = await breaker.call(succeeds)
    assert result == "ok"
    assert breaker.state == CircuitState.CLOSED


@pytest.mark.asyncio
async def test_circuit_breaker_half_open_recovers_after_cooldown():
    breaker = CircuitBreaker(name="test3", failure_threshold=1, reset_timeout=0.05)

    async def fails():
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        await breaker.call(fails)
    assert breaker.state == CircuitState.OPEN

    await asyncio.sleep(0.07)  # let cooldown elapse

    async def succeeds():
        return "recovered"

    result = await breaker.call(succeeds)
    assert result == "recovered"
    assert breaker.state == CircuitState.CLOSED


@pytest.mark.asyncio
async def test_circuit_breaker_registry_reuses_breaker_per_key():
    registry = CircuitBreakerRegistry(failure_threshold=2, reset_timeout=10)
    b1 = registry.get("host-a")
    b2 = registry.get("host-a")
    b3 = registry.get("host-b")
    assert b1 is b2
    assert b1 is not b3
