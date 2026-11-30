"""
NEMESIS-CLI Resilience Primitives
==================================
Architecture-level building blocks for orchestrating external calls
(HTTP probes, tool subprocesses, AI API calls) safely under load:

- `TokenBucketRateLimiter` - smooth, sustained-rate throttling (unlike
  `utils.async_helpers.RateLimiter`, which only caps *concurrency*, this
  caps *throughput over time* - e.g. "no more than 300 requests/second"
  even with 2000 concurrent workers).
- `CircuitBreaker` - stops hammering a target/service that is already
  failing. After `failure_threshold` consecutive failures it "opens" and
  fails fast for `reset_timeout` seconds, then allows a single "half-open"
  probe before fully closing again.

Both are plain asyncio (no extra dependency) and compose with the
existing `gather_with_concurrency` / `retry_async` helpers in
`utils.async_helpers`.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import TypeVar

from core.exceptions import CircuitOpenError

T = TypeVar("T")


class TokenBucketRateLimiter:
    """
    Classic token-bucket limiter: tokens refill continuously at `rate`
    tokens/second up to `burst` capacity; each call consumes one token,
    waiting if none are available.

    Usage:
        limiter = TokenBucketRateLimiter(rate=300, burst=50)
        async with limiter:
            await client.get(url)
    """

    def __init__(self, rate: float, burst: int | None = None):
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = rate
        self.capacity = float(burst if burst is not None else max(1, int(rate)))
        self._tokens = self.capacity
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
        self._last_refill = now

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                self._refill()
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                deficit = 1 - self._tokens
                wait_time = deficit / self.rate
            await asyncio.sleep(wait_time)

    async def __aenter__(self) -> TokenBucketRateLimiter:
        await self.acquire()
        return self

    async def __aexit__(self, *_exc) -> None:
        return None


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreaker:
    """
    Per-target circuit breaker so a dead/blocking host doesn't tie up the
    whole scan with retries. Share one instance per logical target (the
    caller decides the keying - e.g. one breaker per host in a dict).

    Usage:
        breaker = CircuitBreaker(name="10.0.0.5", failure_threshold=5, reset_timeout=30)
        result = await breaker.call(probe_coro_fn, url)
    """

    name: str
    failure_threshold: int = 5
    reset_timeout: float = 30.0
    _state: CircuitState = field(default=CircuitState.CLOSED, init=False)
    _failure_count: int = field(default=0, init=False)
    _opened_at: float = field(default=0.0, init=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False)

    @property
    def state(self) -> CircuitState:
        return self._state

    async def _before_call(self) -> None:
        async with self._lock:
            if self._state == CircuitState.OPEN:
                elapsed = time.monotonic() - self._opened_at
                if elapsed < self.reset_timeout:
                    raise CircuitOpenError(self.name, retry_after=self.reset_timeout - elapsed)
                # Cooldown elapsed: allow exactly one trial call through.
                self._state = CircuitState.HALF_OPEN

    async def _on_success(self) -> None:
        async with self._lock:
            self._failure_count = 0
            self._state = CircuitState.CLOSED

    async def _on_failure(self) -> None:
        async with self._lock:
            self._failure_count += 1
            if self._state == CircuitState.HALF_OPEN or self._failure_count >= self.failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = time.monotonic()

    async def call(self, func: Callable[..., Awaitable[T]], *args, **kwargs) -> T:
        await self._before_call()
        try:
            result = await func(*args, **kwargs)
        except Exception:
            await self._on_failure()
            raise
        else:
            await self._on_success()
            return result


class CircuitBreakerRegistry:
    """Keeps one `CircuitBreaker` per key (e.g. per target host) on demand."""

    def __init__(self, failure_threshold: int = 5, reset_timeout: float = 30.0):
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self._breakers: dict[str, CircuitBreaker] = {}

    def get(self, key: str) -> CircuitBreaker:
        breaker = self._breakers.get(key)
        if breaker is None:
            breaker = CircuitBreaker(
                name=key,
                failure_threshold=self.failure_threshold,
                reset_timeout=self.reset_timeout,
            )
            self._breakers[key] = breaker
        return breaker
