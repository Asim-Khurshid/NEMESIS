"""
NEMESIS-CLI Async Helpers
======================
Utilities for high-performance async operations.
"""

import asyncio
from collections.abc import Callable, Coroutine
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from typing import Any, TypeVar

T = TypeVar("T")

# Global thread pool for blocking operations
_thread_pool: ThreadPoolExecutor = ThreadPoolExecutor(max_workers=10)


async def run_in_thread(func: Callable[..., T], *args, **kwargs) -> T:
    """
    Run a blocking function in a thread pool.

    Use this for I/O-bound operations that don't support async.

    Args:
        func: Blocking function to run
        *args, **kwargs: Arguments to pass to function

    Returns:
        Function result
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_thread_pool, lambda: func(*args, **kwargs))


class RateLimiter:
    """
    Async rate limiter using semaphore.

    Usage:
        limiter = RateLimiter(100)  # 100 concurrent
        async with limiter:
            await do_something()
    """

    def __init__(self, max_concurrent: int):
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def __aenter__(self):
        await self._semaphore.acquire()
        return self

    async def __aexit__(self, *args):
        self._semaphore.release()


async def gather_with_concurrency(
    tasks: list[Coroutine],
    max_concurrent: int = 100,
    return_exceptions: bool = True,
) -> list[Any]:
    """
    Run tasks with limited concurrency.

    Args:
        tasks: List of coroutines to run
        max_concurrent: Maximum concurrent tasks
        return_exceptions: Return exceptions instead of raising

    Returns:
        List of results (or exceptions if return_exceptions=True)
    """
    semaphore = asyncio.Semaphore(max_concurrent)

    async def limited_task(task):
        async with semaphore:
            return await task

    return await asyncio.gather(
        *[limited_task(t) for t in tasks],
        return_exceptions=return_exceptions,
    )


async def retry_async(
    func: Callable[..., Coroutine],
    *args,
    max_retries: int = 3,
    delay: float = 1.0,
    backoff: float = 2.0,
    **kwargs,
) -> Any:
    """
    Retry an async function with exponential backoff.

    Args:
        func: Async function to retry
        max_retries: Maximum retry attempts
        delay: Initial delay between retries (seconds)
        backoff: Backoff multiplier

    Returns:
        Function result

    Raises:
        Last exception if all retries fail
    """
    last_exception = None
    current_delay = delay

    for attempt in range(max_retries + 1):
        try:
            return await func(*args, **kwargs)
        except Exception as e:
            last_exception = e
            if attempt < max_retries:
                await asyncio.sleep(current_delay)
                current_delay *= backoff

    raise last_exception


class AsyncBatcher:
    """Group asynchronous work into batches without starving small requests.

    Each caller waits on its own future. A full batch executes immediately;
    a partial batch executes after ``max_wait``. Failed batches propagate the
    same exception to all of their callers, rather than hanging indefinitely.
    """

    def __init__(
        self,
        process_func: Callable[[list], Coroutine],
        batch_size: int = 50,
        max_wait: float = 0.1,
    ):
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        if max_wait < 0:
            raise ValueError("max_wait must be nonnegative")
        self.process_func = process_func
        self.batch_size = batch_size
        self.max_wait = max_wait
        self._items: list[tuple[asyncio.Future, Any]] = []
        self._lock = asyncio.Lock()
        self._timer: asyncio.Task | None = None

    async def add(self, item: Any) -> Any:
        """Queue an item, returning its result when its batch completes."""
        future = asyncio.get_running_loop().create_future()
        async with self._lock:
            self._items.append((future, item))
            if len(self._items) >= self.batch_size:
                self._dispatch_locked()
            elif self._timer is None:
                self._timer = asyncio.create_task(self._flush_after_wait())
        return await future

    def _dispatch_locked(self) -> None:
        """Move pending items into a worker; caller holds ``_lock``."""
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._items:
            items, self._items = self._items, []
            asyncio.create_task(self._process_batch(items))

    async def _flush_after_wait(self) -> None:
        try:
            await asyncio.sleep(self.max_wait)
            async with self._lock:
                # The timer itself owns this flush; don't cancel it.
                if self._timer is asyncio.current_task():
                    self._timer = None
                    self._dispatch_locked()
        except asyncio.CancelledError:
            # A full batch dispatched first and cancelled this timer.
            return

    async def _process_batch(self, items: list[tuple[asyncio.Future, Any]]) -> None:
        try:
            results = await self.process_func([item for _, item in items])
            if len(results) != len(items):
                raise ValueError("batch processor returned an unexpected result count")
        except Exception as exc:
            for future, _ in items:
                if not future.done():
                    future.set_exception(exc)
        else:
            for (future, _), result in zip(items, results):
                if not future.done():
                    future.set_result(result)


def timeout(seconds: float):
    """
    Decorator to add timeout to async functions.

    Usage:
        @timeout(5.0)
        async def slow_operation():
            ...
    """

    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            return await asyncio.wait_for(
                func(*args, **kwargs),
                timeout=seconds,
            )

        return wrapper

    return decorator
