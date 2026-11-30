"""Regression tests for previously hanging/lost AsyncBatcher requests."""
import asyncio

import pytest

from utils.async_helpers import AsyncBatcher


@pytest.mark.asyncio
async def test_partial_batch_flushes_after_timeout():
    calls = []

    async def process(items):
        calls.append(items)
        return [item * 2 for item in items]

    batcher = AsyncBatcher(process, batch_size=10, max_wait=0.01)
    assert await asyncio.wait_for(batcher.add(4), 0.5) == 8
    assert calls == [[4]]


@pytest.mark.asyncio
async def test_full_batch_resolves_every_waiter_even_for_duplicate_objects():
    calls = []

    async def process(items):
        calls.append(items)
        return list(range(len(items)))

    shared = object()
    batcher = AsyncBatcher(process, batch_size=3, max_wait=10)
    results = await asyncio.wait_for(asyncio.gather(*(batcher.add(shared) for _ in range(3))), 0.5)
    assert results == [0, 1, 2]
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_processing_errors_reach_each_caller():
    async def process(items):
        raise RuntimeError("processing failed")

    batcher = AsyncBatcher(process, batch_size=2, max_wait=0.1)
    results = await asyncio.wait_for(
        asyncio.gather(batcher.add(1), batcher.add(2), return_exceptions=True), 0.5
    )
    assert all(isinstance(result, RuntimeError) for result in results)


@pytest.mark.asyncio
async def test_mismatched_result_count_is_reported():
    async def process(items):
        return []

    batcher = AsyncBatcher(process, batch_size=1)
    with pytest.raises(ValueError, match="result count"):
        await asyncio.wait_for(batcher.add("item"), 0.5)


@pytest.mark.asyncio
async def test_cancelled_waiter_does_not_break_other_waiters():
    async def process(items):
        return [item.upper() for item in items]

    batcher = AsyncBatcher(process, batch_size=2, max_wait=1)
    first = asyncio.create_task(batcher.add("a"))
    await asyncio.sleep(0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert await asyncio.wait_for(batcher.add("b"), 0.5) == "B"


def test_invalid_batch_settings_rejected():
    async def process(items):
        return items
    with pytest.raises(ValueError):
        AsyncBatcher(process, batch_size=0)
    with pytest.raises(ValueError):
        AsyncBatcher(process, max_wait=-1)
