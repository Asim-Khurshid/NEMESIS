"""Regression tests for external subprocess lifecycle."""
import asyncio
import sys

import pytest

from utils.process_runner import run_command


@pytest.mark.asyncio
async def test_command_returns_output():
    stdout, stderr = await run_command([sys.executable, '-c', 'print("ok")'], timeout=5)
    assert stdout.strip() == b'ok'
    assert stderr == b''


@pytest.mark.asyncio
async def test_command_times_out():
    with pytest.raises(TimeoutError):
        await run_command([sys.executable, '-c', 'import time; time.sleep(30)'], timeout=0.1)


@pytest.mark.asyncio
async def test_command_cancellation_propagates():
    task = asyncio.create_task(run_command([sys.executable, '-c', 'import time; time.sleep(30)'], timeout=40))
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_nonpositive_timeout_rejected():
    with pytest.raises(ValueError):
        await run_command([sys.executable, '-c', 'print(1)'], timeout=0)
