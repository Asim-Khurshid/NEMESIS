"""Safe asynchronous execution for external assessment utilities."""

import asyncio
from collections.abc import Sequence


async def run_command(command: Sequence[str], *, timeout: float) -> tuple[bytes, bytes]:
    """Execute without a shell; reap children on timeout or cancellation.

    Raises TimeoutError on deadline expiry and propagates CancelledError.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    process = await asyncio.create_subprocess_exec(
        *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        return await asyncio.wait_for(process.communicate(), timeout=timeout)
    except BaseException:
        if process.returncode is None:
            process.kill()
        # Shield cleanup from repeated cancellation so the child is reaped.
        cleanup = asyncio.create_task(process.communicate())
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            # Ensure cleanup continues even when the caller is cancelled again.
            cleanup.add_done_callback(lambda task: task.exception() if not task.cancelled() else None)
        raise
