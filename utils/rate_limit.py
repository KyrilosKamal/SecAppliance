"""Token-bucket rate limiting for outbound connection attempts.

The limiter paces *new* connection attempts, not packets, and is shared by both
scanners so the advertised rate covers the whole run.
"""
import asyncio
import math
import time
from typing import Callable, Optional


class AsyncRateLimiter:
    """Token bucket: ``rate`` attempts per second, with a burst of ceil(rate)."""

    def __init__(self, rate: float,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable = asyncio.sleep):
        """
        Args:
            rate: Attempts per second; must be greater than 0.
            clock: Monotonic time source (injectable for tests).
            sleep: Awaitable sleep (injectable for tests).

        Raises:
            ValueError: If rate is not positive.
        """
        if rate <= 0:
            raise ValueError("rate must be greater than 0")
        self.rate = float(rate)
        self.burst = max(1, math.ceil(rate))
        self.tokens = float(self.burst)
        self._clock = clock
        self._sleep = sleep
        self._lock = asyncio.Lock()
        self._last = clock()

    async def acquire(self) -> None:
        """Wait until one more attempt is allowed.

        The wait happens outside the lock: tasks reserve their slot in order and
        then sleep in parallel, so a slow waiter never blocks the others.
        """
        async with self._lock:
            now = self._clock()
            elapsed = now - self._last
            if elapsed > 0:
                self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
                self._last = now
            self.tokens -= 1.0
            wait = max(0.0, -self.tokens / self.rate)

        if wait:
            try:
                await self._sleep(wait)
            except asyncio.CancelledError:
                # Give the reserved slot back so a cancelled attempt does not
                # throttle the rest of the run.
                async with self._lock:
                    self.tokens = min(self.burst, self.tokens + 1.0)
                raise


def make_limiter(rate: float,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable = asyncio.sleep) -> Optional[AsyncRateLimiter]:
    """Return a limiter, or None when the rate is disabled (0)."""
    if rate == 0:
        return None
    return AsyncRateLimiter(rate, clock=clock, sleep=sleep)