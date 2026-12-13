"""Single-flight deduplication of concurrent identical async work.

ENRICH-01: many hosts share a banner, so concurrent cache misses for
the same banner/CVE must collapse into one external request instead
of a thundering herd against CIRCL/KEV/EPSS. The first caller (the
leader) runs the factory; concurrent callers with the same key await
the same task. The entry is removed when the task finishes, so a
later call re-checks the cache/fetch path normally — this deduplicates
concurrency, it is not a cache.

No lock is needed: the check-and-set happens without an ``await`` in
between, and asyncio code runs on one thread, so two callers cannot
both become leader for one key. Waiters await through
``asyncio.shield`` so cancelling one waiter does not cancel the
shared request for the others.
"""
import asyncio
from typing import Any, Callable, Coroutine, Dict, Hashable

_inflight: Dict[Hashable, "asyncio.Task[Any]"] = {}


async def single_flight(key: Hashable,
                        factory: Callable[[], Coroutine[Any, Any, Any]]) -> Any:
    """Run ``factory()`` once per concurrent ``key``; share its result."""
    task = _inflight.get(key)
    if task is None:
        task = asyncio.ensure_future(factory())
        _inflight[key] = task
    try:
        return await asyncio.shield(task)
    finally:
        if task.done() and _inflight.get(key) is task:
            del _inflight[key]
