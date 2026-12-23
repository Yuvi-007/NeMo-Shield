"""Tests for the shared Redis rate limit and its per-process fallback.

The tests marked needs_redis run against a real server: set
NEMO_SHIELD_TEST_REDIS_URL (CI starts one). Everything else runs offline.
Each test does all its async work in one asyncio.run, because a Redis
connection belongs to the event loop that opened it.
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from backend import rate_limit
from backend.rate_limit import RETRY_AFTER_SECONDS, RateLimit, shared_store

REDIS_URL = os.getenv("NEMO_SHIELD_TEST_REDIS_URL", "").strip()
needs_redis = pytest.mark.skipif(not REDIS_URL, reason="set NEMO_SHIELD_TEST_REDIS_URL to test against Redis")

CLIENT = "203.0.113.7"
OTHER_CLIENT = "198.51.100.23"


@pytest.fixture(autouse=True)
def no_shared_store():
    shared_store.use(None)
    yield
    shared_store.use(None)


def _name() -> str:
    """A fresh limit name per test, so runs never share keys in Redis."""
    return f"test-{uuid.uuid4().hex}"


class _DownScript:
    """Stands in for the Redis script while the server is unreachable."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, keys, args):
        self.calls += 1
        raise RedisConnectionError("connection refused")


# ---------------------------------------------------------------------------
# Without Redis
# ---------------------------------------------------------------------------


def test_without_redis_url_counts_stay_in_process():
    async def run():
        await rate_limit.connect("")
        limit = RateLimit(_name(), 2, 60.0)
        return [await limit.allow(CLIENT) for _ in range(3)], rate_limit.backend()

    results, backend = asyncio.run(run())
    assert results == [True, True, False]
    assert backend == "memory"


def test_unreachable_redis_at_startup_falls_back_without_waiting_per_request():
    async def run():
        await rate_limit.connect("redis://127.0.0.1:1/0")
        limit = RateLimit(_name(), 1, 60.0)
        started = time.perf_counter()
        results = [await limit.allow(CLIENT) for _ in range(20)]
        elapsed = time.perf_counter() - started
        backend = rate_limit.backend()
        await rate_limit.close()
        return results, elapsed, backend

    results, elapsed, backend = asyncio.run(run())
    assert results == [True] + [False] * 19  # the per-process limit still holds
    assert backend == "memory (redis unavailable)"
    assert elapsed < 0.5  # paused: no request waits on the dead server


def test_redis_failure_pauses_then_retries(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(shared_store, "_clock", lambda: now[0])
    down = _DownScript()
    shared_store.client = object()  # configured, but every call fails
    shared_store._script = down
    limit = RateLimit(_name(), 2, 60.0)

    async def run():
        first = [await limit.allow(CLIENT) for _ in range(3)]
        calls_while_paused = down.calls
        now[0] += RETRY_AFTER_SECONDS + 1
        retried = await limit.allow(OTHER_CLIENT)
        return first, calls_while_paused, retried

    first, calls_while_paused, retried = asyncio.run(run())
    assert first == [True, True, False]  # counted in process while Redis is down
    assert calls_while_paused == 1  # one failure, then no more tries during the pause
    assert down.calls == 2 and retried is True  # tried again after the pause, fell back again


def test_admin_failures_fall_back_to_process_counts_when_redis_is_down():
    shared_store.client = object()
    shared_store._script = _DownScript()
    failures = RateLimit(_name(), 3, 900.0)

    async def run():
        for _ in range(3):
            await failures.record(CLIENT)
        return await failures.exhausted(CLIENT), await failures.exhausted(OTHER_CLIENT)

    assert asyncio.run(run()) == (True, False)


def test_redis_keys_hold_a_salted_hash_not_the_ip():
    key = RateLimit("requests", 60, 60.0).key(CLIENT)
    assert key.startswith("nemo-shield:rate-limit:requests:")
    assert CLIENT not in key


# ---------------------------------------------------------------------------
# Against a real Redis server
# ---------------------------------------------------------------------------


async def _connected() -> None:
    await rate_limit.connect(REDIS_URL)
    assert rate_limit.backend() == "redis"


@needs_redis
def test_session_advisory_shared_between_workers():
    from backend.session_risk import SessionRisk

    async def run():
        await _connected()
        try:
            session = _name()
            first, second = SessionRisk(), SessionRisk()
            assert not await first.observe_shared(CLIENT, session, 0.6)
            assert await second.observe_shared(CLIENT, session, 0.6)
            assert not await second.observe_shared(OTHER_CLIENT, session, 0.6)
            assert not await second.observe_shared(CLIENT, None, 0.8)
        finally:
            await rate_limit.close()

    asyncio.run(run())


@needs_redis
def test_two_processes_share_one_budget():
    name = _name()

    async def run():
        await _connected()
        # Two RateLimit objects with their own local counts stand in for two workers.
        worker_a, worker_b = RateLimit(name, 3, 60.0), RateLimit(name, 3, 60.0)
        results = [
            await worker_a.allow(CLIENT),
            await worker_a.allow(CLIENT),
            await worker_b.allow(CLIENT),
            await worker_b.allow(CLIENT),
            await worker_a.allow(CLIENT),
            await worker_b.allow(OTHER_CLIENT),
        ]
        local_keys = worker_a.local.tracked_keys() + worker_b.local.tracked_keys()
        await rate_limit.close()
        return results, local_keys

    results, local_keys = asyncio.run(run())
    assert results == [True, True, True, False, False, True]
    assert local_keys == 0  # nothing was counted in process


@needs_redis
def test_concurrent_requests_never_exceed_the_limit():
    name = _name()

    async def run():
        await _connected()
        workers = [RateLimit(name, 10, 60.0) for _ in range(4)]
        results = await asyncio.gather(*(workers[i % 4].allow(CLIENT) for i in range(60)))
        await rate_limit.close()
        return results

    assert sum(asyncio.run(run())) == 10


@needs_redis
def test_window_slides_on_the_redis_clock():
    name = _name()

    async def run():
        await _connected()
        limit = RateLimit(name, 2, 0.4)
        before = [await limit.allow(CLIENT) for _ in range(3)]
        await asyncio.sleep(0.5)
        after = await limit.allow(CLIENT)
        await rate_limit.close()
        return before, after

    before, after = asyncio.run(run())
    assert before == [True, True, False]
    assert after is True


@needs_redis
def test_admin_lockout_is_shared_and_peeking_does_not_count():
    name = _name()

    async def run():
        await _connected()
        worker_a, worker_b = RateLimit(name, 3, 900.0), RateLimit(name, 3, 900.0)
        for _ in range(5):
            await worker_a.exhausted(CLIENT)  # checks alone never count
        clear_after_peeks = not await worker_b.exhausted(CLIENT)
        await worker_a.record(CLIENT)
        await worker_b.record(CLIENT)
        await worker_a.record(CLIENT)
        locked = await worker_b.exhausted(CLIENT), await worker_a.exhausted(OTHER_CLIENT)
        await rate_limit.close()
        return clear_after_peeks, locked

    clear_after_peeks, locked = asyncio.run(run())
    assert clear_after_peeks
    assert locked == (True, False)


@needs_redis
def test_idle_keys_expire_after_one_window():
    name = _name()

    async def run():
        await _connected()
        limit = RateLimit(name, 5, 60.0)
        await limit.allow(CLIENT)
        ttl = await shared_store.client.pttl(limit.key(CLIENT))
        keys = [k.decode() async for k in shared_store.client.scan_iter(match=f"*{name}*")]
        await rate_limit.close()
        return ttl, keys

    ttl, keys = asyncio.run(run())
    assert 59_000 < ttl <= 60_000
    assert len(keys) == 1 and CLIENT not in keys[0]
