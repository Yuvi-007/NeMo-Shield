"""Per-client rate limits, shared through Redis when REDIS_URL is set.

Without Redis every process keeps its own count, so N workers or replicas
allow N times the limit and a restart resets it. With REDIS_URL set, all of
them count in one place. If Redis cannot be reached, each process falls back
to its own count until Redis answers again, so an outage never blocks traffic
and never removes the limit.
"""

from __future__ import annotations

import logging
import os
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, Optional, Tuple
from uuid import uuid4

import redis.asyncio as aioredis
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import RedisError

from backend.security import hash_client_ip

logger = logging.getLogger("nemo_shield.rate_limit")

# After a failure, Redis is left alone this long before it is tried again, so
# a dead server costs one timeout per 30 s instead of one per request.
RETRY_AFTER_SECONDS = 30.0
_CONNECT_TIMEOUT_SECONDS = 1.0
_COMMAND_TIMEOUT_SECONDS = 0.5
KEY_PREFIX = "nemo-shield:rate-limit"
_REDIS_ERRORS = (RedisError, OSError, TimeoutError)

# Same sliding window as SlidingWindowRateLimiter, in one atomic step, timed by
# Redis's own clock so every replica agrees. Each hit is a member scored by its
# time in microseconds; hits older than the window are dropped first.
# ARGV: window in microseconds, max hits, mode ("allow" / "peek" / "record"), member.
# Returns {hits in the window before this call, 1 if this call added a hit}.
_SLIDING_WINDOW = """
local now = redis.call('TIME')
local t = tonumber(now[1]) * 1000000 + tonumber(now[2])
local window = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', t - window)
local hits = redis.call('ZCARD', KEYS[1])
local mode = ARGV[3]
if mode == 'peek' or (mode == 'allow' and hits >= tonumber(ARGV[2])) then
  return {hits, 0}
end
redis.call('ZADD', KEYS[1], t, ARGV[4])
redis.call('PEXPIRE', KEYS[1], math.ceil(window / 1000))
return {hits, 1}
"""


class SlidingWindowRateLimiter:
    """In-memory, per-key sliding-window limiter (single process only)."""

    def __init__(
        self, max_requests: int, window_seconds: float, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clock = clock
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_sweep = clock()

    def _sweep(self, now: float) -> None:
        """Drop keys with no hits inside the window, at most once per window."""
        if now - self._last_sweep < self.window_seconds:
            return
        self._last_sweep = now
        idle = [k for k, hits in self._hits.items() if not hits or now - hits[-1] >= self.window_seconds]
        for key in idle:
            del self._hits[key]

    def tracked_keys(self) -> int:
        return len(self._hits)

    def _live_hits(self, key: str, now: float) -> Deque[float]:
        self._sweep(now)
        hits = self._hits[key]
        while hits and now - hits[0] >= self.window_seconds:
            hits.popleft()
        return hits

    def allow(self, key: str) -> bool:
        """Count a hit and return True, or return False if the budget is spent."""
        now = self._clock()
        hits = self._live_hits(key, now)
        if len(hits) >= self.max_requests:
            return False
        hits.append(now)
        return True

    def exhausted(self, key: str) -> bool:
        """True if the key's budget is spent. Does not count a hit."""
        now = self._clock()
        if key not in self._hits:
            return False
        return len(self._live_hits(key, now)) >= self.max_requests

    def record(self, key: str) -> None:
        """Count a hit unconditionally (used to tally failures)."""
        now = self._clock()
        self._live_hits(key, now).append(now)

    def reset(self) -> None:
        self._hits.clear()
        self._last_sweep = self._clock()


class _SharedStore:
    """The Redis connection, paused for RETRY_AFTER_SECONDS after any failure."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.client: Optional[aioredis.Redis] = None
        self._script = None
        self._down_until = 0.0
        self._clock = clock

    @property
    def configured(self) -> bool:
        return self.client is not None

    def available(self) -> bool:
        return self.client is not None and self._clock() >= self._down_until

    def use(self, client: Optional[aioredis.Redis]) -> None:
        self.client = client
        self._script = client.register_script(_SLIDING_WINDOW) if client is not None else None
        self._down_until = 0.0

    def failed(self, error: BaseException) -> None:
        if self._clock() >= self._down_until:
            logger.warning(
                "Redis rate limit unavailable (%s); using per-process limits for %.0f s",
                type(error).__name__,
                RETRY_AFTER_SECONDS,
            )
        self._down_until = self._clock() + RETRY_AFTER_SECONDS

    async def run(self, key: str, window_seconds: float, max_hits: int, mode: str) -> Optional[Tuple[int, bool]]:
        """Run the window script; None when Redis is not configured or not answering."""
        if not self.available():
            return None
        try:
            hits, added = await self._script(
                keys=[key], args=[int(window_seconds * 1_000_000), max_hits, mode, uuid4().hex]
            )
        except _REDIS_ERRORS as error:
            self.failed(error)
            return None
        return int(hits), bool(added)


shared_store = _SharedStore()


class RateLimit:
    """A named limit: shared through Redis when it answers, per process otherwise.

    Keys use the audit log's salted IP hash, so Redis never holds a raw IP.
    Processes only share a count if they share AUDIT_IP_SALT.
    """

    def __init__(
        self, name: str, max_requests: int, window_seconds: float, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.name = name
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.local = SlidingWindowRateLimiter(max_requests, window_seconds, clock)

    def key(self, client: str) -> str:
        return f"{KEY_PREFIX}:{self.name}:{hash_client_ip(client)}"

    async def _shared(self, client: str, mode: str) -> Optional[Tuple[int, bool]]:
        return await shared_store.run(self.key(client), self.window_seconds, self.max_requests, mode)

    async def allow(self, client: str) -> bool:
        """Count a hit and return True, or return False if the budget is spent."""
        result = await self._shared(client, "allow")
        return self.local.allow(client) if result is None else result[1]

    async def exhausted(self, client: str) -> bool:
        """True if the budget is spent. Does not count a hit."""
        result = await self._shared(client, "peek")
        return self.local.exhausted(client) if result is None else result[0] >= self.max_requests

    async def record(self, client: str) -> None:
        """Count a hit unconditionally (used to tally failures)."""
        if await self._shared(client, "record") is None:
            self.local.record(client)

    def reset(self) -> None:
        """Clear this process's counts (tests). Redis keys expire on their own."""
        self.local.reset()


def backend() -> str:
    """Where counts are kept right now, for /health."""
    if not shared_store.configured:
        return "memory"
    return "redis" if shared_store.available() else "memory (redis unavailable)"


async def connect(url: Optional[str] = None) -> None:
    """Use REDIS_URL if set. A server that is down at startup is retried later."""
    url = (os.getenv("REDIS_URL", "") if url is None else url).strip()
    if not url:
        shared_store.use(None)
        return
    client = aioredis.from_url(
        url,
        socket_connect_timeout=_CONNECT_TIMEOUT_SECONDS,
        socket_timeout=_COMMAND_TIMEOUT_SECONDS,
        health_check_interval=30,
        # One attempt per call: a dead server must not cost three timeouts.
        retry=Retry(NoBackoff(), 0),
    )
    shared_store.use(client)
    try:
        await client.ping()
    except _REDIS_ERRORS as error:
        shared_store.failed(error)


async def close() -> None:
    client = shared_store.client
    shared_store.use(None)
    if client is not None:
        await client.aclose()
