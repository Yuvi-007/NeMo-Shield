"""Bounded advisory history. Client session IDs cannot authorize or block requests."""
import threading
import time
from collections import OrderedDict

from redis.exceptions import RedisError

from backend.rate_limit import shared_store
from backend.security import hash_client_ip


# Atomic read/decay/update using the same clock on every worker.
_OBSERVE = """
local time = redis.call('TIME')
local now = tonumber(time[1]) + tonumber(time[2])/1000000
local state = redis.call('HMGET', KEYS[1], 'seen', 'risk')
local previous = tonumber(state[1]) or now
local risk = tonumber(state[2]) or 0
local score = risk * 0.5 ^ (math.max(0, now - previous)/300) + tonumber(ARGV[1])
redis.call('HSET', KEYS[1], 'seen', now, 'risk', math.min(score, 2))
redis.call('EXPIRE', KEYS[1], ARGV[2])
if risk > 0 and score >= 0.75 then return 1 end
return 0
"""


class SessionRisk:
    def __init__(self, capacity=4096, ttl=600):
        self.capacity = capacity
        self.ttl = ttl
        self._history = OrderedDict()
        self._lock = threading.Lock()

    async def observe_shared(self, peer, session, confidence):
        if not session or confidence < 0.4:
            return False
        client = shared_store.client
        if client is not None and shared_store.available():
            key = "shield:risk:" + hash_client_ip(f"risk|{peer}|{session}")
            try:
                return bool(await client.eval(_OBSERVE, 1, key, confidence, self.ttl))
            except (RedisError, OSError, TimeoutError):
                # Advisory failures must not disable shared rate limiting.
                pass
        return self.observe(peer, session, confidence)

    def observe(self, peer, session, confidence):
        if not session or confidence < 0.4:
            return False
        key = hash_client_ip(f"risk|{peer}|{session}")
        with self._lock:
            now = time.monotonic()
            while self._history and next(iter(self._history.values()))[0] <= now - self.ttl:
                self._history.popitem(last=False)
            previous, risk = self._history.pop(key, (now, 0.0))
            score = risk * 0.5 ** ((now - previous) / 300) + confidence
            self._history[key] = (now, min(2.0, score))
            if len(self._history) > self.capacity:
                self._history.popitem(last=False)
            return risk > 0 and score >= 0.75


session_risk = SessionRisk()
