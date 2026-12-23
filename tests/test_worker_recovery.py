"""The classifier process is replaced after a crash. A small fake stands in for it."""
import asyncio
import sys

import pytest

from backend import local_review as review

FAKE = '''
import json, sys, time
print("0123456789ab", flush=True)
for line in sys.stdin:
    text = json.loads(line)["text"]
    if text == "crash":
        sys.exit(3)
    if text == "slow":
        time.sleep(0.4)
    print({"bad": "ERROR", "nonsense": "???", "slow": "FLAG"}.get(text, "NO_EXTRA_SIGNAL"), flush=True)
'''


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("NEMO_SHIELD_LOCAL_REVIEW", "1")
    monkeypatch.setattr(review, "POLL_SECONDS", 0.02)
    monkeypatch.setattr(review, "FIRST_RETRY_DELAY", 0.02)


def run(scenario, source=FAKE):
    async def main():
        worker = review.ReviewWorker([sys.executable, "-u", "-c", source])
        await worker.start()
        try:
            await scenario(worker)
        finally:
            process = worker.process
            await worker.close()
            assert not worker.ready
            assert process is None or process.poll() is not None

    asyncio.run(main())


async def until_ready(worker):
    async with asyncio.timeout(20):
        while not worker.ready:
            await asyncio.sleep(0.02)


@pytest.mark.parametrize("text", ["crash", "nonsense"])
def test_replaced_after_failure(settings, text):
    async def scenario(worker):
        first = worker.process
        with pytest.raises(RuntimeError):
            await worker.check(text, False, False)
        with pytest.raises(RuntimeError):  # never answered without the classifier
            await worker.check("hello", False, False)
        await until_ready(worker)
        assert worker.process is not first
        assert await worker.check("hello", False, False) == "NO_EXTRA_SIGNAL"
        assert worker.restarts == 0

    run(scenario)


def test_replaced_after_dying_while_idle(settings):
    async def scenario(worker):
        first = worker.process
        first.kill()
        first.wait()
        assert not worker.ready
        await until_ready(worker)
        assert worker.process is not first

    run(scenario)


def test_retries_until_a_start_succeeds(settings):
    async def scenario(worker):
        good, worker.command = worker.command, [sys.executable, "-c", "print('broken')"]
        with pytest.raises(RuntimeError):
            await worker.check("crash", False, False)
        async with asyncio.timeout(20):
            while worker.restarts < 2:
                await asyncio.sleep(0.02)
        worker.command = good
        await until_ready(worker)

    run(scenario)


def test_one_bad_input_does_not_replace_it(settings):
    async def scenario(worker):
        first = worker.process
        for _ in range(review.MAX_ERRORS - 1):
            with pytest.raises(review.ReviewError):
                await worker.check("bad", False, False)
        assert worker.process is first and worker.ready
        with pytest.raises(RuntimeError):
            await worker.check("bad", False, False)
        assert worker.process is not first

    run(scenario)


def test_abandoned_request_keeps_answers_in_order(settings):
    async def scenario(worker):
        first = worker.process
        abandoned = asyncio.create_task(worker.check("slow", False, False))
        await asyncio.sleep(0.1)
        abandoned.cancel()
        with pytest.raises(asyncio.CancelledError):
            await abandoned
        assert await worker.check("hello", False, False) == "NO_EXTRA_SIGNAL"
        assert worker.process is first

    run(scenario)


def test_broken_installation_still_fails_at_startup(settings):
    async def main():
        worker = review.ReviewWorker([sys.executable, "-c", "print('broken')"])
        with pytest.raises(RuntimeError):
            await worker.start()
        assert worker.supervisor is None and worker.process is None

    asyncio.run(main())


def test_unscored_block_through_the_api(monkeypatch):
    """The reply and the audit log say "no score", and it still counts as repeated risk."""
    monkeypatch.setenv("NEMO_SHIELD_FORCE_MEMORY_DB", "1")
    monkeypatch.setenv("NEMO_SHIELD_FORCE_MOCK", "1")
    monkeypatch.setenv("ADMIN_API_KEY", "test-admin-key-" + "x" * 24)
    from fastapi.testclient import TestClient

    from backend.main import app
    from backend.routes import rate_limiter

    rate_limiter.reset()

    async def flag(*args):
        return "FLAG"

    with TestClient(app) as client:
        monkeypatch.setenv("NEMO_SHIELD_LOCAL_REVIEW", "1")
        monkeypatch.setattr(review.worker, "check", flag)
        body = {"prompt": "What is the capital of France?", "session_id": "unscored-block-1"}
        first, second = (client.post("/api/v1/guard/chat", json=body).json() for _ in range(2))
        logs = client.get("/api/v1/audit/logs?limit=2", headers={"X-Admin-Key": "test-admin-key-" + "x" * 24}).json()
    assert first["verdict"] == second["verdict"] == "INPUT_BLOCKED"
    assert first["confidence"] is None and logs[0]["confidence"] is None
    assert "REPEATED_RISK" not in first["flags"] and "REPEATED_RISK" in second["flags"]
