"""Local classifier sidecar with a single ordered, bounded inference queue.

If the sidecar dies or stops answering, a supervisor starts a new one. Until it
is ready, unblocked requests fail with 503 instead of skipping the classifier.
"""

import asyncio
import contextlib
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLL_SECONDS = 1.0
FIRST_RETRY_DELAY = 5.0
MAX_RESTART_DELAY = 300.0
MAX_ERRORS = 3  # consecutive ERROR replies before the process is replaced


def enabled():
    return os.getenv("NEMO_SHIELD_LOCAL_REVIEW") == "1"


class ReviewError(RuntimeError):
    """The classifier could not score this input but is still running."""


class ReviewWorker:
    def __init__(self, command=None):
        self.command = command or [
            str(ROOT / ".local-corpora/training/Scripts/python.exe"),
            "-B",
            "-u",
            str(ROOT / "scripts/local_review_worker.py"),
        ]
        self.process = None
        self.version = None
        self.lock = asyncio.Lock()
        self.supervisor = None
        self.restarts = 0  # since the last good answer
        self.errors = 0

    @property
    def ready(self):
        return bool(self.version and self.process and self.process.poll() is None)

    async def start(self):
        if not enabled():
            return
        # A broken installation still stops the API at startup.
        await self._launch()
        self.supervisor = asyncio.create_task(self._supervise())

    async def _supervise(self):
        while True:
            await asyncio.sleep(POLL_SECONDS)
            if self.ready:
                continue
            # At once the first time, then 5, 10, 20 s and so on.
            delay = min(MAX_RESTART_DELAY, FIRST_RETRY_DELAY * 2 ** min(self.restarts - 1, 10)) if self.restarts else 0.0
            self.restarts += 1
            print(f"[NeMo-Shield] Local classifier stopped; restarting in {delay:.0f} s.", flush=True)
            await asyncio.sleep(delay)
            try:
                await self._launch()
                print("[NeMo-Shield] Local classifier is ready again.", flush=True)
            except Exception as exc:  # keep trying: the API stays up without it
                print(f"[NeMo-Shield] Local classifier restart failed ({type(exc).__name__}).", flush=True)

    async def _launch(self):
        await self._stop(self.process)
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            in {
                "PATH",
                "SYSTEMROOT",
                "WINDIR",
                "TEMP",
                "TMP",
                "USERPROFILE",
                "LOCALAPPDATA",
                "APPDATA",
                "PROGRAMDATA",
                "CUDA_PATH",
                "SYSTEMDRIVE",
                "COMSPEC",
            }
        }
        env.update(
            PYTHONUTF8="1",
            HF_HUB_OFFLINE="1",
            TOKENIZERS_PARALLELISM="false",
            OPENBLAS_NUM_THREADS="1",
        )
        p = await asyncio.to_thread(
            subprocess.Popen,
            self.command,
            cwd=ROOT,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.process = p
        try:
            line = await asyncio.wait_for(asyncio.to_thread(p.stdout.readline), 150)
            version = line.decode("ascii").strip()
            if not re.fullmatch("[a-f0-9]{12}", version):
                raise RuntimeError("Local classifier startup failed")
            self.errors = 0
            self.version = version
        except BaseException:
            await self._stop(p)
            raise

    async def _stop(self, p):
        """Stop one process. Never touch a newer one that has replaced it."""
        if p is None:
            return
        if self.process is p:
            self.process = self.version = None
        if p.poll() is None:
            p.kill()
        await asyncio.to_thread(p.wait)
        for pipe in (p.stdin, p.stdout):
            with contextlib.suppress(OSError):  # unsent bytes to a dead process
                pipe.close()

    async def close(self):
        task, self.supervisor = self.supervisor, None
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await self._stop(self.process)

    async def check(self, text, blocked, only):
        if not self.ready:
            raise RuntimeError("Review worker unavailable")
        await asyncio.wait_for(self.lock.acquire(), 5)
        # The exchange owns the lock from here. A caller that goes away must not
        # cut it short: that would leave an unread answer for the next caller.
        task = asyncio.create_task(self._exchange(text, blocked, only))
        task.add_done_callback(lambda done: done.cancelled() or done.exception())
        return await asyncio.shield(task)

    async def _exchange(self, text, blocked, only):
        try:
            if not self.ready:  # it may have died while this request queued
                raise RuntimeError("Review worker unavailable")
            p = self.process
            payload = (
                json.dumps({"text": text, "blocked": blocked, "only": only}).encode()
                + b"\n"
            )

            def exchange():
                p.stdin.write(payload)
                p.stdin.flush()
                return p.stdout.readline().decode("ascii").strip()

            allowed = (
                {"KEEP_BLOCK", "REVIEW_BLOCK"}
                if blocked
                else {"NO_EXTRA_SIGNAL", "FLAG", "PASSAGE_FLAG"}
            )
            try:
                result = await asyncio.wait_for(asyncio.to_thread(exchange), 12)
                if result == "ERROR":
                    # One input failed, but the process still answers in order.
                    self.errors += 1
                    if self.errors < MAX_ERRORS:
                        raise ReviewError("Review failed")
                if result not in allowed:
                    raise RuntimeError("Invalid review response")
            except ReviewError:
                raise
            except BaseException:
                await self._stop(p)
                raise
            self.restarts = self.errors = 0
            return result
        finally:
            self.lock.release()


worker = ReviewWorker()


async def augment(text, threat):
    blocked = threat["rail_action"] == "BLOCKED"
    signals = threat.get("matched_signals", [])
    only = (
        blocked
        and signals == ["learned_attack_wording"]
        and not threat.get("decoded_payloads")
    )
    if blocked and not only:
        return threat
    result = await worker.check(text, blocked, only)
    if result in {"FLAG", "PASSAGE_FLAG"}:
        signal = "local_passage" if result == "PASSAGE_FLAG" else "local_multilingual"
        return {
            **threat,
            "rail_action": "BLOCKED",
            # The pattern score did not cause this block, and the classifier
            # returns a decision rather than a probability.
            "confidence": None,
            "matched_signals": [*signals, signal],
        }
    if result == "REVIEW_BLOCK":
        return {**threat, "matched_signals": [*signals, "local_review_suggested"]}
    return threat


def revision(base):
    if not enabled() or not worker.ready:
        return base
    return hashlib.sha256(f"{base}:{worker.version}".encode()).hexdigest()[:16]
