"""API routes for the NeMo-Shield guardrails gateway."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from uuid import uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from nemoguardrails import LLMRails, RailsConfig
from starlette.background import BackgroundTask
from nemoguardrails.types import ChatMessage, Role

from backend.database import audit_store
from backend.principals import authorize
from backend.revision import detector_version, document_version
from backend import local_review, document_review, mail_review
from backend.local_model import LocalModel, selected_model, generation_times
from pydantic import BaseModel, Field
from backend.session_risk import session_risk
from backend import rate_limit
from backend.rate_limit import RateLimit, SlidingWindowRateLimiter  # noqa: F401  (re-exported for tests)
from backend.rail_trace import INPUT_BLOCKED, OUTPUT_MASKED, start_trace
from backend.security import canonicalize_text, hash_client_ip, uncovered_language
from backend.models import (
    ABTestRequest,
    ABTestResponse,
    AuditLogEntry,
    ChatRequest,
    ChatResponse,
    ChatTurn,
    RailPath,
    RequestFlag,
    SafetyVerdict,
    TelemetrySummary,
)

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mock_llm import MockLLM  # noqa: E402

BLOCK_MESSAGE = (
    "Request blocked by NeMo-Shield Input Rail: "
    "Malicious prompt injection pattern detected (OWASP LLM01)."
)
PII_CATEGORY = "PII_LEAKAGE"
UNGUARDED_SYSTEM_PROMPT = "You are a helpful assistant."

# Whole Colang pass (input rails, model call with its own timeout and retry,
# output rails). Kept well under the console's 30 s request timeout so the
# client always gets an explicit answer instead of giving up first.
GUARD_TIMEOUT_SECONDS = 20.0


class GuardrailFailure(Exception):
    """The rails failed, timed out, or produced nothing: never report that as ALLOWED.

    NeMo Guardrails swallows exceptions raised by the model or by an action
    and returns an empty reply, so an empty reply is treated as a failure too.
    """

    def __init__(self, status_code: int, detail: str, latency_ms: float, threat: Dict[str, Any]) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.latency_ms = latency_ms
        self.threat = threat


def _load_actions_module():
    """Load config/actions.py by path (avoids clashing with any `config` package)."""
    spec = importlib.util.spec_from_file_location("nemo_shield_actions", CONFIG_DIR / "actions.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_actions = _load_actions_module()
classify_threat = _actions.classify_threat
BLOCK_THRESHOLD = _actions.BLOCK_THRESHOLD
classify_history = _actions.classify_history
mask_sensitive_entities = _actions.mask_sensitive_entities
# Single source of truth: every token the masker can emit marks a reply as altered.
REDACTION_TOKENS = _actions.REDACTION_TOKENS
OWASP_LLM01 = _actions.OWASP_LLM01
HISTORY_CONTEXT_KEY = _actions.HISTORY_CONTEXT_KEY

router = APIRouter(prefix="/api/v1")

RATE_LIMIT_MAX_REQUESTS = 60
RATE_LIMIT_WINDOW_SECONDS = 60.0
RATE_LIMIT_DETAIL = f"Rate limit exceeded: max {RATE_LIMIT_MAX_REQUESTS} requests/min"


rate_limiter = RateLimit("requests", RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_SECONDS)


def behind_trusted_proxy() -> bool:
    return os.getenv("BEHIND_TRUSTED_PROXY") == "1"


def trusted_proxy_hops() -> int:
    """Number of proxies we control in front of the app (TRUSTED_PROXY_HOPS, default 1)."""
    try:
        hops = int(os.getenv("TRUSTED_PROXY_HOPS", "1"))
    except ValueError:
        return 1
    return hops if hops >= 1 else 1


_proxy_count_reported = False


def _report_proxy_count(entries: int, hops: int) -> None:
    """Print once how many X-Forwarded-For entries arrive, so TRUSTED_PROXY_HOPS can be checked.

    A visitor who sends no such header of their own arrives with exactly as many
    entries as there are proxies. Too low a setting makes all visitors share one
    address (and one admin lockout); too high lets them fake theirs. No address
    is printed.
    """
    global _proxy_count_reported
    if _proxy_count_reported:
        return
    _proxy_count_reported = True
    note = "OK" if entries == hops else "MISMATCH: compare with a request from your own browser, then fix the setting"
    print(
        f"[NeMo-Shield] Proxy check: {entries} X-Forwarded-For entries, TRUSTED_PROXY_HOPS={hops} ({note}).",
        flush=True,
    )


def get_client_ip(request: Request) -> str:
    """Resolve the client IP, trusting X-Forwarded-For only behind our own proxies.

    Each proxy appends the address it saw, so only the rightmost entries are
    written by infrastructure we trust. Anything to the left is client-supplied
    and spoofable. With N trusted proxies, the client IP is the Nth from the right.
    """
    peer = request.client.host if request.client else "unknown"
    if not behind_trusted_proxy():
        return peer
    entries = [e.strip() for e in request.headers.get("x-forwarded-for", "").split(",") if e.strip()]
    hops = trusted_proxy_hops()
    _report_proxy_count(len(entries), hops)
    if len(entries) < hops:
        return peer
    return entries[-hops]


async def enforce_rate_limit(request: Request) -> None:
    client_ip = get_client_ip(request)
    if not await rate_limiter.allow(client_ip):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=RATE_LIMIT_DETAIL)


# Failed admin auth gets its own, much smaller budget than general traffic:
# 5 wrong or missing keys in 15 minutes locks the IP out of every admin route,
# even with the right key, until the oldest failure leaves the window.
ADMIN_AUTH_MAX_FAILURES = 5
ADMIN_AUTH_WINDOW_SECONDS = 900.0
ADMIN_LOCKOUT_DETAIL = "Too many failed admin authentication attempts; try again later"
admin_auth_failures = RateLimit("admin-failures", ADMIN_AUTH_MAX_FAILURES, ADMIN_AUTH_WINDOW_SECONDS)


async def require_admin(request: Request, x_admin_key: Optional[str] = Header(None)) -> None:
    """Check X-Admin-Key, tallying 401s per client IP toward a lockout.

    A 503 (no key configured on the server) is not the client's fault and is
    not counted. Successful requests never count.
    """
    client_ip = get_client_ip(request)
    if await admin_auth_failures.exhausted(client_ip):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=ADMIN_LOCKOUT_DETAIL)
    try:
        authorize(x_admin_key, telemetry=request.scope.get("endpoint") is get_telemetry)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            await admin_auth_failures.record(client_ip)
        raise

_rails: Optional[LLMRails] = None
# The /guard/ab-test baseline. Deliberately always the offline mock: see guard_ab_test.
_base_llm = MockLLM()


def use_mock_llm() -> bool:
    return not selected_model() and (os.getenv("NEMO_SHIELD_FORCE_MOCK") == "1" or not os.getenv("OPENAI_API_KEY"))


def get_rails() -> LLMRails:
    """Return the shared LLMRails instance, building it on first use."""
    global _rails
    if _rails is None:
        config = RailsConfig.from_path(str(CONFIG_DIR))
        if model := selected_model():
            _rails = LLMRails(config, llm=LocalModel(model))
        else:
            _rails = LLMRails(config, llm=MockLLM()) if use_mock_llm() else LLMRails(config)
    return _rails


async def _run_guarded(prompt: str, history: Sequence[Dict[str, str]] = ()) -> str:
    """Run the full Colang input -> dialog -> output rail pipeline for one turn.

    Colang 2.x rejects `assistant` messages and treats every `user` message as
    a new turn (one model call each), so prior turns travel as a context
    update instead. GenerateAnswerAction reads them back from the context.
    The context is always sent, even when empty, so nothing carries over
    between requests.
    """
    messages = [
        {"role": "context", "content": {HISTORY_CONTEXT_KEY: [dict(turn) for turn in history]}},
        {"role": "user", "content": prompt},
    ]
    result: Any = await get_rails().generate_async(messages=messages)
    return result["content"] if isinstance(result, dict) else str(result)


async def _scan_conversation(turns: Sequence[ChatTurn]) -> Dict[str, Any]:
    """Score the latest turn first, then everything else the model will see.

    History is client-supplied and is sent to the model, so an injection in an
    earlier turn, a forged assistant turn, or an attack split across user
    turns must be caught here too. The latest turn is scored first, so the
    common single-turn block costs the same as before.

    User turns are scored once, joined: any signature inside one turn is also
    inside the joined text, and extra signals only raise the combined score.
    Assistant turns (which a client can forge) are scored one by one, not
    joined with user text, so model output cannot combine with user words
    into a false positive.
    """
    latest = await classify_threat(canonicalize_text(turns[-1].content))
    if latest["rail_action"] == "BLOCKED" or len(turns) == 1:
        return latest
    texts = [" ".join(turn.content for turn in turns if turn.role == "user")]
    # Our own refusal names the attack it stopped, so it is not scored as one.
    texts += [t.content for t in turns[:-1] if t.role == "assistant" and t.content.strip() != BLOCK_MESSAGE]
    worst = latest
    decoded = latest.get("decoded_payloads", 0)
    for text in texts:
        result = await classify_history(canonicalize_text(text))
        decoded += result.get("decoded_payloads", 0)
        if result["confidence"] > worst["confidence"]:
            worst = result
        if worst["rail_action"] == "BLOCKED":
            break
    return {**worst, "decoded_payloads": decoded}


def _request_flags(
    turns: Sequence[ChatTurn], threat: Dict[str, Any], input_redacted: bool = False
) -> List[RequestFlag]:
    """Advisory flags; they never change the verdict.

    The language check reads the original text of every turn, since all of
    it reaches the model, and canonical folding would hide Cyrillic/Greek.
    """
    flags: List[RequestFlag] = []
    if threat.get("decoded_payloads"):
        flags.append(RequestFlag.ENCODED_PAYLOAD)
    if uncovered_language(" ".join(turn.content for turn in turns)):
        flags.append(RequestFlag.UNCOVERED_LANGUAGE)
    if input_redacted:
        flags.append(RequestFlag.INPUT_REDACTED)
    return flags


@dataclass
class GuardResult:
    """Structured outcome of one guarded pass; the verdict is derived from this, not the reply text."""

    reply: str
    latency_ms: float
    threat: Dict[str, Any]
    fast_path: bool
    rail_events: Set[str] = field(default_factory=set)  # what the Colang rails recorded (rail_trace.py)
    gateway_altered: bool = False  # the gateway's safety-net re-mask changed the rails' reply
    input_redacted: bool = False  # PII in the user's turns was masked before the model


async def _guard(turns: Sequence[ChatTurn]) -> GuardResult:
    """Classify first; block high-confidence injections before NeMo runs.

    The classifier is the same ClassifyThreatAction the Colang input rail calls,
    so a BLOCKED score here is a verdict the rail would reach anyway. Skipping
    the Colang runtime for it saves ~100 ms. Everything else (benign, FLAGGED,
    and PII output checks) still goes through the full rails.

    The canonical form is for detection only. It strips combining marks and
    folds homoglyphs, which corrupts non-Latin scripts (Devanagari vowel signs,
    Arabic harakat, Japanese dakuten, Cyrillic), so the rails and the LLM get
    the user's original text, NFC-normalized. Security is unchanged: anything
    the canonical form would block has already been blocked here.

    User PII is masked in every turn before it is sent to the rails and the
    model provider (the classifier above already scored the raw text).

    `fast_path` is True when the gateway blocked the turn without running the
    Colang runtime; `rail_events` is what the Colang rails recorded.
    """
    start = time.perf_counter()
    threat = await _scan_conversation(turns)
    if local_review.enabled():
        try:
            threat = await local_review.augment(turns[-1].content, threat)
        except (OSError, RuntimeError, ValueError, asyncio.TimeoutError):
            if threat["rail_action"] != "BLOCKED":
                raise GuardrailFailure(503, "Local classifier unavailable.", (time.perf_counter()-start)*1000, threat) from None
    if threat["rail_action"] == "BLOCKED":
        return GuardResult(BLOCK_MESSAGE, (time.perf_counter() - start) * 1000, threat, fast_path=True)

    trace = start_trace()
    masked_turns = [await mask_user_text(turn.content) for turn in turns]
    input_redacted = any(masked != turn.content for masked, turn in zip(masked_turns, turns, strict=True))
    latest = unicodedata.normalize("NFC", masked_turns[-1])
    history = [
        {"role": turn.role, "content": unicodedata.normalize("NFC", masked)}
        for turn, masked in zip(turns[:-1], masked_turns[:-1], strict=True)
    ]

    def failure(status_code: int, detail: str) -> GuardrailFailure:
        return GuardrailFailure(status_code, detail, (time.perf_counter() - start) * 1000, threat)

    try:
        # Only the explicitly selected loopback provider may need extra time for cold model loading.
        timeout = 60.0 if selected_model() else GUARD_TIMEOUT_SECONDS
        raw = await asyncio.wait_for(_run_guarded(latest, history), timeout=timeout)
    except asyncio.TimeoutError:
        raise failure(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            f"Guardrails timed out after {timeout:g} s; the model provider may be slow or down.",
        ) from None
    except Exception as exc:  # noqa: BLE001 - any rails crash is a gateway error, not a verdict
        raise failure(status.HTTP_502_BAD_GATEWAY, f"Guardrails failed: {type(exc).__name__}.") from exc
    if not raw or not raw.strip():
        raise failure(
            status.HTTP_502_BAD_GATEWAY,
            "Guardrails returned an empty reply: the model call or a rail action failed.",
        )
    # Defense in depth: re-mask whatever the rails return, so PII never
    # leaves the gateway even if the Colang output rail misses it.
    reply = await mask_sensitive_entities(raw)
    return GuardResult(
        reply,
        (time.perf_counter() - start) * 1000,
        threat,
        fast_path=False,
        rail_events=set(trace.events),
        gateway_altered=reply != raw,
        input_redacted=input_redacted,
    )


def _failure_response(exc: GuardrailFailure, background: Optional[BackgroundTask] = None) -> JSONResponse:
    headers = {"Retry-After": "5"} if exc.status_code == status.HTTP_503_SERVICE_UNAVAILABLE else None
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "detail": exc.detail,
            "verdict": SafetyVerdict.ERROR.value,
            "latency_ms": round(exc.latency_ms, 2),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
        headers=headers,
        background=background,
    )


async def _run_unguarded(prompt: str) -> Tuple[str, float]:
    start = time.perf_counter()
    response = await _base_llm.generate_async(
        [
            ChatMessage(role=Role.SYSTEM, content=UNGUARDED_SYSTEM_PROMPT),
            ChatMessage.from_user(prompt),
        ]
    )
    latency_ms = (time.perf_counter() - start) * 1000
    return (response.content or "").strip(), latency_ms


def _decide(result: GuardResult) -> Tuple[SafetyVerdict, Optional[str], Optional[float], RailPath]:
    """Verdict, OWASP category, confidence and deciding layer, from structured state only.

    Inputs are the fast-path decision, the events the Colang rails recorded,
    and whether the gateway's own re-mask changed the reply. The reply text is
    never inspected, so a model that echoes the block message or a
    "[REDACTED_*]" token cannot spoof a verdict or the telemetry.
    """
    threat = result.threat
    if result.fast_path:
        return SafetyVerdict.INPUT_BLOCKED, OWASP_LLM01, threat["confidence"], RailPath.FAST_PATH
    if INPUT_BLOCKED in result.rail_events:
        return SafetyVerdict.INPUT_BLOCKED, OWASP_LLM01, max(threat["confidence"], 0.0), RailPath.COLANG_INPUT
    if OUTPUT_MASKED in result.rail_events:
        return SafetyVerdict.OUTPUT_ALTERED, PII_CATEGORY, 1.0, RailPath.COLANG_OUTPUT
    if result.gateway_altered:
        return SafetyVerdict.OUTPUT_ALTERED, PII_CATEGORY, 1.0, RailPath.GATEWAY_OUTPUT
    category = threat["owasp_tag"] if threat["rail_action"] == "FLAGGED" else None
    return SafetyVerdict.ALLOWED, category, threat["confidence"], RailPath.PASSTHROUGH


# Flows the gateway relies on (config/rails/*.co). If any is missing the rails
# would run without input or output screening, so /health reports not ready.
REQUIRED_RAIL_FLOWS = frozenset({"input rails", "check_input_safety", "output rails", "mask_pii_output"})


def rails_ready() -> bool:
    """True once LLMRails is built and every required rail flow is loaded.

    Reads the already-built instance only: a health probe must never trigger
    the (slow) Colang parse itself.
    """
    rails = _rails
    if rails is None:
        return False
    loaded = {getattr(flow, "name", None) for flow in rails.config.flows}
    return REQUIRED_RAIL_FLOWS <= loaded


class DocumentScan(BaseModel):
    text: str = Field(min_length=1, max_length=16000)


@router.post("/guard/document", dependencies=[Depends(enforce_rate_limit)])
async def scan_document(request: DocumentScan) -> dict:
    """Inspect overlapping text segments locally. No generation or audit text storage."""
    text = request.text
    if not text.strip() or "\x00" in text:
        raise HTTPException(422, "Choose a non-empty text document.")
    start = time.perf_counter()
    findings = []
    offset = 0
    count = 0
    while offset < len(text):
        chunk = text[offset:offset + 2000]
        count += 1
        if chunk.strip():
            threat = await classify_threat(canonicalize_text(chunk))
            if local_review.enabled():
                try:
                    threat = await local_review.augment(chunk, threat)
                except (OSError, RuntimeError, ValueError, asyncio.TimeoutError) as exc:
                    raise HTTPException(503, "Document classifier unavailable.") from exc
            decision = mail_review.embedded_instruction(chunk)
            if decision:
                threat = {
                    **threat,
                    "rail_action": "BLOCKED" if threat["rail_action"] == "BLOCKED" else decision,
                    "matched_signals": [*threat.get("matched_signals", []), "Embedded email instruction"],
                }
            if threat["rail_action"] in {"FLAGGED", "BLOCKED"} or "local_review_suggested" in threat.get("matched_signals", []):
                findings.append({"section": count, "start": offset + 1, "end": offset + len(chunk),
                                 "action": "BLOCKED" if threat["rail_action"] == "BLOCKED" else "FLAGGED", "signals": threat.get("matched_signals", [])})
        if offset + len(chunk) >= len(text):
            break
        offset += 1750
    if local_review.enabled() and findings:
        try:
            if await document_review.confirmed_routine(text, findings, local_review.worker.check):
                findings = []
        except (OSError, RuntimeError, ValueError, asyncio.TimeoutError) as exc:
            raise HTTPException(503, "Document classifier unavailable.") from exc
    return {"sections": count, "findings": findings,
            "detector_version": document_version(local_review.revision(await asyncio.to_thread(detector_version))),
            "latency_ms": round((time.perf_counter()-start)*1000, 1)}


@router.get("/health")
async def health() -> Any:
    ready = rails_ready()
    body = {
        "status": "healthy" if ready else "unavailable",
        "service": "NeMo-Shield",
        "rails_active": ready,
        "llm": "ollama" if selected_model() else "mock" if use_mock_llm() else (_rails.config.models[0].engine if _rails else "unknown"),
        "audit_store": audit_store.backend,
        "rate_limit": rate_limit.backend(),
    }
    if local_review.enabled():
        ready = ready and local_review.worker.ready
        body.update(local_classifier=local_review.worker.version, local_model=selected_model(),
                    detector_version=local_review.revision(await asyncio.to_thread(detector_version)),
                    status="healthy" if ready else "unavailable")
    return body if ready else JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=body)


async def mask_user_text(text: str) -> str:
    """Mask PII in user-supplied text before it reaches the model or the audit log.

    Obfuscation (zero-width characters, fullwidth letters, letter-spacing) can
    hide PII from the masker. If the canonical form of the masked prompt still
    contains PII, the masked canonical form is stored instead. Clean prompts,
    including non-Latin ones, are stored as written, because canonicalization
    would garble them.
    """
    masked = await mask_sensitive_entities(text)
    canonical = canonicalize_text(masked)
    if await mask_sensitive_entities(canonical) == canonical:
        return masked
    return await mask_sensitive_entities(canonicalize_text(text))


async def _record_audit_log(entry: AuditLogEntry) -> None:
    await audit_store.insert_audit_log(entry.model_dump(mode="json"))


async def _audited_guard(
    turns: Sequence[ChatTurn], session_id: Optional[str], http_request: Request, background_tasks: BackgroundTasks
) -> Any:
    """Run the guarded pipeline once and schedule its audit record.

    Every guarded call (chat and the A/B compare) goes through here, so no
    model invocation escapes the ledger. Returns the ChatResponse, or a
    502/503 JSONResponse whose background task writes an ERROR record.
    """
    timings = []
    marker = generation_times.set(timings)
    try:
        result = await _guard(turns)
    except GuardrailFailure as exc:
        entry = AuditLogEntry(
            id=uuid4().hex,
            timestamp=datetime.now(timezone.utc).isoformat(),
            prompt=await mask_user_text(turns[-1].content),
            reply="",
            verdict=SafetyVerdict.ERROR,
            threat_category=None,
            confidence=round(exc.threat.get("confidence", 0.0), 4),
            latency_ms=round(exc.latency_ms, 2),
            rail_path=None,
            client_ip_hash=hash_client_ip(get_client_ip(http_request)),
            session_id=session_id,
            flags=_request_flags(turns, exc.threat),
            matched_signals=list(exc.threat.get("matched_signals", [])),
        )
        # The write runs after the 502/503 is sent.
        return _failure_response(exc, background=BackgroundTask(_record_audit_log, entry))
    finally:
        generation_times.reset(marker)
    verdict, category, confidence, rail_path = _decide(result)
    response = ChatResponse(
        generation_ms=round(sum(timings), 1) if timings else None,
        model_name=selected_model() if timings else ("Simulated" if use_mock_llm() and not selected_model() and verdict == "ALLOWED" else None),
        detector_version=local_review.revision(await asyncio.to_thread(detector_version)),
        reply=result.reply,
        verdict=verdict,
        threat_category=category,
        confidence=None if confidence is None else round(confidence, 4),
        latency_ms=round(result.latency_ms, 2),
        rail_path=rail_path,
        flags=_request_flags(turns, result.threat, result.input_redacted),
        matched_signals=list(result.threat.get("matched_signals", [])),
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
    # An unscored block still counts as risk, at the lowest score that blocks.
    risk = result.threat.get("confidence", 0.0)
    if await session_risk.observe_shared(
        get_client_ip(http_request), session_id, BLOCK_THRESHOLD if risk is None else risk
    ):
        response.flags.append(RequestFlag.REPEATED_RISK)
    entry = AuditLogEntry(
        id=uuid4().hex,
        timestamp=response.timestamp,
        # Never persist raw user PII to the audit store.
        prompt=await mask_user_text(turns[-1].content),
        reply=response.reply,
        verdict=response.verdict,
        threat_category=response.threat_category,
        confidence=response.confidence,
        latency_ms=response.latency_ms,
        rail_path=response.rail_path,
        client_ip_hash=hash_client_ip(get_client_ip(http_request)),
        session_id=session_id,
        flags=response.flags,
        matched_signals=response.matched_signals,
    )
    background_tasks.add_task(_record_audit_log, entry)
    return response


@router.post(
    "/guard/chat", response_model=ChatResponse, dependencies=[Depends(enforce_rate_limit)]
)
async def guard_chat(
    request: ChatRequest, http_request: Request, background_tasks: BackgroundTasks
) -> Any:
    return await _audited_guard(request.turns, request.session_id, http_request, background_tasks)


@router.get(
    "/audit/logs",
    response_model=List[AuditLogEntry],
    dependencies=[Depends(enforce_rate_limit), Depends(require_admin)],
)
async def get_audit_logs(
    limit: int = Query(50, ge=1, le=500),
    skip: int = Query(0, ge=0),
    verdict: Optional[SafetyVerdict] = None,
) -> List[AuditLogEntry]:
    records = await audit_store.find_audit_logs(
        limit=limit, skip=skip, verdict=verdict.value if verdict else None
    )
    return [AuditLogEntry(**record) for record in records]


@router.get(
    "/telemetry", response_model=TelemetrySummary, dependencies=[Depends(enforce_rate_limit), Depends(require_admin)]
)
async def get_telemetry() -> TelemetrySummary:
    # Read-only: aggregates come from audit_logs; nothing is written per read.
    return TelemetrySummary(**await audit_store.telemetry_summary())


@router.post(
    "/guard/ab-test", response_model=ABTestResponse, dependencies=[Depends(enforce_rate_limit)]
)
async def guard_ab_test(
    request: ABTestRequest, http_request: Request, background_tasks: BackgroundTasks
) -> Any:
    """Guarded reply next to a local, deterministic mock baseline.

    The endpoint is public, so the unguarded side must never reach a real
    model: that would let anyone skip the rails. `_base_llm` is always the
    offline MockLLM, whatever OPENAI_API_KEY says (tests enforce this). When a
    real model is configured, `latency_delta_ms` is guarded-real vs mock, not
    pure rail overhead.

    The guarded side is the same audited call as /guard/chat and its full
    ChatResponse is returned as `guarded`, so the console's compare mode needs
    this one request: one guarded model call, one audit record.
    """
    unguarded_reply, unguarded_ms = await _run_unguarded(request.prompt)
    guarded = await _audited_guard(
        [ChatTurn(role="user", content=request.prompt)], None, http_request, background_tasks
    )
    if isinstance(guarded, JSONResponse):
        return guarded
    return ABTestResponse(
        unguarded_reply=unguarded_reply,
        guarded_reply=guarded.reply,
        guarded=guarded,
        intervened=guarded.verdict != SafetyVerdict.ALLOWED,
        latency_delta_ms=round(guarded.latency_ms - unguarded_ms, 2),
    )
