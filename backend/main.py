"""FastAPI entry point for NeMo-Shield.

Run:  uvicorn backend.main:app --reload
"""

from __future__ import annotations

from dotenv import load_dotenv

# Load .env before importing anything that reads env vars (DB, rails, admin key).
load_dotenv()

import os  # noqa: E402
from contextlib import asynccontextmanager  # noqa: E402

from fastapi import FastAPI, HTTPException, Request  # noqa: E402
from fastapi.exceptions import RequestValidationError  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402

from backend import local_review, rate_limit  # noqa: E402
from backend.database import audit_store  # noqa: E402
from backend.routes import behind_trusted_proxy, get_rails, router  # noqa: E402
from backend.security import configured_admin_key, ip_salt_configured  # noqa: E402

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if origin.strip()
]

HSTS_VALUE = "max-age=63072000; includeSubDomains"
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
# Admin responses carry audit data; never let a browser or proxy cache them.
NO_STORE_PREFIXES = ("/api/v1/audit", "/api/v1/telemetry")

# Largest valid /guard/chat body: 20 turns x 2,000 characters. Even with every
# character sent as a JSON surrogate-pair escape (12 bytes) that is ~480 KB,
# so 512 KiB never rejects a valid request but stops multi-MB bodies before
# they are buffered and parsed.
MAX_REQUEST_BODY_BYTES = 512 * 1024
BODY_TOO_LARGE_DETAIL = f"Request body exceeds {MAX_REQUEST_BODY_BYTES} bytes"


class BodySizeLimitMiddleware:
    """Reject request bodies over `max_bytes` with 413 (pure ASGI, no buffering).

    A declared Content-Length is checked before the app runs. Chunked bodies are
    counted as they arrive; crossing the limit raises HTTPException(413) from
    `receive`, which FastAPI re-raises as-is (other exceptions there become 400).
    """

    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None:
            try:
                too_large = int(declared) > self.max_bytes
            except ValueError:
                too_large = True
            if too_large:
                response = JSONResponse(status_code=413, content={"detail": BODY_TOO_LARGE_DETAIL})
                await response(scope, receive, send)
                return

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise HTTPException(status_code=413, detail=BODY_TOO_LARGE_DETAIL)
            return message

        await self.app(scope, limited_receive, send)


def is_production() -> bool:
    return os.getenv("ENVIRONMENT", "").strip().lower() == "production"


def served_over_https(request: Request) -> bool:
    """True if the client connection is HTTPS.

    Behind our own proxy, TLS ends at the proxy, so the app sees plain HTTP and
    the proxy reports the original scheme in X-Forwarded-Proto. That header is
    only trusted under BEHIND_TRUSTED_PROXY=1, like X-Forwarded-For.
    """
    if request.url.scheme == "https":
        return True
    if not behind_trusted_proxy():
        return False
    # Each proxy appends; the last value was written by the proxy nearest to us.
    forwarded = request.headers.get("x-forwarded-proto", "").split(",")[-1].strip().lower()
    return forwarded == "https"


@asynccontextmanager
async def lifespan(app: FastAPI):
    from backend.principals import principals
    principals()
    # Pre-warm: parse the Colang config and build LLMRails once at startup;
    # /health reports ready only after this has succeeded.
    get_rails()
    if configured_admin_key() is None:
        print(
            "[NeMo-Shield] WARNING: ADMIN_API_KEY is unset, under 24 characters or the legacy default; "
            "/telemetry and /audit/logs will return 503.",
            flush=True,
        )
    if not ip_salt_configured():
        print(
            "[NeMo-Shield] WARNING: AUDIT_IP_SALT is unset; client IP hashes use a random "
            "per-process salt and will not match across restarts.",
            flush=True,
        )
    await audit_store.connect()
    try:
        if os.getenv("NEMO_SHIELD_REQUIRE_MONGODB") == "1" and audit_store.backend != "mongodb":
            raise RuntimeError("Persistent audit storage required but unavailable")
        await rate_limit.connect()
        await local_review.worker.start()
        yield
    finally:
        await local_review.worker.close()
        await rate_limit.close()
        await audit_store.close()


def create_app() -> FastAPI:
    """Build the app. Reads ENVIRONMENT at call time, so tests can build a production instance."""
    production = is_production()
    app = FastAPI(
        title="NeMo-Shield",
        description="Enterprise AI safety and guardrails gateway built on NVIDIA NeMo Guardrails.",
        version="0.2.0",
        lifespan=lifespan,
        # The schema maps every route and model; don't publish it in production.
        docs_url=None if production else "/docs",
        redoc_url=None if production else "/redoc",
        openapi_url=None if production else "/openapi.json",
    )

    # Added first, so it runs inside CORS and the security headers: a 413 still
    # carries the CORS and security headers the console and browser expect.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_REQUEST_BODY_BYTES)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=ALLOWED_ORIGINS,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Added after CORS, so it wraps it: preflight and error responses get the headers too.
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if served_over_https(request):
            response.headers.setdefault("Strict-Transport-Security", HSTS_VALUE)
        if request.url.path.startswith(NO_STORE_PREFIXES):
            response.headers["Cache-Control"] = "no-store"
        return response

    # FastAPI's default 422 repeats the rejected input. Half an emoji or NaN in
    # it cannot be written back as JSON, which turned the 422 into a 500.
    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        detail = [{key: error[key] for key in ("type", "loc", "msg")} for error in exc.errors()]
        return JSONResponse({"detail": detail}, status_code=422)

    app.include_router(router)
    return app


app = create_app()
