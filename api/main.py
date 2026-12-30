"""FastAPI service for the phishing scanner."""

from __future__ import annotations

import hmac
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.concurrency import run_in_threadpool

from api.security import (
    chat_limiter,
    client_key,
    read_limiter,
    require_api_key,
    scan_limiter,
)
from phishing.agent import AgentUnavailableError
from phishing.agent import answer as agent_answer
from phishing.db import (
    fail_stale_running_jobs,
    init_db,
    purge_old_scan_jobs,
    recent_scans,
    record_scan,
    scan_by_id,
    scan_stats,
)
from phishing.jobs import (
    InvalidWorkerSignature,
    JobPublishError,
    JobQueueFull,
    batch_status,
    enqueue_batch,
    enqueue_scan_job,
    job_status,
    queue_config,
    run_queued_job,
    shutdown_jobs,
    verify_worker_signature,
)
from phishing.netguard import UnsafeTargetError
from phishing.reputation import clean_payload
from phishing.scanner import available_models, research_findings, scan
from phishing.settings import (
    BATCH_MAX_URLS,
    GROQ_MODEL,
    SCAN_RATE_PER_MINUTE,
    env,
    env_bool,
    groq_api_key,
    job_backend,
    rate_limit_backend,
    serverless,
)

log = logging.getLogger(__name__)
_DOCS_ENABLED = env_bool("SPHINX_ENABLE_DOCS")
_SECURITY_CSP = (
    "default-src 'self'; connect-src 'self'; img-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
    "base-uri 'none'; object-src 'none'"
)
_NO_STORE_PREFIXES = ("/api/scan", "/api/chat", "/api/stats", "/api/internal", "/api/warm")
# Hashed Vite bundles never change under a given name. On Vercel the CDN
# serves them with the same header from vercel.json; this covers Docker.
_IMMUTABLE_PREFIXES = ("/assets/", "/fonts/")
_IMMUTABLE = "public, max-age=31536000, immutable"
# Read-only answers that only change on deploy. The CDN may cache them, so the
# Findings tab and the analyst status do not wait on a cold function.
_EDGE_CACHED = "public, max-age=300, s-maxage=3600, stale-while-revalidate=86400"

ROOT = Path(__file__).resolve().parent.parent
# SPHINX_DIST_DIR lets tests and odd layouts point at another build.
DIST_DIR = Path(env("SPHINX_DIST_DIR", "") or ROOT / "web" / "dist")

MISSING_FRONTEND = """<!doctype html>
<title>Frontend not built</title>
<p>The React UI has not been built. From the repo root:</p>
<pre>cd web &amp;&amp; npm install &amp;&amp; npm run build</pre>
<p>Or run the Vite dev server on port 5173 while this API is on 8000.</p>
"""


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Serverless boots must not run DDL. CI applies migrations before deploy.
    if not serverless():
        init_db()
        try:
            purge_old_scan_jobs()
        except Exception:
            log.exception("could not purge old scan jobs at startup")
    yield
    shutdown_jobs()


app = FastAPI(
    title="Sphinx",
    description="URL phishing guardian: explained phishing verdicts from a "
                "model trained on the PhiUSIIL 2023 URL dataset.",
    version="1.1.0",
    lifespan=lifespan,
    docs_url="/docs" if _DOCS_ENABLED else None,
    redoc_url="/redoc" if _DOCS_ENABLED else None,
    openapi_url="/openapi.json" if _DOCS_ENABLED else None,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = _SECURITY_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    path = request.url.path
    if path.startswith(_NO_STORE_PREFIXES):
        response.headers["Cache-Control"] = "no-store"
    elif path.startswith(_IMMUTABLE_PREFIXES) and response.status_code == 200:
        response.headers["Cache-Control"] = _IMMUTABLE
    forwarded = request.headers.get("x-forwarded-proto", "")
    if request.url.scheme == "https" or forwarded.split(",")[0].strip() == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def _public_scan_id(value: object) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return str(uuid.UUID(str(value).strip()))
    except (ValueError, AttributeError, TypeError):
        return None


def _queue_full() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail="Too many scans queued. Try again in a moment.",
        headers={"Retry-After": "5"},
    )


def _publish_failed(exc: JobPublishError) -> HTTPException:
    headers = {"Retry-After": "5"}
    if exc.reason:
        # Class and HTTP status only, e.g. ``QStashError/401``. Enough to tell
        # a bad token from a missing setting without opening the logs.
        headers["X-Sphinx-Queue-Error"] = exc.reason
    return HTTPException(
        status_code=503,
        detail="Could not queue scan. Try again in a moment.",
        headers=headers,
    )


class ScanRequest(BaseModel):
    url: str = Field(..., description="URL to scan", max_length=2048)
    timeout: int = Field(8, ge=2, le=20, description="Per-request timeout in seconds")


class BatchRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, description="URLs to scan")
    timeout: int = Field(8, ge=2, le=20, description="Per-request timeout in seconds")


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., max_length=4000)


_VERDICTS = frozenset(
    {"legitimate", "probably safe", "suspicious", "phishing",
     "unreachable", "not_probed", "unverified"}
)
_REASON_CODES = frozenset(
    {"connection", "blocked", "http_error", "timeout", "tls", "other",
     "models_disagree", "redirected", "not_html", "new_domain",
     "listing_expired"}
)
_RISKS = frozenset({"legitimate", "probably safe", "suspicious", "phishing"})
_REACHABILITY = frozenset({"resolved", "unreachable", "fetch_failed", "not_probed"})


def _clip(value: object, limit: int) -> str | None:
    if value is None:
        return None
    return str(value)[:limit]


def _as_float(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if number != number or number in {float("inf"), float("-inf")}:
        return None
    return number


def _unit_interval(value: object) -> float | None:
    number = _as_float(value)
    if number is None or number < 0 or number > 1:
        return None
    return number


def _as_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _as_bool(value: object, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.lower() in {"true", "false", "1", "0", "yes", "no"}:
        return value.lower() in {"true", "1", "yes"}
    return default


def _vocab(value: object, allowed: frozenset[str]) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if text in allowed else None


class SignalPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    feature: str | None = None
    label: str | None = None
    value_meaning: str | None = None
    evidence: str | None = None
    contribution: float | None = None
    measured: bool | None = None

    @field_validator("feature", "label", mode="before")
    @classmethod
    def _clip_label(cls, value: object) -> str | None:
        return _clip(value, 200)

    @field_validator("value_meaning", "evidence", mode="before")
    @classmethod
    def _clip_value(cls, value: object) -> str | None:
        return _clip(value, 400)

    @field_validator("contribution", mode="before")
    @classmethod
    def _contrib(cls, value: object) -> float | None:
        return _as_float(value)

    @field_validator("measured", mode="before")
    @classmethod
    def _measured(cls, value: object) -> bool | None:
        if value is None:
            return None
        return _as_bool(value)


class WarningPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    feature: str | None = None
    message: str | None = None
    fallback: float | None = None

    @field_validator("feature", mode="before")
    @classmethod
    def _clip_feature(cls, value: object) -> str | None:
        return _clip(value, 64)

    @field_validator("message", mode="before")
    @classmethod
    def _clip_message(cls, value: object) -> str | None:
        return _clip(value, 400)

    @field_validator("fallback", mode="before")
    @classmethod
    def _fallback(cls, value: object) -> float | None:
        return _as_float(value)


class CoveragePayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    reachability: str | None = None
    dns_ok: bool | None = None
    page_fetched: bool | None = None
    https: bool | None = None
    tls_checked: bool | None = None
    http_status: int | None = None
    redirects: int | None = None
    truncated: bool | None = None
    features_used: int | None = None
    features_in_dataset: int | None = None

    @field_validator("reachability", mode="before")
    @classmethod
    def _reach(cls, value: object) -> str | None:
        return _vocab(value, _REACHABILITY)

    @field_validator("dns_ok", "page_fetched", "https", "tls_checked", "truncated", mode="before")
    @classmethod
    def _flag(cls, value: object) -> bool | None:
        if value is None:
            return None
        return _as_bool(value)

    @field_validator(
        "http_status", "redirects", "features_used", "features_in_dataset", mode="before"
    )
    @classmethod
    def _count(cls, value: object) -> int | None:
        return _as_int(value)


class LiveSamplePayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    accuracy: float | None = None
    recall: float | None = None
    false_positive_rate: float | None = None
    precision: float | None = None
    n_per_class: int | None = None
    unrated_hosts: int | None = None
    seed: int | None = None
    note: str | None = None

    @field_validator(
        "accuracy", "recall", "false_positive_rate", "precision", mode="before"
    )
    @classmethod
    def _rate(cls, value: object) -> float | None:
        return _as_float(value)

    @field_validator("n_per_class", "unrated_hosts", "seed", mode="before")
    @classmethod
    def _count(cls, value: object) -> int | None:
        return _as_int(value)

    @field_validator("note", mode="before")
    @classmethod
    def _note(cls, value: object) -> str | None:
        return _clip(value, 400)


class ModelQualityPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    accuracy: float | None = None
    auroc: float | None = None
    recall_at_warn: float | None = None
    false_positive_rate_at_warn: float | None = None
    warn_threshold: float | None = None
    block_threshold: float | None = None
    measured_on: str | None = None
    live_sample: LiveSamplePayload | None = None

    @field_validator(
        "accuracy",
        "auroc",
        "recall_at_warn",
        "false_positive_rate_at_warn",
        "warn_threshold",
        "block_threshold",
        mode="before",
    )
    @classmethod
    def _metric(cls, value: object) -> float | None:
        return _as_float(value)

    @field_validator("measured_on", mode="before")
    @classmethod
    def _measured_on(cls, value: object) -> str | None:
        return _clip(value, 200)

    @field_validator("live_sample", mode="before")
    @classmethod
    def _live(cls, value: object) -> object:
        return value if isinstance(value, dict) else None


class ScanPayload(BaseModel):
    """Lenient scan body: unknown keys dropped, out-of-range values coerced.

    A strict model would 422 payloads the current frontend (and the sparse
    ``CHAT`` fixture) still send. Validators clip, map to vocabularies, or
    drop rather than raise, so currently-valid requests keep working.
    """

    model_config = ConfigDict(extra="ignore")

    url: str | None = None
    final_url: str | None = None
    verdict: str | None = None
    verdict_reason: dict[str, str] | None = None
    reputation: dict[str, Any] | None = None
    risk: str | None = None
    url_pattern_risk: str | None = None
    probability: float | None = None
    page_probability: float | None = None
    url_probability: float | None = None
    url_only: bool = False
    url_disagreement: bool = False
    model: str | None = None
    rationale: str | None = None
    notes: list[str] = Field(default_factory=list)
    signals: list[SignalPayload] = Field(default_factory=list)
    features: dict[str, float] = Field(default_factory=dict)
    warnings: list[WarningPayload] = Field(default_factory=list)
    coverage: CoveragePayload | None = None
    model_quality: ModelQualityPayload | None = None
    scan_id: str | None = None

    @field_validator("url", "final_url", mode="before")
    @classmethod
    def _clip_url(cls, value: object) -> str | None:
        return _clip(value, 2048)

    @field_validator("verdict", mode="before")
    @classmethod
    def _verdict(cls, value: object) -> str | None:
        return _vocab(value, _VERDICTS)

    @field_validator("verdict_reason", mode="before")
    @classmethod
    def _verdict_reason(cls, value: object) -> dict[str, str] | None:
        if not isinstance(value, dict) or not isinstance(value.get("text"), str):
            return None
        code = _vocab(value.get("code"), _REASON_CODES)
        return {"code": code, "text": value["text"][:400]} if code else None

    @field_validator("reputation", mode="before")
    @classmethod
    def _reputation(cls, value: object) -> dict[str, Any] | None:
        return clean_payload(value)

    @field_validator("risk", "url_pattern_risk", mode="before")
    @classmethod
    def _risk(cls, value: object) -> str | None:
        return _vocab(value, _RISKS)

    @field_validator("probability", "page_probability", "url_probability", mode="before")
    @classmethod
    def _prob(cls, value: object) -> float | None:
        return _unit_interval(value)

    @field_validator("url_only", "url_disagreement", mode="before")
    @classmethod
    def _flag(cls, value: object) -> bool:
        return _as_bool(value)

    @field_validator("model", mode="before")
    @classmethod
    def _model(cls, value: object) -> str | None:
        return _clip(value, 64)

    @field_validator("rationale", mode="before")
    @classmethod
    def _rationale(cls, value: object) -> str | None:
        return _clip(value, 2000)

    @field_validator("notes", mode="before")
    @classmethod
    def _notes(cls, value: object) -> list[str]:
        if not isinstance(value, list):
            return []
        return [str(item)[:400] for item in value[:10]]

    @field_validator("signals", mode="before")
    @classmethod
    def _signals(cls, value: object) -> object:
        if not isinstance(value, list):
            return []
        return [item for item in value[:48] if isinstance(item, dict)]

    @field_validator("features", mode="before")
    @classmethod
    def _features(cls, value: object) -> dict[str, float]:
        if not isinstance(value, dict):
            return {}
        out: dict[str, float] = {}
        for key, raw in value.items():
            if len(out) >= 48:
                break
            number = _as_float(raw)
            if number is None:
                continue
            out[str(key)[:64]] = number
        return out

    @field_validator("warnings", mode="before")
    @classmethod
    def _warnings(cls, value: object) -> object:
        if not isinstance(value, list):
            return []
        return [item for item in value[:48] if isinstance(item, dict)]

    @field_validator("coverage", "model_quality", mode="before")
    @classmethod
    def _nested(cls, value: object) -> object:
        return value if isinstance(value, dict) else None

    @field_validator("scan_id", mode="before")
    @classmethod
    def _scan_id(cls, value: object) -> str | None:
        return _public_scan_id(value)


class ChatRequest(BaseModel):
    """A question about a scan the caller already ran.

    ``scan`` is that scan's response payload, echoed back. Schema validation,
    quoting, and a ``scan_id`` cross-check against stored telemetry enforce
    that it is grounding data, never instructions: unknown keys are ignored
    and out-of-range values are coerced, so currently-valid requests keep
    working. The system prompt is server-side and the model can only reach
    real evidence through tools.
    """

    scan: ScanPayload = Field(..., description="The /api/scan response being discussed")
    messages: list[ChatMessage] = Field(..., min_length=1, max_length=24)


@app.post("/api/scan", dependencies=[Depends(require_api_key)])
def scan_url(request: ScanRequest, http_request: Request) -> dict:
    # A scan is a DNS lookup, an outbound fetch of up to 20s, an HTML parse and
    # two model passes, all on the request threadpool. Both limits are load
    # bearing: the per-caller budget stops one client monopolising the service,
    # and the in-flight cap stops many clients exhausting sockets together.
    caller = client_key(http_request)
    scan_limiter.check(caller)
    try:
        with scan_limiter.slot():
            started = time.perf_counter()
            result = scan(request.url, timeout=request.timeout)
            duration_ms = int((time.perf_counter() - started) * 1000)
        result["scan_id"] = record_scan(result, duration_ms=duration_ms, client_key=caller)
        result["duration_ms"] = duration_ms
        return result
    except HTTPException:
        raise
    except UnsafeTargetError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Scan failed: {type(exc).__name__}"
        ) from exc


def _normalise_batch_urls(urls: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in urls:
        url = (raw or "").strip()
        if not url:
            continue
        if len(url) > 2048:
            raise HTTPException(status_code=400, detail="URL exceeds 2048 characters.")
        cleaned.append(url)
    if not cleaned:
        raise HTTPException(status_code=400, detail="No URLs to scan.")
    if len(cleaned) > BATCH_MAX_URLS:
        raise HTTPException(
            status_code=400,
            detail=f"Batch is capped at {BATCH_MAX_URLS} URLs.",
        )
    return cleaned


@app.post("/api/scan/jobs", dependencies=[Depends(require_api_key)])
def create_scan_job(request: ScanRequest, http_request: Request) -> JSONResponse:
    """Queue one scan and return immediately. Poll ``GET /api/scan/jobs/{id}``."""
    key = client_key(http_request)
    scan_limiter.check(key)
    try:
        job_id = enqueue_scan_job(request.url, timeout=request.timeout, client_key=key)
    except JobQueueFull:
        raise _queue_full() from None
    except JobPublishError as exc:
        raise _publish_failed(exc) from None
    return JSONResponse({"job_id": job_id}, status_code=202)


@app.get("/api/scan/jobs/{job_id}", dependencies=[Depends(require_api_key)])
def read_scan_job(job_id: str, http_request: Request) -> dict:
    read_limiter.check(client_key(http_request))
    payload = job_status(job_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="Unknown scan job.")
    return payload


@app.post("/api/scan/batch", dependencies=[Depends(require_api_key)])
def create_scan_batch(request: BatchRequest, http_request: Request) -> JSONResponse:
    """Queue up to ``BATCH_MAX_URLS`` scans that share a batch id."""
    urls = _normalise_batch_urls(request.urls)
    key = client_key(http_request)
    scan_limiter.check(key, cost=len(urls))
    try:
        batch_id, job_ids = enqueue_batch(urls, timeout=request.timeout, client_key=key)
    except JobQueueFull:
        raise _queue_full() from None
    except JobPublishError as exc:
        raise _publish_failed(exc) from None
    return JSONResponse({"batch_id": batch_id, "job_ids": job_ids}, status_code=202)


@app.post("/api/internal/scan-jobs/run")
async def run_published_scan_job(request: Request) -> dict:
    """QStash worker. The signature is the auth; there is no API key or rate limit.

    The body is a job id. The URL is loaded from that row. A scan that fails
    is stored as ``error`` and this still returns 200, so QStash does not
    fetch the target again.
    """
    body = await request.body()
    signature = request.headers.get("upstash-signature", "")
    try:
        verify_worker_signature(body, signature)
    except InvalidWorkerSignature:
        raise HTTPException(status_code=401, detail="Invalid signature.") from None
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid job payload.") from None
    job_id = payload.get("job_id") if isinstance(payload, dict) else None
    if not isinstance(job_id, str) or _public_scan_id(job_id) is None:
        raise HTTPException(status_code=400, detail="Invalid job id.")
    # The scan fetches the target and writes to Neon. Off the event loop, so
    # one job does not stall every other request on this instance.
    return {"job_id": job_id, "status": await run_in_threadpool(run_queued_job, job_id)}


def _require_cron(request: Request) -> None:
    secret = env("CRON_SECRET", "").strip()
    header = request.headers.get("authorization", "")
    if not secret:
        raise HTTPException(status_code=401, detail="CRON_SECRET is not configured.")
    try:
        match = hmac.compare_digest(header, f"Bearer {secret}")
    except (TypeError, ValueError):
        match = False
    if not match:
        raise HTTPException(status_code=401, detail="Invalid cron secret.")


@app.api_route("/api/internal/maintenance", methods=["GET", "POST"])
def maintain_scan_jobs(request: Request) -> dict:
    """Time out stuck jobs and delete old ones.

    Vercel Cron calls GET once a day. POST is the same work for a manual
    trigger. Both require ``CRON_SECRET``. A stuck job is also timed out
    when a scan is queued and when that job's status is read.
    """
    _require_cron(request)
    timed_out = fail_stale_running_jobs()
    try:
        purged = purge_old_scan_jobs()
    except Exception:
        log.exception("could not purge old scan jobs")
        purged = 0
    return {"timed_out": timed_out, "purged": purged}


@app.get("/api/scan/batch/{batch_id}", dependencies=[Depends(require_api_key)])
def read_scan_batch(batch_id: str, http_request: Request) -> dict:
    read_limiter.check(client_key(http_request))
    payload = batch_status(batch_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="Unknown scan batch.")
    return payload


@app.get("/api/agent")
def agent_status(response: Response) -> dict:
    """Whether chat needs a visitor-supplied Groq key.

    The panel is always offered. Scans do not need a key. Chat does, from the
    browser (``X-Groq-Api-Key``) or from optional server ``GROQ_API_KEY``.
    """
    server_key = bool(groq_api_key())
    response.headers["Cache-Control"] = _EDGE_CACHED
    return {
        "enabled": True,
        "requires_user_key": not server_key,
        "model": GROQ_MODEL,
        "detail": (
            None
            if server_key
            else (
                "Scans work without a key. Chat needs a Groq API key from you "
                "(https://console.groq.com/keys). The key is sent only with "
                "chat requests and is not stored on the server."
            )
        ),
    }


@app.post("/api/chat", dependencies=[Depends(require_api_key)])
def chat(
    request: ChatRequest,
    http_request: Request,
    x_groq_api_key: str | None = Header(default=None),
) -> dict:
    """Answer a question about a scan, grounded in that scan's evidence.

    ``X-Groq-Api-Key`` is optional when the server has ``GROQ_API_KEY``. The
    header is never logged and is not accepted on ``/api/scan``.
    """
    chat_limiter.check(client_key(http_request))
    # Header wins; env is fallback only. Do not interpolate the value anywhere.
    key = (x_groq_api_key or "").strip() or groq_api_key()
    try:
        with chat_limiter.slot():
            return agent_answer(
                request.scan.model_dump(),
                [message.model_dump() for message in request.messages],
                api_key=key,
                client_key=client_key(http_request),
            )
    except AgentUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Chat failed: {type(exc).__name__}"
        ) from exc


@app.get("/api/model")
def model_info() -> dict:
    models = available_models()
    return {
        name: {
            "features": bundle["features"],
            "accuracy": bundle["metrics"]["accuracy"],
            "auroc": bundle["metrics"]["auroc"],
            "dataset": bundle.get("dataset", ""),
            # The held-out numbers above are the frozen 2023 dataset columns.
            # This is the same model measured over the live network, which is
            # what a scan of a real URL gets.
            "live_sample": bundle.get("live_sample") or {},
            "thresholds": bundle["thresholds"],
            "url_only": bundle.get("url_only") or {},
        }
        for name, bundle in models.items()
    }


@app.get("/api/findings")
def findings(response: Response) -> dict:
    """Headline results from the analysis, surfaced alongside the scanner."""
    response.headers["Cache-Control"] = _EDGE_CACHED
    return research_findings()


@app.get("/api/scans", dependencies=[Depends(require_api_key)])
def scans(
    http_request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict:
    """Recent scan history. URLs are stored without credentials or query strings;
    path segments that look like secrets are redacted best-effort.
    """
    caller = client_key(http_request)
    read_limiter.check(caller)
    return {"scans": recent_scans(limit=limit, offset=offset, client_key=caller)}


@app.get("/api/scans/{scan_id}", dependencies=[Depends(require_api_key)])
def scan_detail(scan_id: str, http_request: Request) -> dict:
    """Full stored payload for one scan, for rehydrate and export.

    ``scan_id`` is the public UUID. The integer primary key is not accepted.
    """
    caller = client_key(http_request)
    read_limiter.check(caller)
    public_id = _public_scan_id(scan_id)
    row = scan_by_id(public_id, client_key=caller) if public_id else None
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown scan.")
    return row


@app.get("/api/stats", dependencies=[Depends(require_api_key)])
def stats(http_request: Request, days: int = Query(30, ge=1, le=365)) -> dict:
    """Verdict mix and mean score per day, for spotting score drift."""
    caller = client_key(http_request)
    read_limiter.check(caller)
    return scan_stats(days=days, client_key=caller)


@app.get("/api/health")
def health() -> dict:
    """Liveness only: the process is up and serving. Never touches the model or DB."""
    return {"status": "ok"}


@app.get("/api/ready")
def ready() -> dict:
    """Readiness: can this instance actually serve a scan?

    ``/api/health`` returning ok while ``artifacts/model_meta.json`` is missing
    meant an orchestrator kept routing traffic to an instance that answered
    every scan with a 503.
    """
    checks: dict[str, object] = {}
    ok = True

    try:
        models = available_models()
        checks["model"] = next(iter(models)) if models else None
        if not models:
            ok = False
            checks["model_error"] = "No trained model artifact. Run: phishing train"
    except Exception as exc:  # noqa: BLE001 — readiness reports, never raises
        ok = False
        log.exception("readiness model check failed")
        checks["model_error"] = type(exc).__name__

    try:
        from sqlalchemy import text

        from phishing.db import session_scope

        with session_scope() as session:
            session.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:  # noqa: BLE001 — readiness reports, never raises
        ok = False
        log.exception("readiness database check failed")
        checks["database"] = type(exc).__name__

    checks["rate_limit"] = rate_limit_backend()
    checks["jobs"] = job_backend()
    checks["scan_rate_per_minute"] = SCAN_RATE_PER_MINUTE
    if job_backend() == "qstash":
        # Settings only, no network call. Without this, a missing token showed
        # up as a 503 on the first queued scan, after ready said all was well.
        config = queue_config()
        checks["worker_host"] = config["worker_host"]
        checks["qstash_host"] = config["qstash_host"]
        if config["missing"]:
            ok = False
            checks["jobs_config"] = "missing " + ", ".join(config["missing"])
        else:
            checks["jobs_config"] = "ok"
    if serverless():
        # The CDN serves web/dist. A missing index.html in the bundle is not
        # a failed instance.
        checks["frontend"] = "cdn"
    else:
        checks["frontend"] = "built" if (DIST_DIR / "index.html").is_file() else "not built"
    checks["analyst"] = "server_key" if groq_api_key() else "byok"
    if rate_limit_backend() == "redis":
        try:
            from api.security import redis_client

            client = redis_client()
            if client is None:
                raise RuntimeError("redis backend has no client")
            client.ping()
            checks["redis"] = "ok"
        except Exception as exc:  # noqa: BLE001 — readiness reports, never raises
            ok = False
            log.exception("readiness redis check failed")
            checks["redis"] = type(exc).__name__
    if not ok:
        raise HTTPException(status_code=503, detail={"status": "not ready", **checks})
    return {"status": "ready", **checks}


@app.get("/api/warm", status_code=204, include_in_schema=False)
def warm(http_request: Request) -> Response:
    """Load the model on this instance before the visitor presses Scan.

    The scanner page calls this once on load. Fluid Compute reuses warm
    instances, so the scan that follows usually skips the 1-3 s model load.
    Never fails the caller: a missing model is /api/ready's job to report.
    """
    read_limiter.check(client_key(http_request))
    try:
        available_models()
    except Exception:  # noqa: BLE001 - warming is best effort
        log.exception("model warm-up failed")
    return Response(status_code=204)


@app.api_route(
    "/api/{path:path}",
    methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
    include_in_schema=False,
)
def unknown_api(path: str) -> None:
    """Unknown API paths get a JSON 404, never the SPA page."""
    raise HTTPException(status_code=404, detail="Not found")


if not _DOCS_ENABLED:
    # A browser asking for these with Accept: text/html would otherwise get
    # the SPA fallback, which reads as "docs are broken" rather than "off".
    @app.get("/docs", include_in_schema=False)
    @app.get("/redoc", include_in_schema=False)
    @app.get("/openapi.json", include_in_schema=False)
    def docs_disabled() -> None:
        raise HTTPException(status_code=404, detail="Not found")


if (DIST_DIR / "index.html").is_file():
    # Low-priority routes: every path operation above wins. On Vercel the
    # builder promotes this directory to the CDN, so the page, its hashed
    # assets and client routes (/history, /stats) never wake the function.
    # Unknown paths fall back to index.html only for browser navigations.
    app.frontend("/", directory=DIST_DIR, fallback="index.html", check_dir=False)
else:

    @app.get("/", include_in_schema=False)
    def frontend_not_built() -> HTMLResponse:
        return HTMLResponse(MISSING_FRONTEND, status_code=503)
