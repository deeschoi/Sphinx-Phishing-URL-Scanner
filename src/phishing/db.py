"""Scan telemetry storage.

Runtime scan history lives here so the API can report what it has seen and how
its score distribution moves over time. Research outputs stay as files in
``reports/`` — they are static artifacts of a pipeline run, not telemetry.

SQLite by default so the app runs with no extra services; point
``PHISHING_DATABASE_URL`` at Postgres in a deployment.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import uuid
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse, urlunparse

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    and_,
    case,
    create_engine,
    delete,
    func,
    select,
    text,
    update,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from phishing.config import PHIUSIIL_MODEL_FEATURES, PROJECT_ROOT
from phishing.features.reachability import LIVE_RISK_VERDICTS
from phishing.netguard import strip_userinfo

DEFAULT_DATABASE_URL = f"sqlite:///{PROJECT_ROOT / 'data' / 'scans.db'}"


def database_url() -> str:
    return os.environ.get("PHISHING_DATABASE_URL", DEFAULT_DATABASE_URL)


class Base(DeclarativeBase):
    pass


class Scan(Base):
    """One scored URL.

    Query strings are dropped before storage: they routinely carry session
    tokens, password-reset links, and other credentials, and the model never
    reads them anyway. Path segments that look like secrets are redacted
    best-effort — a readable slug that is itself a secret is kept, and the
    keyword list is not exhaustive. ``url_hash`` covers the full URL so
    repeat scans of the same link can still be counted without retaining
    the sensitive part.
    """

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    url: Mapped[str] = mapped_column(Text)
    url_hash: Mapped[str] = mapped_column(String(64), index=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    verdict: Mapped[str] = mapped_column(String(32), index=True)
    probability: Mapped[float] = mapped_column(Float)
    model_name: Mapped[str] = mapped_column(String(64))
    warn_threshold: Mapped[float] = mapped_column(Float)
    block_threshold: Mapped[float] = mapped_column(Float)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    page_fetched: Mapped[bool] = mapped_column(default=False)
    tls_checked: Mapped[bool] = mapped_column(default=False)
    features: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    signals: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    # Full scan payload stored so the analyst can bind to server-truth instead
    # of the browser-echoed copy. Nullable so older rows (and the migration
    # down-path) stay valid.
    result_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=None)
    # Unguessable id for /api/scans/{id}. The integer primary key stays internal
    # so a public demo cannot walk history by counting.
    public_id: Mapped[str] = mapped_column(
        String(36), unique=True, index=True, default=lambda: str(uuid.uuid4())
    )
    # Set from the rate-limit client key. When the service is intentionally
    # anonymous, history and stats are filtered to this value.
    client_key: Mapped[str] = mapped_column(String(64), default="", index=True)

    def _current_result(self) -> dict[str, Any]:
        from phishing.reputation import expire_google_listing

        return expire_google_listing(dict(self.result_json or {}), self.created_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.public_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "url": self.url,
            "host": self.host,
            "verdict": self._current_result().get("verdict", self.verdict),
            "probability": self.probability,
            "model": self.model_name,
            "duration_ms": self.duration_ms,
            "page_fetched": self.page_fetched,
            "tls_checked": self.tls_checked,
        }

    def to_full_dict(self) -> dict[str, Any]:
        """Full scan payload for the analyst.

        Always injects ``id``, ``scan_id``, ``created_at``, and ``duration_ms``
        from the authoritative row columns so callers can rely on those being
        present regardless of what was stored in result_json.
        """
        out = self._current_result() if self.result_json else self._legacy_result()
        out["id"] = self.public_id
        out["scan_id"] = self.public_id
        out["created_at"] = self.created_at.isoformat() if self.created_at else None
        out.setdefault("duration_ms", self.duration_ms)
        return out

    def _legacy_result(self) -> dict[str, Any]:
        """Reconstruct a full-shaped payload for rows predating ``result_json``.

        The web client's ``ScanResult`` marks ``coverage``, ``reachability``,
        and ``model_quality`` as required and dereferences them unguarded, so
        returning the slim column set crashed the scan detail view. Only the
        stored columns are real: probe-derived detail is reported as
        ``not_probed`` and ``prediction`` stays null rather than being
        recomputed against a ``warn_threshold`` that older rows may not carry.
        """
        features = self.features or {}
        return {
            "url": self.url,
            "final_url": self.url,
            "host_unicode": None,
            "redirect_chain": [],
            "http_status": None,
            "reachability": {
                "status": "not_probed",
                "dns_ok": None,
                "page_fetched": self.page_fetched,
                "tls_inspected": self.tls_checked,
                "final_url": None,
                "status_code": None,
                "n_redirects": 0,
                "redirect_chain": [],
                "truncated": False,
                "error_kind": None,
            },
            "risk": self.verdict if self.verdict in LIVE_RISK_VERDICTS else None,
            "verdict": self.verdict,
            "verdict_reason": None,
            "reputation": None,
            "url_only": not self.page_fetched,
            "probability": self.probability,
            "page_probability": None,
            "url_probability": None,
            "url_pattern_risk": None,
            "url_disagreement": False,
            "rationale": (
                "Recorded before full scan payloads were retained. The verdict, "
                "score, features, and signals are from the original scan; the "
                "live-probe detail was not kept."
            ),
            "notes": [],
            "error": None,
            "signals": self.signals or [],
            "coverage": {
                "reachability": "not_probed",
                "dns_ok": None,
                "page_fetched": self.page_fetched,
                "https": self.url.lower().startswith("https://"),
                "tls_checked": self.tls_checked,
                "http_status": None,
                "redirects": 0,
                "truncated": False,
                "features_used": len(features),
                "features_in_dataset": len(PHIUSIIL_MODEL_FEATURES),
                "redirect_hops": [],
            },
            "model": self.model_name,
            "model_quality": {
                # Null, not zero: the row never stored these, and a literal 0.0
                # renders as a claim that the model scored 0% accuracy.
                "accuracy": None,
                "auroc": None,
                "recall_at_warn": None,
                "false_positive_rate_at_warn": None,
                "warn_threshold": self.warn_threshold,
                "block_threshold": self.block_threshold,
                "live_sample": None,
            },
            "prediction": None,
            "threshold": self.warn_threshold,
            "warnings": [],
            "features": features,
        }


class ScanJob(Base):
    """An async scan: queued, running, done, or error.

    ``batch_id`` groups the jobs created by one ``POST /api/scan/batch``.
    ``scan_id`` is the scan's public id once the worker finishes.
    """

    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    url: Mapped[str] = mapped_column(Text)
    batch_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    # Public id of the scans row, not the integer primary key.
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    client_key: Mapped[str] = mapped_column(String(64), default="")
    timeout: Mapped[int] = mapped_column(Integer, default=8)
    # Set when a worker claims the row. Stale ``running`` rows are timed out
    # from this clock, not from ``created_at``, so a job can wait in the
    # queue without being declared dead.
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "status": self.status,
            "url": self.url,
            "batch_id": self.batch_id,
            "scan_id": self.scan_id,
            "error": self.error,
            "timeout": self.timeout,
        }


_engine = None
_Session: sessionmaker[Session] | None = None


def get_engine():
    global _engine, _Session
    if _engine is None:
        url = database_url()
        if url.startswith("sqlite:///"):
            path = url.removeprefix("sqlite:///")
            if path and path != ":memory:":
                os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        is_sqlite = url.startswith("sqlite")
        # check_same_thread=False: FastAPI serves requests on a threadpool.
        # timeout: without it SQLite fails immediately on a locked database, and
        # record_scan swallows the error, so history silently drops under load.
        connect_args = {"check_same_thread": False, "timeout": 15} if is_sqlite else {}
        engine_kwargs: dict[str, Any] = {}
        if not is_sqlite:
            # pre_ping drops connections that died while an instance was idle.
            engine_kwargs["pool_pre_ping"] = True
            from phishing.settings import serverless

            if serverless():
                # Fluid Compute reuses an instance across many requests, so a
                # NullPool paid a fresh TLS connect to Neon on every session
                # (several per scan or job poll). Keep a small pool instead.
                # The URL is Neon's pooled (PgBouncer) endpoint, so idle
                # client connections are cheap there, and recycling under
                # PgBouncer's idle timeout avoids handing out dead sockets.
                engine_kwargs.update(pool_size=1, max_overflow=4, pool_recycle=240)
        _engine = create_engine(url, future=True, connect_args=connect_args, **engine_kwargs)
        if is_sqlite:
            _enable_sqlite_wal(_engine)
        _Session = sessionmaker(bind=_engine, expire_on_commit=False, future=True)
    return _engine


def _enable_sqlite_wal(engine) -> None:
    """Write-ahead logging so a reader does not block the writer.

    The default rollback journal serialises every reader against the writer,
    which shows up as dropped telemetry the moment two scans overlap.
    """
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_connection, _record):  # pragma: no cover - driver callback
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=15000")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()


def init_db() -> None:
    engine = get_engine()
    Base.metadata.create_all(engine)
    _ensure_scan_job_started_at(engine)


def _ensure_scan_job_started_at(engine) -> None:
    """Add ``started_at`` on an existing SQLite file.

    ``create_all`` does not alter tables that already exist. Postgres gets
    the column from migration 0005, which CI runs before a serverless deploy.
    Local and Docker still boot through ``init_db``.
    """
    if engine.dialect.name != "sqlite":
        return
    with engine.begin() as conn:
        rows = conn.execute(text("PRAGMA table_info(scan_jobs)")).all()
        if not rows or any(row[1] == "started_at" for row in rows):
            return
        conn.execute(text("ALTER TABLE scan_jobs ADD COLUMN started_at DATETIME"))


@contextmanager
def session_scope() -> Iterator[Session]:
    get_engine()
    assert _Session is not None
    session = _Session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


_SECRET_SEGMENTS = frozenset(
    {
        "reset",
        "verify",
        "confirm",
        "activate",
        "invite",
        "token",
        "magic",
        "auth",
        "session",
        "sso",
        "oauth",
        "unsubscribe",
        "password",
        "recover",
        "otp",
        "code",
        "key",
        "secret",
        "signin",
        "signout",
        "signup",
        "callback",
        "jwt",
        "nonce",
        "csrf",
        "saml",
        "magiclink",
        "redeem",
        "unlock",
    }
)
_OTP = re.compile(r"^\d{6,}$")
_JWT = re.compile(r"^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(\.[A-Za-z0-9_-]*)?$")
_HEX_TOKEN = re.compile(r"^[A-Fa-f0-9]{24,}$")
_TOKEN_CHARS = re.compile(r"^[A-Za-z0-9_-]+$")
_FILENAME_EXT = re.compile(r"^(.+)\.([A-Za-z0-9]{1,5})$")


def _looks_random(segment: str) -> bool:
    """Context-free token test: mixed, long enough, and high-entropy.

    Hyphenated slugs like ``black-friday-2024`` fail this on purpose so the
    length floor can sit at 12 without eating readable paths. Mixed-case
    tokens (an uppercase run plus a digit) skip the entropy gate.
    """
    if len(segment) < 12 or not _TOKEN_CHARS.fullmatch(segment):
        return False
    has_lower = any(char.islower() for char in segment)
    has_upper = any(char.isupper() for char in segment)
    has_digit = any(char.isdigit() for char in segment)
    if not has_digit or (has_lower + has_upper + has_digit) < 2:
        return False
    if re.search(r"[A-Z]{2,}", segment):
        return True
    if "-" in segment:
        return False
    n = len(segment)
    counts = Counter(segment)
    entropy = -sum((count / n) * math.log2(count / n) for count in counts.values())
    return entropy / math.log2(64) > 0.55


def _part_is_token(part: str) -> bool:
    """Whether one dot-separated piece independently looks like a secret."""
    return bool(part) and (
        bool(_HEX_TOKEN.match(part)) or bool(_OTP.match(part)) or _looks_random(part)
    )


def _segment_is_token(segment: str) -> bool:
    if not segment:
        return False
    if _JWT.match(segment) or _HEX_TOKEN.match(segment) or _OTP.match(segment):
        return True
    if "." in segment:
        if any(_part_is_token(part) for part in segment.split(".")):
            return True
        match = _FILENAME_EXT.match(segment)
        return bool(match) and _segment_is_token(match.group(1))
    return _looks_random(segment)


def _redact_path(path: str) -> str:
    """Replace token-shaped path segments with a placeholder.

    Dropping the query string is necessary but not sufficient: password resets
    and magic links routinely put the secret in the path
    (``/reset/9f3c1a...``), and scan history is not the place for it.

    Rules, in order: a segment after a well-known secret keyword is redacted
    regardless of shape; 6+ digit OTP-shaped segments; JWTs and dotted
    segments whose parts fail the entropy test; filename stems with a short
    extension; then a context-free mixed-alnum / long-hex test.

    Two limits are kept on purpose. A readable slug that *is* a secret is not
    caught, and the keyword list is not exhaustive. Only opaque-token-shaped
    segments are touched, so ``/en-us/pricing`` survives intact.
    """
    if not path:
        return path
    parts: list[str] = []
    previous = ""
    for segment in path.split("/"):
        redact = False
        if segment:
            if (
                previous.lower() in _SECRET_SEGMENTS
                and segment.lower() not in _SECRET_SEGMENTS
            ):
                redact = True
            elif _segment_is_token(segment):
                redact = True
        parts.append("[redacted]" if redact else segment)
        previous = segment
    return "/".join(parts)


def strip_query(url: str) -> str:
    """Canonical stored form: no credentials, no query, no fragment, no path tokens."""
    parsed = urlparse(strip_userinfo(url))
    return urlunparse(parsed._replace(path=_redact_path(parsed.path), query="", fragment=""))


_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"']+")
_OPEN_ANONYMOUS = frozenset({"1", "true", "all", "yes", "on"})


def _redact_urls_in_text(text: str) -> str:
    """Strip query strings and token-shaped path segments out of URL text."""
    return _URL_IN_TEXT.sub(lambda match: strip_query(match.group(0)), text)


def _scrub_stored(value: Any) -> Any:
    """Recursively redact URLs inside a JSON-shaped value."""
    if isinstance(value, str):
        return _redact_urls_in_text(value)
    if isinstance(value, list):
        return [_scrub_stored(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _scrub_stored(item) for key, item in value.items()}
    return value


def redact_stored_result(result: dict[str, Any] | None) -> dict[str, Any]:
    """Copy ``result`` into the form that may be written to scan history.

    The live response still returns the URL the caller just submitted. History
    is a different audience: on a public demo the next visitor can open it.
    """
    if not isinstance(result, dict):
        return {}
    scrubbed = _scrub_stored(result)
    return scrubbed if isinstance(scrubbed, dict) else {}


def history_scoped() -> bool:
    """Whether history and stats are limited to the calling client.

    An API key is a single tenant, and loopback is one person at the keyboard.
    The explicit public-demo opt-in is the case where strangers share a database.
    """
    from phishing.settings import allow_anonymous, api_key

    if api_key():
        return False
    return allow_anonymous() in _OPEN_ANONYMOUS


def _scope_clause(client_key: str | None):
    if not history_scoped():
        return None
    return Scan.client_key == (client_key or "")[:64]


def record_scan(
    result: dict[str, Any],
    duration_ms: int = 0,
    client_key: str = "",
) -> str | None:
    """Persist a scan result. Returns the public id, or None if storage failed.

    Telemetry must never turn a successful scan into a failed request, so all
    database errors are swallowed here and surfaced only in the logs.
    ``result_json`` is redacted first: query strings and token-shaped path
    segments are removed from every URL in the payload, not only the ``url``
    column.
    """
    try:
        url = str(result.get("url", ""))
        coverage = result.get("coverage") or {}
        quality = result.get("model_quality") or {}
        stored = redact_stored_result(result)
        signals = stored.get("signals") if isinstance(stored.get("signals"), list) else []
        with session_scope() as session:
            row = Scan(
                url=strip_query(url),
                url_hash=hashlib.sha256(url.encode("utf-8")).hexdigest(),
                host=(urlparse(url).hostname or "")[:255],
                verdict=str(result.get("verdict", "unknown")),
                probability=float(result.get("probability", 0.0)),
                model_name=str(result.get("model", "unknown")),
                warn_threshold=float(quality.get("warn_threshold", 0.0)),
                block_threshold=float(quality.get("block_threshold", 0.0)),
                duration_ms=int(duration_ms),
                page_fetched=bool(coverage.get("page_fetched", False)),
                tls_checked=bool(coverage.get("tls_checked", False)),
                features=result.get("features") or {},
                signals=signals,
                result_json=stored,
                client_key=(client_key or "")[:64],
            )
            session.add(row)
            session.flush()
            return row.public_id
    except Exception:  # noqa: BLE001 - logging telemetry must not break scanning
        import logging

        logging.getLogger(__name__).exception("Failed to record scan")
        return None


def recent_scans(
    limit: int = 50,
    offset: int = 0,
    *,
    client_key: str | None = None,
) -> list[dict[str, Any]]:
    with session_scope() as session:
        stmt = select(Scan).order_by(Scan.created_at.desc()).limit(limit).offset(offset)
        clause = _scope_clause(client_key)
        if clause is not None:
            stmt = stmt.where(clause)
        rows = session.scalars(stmt).all()
        return [row.to_dict() for row in rows]


def scans_for_host(
    host: str,
    limit: int = 10,
    *,
    client_key: str | None = None,
) -> list[dict[str, Any]]:
    """Prior verdicts for one hostname — how a host has scored over time."""
    host = (host or "").lower().strip().rstrip(".")[:255]
    if not host:
        return []
    with session_scope() as session:
        stmt = (
            select(Scan)
            .where(Scan.host == host)
            .order_by(Scan.created_at.desc())
            .limit(max(1, min(limit, 50)))
        )
        clause = _scope_clause(client_key)
        if clause is not None:
            stmt = stmt.where(clause)
        rows = session.scalars(stmt).all()
        return [row.to_dict() for row in rows]


def scan_by_id(scan_id: str, *, client_key: str | None = None) -> dict[str, Any] | None:
    """Full stored scan payload by public id, or ``None`` if missing.

    The integer primary key is not accepted. On the public demo a row is
    returned only to the client that recorded it.
    """
    text = str(scan_id or "").strip()
    if not text:
        return None
    with session_scope() as session:
        stmt = select(Scan).where(Scan.public_id == text)
        clause = _scope_clause(client_key)
        if clause is not None:
            stmt = stmt.where(clause)
        row = session.scalars(stmt).first()
        return row.to_full_dict() if row else None


def scan_stats(days: int = 30, *, client_key: str | None = None) -> dict[str, Any]:
    """Verdict mix and mean score per day — the drift signal for the deployed model.

    Every aggregate is filtered to the window. ``total_scans`` and the verdict
    mix used to be all-time while ``daily`` returned the last N *populated* day
    buckets, so a UI captioned "over the last 30 days" mixed three different
    time ranges, none of which was the last 30 days.
    """
    cutoff = datetime.now(UTC) - timedelta(days=days)
    with session_scope() as session:
        filters = [Scan.created_at >= cutoff]
        clause = _scope_clause(client_key)
        if clause is not None:
            filters.append(clause)
        window = and_(*filters)
        total = session.scalar(select(func.count(Scan.id)).where(window)) or 0
        all_time_stmt = select(func.count(Scan.id))
        if clause is not None:
            all_time_stmt = all_time_stmt.where(clause)
        all_time = session.scalar(all_time_stmt) or 0

        verdicts = session.execute(
            select(Scan.verdict, func.count(Scan.id)).where(window).group_by(Scan.verdict)
        ).all()

        day = func.date(Scan.created_at)
        live_probability = case(
            (Scan.verdict.in_(LIVE_RISK_VERDICTS), Scan.probability),
        )
        daily = session.execute(
            select(day, func.count(Scan.id), func.avg(live_probability))
            .where(window)
            .group_by(day)
            .order_by(day.desc())
        ).all()

        names = session.execute(select(Scan.model_name).where(window)).scalars().all()
        n_url_only = sum(1 for name in names if "URL-only" in (name or ""))
        n_disagreement = sum(1 for name in names if "URL disagreement" in (name or ""))
        n_page = max(0, int(total) - n_url_only - n_disagreement)
        n_withheld = sum(
            int(c) for v, c in verdicts if str(v) not in LIVE_RISK_VERDICTS
        )

        return {
            "days": int(days),
            "since": cutoff.isoformat(),
            "total_scans": int(total),
            "total_scans_all_time": int(all_time),
            "verdicts": {str(v): int(c) for v, c in verdicts},
            "daily": [
                {"date": str(d), "scans": int(c), "mean_probability": float(p or 0.0)}
                for d, c, p in daily
            ],
            "url_only": n_url_only,
            "page": n_page,
            "disagreement": n_disagreement,
            "withheld": n_withheld,
        }


def create_scan_job(
    url: str,
    *,
    timeout: int = 8,
    client_key: str = "",
    batch_id: str | None = None,
) -> str:
    """Insert a queued job and return its id."""
    job_id = str(uuid.uuid4())
    with session_scope() as session:
        session.add(
            ScanJob(
                id=job_id,
                status="queued",
                url=url,
                batch_id=batch_id,
                client_key=client_key[:64],
                timeout=int(timeout),
            )
        )
    return job_id


def get_scan_job(job_id: str) -> ScanJob | None:
    with session_scope() as session:
        row = session.get(ScanJob, job_id)
        if row is None:
            return None
        session.expunge(row)
        return row


def list_batch_jobs(batch_id: str) -> list[ScanJob]:
    with session_scope() as session:
        rows = session.scalars(
            select(ScanJob)
            .where(ScanJob.batch_id == batch_id)
            .order_by(ScanJob.created_at.asc())
        ).all()
        for row in rows:
            session.expunge(row)
        return list(rows)


def purge_old_scan_jobs(max_age_hours: int = 24) -> int:
    """Delete job rows older than ``max_age_hours``. Returns how many were removed."""
    cutoff = datetime.now(UTC) - timedelta(hours=max_age_hours)
    with session_scope() as session:
        result = session.execute(delete(ScanJob).where(ScanJob.created_at < cutoff))
        return int(result.rowcount or 0)


def update_scan_job(
    job_id: str,
    *,
    status: str,
    scan_id: str | None = None,
    error: str | None = None,
) -> None:
    with session_scope() as session:
        row = session.get(ScanJob, job_id)
        if row is None:
            return
        row.status = status
        if status == "running" and row.started_at is None:
            row.started_at = datetime.now(UTC)
        if scan_id is not None:
            row.scan_id = scan_id
        if error is not None:
            row.error = error[:2000]


def count_open_scan_jobs() -> int:
    """Jobs that are queued or running. The durable queue cap reads this."""
    with session_scope() as session:
        count = session.scalar(
            select(func.count())
            .select_from(ScanJob)
            .where(ScanJob.status.in_(("queued", "running")))
        )
        return int(count or 0)


def claim_scan_job(job_id: str) -> ScanJob | None:
    """Move a queued job to running. A second claim finds nothing and returns None."""
    now = datetime.now(UTC)
    with session_scope() as session:
        # RETURNING, not rowcount: SQLite often reports rowcount as -1.
        claimed = session.scalar(
            update(ScanJob)
            .where(ScanJob.id == job_id, ScanJob.status == "queued")
            .values(status="running", started_at=now)
            .returning(ScanJob.id)
        )
        if claimed is None:
            return None
        row = session.get(ScanJob, job_id)
        if row is None:
            return None
        session.expunge(row)
        return row


# A function is killed at ``maxDuration`` (60s). Five minutes leaves room for
# that kill and for QStash's last retry before a row is declared dead.
STALE_RUNNING_JOB_SECONDS = 300
# A queued row this old was never delivered: QStash gave up (bad signing key,
# unreachable worker) or the process holding it died. Left alone it counts
# against the queue cap until the daily purge.
STALE_QUEUED_JOB_SECONDS = 900


def running_job_is_stale(
    row: ScanJob,
    *,
    now: datetime | None = None,
    max_age_seconds: int = STALE_RUNNING_JOB_SECONDS,
) -> bool:
    """True when a running worker has been gone longer than the timeout."""
    if row.status != "running" or row.started_at is None:
        return False
    started = row.started_at
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    current = now or datetime.now(UTC)
    return started < current - timedelta(seconds=max_age_seconds)


def fail_stale_running_jobs(
    max_age_seconds: int = STALE_RUNNING_JOB_SECONDS,
    max_queued_seconds: int = STALE_QUEUED_JOB_SECONDS,
) -> int:
    """Mark running jobs whose worker disappeared, and undelivered queued jobs, as errors.

    A killed function cannot write the error itself. The daily cron is the
    idle backstop. Queueing a scan, and reading a job that is already stale,
    run the same update so the UI and the queue cap do not wait for that cron.
    """
    now = datetime.now(UTC)
    cutoff = now - timedelta(seconds=max_age_seconds)
    queued_cutoff = now - timedelta(seconds=max_queued_seconds)
    with session_scope() as session:
        ids = session.scalars(
            update(ScanJob)
            .where(
                ScanJob.status == "running",
                ScanJob.started_at.is_not(None),
                ScanJob.started_at < cutoff,
            )
            .values(status="error", error="Scan timed out.")
            .returning(ScanJob.id)
        ).all()
        queued = session.scalars(
            update(ScanJob)
            .where(ScanJob.status == "queued", ScanJob.created_at < queued_cutoff)
            .values(status="error", error="Scan was never started.")
            .returning(ScanJob.id)
        ).all()
        return len(ids) + len(queued)
