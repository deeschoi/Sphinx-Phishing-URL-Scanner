"""Blocklist and domain-age checks that run beside the page fetch.

Three outside sources see something about the link, so each gets as little as it
can work with: Google Safe Browsing gets 4-byte hash prefixes, URLhaus gets the
URL without credentials, query, or fragment, and RDAP gets the registered domain.

Nothing here may fail a scan or hold it for more than about ``BUDGET`` seconds.
API keys travel in headers only, and errors are logged by type name, because an
exception's text can carry a URL or a header value.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import re
import socket
import threading
import time
from concurrent.futures import Future
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple
from urllib.parse import urljoin, urlparse, urlunparse

import requests

from phishing.features.fetch import REDIRECT_CODES, _read_capped
from phishing.features.phiusiil_content import _registered
from phishing.features.phiusiil_url import is_domain_ip, is_free_hosting_platform
from phishing.features.public_suffix import EXTRACTOR
from phishing.netguard import assert_public_url, guarded_session, strip_userinfo
from phishing.settings import reputation_enabled, safe_browsing_api_key, urlhaus_auth_key

log = logging.getLogger(__name__)

BUDGET = 2.5
NEW_DOMAIN_DAYS = 30
MAX_BYTES = 1_000_000
MAX_HOPS = 4

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v5/hashes:search"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/"
RDAP_URL = "https://rdap.org/domain/"

LABELS = {
    "safe_browsing": "Google Safe Browsing",
    "urlhaus": "URLhaus",
    "rdap": "Domain age (RDAP)",
}
# Weakest to strongest: when both URLs were checked, the stronger answer is shown.
_STATUSES = ("skipped", "clear", "error", "note", "match")


class Finding(NamedTuple):
    status: str
    detail: str
    age_days: int | None = None


# --------------------------------------------------------------------------
# Cache and HTTP
# --------------------------------------------------------------------------

_cache: dict[tuple[str, Any], tuple[float, Any]] = {}


def _cached(key: tuple[str, Any]) -> Any:
    expires, value = _cache.get(key, (0.0, None))
    return value if time.monotonic() < expires else None


def _remember(key: tuple[str, Any], value: Any, ttl: float) -> None:
    # shortcut: a full cache is dropped whole, use an LRU if hit rate matters
    if len(_cache) >= 2048:
        _cache.clear()
    _cache[key] = (time.monotonic() + ttl, value)


def _request(session, method: str, url: str, deadline: float, **kwargs):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return session.request(
        method, url, timeout=remaining, allow_redirects=False, stream=True, **kwargs
    )


def _json(response, deadline: float) -> dict[str, Any]:
    if response.status_code != 200:
        raise ValueError("unexpected HTTP status")
    raw, truncated = _read_capped(response, MAX_BYTES, deadline)
    data = json.loads(raw)
    if truncated or not isinstance(data, dict):
        raise ValueError("unexpected response body")
    return data


# --------------------------------------------------------------------------
# Google Safe Browsing v5
# https://developers.google.com/safe-browsing/reference/URLs.and.Hashing
# --------------------------------------------------------------------------

_HEX = frozenset(b"0123456789abcdefABCDEF")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _unescape(data: bytes) -> bytes:
    """Percent-unescape until nothing is left to unescape, in one linear pass."""
    out = bytearray()
    for byte in data:
        out.append(byte)
        while len(out) >= 3 and out[-3] == 0x25 and out[-2] in _HEX and out[-1] in _HEX:
            out[-3:] = bytes([int(out[-2:], 16)])
    return bytes(out)


def _escape(data: bytes) -> str:
    return "".join(
        f"%{byte:02X}" if byte <= 32 or byte >= 127 or byte in b"#%" else chr(byte)
        for byte in data
    )


def _canonical_host(host: str) -> str:
    if not host.isascii():
        import idna

        try:
            host = idna.encode(host, uts46=True).decode("ascii")
        except (idna.IDNAError, UnicodeError):
            pass
    raw = _unescape(host.encode("utf-8", "surrogateescape"))
    raw = re.sub(rb"\.{2,}", b".", raw.strip(b".")).lower()
    text = _escape(raw)
    if re.fullmatch(r"[0-9a-fx.]+", text):
        try:
            return socket.inet_ntoa(socket.inet_aton(text))
        except OSError:
            return text
    if text.startswith("[") and text.endswith("]"):
        try:
            ip = ipaddress.IPv6Address(text[1:-1])
        except ValueError:
            return text
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        if ip in _NAT64:
            return str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        return f"[{ip.compressed}]"
    return text


def canonical_parts(url: str) -> tuple[str, str, str | None]:
    """``(host, path, query)`` in Safe Browsing canonical form; query is None if absent."""
    text = re.sub(r"[\t\r\n]", "", url.strip()).split("#", 1)[0]
    text = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", text)
    authority, slash, rest = re.fullmatch(r"([^/?]*)(/?)(.*)", text, re.DOTALL).groups()
    host = re.sub(r":\d*$", "", authority.rpartition("@")[2])
    path, mark, query = (slash + rest).partition("?")

    segments: list[bytes] = []
    raw_path = _unescape(path.encode("utf-8", "surrogateescape"))
    for segment in raw_path.split(b"/"):
        if segment == b"..":
            del segments[-1:]
        elif segment not in (b"", b"."):
            segments.append(segment)
    clean = b"/" + b"/".join(segments)
    if segments and raw_path.endswith((b"/", b"/.", b"/..")):
        clean += b"/"
    canonical_query = _escape(_unescape(query.encode("utf-8", "surrogateescape")))
    return _canonical_host(host), _escape(clean), canonical_query if mark else None


def expressions(url: str) -> list[str]:
    """Every host-suffix/path-prefix string Safe Browsing may list this URL under."""
    host, path, query = canonical_parts(url)
    hosts = [host]
    registered = "" if is_domain_ip("http://" + host) else _registered("http://" + host)
    if registered and host.endswith("." + registered):
        extra = host[: -len(registered) - 1].split(".")
        hosts += [
            ".".join([*extra[len(extra) - n :], registered]) for n in range(min(4, len(extra)))
        ]
    paths = [path] if query is None else [f"{path}?{query}", path]
    folders = path.split("/")[1:-1]
    paths += ["/" + "".join(f"{name}/" for name in folders[:n]) for n in range(4)]
    return list(dict.fromkeys(h + p for h in hosts for p in paths))


# https://developers.google.com/safe-browsing/reference/Appropriate.Usage
# A warning must be hedged, and only Google's own warnings carry its attribution.
ATTRIBUTION = "Advisory provided by Google."
_THREATS = {
    "SOCIAL_ENGINEERING": "a suspected phishing or deceptive page",
    "MALWARE": "a page that may carry malware",
    "UNWANTED_SOFTWARE": "a page that may offer unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "a page that may offer a harmful app",
}
# Terms of service: no warning from data older than thirty minutes. Half goes to
# the lookup cache and half to showing a stored scan, so the two never exceed it.
_SAFE_BROWSING_MAX_TTL = 900.0
STORED_LISTING_TTL = timedelta(minutes=14)  # a scan is stored a little after its lookup


def _enforceable(detail: dict[str, Any]) -> bool:
    # Unknown threat types and attributes must be ignored, and both known
    # attributes (CANARY, FRAME_ONLY) rule out a warning about a whole page.
    return detail.get("threatType") in _THREATS and not detail.get("attributes")


def _safe_browsing(url: str, subject: str, deadline: float) -> Finding:
    key = safe_browsing_api_key()
    if not key:
        return Finding("skipped", "Not checked: no API key is set up.")
    hashes = {hashlib.sha256(text.encode("ascii")).digest() for text in expressions(url)}
    listed: dict[bytes, str] = {}
    missing = []
    for prefix in {digest[:4] for digest in hashes}:
        known = _cached(("safe_browsing", prefix))
        if known is None:
            missing.append(prefix)
        else:
            listed.update(known)
    if missing:
        params = [("alt", "json")] + [
            ("hashPrefixes", base64.urlsafe_b64encode(prefix).decode().rstrip("="))
            for prefix in missing
        ]
        with guarded_session() as session:
            response = _request(
                session, "GET", SAFE_BROWSING_URL, deadline,
                params=params, headers={"X-Goog-Api-Key": key},
            )
            data = _json(response, deadline)
        fresh: dict[bytes, str] = {}
        for item in data.get("fullHashes", []):
            for detail in item.get("fullHashDetails", []):
                if _enforceable(detail):
                    fresh[base64.b64decode(item["fullHash"])] = detail["threatType"]
        listed.update(fresh)
        ttl = min(float(data.get("cacheDuration", "0s").removesuffix("s")), _SAFE_BROWSING_MAX_TTL)
        for prefix in missing:
            matches = {full: threat for full, threat in fresh.items() if full[:4] == prefix}
            _remember(("safe_browsing", prefix), matches, ttl)
    # A shared prefix means nothing: only a full hash of this URL counts.
    threats = {listed[digest] for digest in hashes if digest in listed}
    for threat, phrase in _THREATS.items():
        if threat in threats:
            return Finding("match", f"Google Safe Browsing lists {subject} as {phrase}.")
    return Finding("clear", "Not on the Google Safe Browsing lists, which can miss unsafe sites.")


# --------------------------------------------------------------------------
# URLhaus: https://urlhaus-api.abuse.ch/
# --------------------------------------------------------------------------


def _urlhaus_query(kind: str, value: str, key: str, deadline: float) -> dict[str, Any] | None:
    """The URLhaus record for a ``url`` or ``host``, or None when it has none."""
    with guarded_session() as session:
        response = _request(
            session, "POST", f"{URLHAUS_URL}{kind}/", deadline,
            data={kind: value}, headers={"Auth-Key": key},
        )
        data = _json(response, deadline)
    if data.get("query_status") == "no_results":
        return None
    if data.get("query_status") != "ok":
        raise ValueError("unexpected query status")
    return data


def _urlhaus(url: str, subject: str, deadline: float) -> Finding:
    key = urlhaus_auth_key()
    if not key:
        return Finding("skipped", "Not checked: no API key is set up.")
    parsed = urlparse(strip_userinfo(url))
    # ``;params`` goes too, in every segment: it is where ;jsessionid= lives.
    path = re.sub(r";[^/]*", "", parsed.path) or "/"
    bare = urlunparse(parsed._replace(path=path, params="", query="", fragment=""))
    record = _urlhaus_query("url", bare, key, deadline)
    if record is not None:
        status = record.get("url_status")
        if status == "offline":
            # URLhaus: offline means it no longer serves malware, so it may be cleaned up.
            return Finding(
                "note", f"URLhaus listed {subject} for malware in the past; it is now offline."
            )
        if status not in {"online", "unknown"}:
            raise ValueError("unexpected url status")
        return Finding("match", f"URLhaus lists {subject} as a suspected malware download.")
    if _urlhaus_query("host", parsed.hostname or "", key, deadline) is not None:
        return Finding(
            "note",
            "URLhaus lists other addresses on this host for malware; shared hosts carry "
            "good and bad pages.",
        )
    return Finding("clear", "Not listed by URLhaus, which only tracks malware links.")


# --------------------------------------------------------------------------
# Domain age: https://about.rdap.org/
# --------------------------------------------------------------------------

_RDAP_TTL = 6 * 3600.0


def _registered_on(data: dict[str, Any]) -> datetime | None:
    """The latest registration date, or None when the registry gives none."""
    dates = []
    for event in data.get("events") or []:
        if event.get("eventAction") in {"registration", "reregistration"}:
            date = datetime.fromisoformat(event["eventDate"].strip())
            dates.append(date if date.tzinfo else date.replace(tzinfo=UTC))
    return max(dates, default=None)


def _rdap_record(domain: str, deadline: float) -> dict[str, Any] | None:
    current = RDAP_URL + domain
    with guarded_session() as session:
        for _ in range(MAX_HOPS):
            # rdap.org redirects to the registry's own server, so no hop is trusted.
            if urlparse(current).scheme != "https":
                raise ValueError("RDAP server is not https")
            assert_public_url(current)
            response = _request(
                session, "GET", current, deadline, headers={"Accept": "application/rdap+json"}
            )
            location = response.headers.get("Location")
            if response.status_code in REDIRECT_CODES and location:
                response.close()
                current = strip_userinfo(urljoin(current, location.strip()))
                continue
            if response.status_code == 404:
                return None
            return _json(response, deadline)
    raise ValueError("too many RDAP redirects")


def _age_domain(url: str) -> str:
    """The registered domain whose age says something about ``url``, or ""."""
    host = canonical_parts(url)[0]
    page = f"http://{host}/"
    if (
        is_domain_ip(page)
        or is_free_hosting_platform(page)
        or EXTRACTOR(page, include_psl_private_domains=True).is_private
    ):
        return ""
    domain = _registered(page)
    return domain if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain) else ""


def _rdap(url: str, subject: str, deadline: float) -> Finding:
    domain = _age_domain(url)
    if not domain:
        return Finding("skipped", "Not checked: the domain's age says nothing about this page.")
    registered = _cached(("rdap", domain))
    if registered is None:
        record = _rdap_record(domain, deadline)
        registered = _registered_on(record) if record else None
        if registered is None:
            return Finding("skipped", "The registry gives no registration date for this domain.")
        _remember(("rdap", domain), registered, _RDAP_TTL)
    age = datetime.now(UTC) - registered
    if age < timedelta(days=-1):
        raise ValueError("registration date is in the future")
    days = max(age.days, 0)
    when = "today" if days == 0 else f"{days} day{'' if days == 1 else 's'} ago"
    return Finding(
        "note" if days < NEW_DOMAIN_DAYS else "clear",
        f"The domain behind {subject} was registered {when}.",
        days,
    )


# --------------------------------------------------------------------------
# Running the checks
# --------------------------------------------------------------------------


class Pending(NamedTuple):
    url: str
    deadline: float
    futures: list[tuple[str, Future]]


def _launch(name: str, check, url: str, subject: str, deadline: float) -> tuple[str, Future]:
    # A daemon thread, not a pool: a pool is joined at exit, and a lookup stuck
    # in DNS cannot be cancelled.
    future: Future = Future()

    def run() -> None:
        try:
            future.set_result(check(url, subject, deadline))
        except Exception as exc:  # noqa: BLE001 - reputation must never fail a scan
            future.set_exception(exc)

    try:
        threading.Thread(target=run, name=f"reputation-{name}", daemon=True).start()
    except RuntimeError as exc:  # no thread available
        future.set_exception(exc)
    return name, future


def _launch_all(url: str, subject: str, skip_rdap: bool = False) -> Pending:
    deadline = time.monotonic() + BUDGET
    checks = [("safe_browsing", _safe_browsing), ("urlhaus", _urlhaus)]
    if not skip_rdap:
        checks.append(("rdap", _rdap))
    return Pending(
        url, deadline, [_launch(name, check, url, subject, deadline) for name, check in checks]
    )


def start(url: str) -> Pending | None:
    """Begin checking the pasted link, or None when reputation is switched off."""
    return _launch_all(url, "this link") if reputation_enabled() else None


def _collect(pending: Pending) -> list[tuple[str, Finding]]:
    found = []
    for name, future in pending.futures:
        try:
            found.append((name, future.result(max(0.0, pending.deadline - time.monotonic()))))
        except Exception as exc:  # noqa: BLE001
            log.warning("%s lookup failed: %s", name, type(exc).__name__)
            slow = isinstance(exc, (TimeoutError, requests.Timeout))
            detail = "The check did not finish in time." if slow else "The check failed."
            found.append((name, Finding("error", detail)))
    return found


def _same_domain(first: str, second: str) -> bool:
    try:
        return _age_domain(first) == _age_domain(second)
    except ValueError:
        return True


def finish(pending: Pending | None, final_url: str) -> dict[str, Any] | None:
    """The ``reputation`` payload. Waits at most about ``BUDGET`` after the page fetch."""
    if pending is None:
        return None
    later = None
    if final_url != pending.url:
        later = _launch_all(
            final_url, "the page this link leads to", _same_domain(pending.url, final_url)
        )
    found = _collect(pending) + (_collect(later) if later else [])
    ages = [finding.age_days for _, finding in found if finding.age_days is not None]
    sources = []
    for name, label in LABELS.items():
        best = max(
            (finding for source, finding in found if source == name),
            key=lambda f: (_STATUSES.index(f.status), -(f.age_days or 0)),
        )
        sources.append(
            {"name": name, "label": label, "status": best.status, "detail": best.detail}
        )
    return {
        "sources": sources,
        "domain_age_days": min(ages, default=None),
        "listed": any(source["status"] == "match" for source in sources),
    }


def listing_text(reputation: dict[str, Any]) -> str:
    """Who lists the link, in the sources' own hedged wording."""
    return " ".join(
        f"{s['detail']} {ATTRIBUTION}" if s["name"] == "safe_browsing" else s["detail"]
        for s in reputation["sources"]
        if s["status"] == "match"
    )


_VERDICT_FIELDS = ("verdict", "verdict_reason", "risk", "prediction", "rationale")


def listed_verdict(result: dict[str, Any]) -> dict[str, Any]:
    """The fields a blocklist hit replaces, keeping Sphinx's own for when it expires.

    The listing is about the link itself, so it stands even when the page was
    never reached. Only a hit changes a verdict: "not listed" never does.
    """
    listings = result["reputation"]
    own = {name: result[name] for name in _VERDICT_FIELDS}
    return {
        "verdict": "phishing",
        "verdict_reason": None,
        "risk": "phishing",
        "prediction": "phishing",
        "rationale": f"{listing_text(listings)} The score shown is the model's own and "
        "does not count the listing.",
        "reputation": {**listings, "own_verdict": own},
    }


def expire_google_listing(result: dict[str, Any], scanned_at: datetime) -> dict[str, Any]:
    """A stored scan without its Google listing once that is too old to show."""
    sources = (result.get("reputation") or {}).get("sources") or []
    if not any(s["name"] == "safe_browsing" and s["status"] == "match" for s in sources):
        return result
    if scanned_at.tzinfo is None:  # SQLite returns naive UTC
        scanned_at = scanned_at.replace(tzinfo=UTC)
    if datetime.now(UTC) - scanned_at < STORED_LISTING_TTL:
        return result
    old = "This result is too old to show. Scan the link again."
    sources = [
        {**s, "status": "skipped", "detail": old} if s["name"] == "safe_browsing" else s
        for s in sources
    ]
    listed = any(s["status"] == "match" for s in sources)
    reputation = {**result["reputation"], "sources": sources, "listed": listed}
    out = {**result, "reputation": reputation}
    if listed:
        return out | {"rationale": listing_text(reputation)}
    own = result["reputation"].get("own_verdict")
    if own and own["verdict"] not in {"legitimate", "probably safe"}:
        return out | own
    text = (
        "This verdict used an outside check that is now too old to show. "
        "Scan the link again for a current answer. This does not clear the link."
    )
    return out | {
        "verdict": "unverified",
        "verdict_reason": {"code": "listing_expired", "text": text},
        "risk": None,
        "prediction": None,
        "rationale": text,
    }


def clean_payload(value: Any) -> dict[str, Any] | None:
    """Coerce a client-supplied ``reputation`` to known names, statuses, and lengths."""
    if not isinstance(value, dict) or not isinstance(value.get("sources"), list):
        return None
    sources: dict[str, dict[str, str]] = {}
    for raw in value["sources"][:8]:
        if not isinstance(raw, dict):
            continue
        name, status = str(raw.get("name")), str(raw.get("status"))
        if name in LABELS and status in _STATUSES:
            detail = str(raw.get("detail") or "")[:300]
            sources[name] = {
                "name": name, "label": LABELS[name], "status": status, "detail": detail
            }
    age = value.get("domain_age_days")
    if isinstance(age, bool) or not isinstance(age, int) or not 0 <= age <= 100_000:
        age = None
    return {
        "sources": list(sources.values()),
        "domain_age_days": age,
        "listed": any(source["status"] == "match" for source in sources.values()),
    }
