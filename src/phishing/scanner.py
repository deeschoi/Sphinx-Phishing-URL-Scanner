"""Score a live URL and return the payload the web UI renders."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from typing import Any
from urllib.parse import urlparse

from phishing import reputation
from phishing.config import (
    ARTIFACTS_DIR,
    DEAD_FEATURE_REASON,
    FEATURE_LABELS,
    PHIUSIIL_MODEL_FEATURES,
    PHIUSIIL_URL_FEATURES,
    REPORTS_DIR,
    REVERSED_FEATURES,
    UNAVAILABLE_2026,
    VALUE_MEANING,
)
from phishing.features.extractor import phiusiil_feature_values
from phishing.features.fetch import fetch_page
from phishing.features.phiusiil_content import _registered
from phishing.features.phiusiil_url import (
    extract_phiusiil_url_features,
    is_free_hosting_platform,
    is_kit_shaped_path,
)
from phishing.features.reachability import LiveProbe
from phishing.features.url_features import SHORTENERS
from phishing.io import load_json, to_jsonable
from phishing.netguard import (
    BLOCKED_SCHEMES,
    UnsafeTargetError,
    assert_public_url,
    strip_userinfo,
)
from phishing.schema import FeatureWarning, ModelArtifact

# The model stack (xgboost, scipy, numpy) loads on the first scan or
# /api/warm, not at import: health, findings and agent requests never pay
# for it. The scan path does not use pandas or scikit-learn at all.

__all__ = [
    "UnsafeTargetError",
    "available_models",
    "research_findings",
    "scan",
]


def _clean_json(value: Any) -> Any:
    return to_jsonable(value)


def _normalise_url(url: str) -> str:
    """Canonicalise the input, refusing anything that is not a fetchable web URL.

    ``user:password@host`` is dropped here rather than at fetch time so the
    credentials never reach the request, the response payload, or scan history.
    """
    text = url.strip()
    if not text:
        raise ValueError("URL is empty.")
    lowered = text.lower()
    for scheme in BLOCKED_SCHEMES:
        if lowered.startswith(f"{scheme}:") or lowered.startswith(f"{scheme}://"):
            raise ValueError(f"Scheme {scheme!r} is not allowed.")
    if "://" not in text:
        text = "https://" + text
    parsed = urlparse(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError("URL must use http or https.")
    if not parsed.hostname:
        raise ValueError("URL has no host.")
    return strip_userinfo(text)


@lru_cache(maxsize=1)
def _loaded_payload() -> dict[str, Any]:
    from phishing.tuning import META_NAME, load_payload

    return load_payload(ARTIFACTS_DIR / META_NAME)


def _model_loaded() -> bool:
    # A test that swaps in a stub (no cache_info) counts as loaded.
    info = getattr(_loaded_payload, "cache_info", None)
    return info is None or info().currsize > 0


def _payload_and_fetch(url: str, timeout: int, tier: str, fetch):
    """Load the model and fetch the page at the same time on a cold instance.

    The extractor needs the model's TLD prior and HTML fills, so the model
    has to load first, but the page fetch does not need either. Running the
    fetch in a worker hides the 1-3 s model load behind the 1-8 s network
    wait. A warm instance, or a caller that supplies ``fetch``, takes the
    plain path.
    """
    if fetch is not None or tier not in ("B", "full") or _model_loaded():
        return _loaded_payload(), fetch
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan-fetch") as pool:
        pending = pool.submit(fetch_page, url, timeout=timeout)
        payload = _loaded_payload()
        return payload, pending.result()


def _row(features: dict[str, float], names: list[str]):
    import numpy as np

    return np.array([[features[name] for name in names]], dtype=np.float64)


def _loaded_model() -> tuple[Any, ModelArtifact]:
    payload = _loaded_payload()
    return payload["estimator"], payload["artifact"]


def _operating_point(
    artifact: ModelArtifact, name: str, threshold: float, prefix: str = ""
) -> dict[str, float]:
    """Recall/FPR measured *at this cut*, not the warn-point numbers reused.

    ``fit`` searches each operating point separately and stores the full
    threshold report, so the block row does not have to borrow warn's metrics.
    """
    points = artifact.extra.get(f"{prefix}operating_points") or {}
    report = points.get(name) or {}
    metrics = artifact.extra.get("url_metrics") if prefix else artifact.metrics
    metrics = metrics or {}
    return {
        "threshold": threshold,
        "recall": float(report.get("recall", metrics.get("recall", 0.0))),
        "false_positive_rate": float(report.get("fpr", metrics.get("fpr", 0.0))),
    }


def available_models() -> dict[str, dict[str, Any]]:
    try:
        _, artifact = _loaded_model()
    except FileNotFoundError:
        return {}
    metrics = artifact.metrics
    warn = float(artifact.threshold)
    block = float(artifact.extra.get("fpr_threshold", max(warn, 0.85)))
    url_warn = float(artifact.extra.get("url_threshold", warn))
    url_block = float(artifact.extra.get("url_fpr_threshold", max(url_warn, 0.85)))
    return {
        artifact.model_name: {
            "features": list(artifact.feature_names),
            "metrics": metrics,
            "dataset": artifact.extra.get("dataset", ""),
            "live_sample": artifact.extra.get("live_sample") or {},
            "thresholds": {
                "warn": _operating_point(artifact, "warn", warn),
                "block": _operating_point(artifact, "block", block),
            },
            "url_only": {
                "features": list(artifact.extra.get("url_features") or PHIUSIIL_URL_FEATURES),
                "metrics": artifact.extra.get("url_metrics") or {},
                "thresholds": {
                    "warn": _operating_point(artifact, "warn", url_warn, prefix="url_"),
                    "block": _operating_point(artifact, "block", url_block, prefix="url_"),
                },
            },
        }
    }


# "probably safe" used to be pinned at 0.25, above the served warn cut of
# 0.205, so the band could never be emitted: anything below warn was already
# "legitimate". The bands are now derived from the cut the model actually
# ships with, which keeps all four reachable at any threshold.
def _risk(probability: float, warn: float, block: float) -> str:
    if probability >= block:
        return "phishing"
    if probability >= warn:
        return "suspicious"
    if probability >= warn / 2:
        return "probably safe"
    return "legitimate"


def _withhold_risk(probe: LiveProbe) -> bool:
    # DNS failure and offline scans are not live-site judgments. A fetch
    # timeout still has a fully measured URL string (scheme, host, path).
    return probe.status in {"unreachable", "not_probed"}


_BLOCKED_STATUSES = frozenset({401, 403, 429, 503})


def _fetch_reason(probe: LiveProbe, kit_path: bool) -> dict[str, str]:
    """Why a failed fetch cannot back a low-risk verdict."""
    status = probe.status_code
    if probe.error_kind == "http" and status is not None:
        if status in _BLOCKED_STATUSES:
            code = "blocked"
            what = f"The site blocked the check (HTTP {status}), so its page was not checked."
        else:
            code = "http_error"
            what = f"The server answered HTTP {status}, so the page was not checked."
    else:
        code, what = {
            "connection": (
                "connection",
                "The site reset or refused the connection, so its page was not checked.",
            ),
            "timeout": ("timeout", "The site did not answer in time, so its page was not checked."),
            "not_html": (
                "not_html",
                "The address did not return a readable web page, so there was no page to check.",
            ),
            "challenge": (
                "blocked",
                "The site showed an anti-bot check instead of its page, so the page "
                "was not checked.",
            ),
            "ssl": (
                "tls",
                "A secure connection could not be set up, so the page was not checked.",
            ),
        }.get(probe.error_kind, ("other", "The page could not be fetched, so it was not checked."))
    meaning = "This does not clear the link or prove phishing."
    if kit_path:
        meaning = (
            "This does not clear the link or prove phishing, though it ends in a file "
            "type (.html, .php) often used by phishing kits, and also by many real sites."
        )
    return {"code": code, "text": f"{what} {meaning}"}


def _forwarded_elsewhere(
    url: str, final_url: str, estimator, names: list[str], tld_prob, url_block: float
) -> bool:
    """A warning-looking address that handed the check to a different site.

    Shorteners are exempt: forwarding elsewhere is all they do.
    """
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    if _registered(url) == _registered(final_url) or _is_shortener(host):
        return False
    if is_kit_shaped_path(url):
        return True
    if estimator is None:
        return False
    row = _row(extract_phiusiil_url_features(url, tld_prob=tld_prob), names)
    return float(estimator.predict_proba(row)[:, 1][0]) >= url_block


def _html_measured(probe: LiveProbe) -> bool:
    return bool(probe.page_fetched)


def _format_feature_value(feature: str, encoded: object) -> str:
    meanings = VALUE_MEANING.get(feature)
    try:
        as_int = int(encoded)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        as_int = None
    if (
        meanings is not None
        and as_int is not None
        and as_int in meanings
        and float(encoded) == as_int  # type: ignore[arg-type]
    ):
        return meanings[as_int]
    if isinstance(encoded, float) and not encoded.is_integer():
        return f"{encoded:.3f}"
    if isinstance(encoded, (int, float)):
        return str(int(encoded))
    return str(encoded)


def _warning_by_feature(warnings: list[FeatureWarning]) -> dict[str, FeatureWarning]:
    return {w.feature: w for w in warnings}


def _measured(feature: str, warning_map: dict[str, FeatureWarning]) -> bool:
    warning = warning_map.get(feature)
    if warning is None:
        return True
    message = warning.message.lower()
    return not any(
        token in message
        for token in ("skipped", "failed", "retired", "not queried", "unmeasured")
    )


def _signals(
    feature_names: list[str],
    shap_row,
    feature_row: dict[str, float],
    warning_map: dict[str, FeatureWarning],
    k: int = 12,
) -> list[dict[str, Any]]:
    import numpy as np

    order = np.argsort(-np.abs(shap_row))[:k]
    out = []
    for i in order:
        name = feature_names[i]
        contribution = float(shap_row[i])
        encoded = feature_row[name]
        warning = warning_map.get(name)
        measured = _measured(name, warning_map)
        toward = "phishing" if contribution >= 0 else "legitimate"
        meaning = _format_feature_value(name, encoded)
        out.append(
            {
                "feature": name,
                "label": FEATURE_LABELS.get(name, name),
                "contribution": contribution,
                "measured": measured,
                "value_meaning": meaning,
                "encoding_unreliable": name in REVERSED_FEATURES,
                "evidence": (
                    warning.message
                    if warning and not measured
                    else meaning
                ),
                "direction": f"pushed toward {toward}",
            }
        )
    return out


def _url_pattern_phrase(url_pattern_risk: str | None) -> str:
    if url_pattern_risk == "phishing":
        return " The URL pattern itself looks like phishing."
    if url_pattern_risk == "suspicious":
        return " The URL pattern itself looks suspicious."
    if url_pattern_risk == "legitimate":
        return " The URL pattern itself does not look like phishing."
    # Withheld scans with a clean origin: do not call that "not phishing".
    if url_pattern_risk is None:
        return (
            " A clean-looking origin is not a finding that the site is safe."
        )
    return ""


def _rationale(
    verdict: str,
    signals: list[dict[str, Any]],
    probe: LiveProbe,
    url_pattern_risk: str | None = None,
    verdict_reason: dict[str, str] | None = None,
) -> str:
    if verdict_reason is not None:
        text = verdict_reason["text"]
        if probe.status == "fetch_failed":
            text += " The score shown is from the URL string only."
        return text
    if probe.status == "unreachable":
        return (
            "The hostname does not resolve, so this is not a live-site judgment. "
            "DNS, TLS, and page fetch all failed; the score below is from the URL "
            "string and placeholders only." + _url_pattern_phrase(url_pattern_risk)
        )
    if probe.status == "not_probed":
        return (
            "The page was not fetched. Risk is withheld; the score below is from "
            "the URL string only." + _url_pattern_phrase(url_pattern_risk)
        )
    if verdict in {"phishing", "suspicious"}:
        top = [
            s["label"]
            for s in signals
            if s.get("label") and float(s.get("contribution", 0)) >= 0
        ][:2]
    else:
        top = [
            s["label"]
            for s in signals
            if s.get("label") and float(s.get("contribution", 0)) < 0
        ][:2]
    joined = " and ".join(top) if top else "the extracted URL features"
    if verdict == "phishing":
        text = f"This looks like phishing mainly because of {joined}."
    elif verdict == "suspicious":
        text = f"This is in the warning band; {joined} moved the score toward phishing."
    else:
        text = f"This looks legitimate; {joined} pulled the score toward the safe side."
    if probe.status == "fetch_failed":
        text += (
            " The page could not be fetched, so this is a URL-string score, not a "
            "live-page judgment."
        )
    return text


def _coverage(probe: LiveProbe, n_model_features: int) -> dict[str, Any]:
    return {
        "reachability": probe.status,
        "dns_ok": probe.dns_ok,
        "page_fetched": probe.page_fetched,
        # HTTPS on the landing page, from the scheme. No handshake is made and
        # no certificate is parsed, so this is not "certificate inspected".
        # A 403 or 404 still answered over that scheme.
        "https": probe.tls_inspected
        or (probe.status_code is not None and (probe.final_url or "").startswith("https://")),
        "tls_checked": probe.tls_inspected,
        "http_status": probe.status_code,
        "redirects": probe.n_redirects,
        "truncated": probe.truncated,
        "features_used": n_model_features,
        "features_in_dataset": len(PHIUSIIL_MODEL_FEATURES),
        "redirect_hops": _redirect_hops(probe.redirect_chain),
    }


def _redirect_hops(chain: list[str]) -> list[dict[str, Any]]:
    hops: list[dict[str, Any]] = []
    for url in chain:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        hops.append(
            {
                "url": url,
                "host": host,
                "shortener": _is_shortener(host),
            }
        )
    return hops


def _is_shortener(host: str) -> bool:
    if not host:
        return False
    return host in SHORTENERS or any(host.endswith("." + s) for s in SHORTENERS)


def _unicode_host(url: str) -> str | None:
    host = (urlparse(url).hostname or "")
    if "xn--" not in host.lower():
        return None
    try:
        decoded = host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return None
    return decoded if decoded != host else None


_PLAIN_NOTES = (
    (
        "javascript shell",
        "This page is mostly JavaScript with almost no static links. Those "
        "missing links were not counted as a phishing signal.",
    ),
)


def _notes(warnings: list[FeatureWarning]) -> list[str]:
    notes = []
    seen = set()
    for warning in warnings:
        if warning.feature in UNAVAILABLE_2026:
            continue
        low = warning.message.lower()
        if "skipped" in low:
            continue
        if "page fetch failed" in low or "content parse failed" in low:
            continue
        # Minified HTML is the common case for 2026 sites; keep the fill, skip the note.
        if "minified html" in low:
            continue
        text = None
        for needle, plain in _PLAIN_NOTES:
            if needle in low:
                text = plain
                break
        if text is None:
            text = f"{FEATURE_LABELS.get(warning.feature, warning.feature)}: {warning.message}"
        if text in seen:
            continue
        seen.add(text)
        notes.append(text)
    return notes[:8]


def scan(
    url: str,
    timeout: int = 8,
    *,
    tier: str = "full",
    fetch=None,
) -> dict[str, Any]:
    """Extract features, score with the deployable model, and explain the verdict."""
    normalised = _normalise_url(url)
    assert_public_url(normalised)
    lookups = reputation.start(normalised) if tier in ("B", "full") else None
    payload, fetch = _payload_and_fetch(normalised, timeout, tier, fetch)
    estimator, artifact = payload["estimator"], payload["artifact"]
    url_estimator = payload.get("url_estimator")
    tld_prob = artifact.extra.get("tld_legit_prob") or {}
    html_fill = artifact.extra.get("html_fill") or {}
    raw_features, warnings, probe = phiusiil_feature_values(
        normalised,
        tier=tier,  # type: ignore[arg-type]
        timeout=timeout,
        fetch=fetch,
        tld_prob=tld_prob,
        html_fill=html_fill,
    )
    # dict() also accepts a Series from a test double.
    features = {str(name): float(value) for name, value in dict(raw_features).items()}
    # The page that was actually scored, which is not always the one pasted:
    # a 302 to another host is exactly what redirect-based phishing does.
    final_url = strip_userinfo(probe.final_url or normalised)
    listings = reputation.finish(lookups, final_url)
    listed = bool(listings and listings["listed"])
    domain_age = listings["domain_age_days"] if listings else None
    withheld = _withhold_risk(probe)
    use_url_only = withheld or not _html_measured(probe)
    if use_url_only and url_estimator is not None:
        feature_names = list(artifact.extra.get("url_features") or PHIUSIIL_URL_FEATURES)
        scorer = url_estimator
        warn = float(artifact.extra.get("url_threshold", artifact.threshold))
        block = float(artifact.extra.get("url_fpr_threshold", max(warn, 0.85)))
        model_label = f"{artifact.model_name} (URL-only)"
        metrics = artifact.extra.get("url_metrics") or artifact.metrics
    else:
        feature_names = list(artifact.feature_names)
        scorer = estimator
        warn = float(artifact.threshold)
        block = float(artifact.extra.get("fpr_threshold", max(warn, 0.85)))
        model_label = artifact.model_name
        metrics = artifact.metrics

    # The link model has its own TLD prior, learned from newer links.
    link_features = dict(features)
    link_prior = artifact.extra.get("url_tld_legit_prob") or tld_prob
    if link_prior is not tld_prob:
        link_features["TLDLegitimateProb"] = extract_phiusiil_url_features(
            final_url, tld_prob=link_prior
        )["TLDLegitimateProb"]
    if scorer is url_estimator:
        features = link_features

    X = _row(features, feature_names)
    probability = float(scorer.predict_proba(X)[:, 1][0])

    # Score the URL string on its own regardless of which model is serving.
    # It backs the disagreement rule below and the qualified verdict the UI
    # shows when the host never resolved.
    url_warn = float(artifact.extra.get("url_threshold", artifact.threshold))
    url_block = float(artifact.extra.get("url_fpr_threshold", max(url_warn, 0.85)))
    url_feature_names = list(artifact.extra.get("url_features") or PHIUSIIL_URL_FEATURES)
    page_probability: float | None = None
    url_probability: float | None = None
    if url_estimator is not None:
        if use_url_only:
            url_probability = probability
        else:
            page_probability = probability
            url_row = _row(link_features, url_feature_names)
            url_probability = float(url_estimator.predict_proba(url_row)[:, 1][0])

    url_pattern_risk = (
        _risk(url_probability, url_warn, url_block) if url_probability is not None else None
    )

    # Withheld scans never get a live risk band. The URL-pattern chip is the
    # only string judgment the UI shows, so a kit-shaped path (ignored by the
    # origin-only model) still has to surface, and a clean origin must not be
    # rendered as "legitimate".
    kit_path = is_kit_shaped_path(final_url)
    if withheld:
        if kit_path:
            url_pattern_risk = "phishing"
        elif url_pattern_risk in {"legitimate", "probably safe"}:
            url_pattern_risk = None

    # Two disagreement directions, both gated so they cannot undo each other.
    #
    # Drift rescue (page high, URL clean): the page model's top weights
    # (NoOfExternalRef 66%, LineOfCode 9%, NoOfSelfRef 7%) drifted between the
    # 2023 crawl and 2026 markup, so a rich homepage can pin at p ≈ 1.0.
    # Excludes free-hosting suffixes (a kit on firebaseapp.com has a clean
    # origin by construction) and kit-shaped paths (a compromised domain
    # serving /link.html is evidence, not drift).
    #
    # Mirror rescue (page clean, URL phishing, platform host): the page model
    # scores Firebase/Workers shells as rich legitimate HTML. The URL-string
    # estimator is not fooled. Requires the platform hint so a real site on
    # its own domain can never be talked up.
    disagreement = False
    disagreement_kind: str | None = None
    platform_host = bool(is_free_hosting_platform(final_url))
    if (
        not use_url_only
        and page_probability is not None
        and url_probability is not None
        and page_probability >= block
        and url_probability < url_warn
        and not platform_host
        and not kit_path
    ):
        disagreement = True
        disagreement_kind = "drift"
        probability = url_probability
        model_label = f"{artifact.model_name} (URL disagreement)"
    elif (
        not use_url_only
        and page_probability is not None
        and url_probability is not None
        and page_probability < warn
        and url_probability >= url_block
        and platform_host
    ):
        disagreement = True
        disagreement_kind = "platform"
        probability = url_probability
        model_label = f"{artifact.model_name} (URL disagreement)"
    if disagreement:
        # The score on screen is now the link model's, so read it, explain it
        # and report on it with the link model's own cuts and features.
        scorer, feature_names, features = url_estimator, url_feature_names, link_features
        warn, block = url_warn, url_block
        metrics = artifact.extra.get("url_metrics") or artifact.metrics

    risk = _risk(probability, warn, block)
    # A low band is only worth reporting when the check behind it completed.
    # Suspicious and phishing are never downgraded to "unverified".
    verdict_reason: dict[str, str] | None = None
    if not withheld and risk in {"legitimate", "probably safe"}:
        if probe.status == "fetch_failed":
            verdict_reason = _fetch_reason(probe, kit_path)
        elif _forwarded_elsewhere(
            normalised, final_url, url_estimator, url_feature_names, link_prior, url_block
        ):
            verdict_reason = {
                "code": "redirected",
                "text": (
                    "The link's own address raises a warning, but it forwarded the check "
                    "to a different site; phishing links sometimes do this to scanners. "
                    "This does not clear the link or prove phishing."
                ),
            }
        elif disagreement_kind == "drift" and risk == "probably safe":
            verdict_reason = {
                "code": "models_disagree",
                "text": (
                    "The page content resembles known phishing, and the address alone is "
                    "not clean enough to rule it out. This does not clear the link or "
                    "prove phishing."
                ),
            }
        elif disagreement_kind == "drift" and features.get("HasPasswordField") == 1:
            verdict_reason = {
                "code": "models_disagree",
                "text": (
                    "The page asks for a password and its content resembles known "
                    "phishing, but the address looks ordinary. This does not clear the "
                    "link or prove phishing."
                ),
            }
        elif (
            page_probability is not None
            and url_probability is not None
            and page_probability < warn
            and url_probability >= url_block
            and not platform_host
        ):
            verdict_reason = {
                "code": "models_disagree",
                "text": (
                    "The web address raises a warning that the page content does not, "
                    "so the two checks disagree. This does not clear the link or prove "
                    "phishing."
                ),
            }
        elif domain_age is not None and domain_age < reputation.NEW_DOMAIN_DAYS:
            verdict_reason = {
                "code": "new_domain",
                "text": (
                    f"The domain was registered less than {reputation.NEW_DOMAIN_DAYS} days "
                    "ago. Phishing often uses new domains, and so do real new sites. This "
                    "does not clear the link or prove phishing."
                ),
            }
    low_pattern = url_pattern_risk in {"legitimate", "probably safe"}
    if low_pattern and (listed or verdict_reason is not None):
        url_pattern_risk = None
    unrated = withheld or verdict_reason is not None
    if withheld:
        verdict = probe.status
    else:
        verdict = "unverified" if verdict_reason is not None else risk
    warning_map = _warning_by_feature(warnings)

    # SHAP must explain the number on screen, which may be the link model's.
    explained_X = _row(features, feature_names)

    signals: list[dict[str, Any]] = []
    try:
        from phishing.explain import shap_values

        _, values = shap_values(
            scorer, explained_X, feature_names=feature_names
        )
        signals = _signals(feature_names, values[0], features, warning_map)
    except Exception as exc:  # noqa: BLE001
        signals = []
        shap_error = f"SHAP unavailable: {exc}"
    else:
        shap_error = None

    notes = _notes(warnings)
    if shap_error:
        notes.insert(0, shap_error)
    if disagreement_kind == "drift" and verdict_reason is None:
        notes.insert(
            0,
            "The page-content model scored this as phishing, but the URL string "
            "on its own looks clean. That pattern is usually 2023-vs-2026 drift "
            "in the page-richness features rather than evidence, so the score "
            "shown is the URL-string score.",
        )
    elif disagreement_kind == "platform":
        notes.insert(
            0,
            "The page-content model scored this as legitimate, but the URL "
            "string looks like phishing and the host sits on shared free "
            "hosting. Platform HTML looks rich by construction, so the score "
            "shown is the URL-string score.",
        )
    if withheld and kit_path:
        notes.insert(
            0,
            "The URL path looks like a phishing kit (a landing file such as "
            ".html or .php). The origin-only model does not count the path, so "
            "the string is flagged from that path rather than from the host alone.",
        )
    # An unverified scan's rationale already says why; do not repeat it as a note.
    if use_url_only and verdict_reason is None:
        if probe.status == "fetch_failed":
            status_code = probe.status_code
            if status_code is not None and not (200 <= status_code < 300):
                fetch_note = (
                    f"The server answered HTTP {status_code}, so no page from this "
                    "URL was measured. An error, parking, or block page is not the "
                    "site being judged. This score is from the URL string only."
                )
            else:
                fetch_note = (
                    "The page could not be fetched. This score is from the URL string only."
                )
            notes.insert(0, fetch_note)
        else:
            notes.insert(
                0,
                "Page HTML was not measured; this probability comes from the URL-only model.",
            )
    if probe.truncated:
        notes.insert(
            0,
            "The page exceeded the 2 MB download cap, so HTML counts below are "
            "measured on a partial document.",
        )
    if final_url != normalised:
        notes.insert(
            0,
            f"This URL redirected {probe.n_redirects} time"
            f"{'' if probe.n_redirects == 1 else 's'} and ended at "
            f"{final_url}.",
        )

    payload_out = {
        "url": normalised,
        "final_url": final_url,
        "host_unicode": _unicode_host(final_url),
        "redirect_chain": list(probe.redirect_chain),
        "http_status": probe.status_code,
        "reachability": probe.to_dict(),
        "risk": None if unrated else risk,
        "verdict": verdict,
        "verdict_reason": verdict_reason,
        "url_only": use_url_only,
        "probability": probability,
        "page_probability": page_probability,
        "url_probability": url_probability,
        "url_pattern_risk": url_pattern_risk,
        "url_disagreement": disagreement,
        "reputation": listings,
        "rationale": _rationale(
            verdict, signals, probe, url_pattern_risk, verdict_reason
        ),
        "notes": notes,
        "error": None,
        "signals": signals,
        "coverage": _coverage(probe, len(feature_names)),
        "model": model_label,
        # Two different measurements, labelled as such. The holdout numbers are
        # the frozen 2023 CSV columns; the live-sample numbers are the same
        # model re-extracting features over the network, which is what a user
        # of this scanner actually gets. Showing only the first read as 99.9%
        # accuracy on live 2026 pages, which is not true.
        "model_quality": {
            "accuracy": float(metrics.get("accuracy", 0.0)),
            "auroc": float(metrics.get("auroc", 0.0)),
            "recall_at_warn": float(metrics.get("recall", 0.0)),
            "false_positive_rate_at_warn": float(metrics.get("fpr", 0.0)),
            "warn_threshold": warn,
            "block_threshold": block,
            "measured_on": (
                "links from October 2025 on, scored by a model trained on earlier links"
                if scorer is url_estimator
                else "grouped holdout of the frozen 2023 dataset columns"
            ),
            "live_sample": artifact.extra.get("live_sample") or None,
        },
        "prediction": (
            None if unrated else ("phishing" if probability >= warn else "legitimate")
        ),
        "threshold": warn,
        "warnings": [w.to_dict() for w in warnings],
        "features": dict(features),
    }
    if listed:
        payload_out |= reputation.listed_verdict(payload_out)
    return _clean_json(payload_out)


@lru_cache(maxsize=1)
def _research_findings() -> dict[str, Any]:

    leakage = load_json(REPORTS_DIR / "01_grouped_evaluation.json")
    shap_res = load_json(REPORTS_DIR / "03_shap.json")
    obsolescence = load_json(REPORTS_DIR / "04_obsolescence.json")
    minimal = load_json(REPORTS_DIR / "05_minimal_features.json")
    payload = {
        "leakage": leakage.get("leakage", {}),
        "models": leakage.get("results", []),
        "reversed_features": shap_res.get("reversed_features", []),
        "no_signal_features": shap_res.get("no_signal_features", []),
        "encoding_audit": shap_res.get("encoding_audit", []),
        "top_interactions": shap_res.get("interactions", [])[:6],
        "scenarios": obsolescence.get("scenarios", []),
        "minimal_feature_set": minimal.get("minimal_feature_set", []),
        "unavailable_features": [
            {"feature": f, "reason": DEAD_FEATURE_REASON[f]} for f in UNAVAILABLE_2026
        ],
    }
    return _clean_json(payload)


def research_findings() -> dict[str, Any]:
    """Headline numbers for the Research findings tab.

    The reports only change on deploy, so they are read once per instance.
    Callers get a copy, since the payload is a plain mutable dict.
    """
    import copy

    return copy.deepcopy(_research_findings())
