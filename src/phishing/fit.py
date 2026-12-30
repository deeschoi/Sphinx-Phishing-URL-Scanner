"""Fit the served PhiUSIIL model and write it to artifacts/ in native XGBoost format."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import numpy as np
import pandas as pd
from sklearn.base import clone

from phishing.config import (
    ARTIFACTS_DIR,
    PHIUSIIL_HTML_FEATURES,
    PHIUSIIL_MODEL_FEATURES,
    PHIUSIIL_URL_FEATURES,
    REPORTS_DIR,
    ensure_dirs,
)
from phishing.data import (
    apply_tld_prior,
    fit_tld_legit_prob,
    grouped_split,
    load_phiusiil_parts,
)
from phishing.evaluate import best_cost_threshold, metric_dict, threshold_report
from phishing.io import save_json
from phishing.models import build_models
from phishing.tuning import check_native_parity, load_payload, persist_model

MODEL_NAME = "XGBoost"
OPERATING_POINTS = {"warn": (1.0, 1.0), "block": (10.0, 1.0)}


def _fit_eval(template, X_tr, y_tr, X_te, y_te) -> tuple[Any, dict[str, Any], dict[str, dict]]:
    evaluated = clone(template).fit(X_tr, y_tr)
    proba = evaluated.predict_proba(X_te)[:, 1]
    metrics = metric_dict(y_te, evaluated.predict(X_te), proba)
    thresholds: dict[str, dict[str, float]] = {}
    for name, (fp_cost, fn_cost) in OPERATING_POINTS.items():
        t, _ = best_cost_threshold(y_te, proba, fp_cost, fn_cost)
        thresholds[name] = threshold_report(y_te, proba, t)
    return evaluated, metrics, thresholds


def train_phiusiil_model(*, model_name: str = MODEL_NAME) -> dict[str, Any]:
    """Train on PhiUSIIL, evaluate on a host-grouped holdout, persist the served model.

    Persists two estimators: the 48-feature page model and a URL-only fallback
    used when HTML was not measured. Missing HTML is never scored as zeros.
    """
    ensure_dirs()
    url_df, html_df, y, groups, tlds = load_phiusiil_parts()
    features = list(PHIUSIIL_MODEL_FEATURES)

    dummy = pd.DataFrame({"_": np.zeros(len(y))}, index=y.index)
    _, _, y_tr, y_te, _, _ = grouped_split(dummy, y, groups)
    train_prior = fit_tld_legit_prob(tlds.loc[y_tr.index], y_tr)
    served_prior = fit_tld_legit_prob(tlds, y)

    url_eval = apply_tld_prior(url_df, tlds, train_prior)
    X_eval = pd.concat([url_eval, html_df], axis=1)[features]
    X_tr, X_te = X_eval.loc[y_tr.index], X_eval.loc[y_te.index]

    url_served_df = apply_tld_prior(url_df, tlds, served_prior)
    X = pd.concat([url_served_df, html_df], axis=1)[features]
    tld_prob = served_prior

    html_fill = {
        name: float(X_tr.loc[y_tr == 0, name].median()) if (y_tr == 0).any() else 0.0
        for name in PHIUSIIL_HTML_FEATURES
    }

    # Only the served estimator. build_models() would also construct LightGBM,
    # which the Vercel train environment does not install.
    template = build_models([model_name])[model_name]
    _, metrics, thresholds = _fit_eval(template, X_tr, y_tr, X_te, y_te)
    warn = thresholds["warn"]["threshold"]
    block = max(thresholds["block"]["threshold"], warn)

    url_cols = list(PHIUSIIL_URL_FEATURES)
    _, url_metrics, url_thresholds = _fit_eval(
        template, X_tr[url_cols], y_tr, X_te[url_cols], y_te
    )
    url_warn = url_thresholds["warn"]["threshold"]
    url_block = max(url_thresholds["block"]["threshold"], url_warn)

    served_metrics = dict(metrics)
    served_metrics["recall"] = thresholds["warn"]["recall"]
    served_metrics["fpr"] = thresholds["warn"]["fpr"]

    served = clone(template).fit(X, y)
    url_served = clone(template).fit(X[url_cols], y)

    importances = {}
    raw_imp = getattr(served, "feature_importances_", None)
    if raw_imp is not None:
        importances = {
            name: float(score)
            for name, score in sorted(
                zip(features, raw_imp, strict=True),
                key=lambda row: -row[1],
            )
        }
    url_importances = {}
    raw_url_imp = getattr(url_served, "feature_importances_", None)
    if raw_url_imp is not None:
        url_importances = {
            name: float(score)
            for name, score in sorted(
                zip(url_cols, raw_url_imp, strict=True),
                key=lambda row: -row[1],
            )
        }
    extra = {
        "fpr_threshold": block,
        "operating_points": thresholds,
        "dataset": "PhiUSIIL Phishing URL (Prasad & Chandra, 2023)",
        "tld_legit_prob": tld_prob,
        "html_fill": html_fill,
        "url_features": url_cols,
        "url_threshold": url_warn,
        "url_fpr_threshold": url_block,
        "url_metrics": url_metrics,
        "url_operating_points": url_thresholds,
        "grouping": "hostname",
        "feature_importances": importances,
        "url_feature_importances": url_importances,
        "dropped": [
            "FILENAME",
            "URL",
            "Domain",
            "TLD",
            "Title",
            "URLSimilarityIndex",
            "URLCharProb",
        ],
        "https_encoding": "IsHTTPS scheme bit; not 2012 SSLfinal_State",
        "limitation": (
            "PhiUSIIL phishing rows are thin HTML shells, so page-richness "
            "features nearly separate the classes on the frozen table. The "
            "scanner uses a URL-only fallback when HTML is missing, ignores "
            "www as a subdomain, extra special character, or path/slash leak, "
            "and never scores placeholder zeros as a kit. The held-out numbers "
            "here are measured on the frozen 2023 columns and do not transfer "
            "to live 2026 scans: on a 240-host live sample (scripts/07, seed "
            "202) the scanner reads 96.8% accuracy, 93.5% recall, 1.1% FPR on "
            "the links it rated, with 85 of 240 left unrated. TLDLegitimateProb is a "
            "Bayesian-shrunk P(legit|TLD) fit on the training split (not the "
            "CSV's P(TLD|legit) volume share). Free hosting suffixes carry "
            "22,478 phishing rows against 1 legitimate row and are kept out "
            "of the feature set; they gate a mirror disagreement rule so a "
            "platform-hosted kit cannot hide behind rich platform HTML."
        ),
        "live_sample": {
            "script": "scripts/07_live_sample_eval.py",
            "seed": 202,
            "n_per_class": 120,
            "accuracy": 0.968,
            "recall": 0.935,
            "false_positive_rate": 0.011,
            "precision": 0.983,
            "unrated_hosts": 85,
            "note": (
                "Live re-extraction over the network, not the frozen CSV. "
                "Rated hosts only; dead hosts and links that could not be "
                "verified are not rated."
            ),
        },
    }
    path = persist_model(
        served,
        feature_names=features,
        threshold=warn,
        metrics=served_metrics,
        model_name=model_name,
        notes=(
            "PhiUSIIL 48-feature model plus URL-only fallback. Host-grouped "
            "holdout; refitted on the full table. URL features recomputed so "
            "www is not a class leak (subdomain, special-char count, or path). "
            "Missing HTML is not filled with zeros. At scan time the two "
            "estimators are reconciled in both directions: a rich modern page "
            "whose URL string looks clean is scored from the URL (2023-vs-2026 "
            "drift), and a platform-hosted kit whose page looks rich is also "
            "scored from the URL. TLDLegitimateProb is P(legit|TLD), shrunk "
            "toward the global base rate."
        ),
        extra=extra,
        extra_estimators={"url_estimator": url_served},
    )
    # The scanner loads the native boosters, never these sklearn wrappers.
    # Prove they score the holdout identically before anything ships.
    parity = check_native_parity(
        load_payload(path),
        {"estimator": (served, X_te), "url_estimator": (url_served, X_te[url_cols])},
    )
    save_json(tld_prob, ARTIFACTS_DIR / "tld_legit_prob.json")
    save_json(html_fill, ARTIFACTS_DIR / "html_fill.json")

    card = {
        "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "dataset": extra["dataset"],
        "n_rows": int(len(X)),
        "evaluation": "grouped holdout by hostname; no host shared between train and test",
        "n_train": int(len(X_tr)),
        "n_test": int(len(X_te)),
        "phishing_rate": float(y.mean()),
        "algorithm": "XGBoost (300 trees, depth 5, lr 0.08)",
        "features": features,
        "n_features": len(features),
        "metrics": metrics,
        "thresholds": thresholds,
        "url_only": {
            "features": url_cols,
            "metrics": url_metrics,
            "thresholds": url_thresholds,
            "feature_importances": url_importances,
        },
        "dropped_leaks": extra["dropped"],
        "https_encoding": extra["https_encoding"],
        "limitation": extra["limitation"],
        "live_sample": extra["live_sample"],
        "top_importances": dict(list(importances.items())[:12]),
        "artifact": str(path),
        "native_parity_max_abs_diff": parity,
    }
    save_json(card, REPORTS_DIR / "06_model_card.json")
    return card
