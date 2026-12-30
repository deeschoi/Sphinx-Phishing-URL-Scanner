"""Train the link model and write models/url.ubj and models/url_model.json.

The link model learns from the 2023 PhiUSIIL table plus links first seen in
2025-26. Newer phishing links are in datasets/recent_phishing.csv. The newer
ordinary links come from Common Crawl, whose terms do not clearly allow
republishing them, so they stay in data/ (gitignored) and the trained model is
committed instead. scripts/08_collect_urls.py collects both files again.

`phishing train` does not run this. It packages the committed model.

IsHTTPS is left out: nearly every phishing link now uses https, so the 2023
"http means phishing" rule no longer holds.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.model_selection import GroupKFold

from phishing.config import PHIUSIIL_URL_FEATURES, PROJECT_ROOT, URL_MODEL_DIR
from phishing.data import (
    apply_tld_prior,
    fit_tld_legit_prob,
    load_phiusiil_parts,
    load_phiusiil_raw,
)
from phishing.evaluate import fpr_target_threshold, metric_dict, threshold_report
from phishing.features.phiusiil_content import _registered
from phishing.features.phiusiil_url import _host, _tld, extract_phiusiil_url_features
from phishing.io import save_json
from phishing.models import build_models

FEATURES = [name for name in PHIUSIIL_URL_FEATURES if name != "IsHTTPS"]
SPLIT_DATE = "2025-10-01"
# False-alarm rates on ordinary recent links that set the two cuts.
TARGET_FPR = {"warn": 0.05, "block": 0.01}
PER_DOMAIN = 3  # one phishing campaign must not dominate


def recent_links(phishing: Path, ordinary: Path) -> pd.DataFrame:
    parts = [pd.read_csv(path).assign(y=y) for path, y in ((phishing, 1), (ordinary, 0))]
    links = pd.concat(parts, ignore_index=True)
    links["group"] = [_registered(url) or _host(url) for url in links["url"]]
    both = set(links.group[links.y == 1]) & set(links.group[links.y == 0])
    links = links[~links.group.isin(both)].groupby("group").head(PER_DOMAIN)
    return links.reset_index(drop=True)


def weights(y: pd.Series, recent: pd.Series) -> np.ndarray:
    """Old and recent links count equally, and so do the classes within each."""
    cell = recent.astype(int) * 2 + y
    return (len(y) / 4 / cell.map(cell.value_counts())).to_numpy()


class LinkModel:
    def fit(self, X: pd.DataFrame, rows: pd.DataFrame) -> LinkModel:
        w = weights(rows.y, rows.recent)
        # Repeating recent rows gives the TLD prior the same balance.
        repeat = np.where(rows.recent, 10, 1)
        self.prior = fit_tld_legit_prob(rows.tld.repeat(repeat), rows.y.repeat(repeat).to_numpy())
        self.estimator = clone(build_models(["XGBoost"])["XGBoost"]).fit(
            apply_tld_prior(X, rows.tld, self.prior)[FEATURES], rows.y, sample_weight=w
        )
        return self

    def score(self, X: pd.DataFrame, rows: pd.DataFrame) -> np.ndarray:
        frame = apply_tld_prior(X, rows.tld, self.prior)[FEATURES]
        return self.estimator.predict_proba(frame)[:, 1]


def cuts(X: pd.DataFrame, rows: pd.DataFrame) -> dict[str, float]:
    """Thresholds from out-of-fold scores on recent links only."""
    scores = np.zeros(len(rows))
    for train, test in GroupKFold(5).split(X, rows.y, rows.group):
        model = LinkModel().fit(X.iloc[train], rows.iloc[train])
        scores[test] = model.score(X.iloc[test], rows.iloc[test])
    recent = rows.recent.to_numpy()
    y, p = rows.y.to_numpy()[recent], scores[recent]
    return {name: float(fpr_target_threshold(y, p, rate)[0]) for name, rate in TARGET_FPR.items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--phishing", type=Path, default=PROJECT_ROOT / "datasets" / "recent_phishing.csv"
    )
    parser.add_argument(
        "--ordinary", type=Path, default=PROJECT_ROOT / "data" / "recent_ordinary.csv"
    )
    parser.add_argument("--out", type=Path, default=URL_MODEL_DIR)
    parser.add_argument(
        "--time-split-only",
        action="store_true",
        help=f"Save the model trained only on links first seen before {SPLIT_DATE}.",
    )
    args = parser.parse_args()

    old_X, _, old_y, _, old_tld = load_phiusiil_parts()
    urls = load_phiusiil_raw()["URL"]
    old = pd.DataFrame(
        {
            "y": old_y,
            "tld": old_tld,
            "recent": False,
            "first_seen": "",
            "group": [_registered(url) or _host(url) for url in urls],
        }
    )
    links = recent_links(args.phishing, args.ordinary)
    links["recent"], links["tld"] = True, [_tld(_host(url)) for url in links.url]
    new_X = pd.DataFrame([extract_phiusiil_url_features(url) for url in links.url])
    X = pd.concat([old_X, new_X], ignore_index=True)
    rows = pd.concat([old, links.drop(columns="url")], ignore_index=True)

    # Honest test: learn from the past, score later links from unseen domains.
    later = rows.recent & (rows.first_seen >= SPLIT_DATE)
    past = ~later & ~rows.group.isin(set(rows.group[later]))
    test = later & ~rows.group.where(later).duplicated()
    model = LinkModel().fit(X[past], rows[past])
    thresholds = cuts(X[past], rows[past])
    y, p = rows.y[test].to_numpy(), model.score(X[test], rows[test])
    metrics = metric_dict(y, (p >= thresholds["warn"]).astype(int), p)
    metrics["fpr"] = threshold_report(y, p, thresholds["warn"])["fpr"]
    report = {name: threshold_report(y, p, cut) for name, cut in thresholds.items()}
    print("test links:", int((y == 1).sum()), "phishing,", int((y == 0).sum()), "ordinary")
    print("metrics:", metrics)
    print("cuts:", report)

    if not args.time_split_only:
        model, thresholds = LinkModel().fit(X, rows), cuts(X, rows)
    args.out.mkdir(parents=True, exist_ok=True)
    model.estimator.get_booster().save_model(str(args.out / "url.ubj"))
    save_json(
        {
            "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "features": FEATURES,
            "tld_legit_prob": model.prior,
            "warn": thresholds["warn"],
            "block": thresholds["block"],
            "metrics": metrics,
            "thresholds": report,
            "evaluation": (
                f"links first seen from {SPLIT_DATE}, one per registered domain, scored by a "
                "model trained only on earlier links from other domains"
            ),
            "n_test": {"phishing": int((y == 1).sum()), "ordinary": int((y == 0).sum())},
            "n_recent_train": {
                "phishing": int((links.y == 1).sum()),
                "ordinary": int((links.y == 0).sum()),
            },
        },
        args.out / "url_model.json",
    )


if __name__ == "__main__":
    main()
