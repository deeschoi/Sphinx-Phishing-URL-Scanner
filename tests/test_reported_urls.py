"""Links users reported must never come back as cleared. Offline: the failure is replayed."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from phishing.features.fetch import FetchResult

REPORTED = json.loads(
    (Path(__file__).parent / "fixtures" / "reported_urls.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("entry", REPORTED, ids=[e["url"] for e in REPORTED])
def test_reported_url_is_not_cleared(entry, monkeypatch):
    from phishing.scanner import scan
    from phishing.tuning import load_model

    try:
        load_model()
    except FileNotFoundError:
        # CI sets this after training, so a missing model cannot skip the check there.
        if os.environ.get("SPHINX_REQUIRE_MODEL") == "1":
            raise
        pytest.skip("no trained model")

    monkeypatch.setattr("phishing.netguard.resolve_host", lambda host: [])
    fetch = FetchResult(
        url=entry["url"],
        final_url=entry["url"],
        ok=False,
        status_code=None,
        html="",
        soup=None,
        n_redirects=0,
        error=entry["failure"],
        error_kind=entry["failure"],
    )

    result = scan(entry["url"], fetch=fetch)

    assert result["verdict"] not in {"legitimate", "probably safe"}
