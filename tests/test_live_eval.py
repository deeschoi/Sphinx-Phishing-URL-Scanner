"""Summary metrics of scripts/07_live_sample_eval.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "scripts" / "07_live_sample_eval.py"
_spec = importlib.util.spec_from_file_location("live_sample_eval", _PATH)
live_eval = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(live_eval)


def _rows(label: int, *verdicts: str) -> list[dict]:
    return [{"label": label, "verdict": v} for v in verdicts]


def test_resolved_summary_counts_only_resolved_hosts():
    rows = _rows(
        1, "phishing", "suspicious", "legitimate", "probably safe", "unverified",
        "unreachable", "not_probed", "error",
    ) + _rows(0, "legitimate", "suspicious", "unverified", "unreachable")

    summary = live_eval._resolved_summary(rows)

    counts = {k: (v["numerator"], v["denominator"]) for k, v in summary.items()}
    assert counts == {
        "false_clear_rate": (2, 5),
        "phishing_flag_rate": (2, 5),
        "false_alarm_rate": (1, 3),
        "cant_verify_rate_phishing": (1, 5),
        "cant_verify_rate_legitimate": (1, 3),
    }
    assert summary["false_clear_rate"]["rate"] == pytest.approx(0.4)
    # "unverified" is not a rating, so the confusion matrix leaves it out.
    assert live_eval._confusion(rows)["n_rated"] == 6


def test_resolved_summary_handles_zero_denominators():
    for metric in live_eval._resolved_summary(_rows(1, "unreachable")).values():
        assert metric == {"numerator": 0, "denominator": 0, "rate": None, "ci95": None}
    live_eval._print_summary(live_eval._resolved_summary([]))


@pytest.mark.parametrize(
    ("successes", "total", "expected"),
    [(5, 10, (0.2366, 0.7634)), (0, 10, (0.0, 0.2775))],
)
def test_wilson_interval(successes, total, expected):
    assert live_eval._wilson(successes, total) == pytest.approx(expected, abs=1e-4)
