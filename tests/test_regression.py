"""Recall and false-positive regression against a count baseline."""

from __future__ import annotations

import json

from sigma_test_bench.evaluate import evaluate_pack
from sigma_test_bench.load import load_pack
from sigma_test_bench.models import Counts, Severity, has_errors
from sigma_test_bench.regression import (
    _recall_dropped,
    compare_baseline,
    load_baseline,
    write_baseline,
)
from tests.conftest import WIN, feature_rule, write_pack

DETECTION = "    selection:\n        CommandLine|contains: LAB-MARKER\n    condition: selection\n"


def _pack(tmp_path, positive: str, negative: str):
    rules, samples = write_pack(
        tmp_path,
        feature_rule(DETECTION),
        [
            {
                "name": "hit",
                "label": "positive",
                "event": {"CommandLine": positive},
                "logsource": WIN,
            },
            {
                "name": "miss",
                "label": "negative",
                "event": {"CommandLine": negative},
                "logsource": WIN,
            },
        ],
    )
    return load_pack(rules, samples)


def test_stable_baseline_passes(tmp_path) -> None:
    pack = _pack(tmp_path, "see LAB-MARKER", "nothing")
    evaluation = evaluate_pack(pack)
    path = tmp_path / "base.json"
    write_baseline(path, evaluation)
    findings = compare_baseline(evaluation, load_baseline(path), path)
    assert findings == []
    assert evaluation.aggregate.tp == 1
    assert evaluation.aggregate.tn == 1


def test_false_positive_rise_fails(tmp_path) -> None:
    pack = _pack(tmp_path, "see LAB-MARKER", "nothing")
    evaluation = evaluate_pack(pack)
    path = tmp_path / "base.json"
    write_baseline(path, evaluation)
    worse = _pack(tmp_path, "see LAB-MARKER", "also LAB-MARKER")
    current = evaluate_pack(worse)
    findings = compare_baseline(current, load_baseline(path), path)
    assert any(item.code == "STB211" and item.severity is Severity.ERROR for item in findings)


def test_recall_drop_fails_and_rise_does_not(tmp_path) -> None:
    good = evaluate_pack(_pack(tmp_path, "see LAB-MARKER", "nothing"))
    path = tmp_path / "base.json"
    write_baseline(path, good)
    missed = evaluate_pack(_pack(tmp_path, "no marker", "nothing"))
    dropped = compare_baseline(missed, load_baseline(path), path)
    assert any(item.code == "STB210" for item in dropped)

    write_baseline(path, missed)
    recovered = compare_baseline(good, json.loads(path.read_text(encoding="utf-8")), path)
    assert not any(item.code == "STB210" for item in recovered)


def test_removed_rule_is_a_warning(tmp_path) -> None:
    evaluation = evaluate_pack(_pack(tmp_path, "see LAB-MARKER", "nothing"))
    path = tmp_path / "base.json"
    write_baseline(path, evaluation)
    baseline = load_baseline(path)
    baseline["rules"]["gone-rule"] = {"tp": 1, "fp": 0, "tn": 1, "fn": 0, "title": "Gone"}
    findings = compare_baseline(evaluation, baseline, path)
    assert [item.code for item in findings] == ["STB213"]
    assert findings[0].severity is Severity.WARNING
    assert has_errors(findings) is False


def test_recall_edges() -> None:
    assert _recall_dropped(Counts(tp=0, fn=0), Counts(tp=0, fn=1)) is False
    assert _recall_dropped(Counts(tp=1, fn=0), Counts(tp=0, fn=0)) is True
    assert _recall_dropped(Counts(tp=1, fn=1), Counts(tp=2, fn=2)) is False
    assert _recall_dropped(Counts(tp=2, fn=0), Counts(tp=1, fn=1)) is True
