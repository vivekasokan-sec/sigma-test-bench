"""The captured lab events still score the way the committed baseline says."""

from __future__ import annotations

import json
from pathlib import Path

from sigma_test_bench.evaluate import evaluate_pack
from sigma_test_bench.load import load_pack
from sigma_test_bench.regression import compare_baseline, load_baseline, write_baseline
from tests.conftest import ROOT

RULES = ROOT / "rules" / "linux"
SAMPLES = ROOT / "lab" / "samples" / "linux"
BASELINE = ROOT / "lab" / "baseline.json"


def test_lab_events_match_their_labels(tmp_path: Path) -> None:
    evaluation = evaluate_pack(load_pack(RULES, SAMPLES))
    counts = evaluation.aggregate
    assert counts.tp == 6
    assert counts.fp == 0
    assert counts.tn == 6
    assert counts.fn == 0
    assert counts.errors == 0
    assert evaluation.untested == []
    fresh = tmp_path / "lab.json"
    write_baseline(fresh, evaluation)
    assert json.loads(fresh.read_text(encoding="utf-8")) == json.loads(
        BASELINE.read_text(encoding="utf-8")
    )
    assert compare_baseline(evaluation, load_baseline(BASELINE), BASELINE) == []
