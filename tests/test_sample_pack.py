"""The shipped rule pack is original, labelled, and matches the README."""

from __future__ import annotations

import json
from pathlib import Path

from sigma_test_bench.attack import load_catalog
from sigma_test_bench.evaluate import evaluate_pack
from sigma_test_bench.lint import lint_pack
from sigma_test_bench.load import load_pack
from sigma_test_bench.models import promote_warnings
from sigma_test_bench.notice import AUTHORIZED_USE
from sigma_test_bench.regression import compare_baseline, load_baseline, write_baseline
from sigma_test_bench.report import _SARIF_RULES, counts_line
from tests.conftest import ROOT

RULES = ROOT / "rules"
SAMPLES = ROOT / "samples"
BASELINE = ROOT / "baselines" / "sample-pack.json"


def test_pack_matches_labels_and_strict_lint() -> None:
    pack = load_pack(RULES, SAMPLES)
    assert pack.load_findings == []
    assert promote_warnings(lint_pack(pack), True) == []
    evaluation = evaluate_pack(pack)
    counts = evaluation.aggregate
    assert len(pack.rules) == 14
    assert len(evaluation.cases) == 70
    assert counts.tp == 28
    assert counts.fp == 0
    assert counts.tn == 42
    assert counts.fn == 0
    assert counts.errors == 0
    assert evaluation.untested == []
    assert counts.precision() == 1
    assert counts.recall() == 1
    assert counts.false_positive_rate() == 0
    for rule, samples in zip(pack.rules, pack.samples, strict=True):
        labels = {sample.label for sample in samples}
        assert "positive" in labels
        assert "negative" in labels
        assert rule.raw is not None
        assert rule.raw["author"] == "Vivek Asokan"
        assert rule.raw["status"] == "experimental"


def test_readme_records_the_measurement() -> None:
    pack = load_pack(RULES, SAMPLES)
    evaluation = evaluate_pack(pack)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert counts_line(evaluation.aggregate) in readme
    assert "sigma-test-bench run --rules rules --samples samples" in readme
    assert AUTHORIZED_USE in readme
    credit = (
        "Built with AI assistance; designed, reviewed and validated by "
        "Vivek Asokan, security researcher and red teamer."
    )
    assert credit in readme
    lint_doc = (ROOT / "docs" / "explained" / "lint.md").read_text(encoding="utf-8")
    for code, _level, _text in _SARIF_RULES:
        assert code in lint_doc


def test_committed_baseline_matches_a_fresh_run(tmp_path: Path) -> None:
    evaluation = evaluate_pack(load_pack(RULES, SAMPLES))
    fresh = tmp_path / "base.json"
    write_baseline(fresh, evaluation)
    assert json.loads(fresh.read_text(encoding="utf-8")) == json.loads(
        BASELINE.read_text(encoding="utf-8")
    )
    assert compare_baseline(evaluation, load_baseline(BASELINE), BASELINE) == []


def test_tags_are_current_and_samples_are_synthetic() -> None:
    catalog = load_catalog()
    for path in RULES.rglob("*.yml"):
        text = path.read_text(encoding="utf-8")
        assert "attack.defense-evasion" not in text
        detection = text.split("detection:", 1)[1]
        assert "-enc" not in detection
    pack = load_pack(RULES, SAMPLES)
    for rule in pack.rules:
        assert rule.parsed is not None
        techniques = [
            tag.name.upper()
            for tag in rule.parsed.tags
            if tag.namespace == "attack" and tag.name.upper().startswith("T")
        ]
        assert techniques
        for technique_id in techniques:
            record = catalog.techniques[technique_id]
            assert record.revoked is False
            assert record.deprecated is False
    gap = next(
        case
        for case in evaluate_pack(pack).cases
        if case.sample_name == "single-redirect-out-of-scope"
    )
    assert gap.label == "negative"
    assert gap.outcome == "tn"
    for path in SAMPLES.rglob("*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            event = json.loads(line)["event"]
            if "Hostname" in event:
                assert str(event["Hostname"]).endswith(".viveka.lab")
            if "User" in event:
                assert event["User"] == "viveka.admin"
