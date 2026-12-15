"""Compare an evaluation to a saved count baseline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sigma_test_bench import __version__
from sigma_test_bench.evaluate import Evaluation
from sigma_test_bench.models import Counts, Finding, Severity

SCHEMA_VERSION = 1


def write_baseline(path: Path, evaluation: Evaluation) -> None:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": "sigma-test-bench",
        "tool_version": __version__,
        "aggregate": _counts_dict(evaluation.aggregate),
        "rules": {
            key: {**_counts_dict(counts), "title": _title_for(evaluation, key)}
            for key, counts in sorted(evaluation.per_rule.items())
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            f"{path} is not a sigma-test-bench baseline (schema_version {SCHEMA_VERSION})"
        )
    if not isinstance(data.get("aggregate"), dict) or not isinstance(data.get("rules"), dict):
        raise ValueError(f"{path} is missing aggregate or rules")
    return data


def compare_baseline(
    evaluation: Evaluation, baseline: dict[str, Any], source: Path | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    base_agg = _as_counts(baseline["aggregate"])
    findings.extend(
        _compare_counts(
            "aggregate",
            base_agg,
            evaluation.aggregate,
            path=source,
            rule_id=None,
        )
    )
    current = evaluation.per_rule
    recorded = baseline["rules"]
    for key, raw in recorded.items():
        if not isinstance(raw, dict):
            continue
        if key not in current:
            findings.append(
                Finding(
                    code="STB213",
                    severity=Severity.WARNING,
                    message=f"Baseline rule {key} is not in this run.",
                    path=source,
                    rule_id=key,
                )
            )
            continue
        findings.extend(
            _compare_counts(key, _as_counts(raw), current[key], path=source, rule_id=key)
        )
    return findings


def _compare_counts(
    label: str,
    baseline: Counts,
    current: Counts,
    *,
    path: Path | None,
    rule_id: str | None,
) -> list[Finding]:
    findings: list[Finding] = []
    if _recall_dropped(baseline, current):
        findings.append(
            Finding(
                code="STB210",
                severity=Severity.ERROR,
                message=(
                    f"Recall dropped for {label}: "
                    f"baseline tp={baseline.tp} fn={baseline.fn}, "
                    f"current tp={current.tp} fn={current.fn}."
                ),
                path=path,
                rule_id=rule_id,
            )
        )
    if current.fp > baseline.fp:
        findings.append(
            Finding(
                code="STB211",
                severity=Severity.ERROR,
                message=(
                    f"False positives rose for {label}: "
                    f"baseline fp={baseline.fp}, current fp={current.fp}."
                ),
                path=path,
                rule_id=rule_id,
            )
        )
    return findings


def _recall_dropped(baseline: Counts, current: Counts) -> bool:
    base_pos = baseline.labelled_positives
    cur_pos = current.labelled_positives
    if base_pos == 0:
        return False
    if cur_pos == 0:
        return True
    return current.tp * base_pos < baseline.tp * cur_pos


def _counts_dict(counts: Counts) -> dict[str, int]:
    return {"tp": counts.tp, "fp": counts.fp, "tn": counts.tn, "fn": counts.fn}


def _as_counts(raw: dict[str, Any]) -> Counts:
    return Counts(
        tp=int(raw.get("tp", 0)),
        fp=int(raw.get("fp", 0)),
        tn=int(raw.get("tn", 0)),
        fn=int(raw.get("fn", 0)),
    )


def _title_for(evaluation: Evaluation, key: str) -> str:
    for case in evaluation.cases:
        if case.rule_key == key:
            return case.rule_title
    return key
