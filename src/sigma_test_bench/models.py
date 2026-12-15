"""Shared result types."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class Finding:
    """One lint, load, or regression finding."""

    code: str
    severity: Severity
    message: str
    path: Path | None = None
    line: int | None = None
    rule_id: str | None = None


@dataclass(frozen=True)
class Sample:
    """One labelled event."""

    name: str
    label: Literal["positive", "negative"]
    event: dict[str, Any]
    category: str | None
    product: str | None
    service: str | None
    logsource_set: bool
    timestamp: datetime
    path: Path
    line: int
    rule_id: str | None


@dataclass(frozen=True)
class Counts:
    """Confusion-matrix counts for labelled cases. Errors are inconclusive."""

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    errors: int = 0

    @property
    def labelled_positives(self) -> int:
        return self.tp + self.fn

    @property
    def labelled_negatives(self) -> int:
        return self.fp + self.tn

    def precision(self) -> float | None:
        denom = self.tp + self.fp
        if denom == 0:
            return None
        return self.tp / denom

    def recall(self) -> float | None:
        """Detection rate on labelled positives."""
        denom = self.labelled_positives
        if denom == 0:
            return None
        return self.tp / denom

    def false_positive_rate(self) -> float | None:
        denom = self.labelled_negatives
        if denom == 0:
            return None
        return self.fp / denom


def format_rate(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.4f}"


Outcome = Literal["tp", "fp", "tn", "fn", "error"]


@dataclass(frozen=True)
class CaseResult:
    rule_key: str
    rule_id: str | None
    rule_title: str
    rule_path: Path
    sample_name: str
    label: Literal["positive", "negative"]
    outcome: Outcome
    sample_path: Path
    line: int
    detail: str


def counts_of(cases: list[CaseResult]) -> Counts:
    tp = fp = tn = fn = errors = 0
    for case in cases:
        if case.outcome == "tp":
            tp += 1
        elif case.outcome == "fp":
            fp += 1
        elif case.outcome == "tn":
            tn += 1
        elif case.outcome == "fn":
            fn += 1
        else:
            errors += 1
    return Counts(tp=tp, fp=fp, tn=tn, fn=fn, errors=errors)


def promote_warnings(findings: list[Finding], strict: bool) -> list[Finding]:
    """Copy warnings to errors when ``strict`` is set."""
    if not strict:
        return findings
    promoted: list[Finding] = []
    for finding in findings:
        if finding.severity is Severity.WARNING:
            promoted.append(
                Finding(
                    code=finding.code,
                    severity=Severity.ERROR,
                    message=finding.message,
                    path=finding.path,
                    line=finding.line,
                    rule_id=finding.rule_id,
                )
            )
        else:
            promoted.append(finding)
    return promoted


def has_errors(findings: list[Finding]) -> bool:
    return any(finding.severity is Severity.ERROR for finding in findings)
