"""Match labelled samples with pySigma's SigmaMatcher."""

from __future__ import annotations

from dataclasses import dataclass

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher
from sigma.rule.rule import SigmaRule

from sigma_test_bench.load import LoadedRule, Pack
from sigma_test_bench.models import (
    CaseResult,
    Counts,
    Finding,
    Outcome,
    Sample,
    Severity,
    counts_of,
)

_KIND_CODE = {
    "correlation": "STB130",
    "filter": "STB131",
    "action": "STB132",
    "invalid": "STB102",
}
_KIND_MESSAGE = {
    "correlation": (
        "Correlation rules are outside this bench. Labelled samples score one event at a time."
    ),
    "filter": "Sigma filter documents are not applied or tested.",
    "action": "Collection actions such as global or repeat are not expanded by this bench.",
    "invalid": "The rule did not parse, so its samples were not scored.",
}


@dataclass(frozen=True)
class Evaluation:
    cases: list[CaseResult]
    per_rule: dict[str, Counts]
    aggregate: Counts
    untested: list[LoadedRule]
    findings: list[Finding]


def evaluate_pack(pack: Pack, *, fail_on_untested: bool = False) -> Evaluation:
    cases: list[CaseResult] = []
    per_rule: dict[str, Counts] = {}
    untested: list[LoadedRule] = []
    findings: list[Finding] = []
    for rule, samples in zip(pack.rules, pack.samples, strict=True):
        key = _rule_key(rule)
        if rule.kind != "rule" or rule.parsed is None or rule.parse_messages:
            message = _KIND_MESSAGE.get(rule.kind, _KIND_MESSAGE["invalid"])
            if rule.parse_messages:
                message = rule.parse_messages[0]
            code = _KIND_CODE.get(rule.kind, "STB102")
            findings.append(
                Finding(
                    code=code,
                    severity=Severity.ERROR,
                    message=message,
                    path=rule.path,
                    rule_id=rule.rule_id,
                )
            )
            if samples:
                cases.extend(_blocked(rule, key, samples, message))
            continue
        if not samples:
            untested.append(rule)
            per_rule[key] = Counts()
            continue
        rule_cases = evaluate_rule(rule.parsed, rule, samples)
        cases.extend(rule_cases)
        per_rule[key] = counts_of(rule_cases)
    severity = Severity.ERROR if fail_on_untested else Severity.WARNING
    for rule in untested:
        findings.append(
            Finding(
                code="STB203",
                severity=severity,
                message=f"{rule.title} has no labelled samples.",
                path=rule.path,
                rule_id=rule.rule_id,
            )
        )
    return Evaluation(
        cases=cases,
        per_rule=per_rule,
        aggregate=counts_of(cases),
        untested=untested,
        findings=findings,
    )


def evaluate_rule(parsed: SigmaRule, rule: LoadedRule, samples: list[Sample]) -> list[CaseResult]:
    """Match each sample against a single parsed rule."""
    collection = SigmaCollection([parsed])
    matcher = SigmaMatcher(collection, collect_errors=True)
    results: list[CaseResult] = []
    compile_error: str | None = None
    key = _rule_key(rule)
    # A retired condition pipe fails while the matcher is built, before match().
    if matcher.errors:
        detail = str(getattr(matcher.errors[-1], "error", matcher.errors[-1]))
        return [_case(rule, key, sample, "error", detail) for sample in samples]
    for sample in samples:
        if compile_error is not None:
            results.append(_case(rule, key, sample, "error", compile_error))
            continue
        logsource = _logsource(parsed, sample)
        event = Event(timestamp=sample.timestamp, logsource=logsource, data=dict(sample.event))
        before = len(matcher.errors)
        try:
            hits = matcher.match(event)
        except Exception as exc:
            detail = f"Matcher raised {type(exc).__name__}: {exc}"
            results.append(_case(rule, key, sample, "error", detail))
            continue
        if len(matcher.errors) > before:
            error = matcher.errors[-1]
            detail = str(getattr(error, "error", error))
            phase = str(getattr(error, "phase", ""))
            if phase == "compile":
                compile_error = detail
            results.append(_case(rule, key, sample, "error", detail))
            continue
        matched = bool(hits)
        outcome: Outcome
        if sample.label == "positive":
            outcome = "tp" if matched else "fn"
        else:
            outcome = "fp" if matched else "tn"
        detail = _detail(outcome)
        results.append(_case(rule, key, sample, outcome, detail))
    return results


def case_findings(cases: list[CaseResult]) -> list[Finding]:
    findings: list[Finding] = []
    for case in cases:
        if case.outcome == "fp":
            code, message = "STB200", f"False positive: {case.sample_name}"
        elif case.outcome == "fn":
            code, message = "STB201", f"False negative: {case.sample_name}"
        elif case.outcome == "error":
            code, message = "STB202", f"Evaluation error on {case.sample_name}: {case.detail}"
        else:
            continue
        findings.append(
            Finding(
                code=code,
                severity=Severity.ERROR,
                message=message,
                path=case.sample_path,
                line=case.line,
                rule_id=case.rule_id,
            )
        )
    return findings


def _blocked(rule: LoadedRule, key: str, samples: list[Sample], message: str) -> list[CaseResult]:
    return [_case(rule, key, sample, "error", message) for sample in samples]


def _case(rule: LoadedRule, key: str, sample: Sample, outcome: Outcome, detail: str) -> CaseResult:
    return CaseResult(
        rule_key=key,
        rule_id=rule.rule_id,
        rule_title=rule.title,
        rule_path=rule.path,
        sample_name=sample.name,
        label=sample.label,
        outcome=outcome,
        sample_path=sample.path,
        line=sample.line,
        detail=detail,
    )


def _detail(outcome: Outcome) -> str:
    if outcome == "fp":
        return "Labelled negative and the rule matched."
    if outcome == "fn":
        return "Labelled positive and the rule did not match."
    if outcome == "tp":
        return "Labelled positive and the rule matched."
    return "Labelled negative and the rule did not match."


def _logsource(parsed: SigmaRule, sample: Sample) -> EventLogSource:
    if sample.logsource_set:
        return EventLogSource(
            category=sample.category,
            product=sample.product,
            service=sample.service,
        )
    source = parsed.logsource
    return EventLogSource(
        category=source.category,
        product=source.product,
        service=source.service,
    )


def _rule_key(rule: LoadedRule) -> str:
    return rule.rule_id or rule.relative
