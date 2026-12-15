"""JUnit XML, SARIF 2.1.0, and Markdown reports."""

from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree as ET

from sigma_test_bench import __version__
from sigma_test_bench.evaluate import Evaluation
from sigma_test_bench.lint import display_path
from sigma_test_bench.models import CaseResult, Counts, Finding, Severity, format_rate
from sigma_test_bench.notice import AUTHORIZED_USE

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

_SARIF_RULES: tuple[tuple[str, str, str], ...] = (
    ("STB100", "error", "Required Sigma field is missing."),
    ("STB101", "error", "A Sigma field value is invalid."),
    ("STB102", "error", "The rule file could not be parsed."),
    ("STB110", "error", "Modifier is not in the Sigma modifiers appendix."),
    ("STB111", "error", "Retired aggregation syntax."),
    ("STB112", "error", "The all modifier is used on a single value."),
    ("STB113", "warning", "Modifier is a pySigma alias rather than the appendix name."),
    ("STB114", "error", "A regular-expression flag is used without re."),
    ("STB115", "error", "Retired related-rule type."),
    ("STB120", "error", "No ATT&CK technique tag."),
    ("STB121", "error", "ATT&CK tag is not in the enterprise snapshot."),
    ("STB122", "error", "ATT&CK technique is revoked or deprecated."),
    ("STB123", "error", "ATT&CK tactic shortname is retired."),
    ("STB124", "error", "ATT&CK tactic tag uses the pre-2.0 underscore form."),
    ("STB125", "warning", "Tactic tag is not a tactic of the cited technique."),
    ("STB126", "warning", "Recommended Sigma field is missing."),
    ("STB127", "warning", "Date uses the retired slash form."),
    ("STB128", "warning", "Rule id is not a version-4 UUID."),
    ("STB129", "warning", "Logsource value is not lowercase."),
    ("STB130", "error", "Correlation rules are outside this bench."),
    ("STB131", "error", "Sigma filter documents are outside this bench."),
    ("STB132", "error", "Sigma collection actions are outside this bench."),
    ("STB200", "error", "Labelled negative sample matched."),
    ("STB201", "error", "Labelled positive sample did not match."),
    ("STB202", "error", "Sample could not be evaluated."),
    ("STB203", "warning", "Rule has no labelled samples."),
    ("STB204", "error", "Sample file could not be loaded."),
    ("STB210", "error", "Recall dropped against the baseline."),
    ("STB211", "error", "False positives rose against the baseline."),
    ("STB213", "warning", "Baseline rule is absent from this run."),
)


def render_markdown(evaluation: Evaluation, findings: list[Finding]) -> str:
    counts = evaluation.aggregate
    lines = [
        "# sigma-test-bench",
        "",
        AUTHORIZED_USE,
        "",
        "## Summary",
        "",
        f"- Rules: {len(evaluation.per_rule)}",
        f"- Untested rules: {len(evaluation.untested)}",
        f"- Labelled cases: {len(evaluation.cases)}",
        (
            f"- Counts: tp={counts.tp} fp={counts.fp} tn={counts.tn} "
            f"fn={counts.fn} errors={counts.errors}"
        ),
        f"- Precision: {format_rate(counts.precision())}",
        f"- Recall (detection rate): {format_rate(counts.recall())}",
        f"- False-positive rate: {format_rate(counts.false_positive_rate())}",
        "",
        (
            "Rates use labelled cases only. An evaluation error is inconclusive "
            "and is not a true negative."
        ),
        "",
        "## Rules",
        "",
        "| Rule | TP | FP | TN | FN | Errors | Precision | Recall |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    titles = _titles(evaluation)

    def _label(key: str) -> str:
        return titles.get(key) or key

    ordered = sorted(evaluation.per_rule, key=lambda key: _label(key).lower())
    for key in ordered:
        item = evaluation.per_rule[key]
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(_label(key)),
                    str(item.tp),
                    str(item.fp),
                    str(item.tn),
                    str(item.fn),
                    str(item.errors),
                    format_rate(item.precision()),
                    format_rate(item.recall()),
                ]
            )
            + " |"
        )
    lines.extend(["", "## Untested", ""])
    if evaluation.untested:
        for rule in evaluation.untested:
            lines.append(f"- {rule.title} ({display_path(rule.path)})")
    else:
        lines.append("None.")
    lines.extend(["", "## Findings", ""])
    if findings:
        for finding in findings:
            where = display_path(finding.path)
            if finding.line:
                where = f"{where}:{finding.line}"
            lines.append(
                f"- {finding.severity.value} {finding.code} {where}: {finding.message}".rstrip()
            )
    else:
        lines.append("None.")
    lines.append("")
    return "\n".join(lines)


def write_junit(path: Path, evaluation: Evaluation, findings: list[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(junit_bytes(evaluation, findings))


def junit_bytes(evaluation: Evaluation, findings: list[Finding]) -> bytes:
    suites = ET.Element("testsuites", name="sigma-test-bench")
    grouped: dict[str, list[CaseResult]] = {}
    for case in evaluation.cases:
        grouped.setdefault(case.rule_key, []).append(case)
    total_tests = 0
    total_failures = 0
    total_errors = 0
    total_skipped = 0
    for key in sorted(set(evaluation.per_rule) | set(grouped)):
        cases = grouped.get(key, [])
        suite = ET.SubElement(suites, "testsuite", name=key)
        failures = errors = 0
        for case in cases:
            total_tests += 1
            node = ET.SubElement(
                suite,
                "testcase",
                classname=case.rule_id or key,
                name=f"{case.label}: {case.sample_name}",
                file=display_path(case.sample_path),
                line=str(case.line),
            )
            if case.outcome in {"fp", "fn"}:
                failures += 1
                total_failures += 1
                fail = ET.SubElement(node, "failure", message=case.detail, type=case.outcome)
                fail.text = case.detail
            elif case.outcome == "error":
                errors += 1
                total_errors += 1
                err = ET.SubElement(node, "error", message=case.detail, type="error")
                err.text = case.detail
        suite.set("tests", str(len(cases)))
        suite.set("failures", str(failures))
        suite.set("errors", str(errors))
        suite.set("skipped", "0")
    for rule in evaluation.untested:
        total_tests += 1
        total_skipped += 1
        suite = ET.SubElement(suites, "testsuite", name=rule.rule_id or rule.relative)
        suite.set("tests", "1")
        suite.set("failures", "0")
        suite.set("errors", "0")
        suite.set("skipped", "1")
        skipped_case = ET.SubElement(
            suite,
            "testcase",
            classname=rule.rule_id or rule.relative,
            name="untested",
            file=display_path(rule.path),
        )
        ET.SubElement(skipped_case, "skipped", message="No labelled samples")
    structural = [
        finding
        for finding in findings
        if finding.code not in {"STB200", "STB201", "STB202", "STB203"}
    ]
    if structural:
        suite = ET.SubElement(suites, "testsuite", name="sigma-test-bench.findings")
        suite_failures = 0
        suite_errors = 0
        for finding in structural:
            total_tests += 1
            node = ET.SubElement(
                suite,
                "testcase",
                classname="sigma-test-bench",
                name=finding.code,
                file=display_path(finding.path),
            )
            if finding.line:
                node.set("line", str(finding.line))
            if finding.severity is Severity.ERROR:
                suite_failures += 1
                total_failures += 1
                fail = ET.SubElement(node, "failure", message=finding.message, type=finding.code)
                fail.text = finding.message
            else:
                ET.SubElement(node, "skipped", message=finding.message)
                total_skipped += 1
        suite.set("tests", str(len(structural)))
        suite.set("failures", str(suite_failures))
        suite.set("errors", str(suite_errors))
        suite.set("skipped", str(len(structural) - suite_failures))
    suites.set("tests", str(total_tests))
    suites.set("failures", str(total_failures))
    suites.set("errors", str(total_errors))
    suites.set("skipped", str(total_skipped))
    ET.indent(suites, space="  ")
    rendered = ET.tostring(suites, encoding="utf-8", xml_declaration=True)
    return bytes(rendered)


def write_sarif(path: Path, findings: list[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sarif_document(findings), indent=2) + "\n", encoding="utf-8")


def sarif_document(findings: list[Finding]) -> dict[str, object]:
    results = []
    for finding in findings:
        result: dict[str, object] = {
            "ruleId": finding.code,
            "level": "error" if finding.severity is Severity.ERROR else "warning",
            "message": {"text": finding.message},
        }
        if finding.path is not None:
            region: dict[str, object] = {}
            if finding.line:
                region["startLine"] = finding.line
            physical: dict[str, object] = {
                "artifactLocation": {"uri": display_path(finding.path)},
            }
            if region:
                physical["region"] = region
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sigma-test-bench",
                        "version": __version__,
                        "rules": [
                            {
                                "id": rule_id,
                                "shortDescription": {"text": text},
                                "defaultConfiguration": {"level": level},
                            }
                            for rule_id, level, text in _SARIF_RULES
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


def _titles(evaluation: Evaluation) -> dict[str, str]:
    titles: dict[str, str] = {}
    for case in evaluation.cases:
        titles.setdefault(case.rule_key, case.rule_title)
    for rule in evaluation.untested:
        titles.setdefault(rule.rule_id or rule.relative, rule.title)
    return titles


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def counts_line(counts: Counts) -> str:
    return (
        f"tp={counts.tp} fp={counts.fp} tn={counts.tn} fn={counts.fn} "
        f"precision={format_rate(counts.precision())} "
        f"recall={format_rate(counts.recall())} "
        f"false_positive_rate={format_rate(counts.false_positive_rate())}"
    )
