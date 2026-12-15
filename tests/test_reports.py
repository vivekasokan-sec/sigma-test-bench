"""Markdown, JUnit, and SARIF stay free of event bodies."""

from __future__ import annotations

from xml.etree import ElementTree as ET

from sigma_test_bench.evaluate import case_findings, evaluate_pack
from sigma_test_bench.load import load_pack
from sigma_test_bench.models import Severity
from sigma_test_bench.report import junit_bytes, render_markdown, sarif_document
from tests.conftest import WIN, feature_rule, write_pack

DETECTION = "    selection:\n        CommandLine|contains: LAB-MARKER\n    condition: selection\n"
SENTINEL = "SENTINEL-COMMAND-DO-NOT-LEAK"


def _false_positive(tmp_path):
    rules, samples = write_pack(
        tmp_path,
        feature_rule(DETECTION),
        [
            {
                "name": "neg<ative",
                "label": "negative",
                "logsource": WIN,
                "event": {"CommandLine": f"xx {SENTINEL} LAB-MARKER"},
            }
        ],
    )
    pack = load_pack(rules, samples)
    evaluation = evaluate_pack(pack)
    findings = case_findings(evaluation.cases)
    return evaluation, findings


def test_reports_name_the_sample_and_omit_the_event(tmp_path) -> None:
    evaluation, findings = _false_positive(tmp_path)
    markdown = render_markdown(evaluation, findings)
    junit = junit_bytes(evaluation, findings)
    sarif = sarif_document(findings)
    assert SENTINEL not in markdown
    assert SENTINEL.encode() not in junit
    assert SENTINEL not in str(sarif)
    assert "neg<ative" in markdown
    assert b"&lt;" in junit
    root = ET.fromstring(junit)
    assert junit.startswith(b"<?xml")
    failure = root.find(".//failure")
    assert failure is not None
    assert failure.get("type") == "fp"
    assert root.find(".//testcase").get("name") == "negative: neg<ative"
    result = sarif["runs"][0]["results"][0]
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-schema-2.1.0.json")
    assert result["ruleId"] == "STB200"
    assert result["level"] == "error"
    assert "message" in result and result["message"]["text"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_untested_rule_is_skipped_in_junit(tmp_path) -> None:
    rules, samples = write_pack(tmp_path, feature_rule(DETECTION), [])
    evaluation = evaluate_pack(load_pack(rules, samples))
    root = ET.fromstring(junit_bytes(evaluation, evaluation.findings))
    skipped = root.find(".//skipped")
    assert skipped is not None
    warning = next(item for item in evaluation.findings if item.code == "STB203")
    assert warning.severity is Severity.WARNING
