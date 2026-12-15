"""Sample pairing, YAML limits, and logsource defaults."""

from __future__ import annotations

import json

from sigma_test_bench.evaluate import evaluate_pack
from sigma_test_bench.load import load_pack, load_rules
from tests.conftest import ROOT, WIN, feature_rule, write_pack

DETECTION = "    selection:\n        CommandLine|contains: LAB\n    condition: selection\n"


def test_omitted_logsource_uses_the_rule(tmp_path) -> None:
    rules, samples = write_pack(
        tmp_path,
        feature_rule(DETECTION),
        [{"name": "bare", "label": "positive", "event": {"CommandLine": "LAB"}}],
    )
    pack = load_pack(rules, samples)
    assert pack.load_findings == []
    evaluation = evaluate_pack(pack)
    assert [case.outcome for case in evaluation.cases] == ["tp"]
    assert evaluation.cases[0].sample_name == "bare"


def test_unknown_sample_key_and_bad_label(tmp_path) -> None:
    rules, samples = write_pack(tmp_path, feature_rule(DETECTION), [])
    path = samples / "rule.jsonl"
    path.write_text(
        "\n".join(
            [
                json.dumps({"label": "positive", "event": {}, "hostname": "nope"}),
                json.dumps({"label": "benign", "event": {}}),
                json.dumps({"label": "positive", "event": {}, "timestamp": "2026-12-15T00:00:00"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    pack = load_pack(rules, samples)
    messages = " ".join(item.message for item in pack.load_findings)
    assert all(item.code == "STB204" for item in pack.load_findings)
    assert "Unknown sample keys" in messages
    assert "positive" in messages and "negative" in messages
    assert "ISO-8601" in messages or "timezone" in messages


def test_unknown_rule_id(tmp_path) -> None:
    rules, samples = write_pack(
        tmp_path,
        feature_rule(DETECTION),
        [
            {
                "name": "orphan",
                "label": "positive",
                "event": {"CommandLine": "LAB"},
                "rule_id": "00000000-0000-4000-8000-000000000000",
                "logsource": WIN,
            }
        ],
    )
    pack = load_pack(rules, samples)
    assert any("unknown rule id" in item.message for item in pack.load_findings)


def test_yaml_duplicate_key_and_multi_document() -> None:
    bad = ROOT / "tests" / "fixtures" / "bad"
    for name in ("duplicate_key.yml", "multi_document.yml"):
        rules, findings = load_rules(bad / name)
        assert findings == []
        assert rules[0].kind == "invalid"
        assert rules[0].parse_messages


def test_yaml_node_cap(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("sigma_test_bench.load.YAML_NODE_LIMIT", 3)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "wide.yml").write_text(
        "title: Wide\nlogsource:\n    product: windows\ndetection:\n    condition: selection\n",
        encoding="utf-8",
    )
    loaded, _findings = load_rules(rules)
    assert loaded[0].kind == "invalid"
    assert "nodes" in loaded[0].parse_messages[0]
