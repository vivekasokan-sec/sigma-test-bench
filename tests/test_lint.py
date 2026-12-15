"""Good and bad rule fixtures for the linter."""

from __future__ import annotations

import pytest

from sigma_test_bench.lint import lint_pack, lint_rules
from sigma_test_bench.load import load_pack, load_rules
from sigma_test_bench.models import Severity, promote_warnings
from tests.conftest import ROOT

BAD = ROOT / "tests" / "fixtures" / "bad"
GOOD = ROOT / "tests" / "fixtures" / "good"

CASES = [
    ("missing_title.yml", "STB100", Severity.ERROR),
    ("deprecated_aggregation.yml", "STB111", Severity.ERROR),
    ("unknown_modifier.yml", "STB110", Severity.ERROR),
    ("missing_attack.yml", "STB120", Severity.ERROR),
    ("unknown_technique.yml", "STB121", Severity.ERROR),
    ("revoked_technique.yml", "STB122", Severity.ERROR),
    ("deprecated_technique.yml", "STB122", Severity.ERROR),
    ("stale_tactic.yml", "STB123", Severity.ERROR),
    ("underscore_tactic.yml", "STB124", Severity.ERROR),
    ("all_on_scalar.yml", "STB112", Severity.ERROR),
    ("slash_date.yml", "STB127", Severity.WARNING),
    ("alias_modifier.yml", "STB113", Severity.WARNING),
    ("re_flag_without_re.yml", "STB114", Severity.ERROR),
    ("related_obsoletes.yml", "STB115", Severity.ERROR),
    ("uuid_not_v4.yml", "STB128", Severity.WARNING),
    ("mixed_case_logsource.yml", "STB129", Severity.WARNING),
    ("correlation.yml", "STB130", Severity.ERROR),
    ("filter_doc.yml", "STB131", Severity.ERROR),
    ("action_global.yml", "STB132", Severity.ERROR),
    ("duplicate_key.yml", "STB102", Severity.ERROR),
    ("multi_document.yml", "STB102", Severity.ERROR),
]


@pytest.mark.parametrize(("filename", "code", "severity"), CASES)
def test_bad_fixture(filename: str, code: str, severity: Severity) -> None:
    rules, load_findings = load_rules(BAD / filename)
    assert load_findings == []
    findings = lint_rules(rules)
    matched = [item for item in findings if item.code == code]
    assert matched, [item.code for item in findings]
    assert matched[0].severity is severity


def test_alias_with_re_is_only_a_warning() -> None:
    rules, _load_findings = load_rules(BAD / "alias_modifier.yml")
    findings = lint_rules(rules)
    assert "STB114" not in {item.code for item in findings}
    assert any(item.code == "STB113" and item.severity is Severity.WARNING for item in findings)


def test_revoked_technique_names_the_replacement() -> None:
    rules, _load_findings = load_rules(BAD / "revoked_technique.yml")
    findings = lint_rules(rules)
    message = next(item.message for item in findings if item.code == "STB122")
    assert "T1562" in message
    assert "T1685" in message


def test_strict_promotes_the_slash_date_warning() -> None:
    rules, _load_findings = load_rules(BAD / "slash_date.yml")
    findings = promote_warnings(lint_rules(rules), True)
    assert any(item.code == "STB127" and item.severity is Severity.ERROR for item in findings)


def test_valid_minimal_passes_strict_lint() -> None:
    pack = load_pack(GOOD / "rules", GOOD / "samples")
    assert promote_warnings(lint_pack(pack), True) == []


def test_duplicate_rule_id() -> None:
    rules, _load_findings = load_rules(BAD / "duplicate_id")
    findings = lint_rules(rules)
    assert any(item.code == "STB101" for item in findings)


def test_group_id_is_shape_checked_and_does_not_replace_a_technique(tmp_path) -> None:
    text = (GOOD / "rules" / "valid_minimal.yml").read_text(encoding="utf-8")
    text = text.replace(
        "    - attack.t1059\n",
        "    - attack.t1059\n    - attack.g0006\n",
    )
    path = tmp_path / "grouped.yml"
    path.write_text(text, encoding="utf-8")
    rules, _load_findings = load_rules(path)
    assert lint_rules(rules) == []

    broken = text.replace("attack.g0006", "attack.g12")
    path.write_text(broken, encoding="utf-8")
    rules, _load_findings = load_rules(path)
    assert any(item.code == "STB121" for item in lint_rules(rules))
