"""pySigma 2.4.0 matcher behaviour the bench relies on."""

from __future__ import annotations

import pytest

from sigma_test_bench.evaluate import evaluate_pack
from sigma_test_bench.lint import lint_rules
from sigma_test_bench.load import load_pack, load_rules
from tests.conftest import WIN, feature_rule, write_pack


def _outcomes(tmp_path, detection: str, samples: list[dict[str, object]], extra: str = ""):
    rules, sample_dir = write_pack(tmp_path, feature_rule(detection, extra), samples)
    pack = load_pack(rules, sample_dir)
    assert pack.load_findings == []
    evaluation = evaluate_pack(pack)
    return [case.outcome for case in evaluation.cases], evaluation


def _event(command: str, **fields: object) -> dict[str, object]:
    event: dict[str, object] = {"CommandLine": command}
    event.update(fields)
    return event


def _case(name: str, label: str, event: dict[str, object]) -> dict[str, object]:
    return {"name": name, "label": label, "event": event, "logsource": WIN}


@pytest.mark.parametrize(
    ("detection", "samples", "expected"),
    [
        (
            "    selection:\n        CommandLine|contains: lab-marker\n    condition: selection\n",
            [_case("hit", "positive", _event("xx LAB-MARKER yy"))],
            ["tp"],
        ),
        (
            "    selection:\n"
            "        CommandLine|contains|cased: lab-marker\n"
            "    condition: selection\n",
            [
                _case("upper", "negative", _event("LAB-MARKER")),
                _case("lower", "positive", _event("lab-marker")),
            ],
            ["tn", "tp"],
        ),
        (
            "    selection:\n"
            "        CommandLine|windash|contains: '-EncodedCommand'\n"
            "    condition: selection\n",
            [
                _case("slash", "positive", _event("/EncodedCommand")),
                _case("endash", "positive", _event("\u2013EncodedCommand")),
                _case("bare", "negative", _event("EncodedCommand")),
            ],
            ["tp", "tp", "tn"],
        ),
        (
            "    selection:\n"
            "        CommandLine|contains|all:\n"
            "            - urlcache\n"
            "            - split\n"
            "    condition: selection\n",
            [
                _case("both", "positive", _event("urlcache split")),
                _case("one", "negative", _event("urlcache only")),
            ],
            ["tp", "tn"],
        ),
        (
            "    selection:\n        CommandLine|re: 'A[0-9]{2}'\n    condition: selection\n",
            [
                _case("inside", "positive", _event("xx A12 yy")),
                _case("absent", "negative", _event("nope")),
            ],
            ["tp", "tn"],
        ),
        (
            "    selection:\n        CommandLine|re: '^A[0-9]{2}$'\n    condition: selection\n",
            [
                _case("padded", "negative", _event("xx A12 yy")),
                _case("exact", "positive", _event("A12")),
            ],
            ["tn", "tp"],
        ),
        (
            "    selection:\n        CommandLine|re|i: abc\n    condition: selection\n",
            [_case("upper", "positive", _event("xxABC"))],
            ["tp"],
        ),
        (
            "    selection:\n        CommandLine|base64: abc\n    condition: selection\n",
            [
                _case("exact", "positive", _event("YWJj")),
                _case("wrapped", "negative", _event("xxYWJjyy")),
            ],
            ["tp", "tn"],
        ),
        (
            "    selection:\n        CommandLine|base64|contains: abc\n    condition: selection\n",
            [_case("wrapped", "positive", _event("xxYWJjyy"))],
            ["tp"],
        ),
        (
            "    selection:\n        DestinationIp|cidr: 192.0.2.0/24\n    condition: selection\n",
            [
                _case("inside", "positive", {"DestinationIp": "192.0.2.10"}),
                _case("outside", "negative", {"DestinationIp": "198.51.100.10"}),
            ],
            ["tp", "tn"],
        ),
        (
            "    selection:\n        EventID|gt: 7000\n    condition: selection\n",
            [_case("number", "positive", {"EventID": 7045})],
            ["tp"],
        ),
        (
            "    selection:\n        User|exists: true\n    condition: selection\n",
            [
                _case("empty", "positive", {"User": ""}),
                _case("null", "positive", {"User": None}),
                _case("missing", "positive", {"CommandLine": "lab"}),
            ],
            ["tp", "tp", "fn"],
        ),
        (
            "    selection:\n        User|neq: viveka.admin\n    condition: selection\n",
            [
                _case("missing", "positive", {"CommandLine": "lab"}),
                _case("same", "negative", {"User": "viveka.admin"}),
                _case("other", "positive", {"User": "other"}),
            ],
            ["tp", "tn", "tp"],
        ),
        (
            "    selection_a:\n"
            "        CommandLine|contains: ALPHA\n"
            "    selection_b:\n"
            "        CommandLine|contains: BETA\n"
            "    filter:\n"
            "        CommandLine|contains: SKIP\n"
            "    condition: 1 of selection* and not filter\n",
            [
                _case("alpha", "positive", _event("ALPHA")),
                _case("beta", "positive", _event("BETA")),
                _case("skipped", "negative", _event("ALPHA SKIP")),
                _case("neither", "negative", _event("GAMMA")),
            ],
            ["tp", "tp", "tn", "tn"],
        ),
        (
            "    keywords:\n        - LAB-KEYWORD\n    condition: keywords\n",
            [
                _case("hit", "positive", {"Message": "see LAB-KEYWORD here"}),
                _case("miss", "negative", {"Message": "nothing"}),
            ],
            ["tp", "tn"],
        ),
        (
            "    selection_a:\n"
            "        CommandLine|contains: ALPHA\n"
            "    selection_b:\n"
            "        CommandLine|contains: BETA\n"
            "    selection_c:\n"
            "        CommandLine|contains: GAMMA\n"
            "    condition: selection_a and (selection_b or selection_c)\n",
            [
                _case("both", "positive", _event("ALPHA BETA")),
                _case("only-a", "negative", _event("ALPHA")),
                _case("a-and-c", "positive", _event("ALPHA GAMMA")),
            ],
            ["tp", "tn", "tp"],
        ),
        (
            "    selection_a:\n"
            "        CommandLine|contains: ALPHA\n"
            "    selection_b:\n"
            "        CommandLine|contains: BETA\n"
            "    condition:\n"
            "        - selection_a\n"
            "        - selection_b\n",
            [
                _case("a", "positive", _event("ALPHA")),
                _case("b", "positive", _event("BETA")),
                _case("c", "negative", _event("GAMMA")),
            ],
            ["tp", "tp", "tn"],
        ),
        (
            (
                "    selection:\n"
                "        Image|endswith: '\\powershell.exe'\n"
                "    condition: selection\n"
            ),
            [
                _case(
                    "hit",
                    "positive",
                    {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
                ),
                _case("miss", "negative", {"Image": "C:\\Windows\\System32\\cmd.exe"}),
            ],
            ["tp", "tn"],
        ),
        (
            "    selection:\n"
            "        CommandLine|fieldref: ParentCommandLine\n"
            "    condition: selection\n",
            [
                _case(
                    "same",
                    "positive",
                    {"CommandLine": "Whoami", "ParentCommandLine": "whoami"},
                ),
                _case(
                    "different",
                    "negative",
                    {"CommandLine": "whoami", "ParentCommandLine": "cmd.exe"},
                ),
            ],
            ["tp", "tn"],
        ),
        (
            "    selection:\n        CommandLine|contains: LAB\n    condition: selection\n",
            [_case("list", "positive", {"CommandLine": ["ok", "has LAB"]})],
            ["tp"],
        ),
        (
            "    selection:\n"
            "        process.command_line|contains: LAB\n"
            "    condition: selection\n",
            [
                _case("nested", "positive", {"process": {"command_line": "has LAB"}}),
                _case("dotted", "positive", {"process.command_line": "has LAB"}),
            ],
            ["tp", "tp"],
        ),
    ],
)
def test_matcher_cases(
    tmp_path, detection: str, samples: list[dict[str, object]], expected: list[str]
) -> None:
    outcomes, evaluation = _outcomes(tmp_path, detection, samples)
    assert outcomes == expected
    assert evaluation.aggregate.errors == 0


def test_string_compared_with_gt_is_an_error_not_a_miss(tmp_path) -> None:
    detection = "    selection:\n        EventID|gt: 7000\n    condition: selection\n"
    outcomes, evaluation = _outcomes(
        tmp_path,
        detection,
        [_case("text", "positive", {"EventID": "7045"})],
    )
    assert outcomes == ["error"]
    assert evaluation.aggregate.fn == 0
    assert evaluation.aggregate.errors == 1


def test_retired_aggregation_is_an_error_not_a_false_negative(tmp_path) -> None:
    detection = (
        "    selection:\n"
        "        CommandLine|contains: LAB\n"
        "    condition: selection | count() > 1\n"
    )
    rules, sample_dir = write_pack(
        tmp_path,
        feature_rule(detection, extra="timeframe: 5m\n"),
        [_case("would-be-positive", "positive", _event("LAB"))],
    )
    pack = load_pack(rules, sample_dir)
    evaluation = evaluate_pack(pack)
    assert [case.outcome for case in evaluation.cases] == ["error"]
    assert evaluation.aggregate.fn == 0
    loaded, _findings = load_rules(rules)
    assert any(item.code == "STB111" for item in lint_rules(loaded))


def test_wrong_product_does_not_match(tmp_path) -> None:
    detection = "    selection:\n        CommandLine|contains: LAB\n    condition: selection\n"
    outcomes, _evaluation = _outcomes(
        tmp_path,
        detection,
        [
            {
                "name": "linux",
                "label": "positive",
                "event": {"CommandLine": "LAB"},
                "logsource": {"category": "process_creation", "product": "linux"},
            }
        ],
    )
    assert outcomes == ["fn"]
