"""CLI help, exit codes, and the example-pack check."""

from __future__ import annotations

import pytest

from sigma_test_bench.cli import main
from sigma_test_bench.notice import AUTHORIZED_USE
from tests.conftest import ROOT, WIN, feature_rule, write_pack

DETECTION = "    selection:\n        CommandLine|contains: LAB\n    condition: selection\n"


def test_help_states_authorized_use(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--help"])
    assert caught.value.code == 0
    assert AUTHORIZED_USE in capsys.readouterr().out


@pytest.mark.parametrize("command", ["run", "lint", "baseline", "regress", "check"])
def test_command_help_states_authorized_use(
    capsys: pytest.CaptureFixture[str], command: str
) -> None:
    with pytest.raises(SystemExit) as caught:
        main([command, "--help"])
    assert caught.value.code == 0
    assert AUTHORIZED_USE in capsys.readouterr().out


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--version"])
    assert caught.value.code == 0
    assert "0.1.0" in capsys.readouterr().out


def test_missing_rules_exit_2(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "run",
            "--rules",
            str(tmp_path / "missing-rules"),
            "--samples",
            str(tmp_path / "missing-samples"),
            "--quiet",
        ]
    )
    assert code == 2
    assert capsys.readouterr().out == ""


def test_false_negative_exits_1(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    rules, samples = write_pack(
        tmp_path,
        feature_rule(DETECTION),
        [
            {
                "name": "miss",
                "label": "positive",
                "event": {"CommandLine": "nothing"},
                "logsource": WIN,
            }
        ],
    )
    code = main(["run", "--rules", str(rules), "--samples", str(samples), "--quiet"])
    assert code == 1
    assert capsys.readouterr().out == ""


def test_baseline_refuses_evaluation_errors(tmp_path) -> None:
    rules, samples = write_pack(
        tmp_path,
        feature_rule("    selection:\n        EventID|gt: 7000\n    condition: selection\n"),
        [
            {
                "name": "text",
                "label": "positive",
                "event": {"EventID": "7045"},
                "logsource": WIN,
            }
        ],
    )
    output = tmp_path / "base.json"
    code = main(
        [
            "baseline",
            "--rules",
            str(rules),
            "--samples",
            str(samples),
            "--output",
            str(output),
        ]
    )
    assert code == 1
    assert not output.exists()


def test_example_pack_check_and_regress() -> None:
    rules = str(ROOT / "rules")
    samples = str(ROOT / "samples")
    baseline = str(ROOT / "baselines" / "sample-pack.json")
    assert main(["lint", "--rules", rules, "--strict", "--quiet"]) == 0
    assert (
        main(
            [
                "check",
                "--rules",
                rules,
                "--samples",
                samples,
                "--baseline",
                baseline,
                "--strict",
                "--quiet",
            ]
        )
        == 0
    )
    assert (
        main(["regress", "--rules", rules, "--samples", samples, "--baseline", baseline, "--quiet"])
        == 0
    )
