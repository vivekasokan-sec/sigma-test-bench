"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from sigma_test_bench import __version__
from sigma_test_bench.evaluate import Evaluation, case_findings, evaluate_pack
from sigma_test_bench.lint import lint_pack, lint_rules
from sigma_test_bench.load import load_pack, load_rules
from sigma_test_bench.models import Counts, Finding, has_errors, promote_warnings
from sigma_test_bench.notice import AUTHORIZED_USE
from sigma_test_bench.regression import compare_baseline, load_baseline, write_baseline
from sigma_test_bench.report import counts_line, render_markdown, write_junit, write_sarif


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 2
    try:
        return int(args.func(args))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma-test-bench",
        description="Test Sigma rules against labelled events.\n\n" + AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"sigma-test-bench {__version__}")
    commands = parser.add_subparsers(dest="command")

    run = _add(commands, "run", "Evaluate labelled samples and report precision and recall.")
    _rules_and_samples(run)
    _reports(run)
    run.add_argument(
        "--fail-on-untested",
        action="store_true",
        help="Exit 1 when a rule has no labelled samples.",
    )
    run.set_defaults(func=_cmd_run)

    lint = _add(commands, "lint", "Check rules for structure, modifiers, and ATT&CK tags.")
    lint.add_argument("--rules", type=Path, required=True)
    lint.add_argument(
        "--strict",
        action="store_true",
        help="Treat lint warnings as errors.",
    )
    _reports(lint)
    lint.set_defaults(func=_cmd_lint)

    baseline = _add(commands, "baseline", "Write the current counts as a regression baseline.")
    _rules_and_samples(baseline)
    baseline.add_argument("--output", type=Path, required=True)
    baseline.set_defaults(func=_cmd_baseline)

    regress = _add(
        commands,
        "regress",
        "Fail if recall drops or false positives rise against a baseline.",
    )
    _rules_and_samples(regress)
    regress.add_argument("--baseline", type=Path, required=True)
    regress.add_argument(
        "--allow-untested",
        action="store_true",
        help="Do not fail when a rule has no labelled samples.",
    )
    _reports(regress)
    regress.set_defaults(func=_cmd_regress)

    check = _add(commands, "check", "Lint, evaluate, and optionally compare a baseline.")
    _rules_and_samples(check)
    check.add_argument("--baseline", type=Path)
    check.add_argument("--strict", action="store_true")
    check.add_argument("--allow-untested", action="store_true")
    _reports(check)
    check.set_defaults(func=_cmd_check)
    return parser


def _add(commands: Any, name: str, help_text: str) -> argparse.ArgumentParser:
    parser = commands.add_parser(
        name,
        help=help_text,
        description=help_text + "\n\n" + AUTHORIZED_USE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    if not isinstance(parser, argparse.ArgumentParser):
        raise TypeError("argparse did not return a parser")
    return parser


def _rules_and_samples(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--samples", type=Path, required=True)


def _reports(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--markdown", type=str, help="Write Markdown to this path, or - for stdout."
    )
    parser.add_argument("--junit", type=Path)
    parser.add_argument("--sarif", type=Path)
    parser.add_argument("--quiet", action="store_true", help="Do not print the Markdown report.")


def _cmd_run(args: argparse.Namespace) -> int:
    pack = load_pack(args.rules, args.samples)
    if not pack.rules:
        return _empty(pack.load_findings)
    evaluation = evaluate_pack(pack, fail_on_untested=args.fail_on_untested)
    findings = pack.load_findings + evaluation.findings + case_findings(evaluation.cases)
    _emit(args, evaluation, findings)
    return 1 if has_errors(findings) else 0


def _cmd_lint(args: argparse.Namespace) -> int:
    rules, load_findings = load_rules(args.rules)
    if not rules and not load_findings:
        print("error: no Sigma rules found", file=sys.stderr)
        return 2
    findings = promote_warnings(load_findings + lint_rules(rules), args.strict)
    evaluation = _empty_evaluation()
    _emit(args, evaluation, findings)
    return 1 if has_errors(findings) else 0


def _cmd_baseline(args: argparse.Namespace) -> int:
    pack = load_pack(args.rules, args.samples)
    if not pack.rules:
        return _empty(pack.load_findings)
    evaluation = evaluate_pack(pack, fail_on_untested=False)
    if evaluation.aggregate.errors or pack.load_findings:
        print(
            "error: refusing to write a baseline while samples or rules fail to load",
            file=sys.stderr,
        )
        return 1
    write_baseline(args.output, evaluation)
    print(f"wrote {args.output}", file=sys.stderr)
    print(counts_line(evaluation.aggregate), file=sys.stderr)
    if evaluation.aggregate.fp or evaluation.aggregate.fn:
        print("note: baseline includes false positives or false negatives", file=sys.stderr)
    return 0


def _cmd_regress(args: argparse.Namespace) -> int:
    pack = load_pack(args.rules, args.samples)
    if not pack.rules:
        return _empty(pack.load_findings)
    evaluation = evaluate_pack(pack, fail_on_untested=not args.allow_untested)
    baseline = load_baseline(args.baseline)
    regression = compare_baseline(evaluation, baseline, args.baseline)
    error_cases = [item for item in case_findings(evaluation.cases) if item.code == "STB202"]
    findings = pack.load_findings + evaluation.findings + error_cases + regression
    _emit(args, evaluation, findings)
    return 1 if has_errors(findings) else 0


def _cmd_check(args: argparse.Namespace) -> int:
    pack = load_pack(args.rules, args.samples)
    if not pack.rules:
        return _empty(pack.load_findings)
    lint_findings = promote_warnings(lint_pack(pack), args.strict)
    evaluation = evaluate_pack(pack, fail_on_untested=not args.allow_untested)
    untested = [item for item in evaluation.findings if item.code == "STB203"]
    findings = lint_findings + case_findings(evaluation.cases) + untested
    if args.baseline:
        findings.extend(compare_baseline(evaluation, load_baseline(args.baseline), args.baseline))
    _emit(args, evaluation, findings)
    return 1 if has_errors(findings) else 0


def _emit(args: argparse.Namespace, evaluation: Evaluation, findings: list[Finding]) -> None:
    text = render_markdown(evaluation, findings)
    markdown = getattr(args, "markdown", None)
    junit = getattr(args, "junit", None)
    sarif = getattr(args, "sarif", None)
    quiet = getattr(args, "quiet", False)
    if isinstance(markdown, str) and markdown != "-":
        destination = Path(markdown)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding="utf-8")
    if junit is not None:
        write_junit(junit, evaluation, findings)
    if sarif is not None:
        write_sarif(sarif, findings)
    show_stdout = not quiet and (not isinstance(markdown, str) or markdown == "-")
    if show_stdout:
        sys.stdout.write(text)


def _empty(findings: list[Finding]) -> int:
    for finding in findings:
        print(f"error: {finding.message}", file=sys.stderr)
    if not findings:
        print("error: no Sigma rules found", file=sys.stderr)
    return 2


def _empty_evaluation() -> Evaluation:
    return Evaluation(cases=[], per_rule={}, aggregate=Counts(), untested=[], findings=[])
