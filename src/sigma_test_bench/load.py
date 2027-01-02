"""Load Sigma YAML and labelled JSONL samples."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

import yaml
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError, SigmaRuleLocation
from sigma.rule.rule import SigmaRule

from sigma_test_bench.models import Finding, Sample, Severity
from sigma_test_bench.spec import MAX_RULE_BYTES, MAX_SAMPLE_LINE_BYTES, YAML_NODE_LIMIT

RuleKind = Literal["rule", "correlation", "filter", "action", "invalid"]
_SAMPLE_KEYS = {"name", "label", "event", "logsource", "timestamp", "rule_id", "note"}
_LOGSOURCE_KEYS = {"category", "product", "service"}


class _RuleLoader(yaml.SafeLoader):
    """Safe loader with a node cap and duplicate-key rejection."""

    def compose_node(
        self, parent: yaml.nodes.Node | None, index: yaml.nodes.Node | int | None
    ) -> yaml.nodes.Node:
        count = getattr(self, "_node_count", 0) + 1
        self._node_count = count
        if count > YAML_NODE_LIMIT:
            raise yaml.YAMLError(f"YAML document exceeds {YAML_NODE_LIMIT} nodes")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: list[Any] = []
        for key_node, _value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.YAMLError(f"duplicate YAML key {key!r}")
            seen.append(key)
        return super().construct_mapping(node, deep)


@dataclass
class LoadedRule:
    path: Path
    relative: str
    text: str
    raw: dict[str, Any] | None
    parsed: SigmaRule | None
    kind: RuleKind
    parse_messages: list[str] = field(default_factory=list)

    @property
    def rule_id(self) -> str | None:
        if self.parsed is not None and self.parsed.id is not None:
            return str(self.parsed.id)
        if self.raw is None:
            return None
        value = self.raw.get("id")
        if isinstance(value, str) and value.strip():
            return value.strip()
        return None

    @property
    def title(self) -> str:
        if self.parsed is not None:
            parsed_title = self.parsed.title
            if isinstance(parsed_title, str) and parsed_title:
                return parsed_title
        if self.raw is not None:
            raw_title = self.raw.get("title")
            if isinstance(raw_title, str) and raw_title.strip():
                return raw_title
        return self.relative


@dataclass
class Pack:
    rules: list[LoadedRule]
    samples: list[list[Sample]]
    load_findings: list[Finding]


def load_rules(path: Path) -> tuple[list[LoadedRule], list[Finding]]:
    """Load a rule file or directory without samples."""
    if not path.exists():
        return [], [
            Finding(
                code="STB102",
                severity=Severity.ERROR,
                message=f"Rules path does not exist: {path}",
                path=path,
            )
        ]
    return [_load_rule(item, path) for item in _iter_files(path, {".yml", ".yaml"})], []


def load_pack(rules: Path, samples: Path) -> Pack:
    """Pair rules with samples by relative path, then by ``rule_id``."""
    if not rules.exists():
        return Pack(
            rules=[],
            samples=[],
            load_findings=[
                Finding(
                    code="STB102",
                    severity=Severity.ERROR,
                    message=f"Rules path does not exist: {rules}",
                    path=rules,
                )
            ],
        )
    rule_files = _iter_files(rules, {".yml", ".yaml"})
    loaded = [_load_rule(path, rules) for path in rule_files]
    by_stem: dict[str, list[int]] = {}
    by_id: dict[str, int] = {}
    findings: list[Finding] = []
    for index, rule in enumerate(loaded):
        by_stem.setdefault(rule.relative, []).append(index)
        if rule.rule_id:
            previous = by_id.get(rule.rule_id)
            if previous is not None:
                findings.append(
                    Finding(
                        code="STB101",
                        severity=Severity.ERROR,
                        message=(
                            f"Duplicate rule id {rule.rule_id}, also used by "
                            f"{_display(loaded[previous].path)}"
                        ),
                        path=rule.path,
                        line=_line_of(rule.text, str(rule.rule_id)),
                        rule_id=rule.rule_id,
                    )
                )
            else:
                by_id[rule.rule_id] = index
    grouped: list[list[Sample]] = [[] for _ in loaded]
    if not samples.exists():
        findings.append(
            Finding(
                code="STB204",
                severity=Severity.ERROR,
                message=f"Samples path does not exist: {samples}",
                path=samples,
            )
        )
        return Pack(rules=loaded, samples=grouped, load_findings=findings)
    for path in _iter_files(samples, {".jsonl"}):
        stem = _relative_stem(path, samples)
        _bind_sample_file(path, stem, by_stem, by_id, loaded, grouped, findings)
    return Pack(rules=loaded, samples=grouped, load_findings=findings)


def _bind_sample_file(
    path: Path,
    stem: str,
    by_stem: dict[str, list[int]],
    by_id: dict[str, int],
    loaded: list[LoadedRule],
    grouped: list[list[Sample]],
    findings: list[Finding],
) -> None:
    paired = by_stem.get(stem, [])
    records, errors = _read_jsonl(path)
    findings.extend(errors)
    for sample in records:
        target: int | None = None
        if sample.rule_id:
            target = by_id.get(sample.rule_id)
            if target is None:
                findings.append(
                    Finding(
                        code="STB204",
                        severity=Severity.ERROR,
                        message=f"Sample {sample.name!r} names unknown rule id {sample.rule_id}",
                        path=sample.path,
                        line=sample.line,
                        rule_id=sample.rule_id,
                    )
                )
                continue
            if len(paired) == 1 and loaded[paired[0]].rule_id not in {None, sample.rule_id}:
                findings.append(
                    Finding(
                        code="STB204",
                        severity=Severity.ERROR,
                        message=(
                            f"Sample {sample.name!r} rule_id {sample.rule_id} does not match "
                            f"{loaded[paired[0]].relative}"
                        ),
                        path=sample.path,
                        line=sample.line,
                        rule_id=sample.rule_id,
                    )
                )
                continue
        elif len(paired) == 1:
            target = paired[0]
        elif len(paired) > 1:
            findings.append(
                Finding(
                    code="STB204",
                    severity=Severity.ERROR,
                    message=(
                        f"Sample {sample.name!r} needs rule_id because {stem} contains "
                        f"{len(paired)} rules"
                    ),
                    path=sample.path,
                    line=sample.line,
                )
            )
            continue
        else:
            findings.append(
                Finding(
                    code="STB204",
                    severity=Severity.ERROR,
                    message=f"Sample {sample.name!r} is not paired with a rule",
                    path=sample.path,
                    line=sample.line,
                )
            )
            continue
        grouped[target].append(sample)


def _load_rule(path: Path, root: Path) -> LoadedRule:
    relative = _relative_stem(path, root)
    size = path.stat().st_size
    if size > MAX_RULE_BYTES:
        return LoadedRule(
            path=path,
            relative=relative,
            text="",
            raw=None,
            parsed=None,
            kind="invalid",
            parse_messages=[f"Rule file exceeds {MAX_RULE_BYTES} bytes"],
        )
    text = path.read_text(encoding="utf-8")
    try:
        documents = [doc for doc in yaml.load_all(text, _RuleLoader) if doc is not None]
    except yaml.YAMLError as exc:
        return LoadedRule(
            path=path,
            relative=relative,
            text=text,
            raw=None,
            parsed=None,
            kind="invalid",
            parse_messages=[f"YAML parse error: {exc}"],
        )
    mappings = [doc for doc in documents if isinstance(doc, dict)]
    if len(documents) != len(mappings):
        return LoadedRule(
            path=path,
            relative=relative,
            text=text,
            raw=mappings[0] if mappings else None,
            parsed=None,
            kind="invalid",
            parse_messages=["Sigma document must be a YAML mapping"],
        )
    if len(mappings) != 1:
        return LoadedRule(
            path=path,
            relative=relative,
            text=text,
            raw=mappings[0] if len(mappings) == 1 else None,
            parsed=None,
            kind="invalid",
            parse_messages=[
                f"Expected one Sigma document in {relative}, found {len(mappings)}. "
                "Split rules into separate files or set rule_id on every sample."
            ],
        )
    raw = cast(dict[str, Any], mappings[0])
    kind = _kind_of(raw)
    parsed, messages = _parse_with_pysigma(text, path, kind)
    return LoadedRule(
        path=path,
        relative=relative,
        text=text,
        raw=raw,
        parsed=parsed,
        kind=kind,
        parse_messages=messages,
    )


def _kind_of(raw: dict[str, Any]) -> RuleKind:
    if "correlation" in raw:
        return "correlation"
    if "action" in raw:
        return "action"
    if "filter" in raw and "detection" not in raw:
        return "filter"
    return "rule"


def _parse_with_pysigma(
    text: str, path: Path, kind: RuleKind
) -> tuple[SigmaRule | None, list[str]]:
    messages: list[str] = []
    try:
        collection = SigmaCollection.from_yaml(
            text,
            collect_errors=True,
            source=SigmaRuleLocation(path),
        )
    except SigmaError as exc:
        return None, [str(exc)]
    for error in collection.errors:
        messages.append(str(error))
    parsed: SigmaRule | None = None
    for rule in collection.rules:
        if isinstance(rule, SigmaCorrelationRule):
            continue
        if isinstance(rule, SigmaRule):
            for error in rule.errors:
                messages.append(str(error))
            parsed = rule
            break
    if kind == "correlation":
        messages = [message for message in messages if "not found" not in message.lower()]
    return parsed, messages


def _read_jsonl(path: Path) -> tuple[list[Sample], list[Finding]]:
    samples: list[Sample] = []
    findings: list[Finding] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [], [Finding("STB204", Severity.ERROR, f"Cannot read {path}: {exc}", path)]
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > MAX_SAMPLE_LINE_BYTES:
            findings.append(
                Finding(
                    code="STB204",
                    severity=Severity.ERROR,
                    message=f"Sample line exceeds {MAX_SAMPLE_LINE_BYTES} bytes",
                    path=path,
                    line=line_no,
                )
            )
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            findings.append(
                Finding(
                    code="STB204",
                    severity=Severity.ERROR,
                    message=f"Invalid JSON: {exc.msg}",
                    path=path,
                    line=line_no,
                )
            )
            continue
        sample, error = _sample_from_object(payload, path, line_no)
        if error is not None:
            findings.append(error)
        elif sample is not None:
            samples.append(sample)
    return samples, findings


def _sample_from_object(
    payload: object, path: Path, line_no: int
) -> tuple[Sample | None, Finding | None]:
    if not isinstance(payload, dict):
        return None, Finding(
            "STB204", Severity.ERROR, "Sample line must be a JSON object", path, line_no
        )
    unknown = sorted(set(payload) - _SAMPLE_KEYS)
    if unknown:
        return None, Finding(
            "STB204",
            Severity.ERROR,
            f"Unknown sample keys: {', '.join(unknown)}",
            path,
            line_no,
        )
    label = payload.get("label")
    if label not in {"positive", "negative"}:
        return None, Finding(
            "STB204",
            Severity.ERROR,
            "Sample label must be 'positive' or 'negative'",
            path,
            line_no,
        )
    event = payload.get("event")
    if not isinstance(event, dict):
        return None, Finding(
            "STB204", Severity.ERROR, "Sample event must be a JSON object", path, line_no
        )
    logsource = payload.get("logsource")
    category = product = service = None
    logsource_set = logsource is not None
    if logsource_set:
        if not isinstance(logsource, dict):
            return None, Finding(
                "STB204", Severity.ERROR, "Sample logsource must be an object", path, line_no
            )
        extra = sorted(set(logsource) - _LOGSOURCE_KEYS)
        if extra:
            return None, Finding(
                "STB204",
                Severity.ERROR,
                f"Unknown logsource keys: {', '.join(extra)}",
                path,
                line_no,
            )
        for key in _LOGSOURCE_KEYS:
            value = logsource.get(key)
            if value is not None and not isinstance(value, str):
                return None, Finding(
                    "STB204",
                    Severity.ERROR,
                    f"logsource.{key} must be a string",
                    path,
                    line_no,
                )
        category = cast(str | None, logsource.get("category"))
        product = cast(str | None, logsource.get("product"))
        service = cast(str | None, logsource.get("service"))
    timestamp, terror = _timestamp(payload.get("timestamp"), path, line_no)
    if terror is not None:
        return None, terror
    assert timestamp is not None
    name = payload.get("name")
    if name is None:
        sample_name = f"line-{line_no}"
    elif isinstance(name, str) and name.strip():
        sample_name = name.strip()
    else:
        return None, Finding(
            "STB204", Severity.ERROR, "Sample name must be a string", path, line_no
        )
    rule_id = payload.get("rule_id")
    if rule_id is not None and not isinstance(rule_id, str):
        return None, Finding("STB204", Severity.ERROR, "rule_id must be a string", path, line_no)
    note = payload.get("note")
    if note is not None and not isinstance(note, str):
        return None, Finding("STB204", Severity.ERROR, "note must be a string", path, line_no)
    return (
        Sample(
            name=sample_name,
            label=cast(Literal["positive", "negative"], label),
            event=cast(dict[str, Any], event),
            category=category,
            product=product,
            service=service,
            logsource_set=logsource_set,
            timestamp=timestamp,
            path=path,
            line=line_no,
            rule_id=rule_id,
        ),
        None,
    )


def _timestamp(value: object, path: Path, line_no: int) -> tuple[datetime | None, Finding | None]:
    if value is None:
        return datetime(2026, 12, 15, tzinfo=UTC), None
    if not isinstance(value, str):
        return None, Finding("STB204", Severity.ERROR, "timestamp must be a string", path, line_no)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None, Finding(
            "STB204",
            Severity.ERROR,
            "timestamp must be ISO-8601",
            path,
            line_no,
        )
    if parsed.tzinfo is None:
        return None, Finding(
            "STB204",
            Severity.ERROR,
            "timestamp must include a timezone offset",
            path,
            line_no,
        )
    return parsed, None


def _iter_files(path: Path, suffixes: set[str]) -> list[Path]:
    if path.is_file():
        return [path]
    if not path.exists():
        return []
    return sorted(
        item
        for item in path.rglob("*")
        if item.is_file() and item.suffix.lower() in suffixes and not item.name.startswith(".")
    )


def _relative_stem(path: Path, root: Path) -> str:
    base = root if root.is_dir() else root.parent
    try:
        relative = path.resolve().relative_to(base.resolve())
    except ValueError:
        relative = Path(path.name)
    return relative.with_suffix("").as_posix()


def _line_of(text: str, needle: str) -> int | None:
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return index
    return None


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()
