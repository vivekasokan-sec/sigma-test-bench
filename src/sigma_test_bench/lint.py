"""Lint Sigma rules against specification 2.1.0 and the ATT&CK snapshot."""

from __future__ import annotations

import re
from datetime import date, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from sigma_test_bench.attack import AttackCatalog, load_catalog
from sigma_test_bench.load import LoadedRule, Pack
from sigma_test_bench.models import Finding, Severity
from sigma_test_bench.spec import (
    ALIAS_MODIFIERS,
    DESCRIPTION_MAX,
    LEVELS,
    RE_FLAGS,
    RELATED_TYPES,
    SPEC_MODIFIERS,
    SPEC_RELEASED,
    SPEC_VERSION,
    STATUSES,
    TITLE_MAX,
    UNVERIFIED_ATTACK_PREFIXES,
)

_TAG_RE = re.compile(r"^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$")
_TECHNIQUE_RE = re.compile(r"^t\d{4}(?:\.\d{3})?$")
_UUID_TEXT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SLASH_DATE = re.compile(r"^\d{4}/\d{1,2}/\d{1,2}$")
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_PREFIX = "|".join(sorted(UNVERIFIED_ATTACK_PREFIXES, key=len, reverse=True))
_UNVERIFIED_RE = re.compile(rf"^(?:{_PREFIX})\d{{4}}$")


def lint_pack(pack: Pack, catalog: AttackCatalog | None = None) -> list[Finding]:
    snapshot = catalog if catalog is not None else load_catalog()
    findings = list(pack.load_findings)
    for rule in pack.rules:
        findings.extend(lint_rule(rule, snapshot))
    return findings


def lint_rules(rules: list[LoadedRule], catalog: AttackCatalog | None = None) -> list[Finding]:
    snapshot = catalog if catalog is not None else load_catalog()
    findings: list[Finding] = []
    seen: dict[str, LoadedRule] = {}
    for rule in rules:
        findings.extend(lint_rule(rule, snapshot))
        if not rule.rule_id:
            continue
        prior = seen.get(rule.rule_id)
        if prior is not None:
            findings.append(
                Finding(
                    code="STB101",
                    severity=Severity.ERROR,
                    message=(
                        f"Duplicate rule id {rule.rule_id}, also used by {display_path(prior.path)}"
                    ),
                    path=rule.path,
                    rule_id=rule.rule_id,
                )
            )
        else:
            seen[rule.rule_id] = rule
    return findings


def lint_rule(rule: LoadedRule, catalog: AttackCatalog) -> list[Finding]:
    if rule.raw is None:
        return [
            _finding(
                rule,
                "STB102",
                Severity.ERROR,
                rule.parse_messages[0] if rule.parse_messages else "Rule could not be parsed",
            )
        ]
    findings: list[Finding] = []
    if rule.kind == "correlation":
        findings.append(
            _finding(
                rule,
                "STB130",
                Severity.ERROR,
                (
                    "Correlation rules are outside this bench. "
                    "Labelled samples score one event at a time."
                ),
            )
        )
    elif rule.kind == "filter":
        findings.append(
            _finding(
                rule,
                "STB131",
                Severity.ERROR,
                "Sigma filter documents are not applied or tested.",
            )
        )
    elif rule.kind == "action":
        findings.append(
            _finding(
                rule,
                "STB132",
                Severity.ERROR,
                "Collection actions such as global or repeat are not expanded by this bench.",
            )
        )
    findings.extend(_metadata(rule))
    if rule.kind == "rule":
        findings.extend(_logsource(rule))
        findings.extend(_detection(rule))
    findings.extend(_tags(rule, catalog))
    findings.extend(_parse_messages(rule, findings))
    return findings


def _metadata(rule: LoadedRule) -> list[Finding]:
    raw = rule.raw or {}
    findings: list[Finding] = []
    title = raw.get("title")
    if not isinstance(title, str) or not title.strip():
        findings.append(_finding(rule, "STB100", Severity.ERROR, "Missing required field title."))
    elif len(title) > TITLE_MAX:
        findings.append(
            _finding(
                rule, "STB101", Severity.ERROR, f"title is longer than {TITLE_MAX} characters."
            )
        )
    _optional_text(rule, raw, "description", findings)
    description = raw.get("description")
    if isinstance(description, str) and len(description) > DESCRIPTION_MAX:
        findings.append(
            _finding(
                rule,
                "STB101",
                Severity.ERROR,
                f"description is longer than {DESCRIPTION_MAX} characters.",
            )
        )
    _optional_text(rule, raw, "author", findings)
    findings.extend(_identifier(rule, raw))
    findings.extend(_enum_field(rule, raw, "status", STATUSES))
    findings.extend(_enum_field(rule, raw, "level", LEVELS))
    findings.extend(_date_field(rule, raw, "date", required=True))
    if "modified" in raw:
        findings.extend(_date_field(rule, raw, "modified", required=False))
    findings.extend(_string_list(rule, raw, "references"))
    findings.extend(_string_list(rule, raw, "falsepositives"))
    findings.extend(_related(rule, raw))
    return findings


def _optional_text(
    rule: LoadedRule, raw: dict[str, Any], key: str, findings: list[Finding]
) -> None:
    value = raw.get(key)
    if key not in raw or value is None or (isinstance(value, str) and not value.strip()):
        findings.append(
            _finding(
                rule,
                "STB126",
                Severity.WARNING,
                f"Missing recommended field {key}.",
            )
        )
    elif not isinstance(value, str):
        findings.append(_finding(rule, "STB101", Severity.ERROR, f"{key} must be a string."))


def _identifier(rule: LoadedRule, raw: dict[str, Any]) -> list[Finding]:
    if "id" not in raw or raw.get("id") in (None, ""):
        return [_finding(rule, "STB126", Severity.WARNING, "Missing recommended field id.")]
    value = raw.get("id")
    if not isinstance(value, str) or _UUID_TEXT.fullmatch(value) is None:
        return [_finding(rule, "STB101", Severity.ERROR, "id must be a UUID.")]
    parsed = UUID(value)
    if parsed.version != 4:
        return [
            _finding(
                rule,
                "STB128",
                Severity.WARNING,
                "id is a UUID but not version 4. The specification uses random version-4 ids.",
                needle=value,
            )
        ]
    return []


def _enum_field(
    rule: LoadedRule, raw: dict[str, Any], key: str, allowed: frozenset[str]
) -> list[Finding]:
    if key not in raw or raw.get(key) in (None, ""):
        return [_finding(rule, "STB126", Severity.WARNING, f"Missing recommended field {key}.")]
    value = raw.get(key)
    if not isinstance(value, str) or value not in allowed:
        choices = ", ".join(sorted(allowed))
        return [
            _finding(
                rule,
                "STB101",
                Severity.ERROR,
                f"{key} must be one of: {choices}.",
                needle=str(value),
            )
        ]
    return []


def _date_field(
    rule: LoadedRule, raw: dict[str, Any], key: str, *, required: bool
) -> list[Finding]:
    if key not in raw or raw.get(key) in (None, ""):
        if required:
            return [_finding(rule, "STB126", Severity.WARNING, f"Missing recommended field {key}.")]
        return []
    value = raw.get(key)
    if isinstance(value, datetime):
        value = value.date()
    if isinstance(value, date):
        return []
    if isinstance(value, str) and _SLASH_DATE.fullmatch(value):
        return [
            _finding(
                rule,
                "STB127",
                Severity.WARNING,
                (f"{key} uses YYYY/MM/DD. Specification 2.0 dropped that form; use YYYY-MM-DD."),
                needle=value,
            )
        ]
    if isinstance(value, str) and _ISO_DATE.fullmatch(value):
        return []
    return [
        _finding(
            rule,
            "STB101",
            Severity.ERROR,
            f"{key} must be YYYY-MM-DD.",
            needle=str(value),
        )
    ]


def _string_list(rule: LoadedRule, raw: dict[str, Any], key: str) -> list[Finding]:
    if key not in raw or raw.get(key) in (None, "", []):
        return [_finding(rule, "STB126", Severity.WARNING, f"Missing recommended field {key}.")]
    value = raw.get(key)
    items = [value] if isinstance(value, str) else value
    if (
        not isinstance(items, list)
        or not items
        or not all(isinstance(item, str) and item.strip() for item in items)
    ):
        return [
            _finding(
                rule,
                "STB101",
                Severity.ERROR,
                f"{key} must be a non-empty string or list of strings.",
            )
        ]
    return []


def _related(rule: LoadedRule, raw: dict[str, Any]) -> list[Finding]:
    if "related" not in raw:
        return []
    items = raw.get("related")
    if not isinstance(items, list):
        return [_finding(rule, "STB101", Severity.ERROR, "related must be a list.")]
    findings: list[Finding] = []
    for item in items:
        if not isinstance(item, dict):
            findings.append(
                _finding(rule, "STB101", Severity.ERROR, "related entries must be maps.")
            )
            continue
        kind = item.get("type")
        if kind == "obsoletes":
            findings.append(
                _finding(
                    rule,
                    "STB115",
                    Severity.ERROR,
                    "related type obsoletes was renamed to obsolete in specification 2.0.",
                    needle="obsoletes",
                )
            )
        elif kind not in RELATED_TYPES:
            findings.append(
                _finding(
                    rule,
                    "STB101",
                    Severity.ERROR,
                    f"related type {kind!r} is not part of specification {SPEC_VERSION}.",
                )
            )
    return findings


def _logsource(rule: LoadedRule) -> list[Finding]:
    raw = rule.raw or {}
    logsource = raw.get("logsource")
    if not isinstance(logsource, dict):
        return [_finding(rule, "STB100", Severity.ERROR, "Missing required field logsource.")]
    present = [
        key
        for key in ("category", "product", "service")
        if isinstance(logsource.get(key), str) and logsource[key].strip()
    ]
    findings: list[Finding] = []
    if not present:
        findings.append(
            _finding(
                rule,
                "STB100",
                Severity.ERROR,
                (
                    "logsource needs a category, product, or service. "
                    "definition alone does not route events."
                ),
            )
        )
    for key in ("category", "product", "service"):
        value = logsource.get(key)
        if isinstance(value, str) and value != value.lower():
            findings.append(
                _finding(
                    rule,
                    "STB129",
                    Severity.WARNING,
                    f"logsource.{key} should be lowercase ({value!r}).",
                    needle=value,
                )
            )
    return findings


def _detection(rule: LoadedRule) -> list[Finding]:
    raw = rule.raw or {}
    detection = raw.get("detection")
    if not isinstance(detection, dict):
        return [_finding(rule, "STB100", Severity.ERROR, "Missing required field detection.")]
    findings: list[Finding] = []
    if "timeframe" in raw:
        findings.append(
            _finding(
                rule,
                "STB111",
                Severity.ERROR,
                (
                    "Top-level timeframe belongs to the retired aggregation syntax. "
                    f"Specification {SPEC_VERSION} ({SPEC_RELEASED}) uses correlation rules "
                    "and timespan."
                ),
                needle="timeframe",
            )
        )
    condition = detection.get("condition")
    if isinstance(condition, str):
        conditions = [condition]
    elif isinstance(condition, list) and all(isinstance(item, str) for item in condition):
        conditions = list(condition)
    else:
        findings.append(
            _finding(rule, "STB100", Severity.ERROR, "detection.condition is required.")
        )
        conditions = []
    for text in conditions:
        if "|" in text:
            findings.append(
                _finding(
                    rule,
                    "STB111",
                    Severity.ERROR,
                    (
                        "Condition uses the retired pipe aggregation "
                        "(count, min, max, avg, sum, or near). "
                        "pySigma 2.4.0 rejects that syntax and points authors at correlation rules."
                    ),
                    needle=text.strip(),
                )
            )
            break
    for _name, mapping in _search_maps(detection):
        for key, value in mapping.items():
            if not isinstance(key, str) or "|" not in key:
                continue
            _mods = key.split("|")[1:]
            findings.extend(_modifiers(rule, key, _mods, value))
    return findings


def _search_maps(detection: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    for name, value in detection.items():
        if name == "condition":
            continue
        if isinstance(value, dict):
            found.append((str(name), value))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    found.append((str(name), item))
    return found


def _modifiers(rule: LoadedRule, key: str, mods: list[str], value: Any) -> list[Finding]:
    findings: list[Finding] = []
    lowered = [mod.lower() for mod in mods]
    has_re = "re" in lowered
    if "all" in lowered and (not isinstance(value, list) or len(value) < 2):
        findings.append(
            _finding(
                rule,
                "STB112",
                Severity.ERROR,
                (
                    f"{key} uses all on a single value. The modifiers appendix disallows that; "
                    "all is only for lists of two or more values."
                ),
                needle=key,
            )
        )
    for original, low in zip(mods, lowered, strict=True):
        if original != low:
            findings.append(
                _finding(
                    rule,
                    "STB110",
                    Severity.ERROR,
                    f"Modifier {original!r} must be lowercase.",
                    needle=key,
                )
            )
        if low in ALIAS_MODIFIERS:
            findings.append(
                _finding(
                    rule,
                    "STB113",
                    Severity.WARNING,
                    (
                        f"Modifier {low} is a pySigma alias for {ALIAS_MODIFIERS[low]}. "
                        f"Appendix {SPEC_VERSION} spells the re flag {ALIAS_MODIFIERS[low]}."
                    ),
                    needle=key,
                )
            )
            if not has_re:
                findings.append(_re_flag_without_re(rule, key, low))
            continue
        if low in RE_FLAGS and not has_re:
            findings.append(_re_flag_without_re(rule, key, low))
            continue
        if low not in SPEC_MODIFIERS:
            findings.append(
                _finding(
                    rule,
                    "STB110",
                    Severity.ERROR,
                    (
                        f"Unknown modifier {low!r}. It is not in the modifiers appendix "
                        f"{SPEC_VERSION} ({SPEC_RELEASED})."
                    ),
                    needle=key,
                )
            )
    return findings


def _re_flag_without_re(rule: LoadedRule, key: str, flag: str) -> Finding:
    return _finding(
        rule,
        "STB114",
        Severity.ERROR,
        f"Modifier {flag} is an re flag and this chain has no re modifier.",
        needle=key,
    )


def _tags(rule: LoadedRule, catalog: AttackCatalog) -> list[Finding]:
    raw = rule.raw or {}
    tags = raw.get("tags")
    if not isinstance(tags, list) or not tags:
        return [
            _finding(
                rule,
                "STB120",
                Severity.ERROR,
                (
                    "No ATT&CK technique tag. Expected attack.t#### or attack.t####.### "
                    "plus a tactic shortname."
                ),
            )
        ]
    findings: list[Finding] = []
    technique_ids: list[str] = []
    tactic_names: list[str] = []
    for tag in tags:
        if not isinstance(tag, str) or _TAG_RE.fullmatch(tag) is None:
            findings.append(
                _finding(
                    rule,
                    "STB101",
                    Severity.ERROR,
                    (
                        "Tag must be lowercase, namespaced with dots, and limited to letters, "
                        f"digits, underscores, and hyphens. Got {tag!r}."
                    ),
                    needle=str(tag),
                )
            )
            continue
        if not tag.startswith("attack."):
            continue
        name = tag.split(".", 1)[1]
        findings.extend(_attack_name(rule, tag, name, catalog, technique_ids, tactic_names))
    if not technique_ids:
        findings.append(
            _finding(
                rule,
                "STB120",
                Severity.ERROR,
                "Tags do not include an ATT&CK technique id (attack.t#### or attack.t####.###).",
                needle="tags",
            )
        )
    else:
        allowed: set[str] = set()
        for technique_id in technique_ids:
            record = catalog.techniques.get(technique_id)
            if record is not None:
                allowed.update(record.tactics)
        for tactic in tactic_names:
            if tactic not in allowed:
                findings.append(
                    _finding(
                        rule,
                        "STB125",
                        Severity.WARNING,
                        (
                            f"Tactic attack.{tactic} is not a tactic of "
                            f"{', '.join(technique_ids)} in Enterprise ATT&CK {catalog.version}."
                        ),
                        needle=f"attack.{tactic}",
                    )
                )
        if not tactic_names:
            findings.append(
                _finding(
                    rule,
                    "STB126",
                    Severity.WARNING,
                    "Technique tag is present and no tactic shortname is set.",
                    needle="tags",
                )
            )
    return findings


def _attack_name(
    rule: LoadedRule,
    tag: str,
    name: str,
    catalog: AttackCatalog,
    technique_ids: list[str],
    tactic_names: list[str],
) -> list[Finding]:
    if _TECHNIQUE_RE.fullmatch(name):
        technique_id = name.upper()
        technique_ids.append(technique_id)
        record = catalog.techniques.get(technique_id)
        if record is None:
            return [
                _finding(
                    rule,
                    "STB121",
                    Severity.ERROR,
                    (
                        f"{technique_id} is not in the Enterprise ATT&CK {catalog.version} "
                        f"snapshot retrieved {catalog.retrieved}."
                    ),
                    needle=tag,
                )
            ]
        if record.revoked:
            replacement = f" Replacement: {record.revoked_by}." if record.revoked_by else ""
            return [
                _finding(
                    rule,
                    "STB122",
                    Severity.ERROR,
                    (
                        f"{technique_id} ({record.name}) is revoked in "
                        f"Enterprise ATT&CK {catalog.version}.{replacement}"
                    ),
                    needle=tag,
                )
            ]
        if record.deprecated:
            return [
                _finding(
                    rule,
                    "STB122",
                    Severity.ERROR,
                    (
                        f"{technique_id} ({record.name}) is deprecated in "
                        f"Enterprise ATT&CK {catalog.version}."
                    ),
                    needle=tag,
                )
            ]
        return []
    if name in catalog.tactics:
        tactic_names.append(name)
        return []
    if name in catalog.legacy_tactics:
        legacy = catalog.legacy_tactics[name]
        return [
            _finding(
                rule,
                "STB123",
                Severity.ERROR,
                f"{legacy['message']} Source: {legacy['source']}",
                needle=tag,
            )
        ]
    hyphenated = name.replace("_", "-")
    if "_" in name and hyphenated in catalog.tactics:
        return [
            _finding(
                rule,
                "STB124",
                Severity.ERROR,
                (
                    f"{tag} uses the pre-2.0 underscore form. "
                    f"Specification 2.0 uses attack.{hyphenated}."
                ),
                needle=tag,
            )
        ]
    if "_" in name and hyphenated in catalog.legacy_tactics:
        legacy = catalog.legacy_tactics[hyphenated]
        return [
            _finding(
                rule,
                "STB124",
                Severity.ERROR,
                (
                    f"{tag} uses the pre-2.0 underscore form, and attack.{hyphenated} "
                    f"is not a current tactic shortname. {legacy['message']}"
                ),
                needle=tag,
            )
        ]
    if _UNVERIFIED_RE.fullmatch(name):
        # g, s, ds, m, and a ids are shape-checked only. The snapshot covers techniques and tactics.
        return []
    return [
        _finding(
            rule,
            "STB121",
            Severity.ERROR,
            (
                f"{tag} is not an Enterprise ATT&CK {catalog.version} technique id or tactic "
                "shortname, and it does not match the g/s/ds/m/a id shape from the tags appendix."
            ),
            needle=tag,
        )
    ]


def _parse_messages(rule: LoadedRule, existing: list[Finding]) -> list[Finding]:
    codes = {finding.code for finding in existing}
    findings: list[Finding] = []
    for message in rule.parse_messages:
        lowered = message.lower()
        if "unknown modifier" in lowered and "STB110" in codes:
            continue
        if "pipe syntax" in lowered and "STB111" in codes:
            continue
        if rule.kind == "correlation" and "not found" in lowered:
            continue
        findings.append(_finding(rule, "STB102", Severity.ERROR, message))
    return findings


def _finding(
    rule: LoadedRule,
    code: str,
    severity: Severity,
    message: str,
    needle: str | None = None,
) -> Finding:
    line = _line_of(rule.text, needle) if needle else None
    return Finding(
        code=code,
        severity=severity,
        message=message,
        path=rule.path,
        line=line,
        rule_id=rule.rule_id,
    )


def _line_of(text: str, needle: str | None) -> int | None:
    if not needle:
        return None
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return index
    return None


def display_path(path: Path | None) -> str:
    if path is None:
        return ""
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()
