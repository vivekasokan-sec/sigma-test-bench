"""Score a pinned public SigmaHQ tree against pinned public EVTX samples.

Nothing from either corpus is written into the repository except the aggregate
counts this script prints. Event bodies, host names, and account names stay in
the local cache, which is gitignored.

Usage:
  python scripts/public_corpus.py --cache .cache/public --out baselines/public-corpus.json
  python scripts/public_corpus.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
import urllib.request
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher

from sigma_test_bench.lint import lint_rules
from sigma_test_bench.load import load_rules
from sigma_test_bench.windows_event import flatten_windows_event

SIGMA_COMMIT = "97a340da810a1dc0a0f937caf462c912a9923528"
EVTX_COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"
SIGMA_URL = f"https://github.com/SigmaHQ/sigma/archive/{SIGMA_COMMIT}.tar.gz"
EVTX_URL = f"https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/archive/{EVTX_COMMIT}.tar.gz"
# sha256 of the GitHub archive responses fetched on 2026-12-15.
SIGMA_SHA256 = "74c62985e83c47e9bffb395f31c8407cf7efe35d39f74c1c937f0d0bf4de0a1d"
EVTX_SHA256 = "99e0ca3dae2f7582d9757dfe41b4f1fb149b197fe3bb751613760087f2d68594"
DATE = "2026-12-15"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=Path(".cache/public"))
    parser.add_argument("--rules", type=Path, default=Path("rules"))
    parser.add_argument("--out", type=Path, default=Path("baselines/public-corpus.json"))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    summary = build(args.cache, args.rules)
    rendered = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if args.check:
        current = args.out.read_text(encoding="utf-8")
        if current != rendered:
            print("public corpus baseline differs from a fresh run")
            return 1
        print("public corpus baseline matches")
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0


def build(cache: Path, project_rules: Path) -> dict[str, object]:
    cache.mkdir(parents=True, exist_ok=True)
    sigma_root = _extract(cache, "sigma.tar.gz", SIGMA_URL, f"sigma-{SIGMA_COMMIT}", SIGMA_SHA256)
    evtx_root = _extract(
        cache, "evtx.tar.gz", EVTX_URL, f"EVTX-ATTACK-SAMPLES-{EVTX_COMMIT}", EVTX_SHA256
    )
    rules_dir = sigma_root / "rules"
    loaded, load_findings = load_rules(rules_dir)
    findings = [*load_findings, *lint_rules(loaded)]
    codes = Counter(finding.code for finding in findings)
    events, file_errors, empty_channel = _events(evtx_root)
    grouped = _group(events)
    compatible, hits = _score(loaded, grouped)
    return {
        "date": DATE,
        "sigma_commit": SIGMA_COMMIT,
        "evtx_commit": EVTX_COMMIT,
        "rules_seen": len(list(rules_dir.rglob("*.yml"))),
        "rules_parsed": sum(1 for rule in loaded if rule.parsed is not None),
        "rules_with_compatible_events": compatible,
        "rules_with_hits": len(hits),
        "hit_events": sum(hits),
        "events": len(events),
        "events_without_channel": empty_channel,
        "evtx_file_errors": file_errors,
        "channels": _ranked(Counter(str(event["channel"] or "unknown") for event in events)),
        "lint_findings": sum(codes.values()),
        "lint_codes": _ranked(codes),
        "hits": hits,
        "project_rule_files": len(list(project_rules.rglob("*.yml")))
        if project_rules.is_dir()
        else 0,
        "note": (
            "Counts only. No event body, host name, or account name from the "
            "public samples is stored here. A hit is an unlabelled trace match, "
            "not a confirmed true positive."
        ),
    }


def _extract(cache: Path, name: str, url: str, folder: str, expected_sha256: str) -> Path:
    archive = cache / name
    target = cache / folder
    if not target.is_dir():
        if not archive.is_file():
            urllib.request.urlretrieve(url, archive)
        _require_sha256(archive, expected_sha256)
        with tarfile.open(archive) as handle:
            handle.extractall(cache, filter="data")
    elif archive.is_file():
        _require_sha256(archive, expected_sha256)
    return target


def _require_sha256(path: Path, expected: str) -> None:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    actual = digest.hexdigest()
    if actual != expected:
        path.unlink(missing_ok=True)
        raise ValueError(f"{path.name} sha256 {actual} does not match the pinned digest")


def _events(root: Path) -> tuple[list[dict[str, object]], int, int]:
    from Evtx.Evtx import Evtx

    rows: list[dict[str, object]] = []
    file_errors = 0
    empty_channel = 0
    for path in sorted(root.rglob("*.evtx")):
        try:
            with Evtx(str(path)) as log:
                for record in log.records():
                    flat = flatten_windows_event(record.xml())
                    if flat is None:
                        continue
                    channel = flat.get("channel")
                    if not isinstance(channel, str) or not channel.strip():
                        # Processing-error records often have an empty Channel.
                        # They are not a log source, so they are counted and skipped.
                        empty_channel += 1
                        continue
                    rows.append(flat)
        except Exception:
            file_errors += 1
    return rows, file_errors, empty_channel


def _group(rows: list[dict[str, object]]) -> dict[tuple[str, str, str], list[Event]]:
    grouped: dict[tuple[str, str, str], list[Event]] = {}
    for row in rows:
        source = row["logsource"]
        assert isinstance(source, dict)
        key = (
            str(source.get("category") or ""),
            str(source.get("product") or ""),
            str(source.get("service") or ""),
        )
        stamp = _stamp(row.get("timestamp"))
        data = row["event"]
        assert isinstance(data, dict)
        fields = {key: value for key, value in source.items() if value}
        event = Event(timestamp=stamp, logsource=EventLogSource(**fields), data=data)
        grouped.setdefault(key, []).append(event)
    return grouped


def _score(loaded: list, grouped: dict[tuple[str, str, str], list[Event]]) -> tuple[int, list[int]]:
    """Match each event once per logsource shape and return match counts.

    Rule ids and titles are not returned. The Detection Rule License applies
    when the rules themselves are shared.
    """
    buckets: dict[tuple[str, str, str], list] = {}
    for rule in loaded:
        if rule.parsed is None:
            continue
        source = rule.parsed.logsource
        key = (source.category or "", source.product or "", source.service or "")
        buckets.setdefault(key, []).append(rule)
    counts: Counter[str] = Counter()
    compatible = 0
    for key, rules in buckets.items():
        candidates: list[Event] = []
        for event_key, events in grouped.items():
            if _accepts(key, event_key):
                candidates.extend(events)
        if not candidates:
            continue
        print(f"matching {len(rules)} rules against {len(candidates)} events", flush=True)
        collection = SigmaCollection([rule.parsed for rule in rules])
        try:
            matcher = SigmaMatcher(collection, collect_errors=True)
        except Exception as exc:
            print(f"matcher skipped a group: {exc}", flush=True)
            continue
        failed = {id(item.rule) for item in matcher.errors}
        live = [rule for rule in rules if id(rule.parsed) not in failed]
        compatible += len(live)
        for event in candidates:
            for match in matcher.match(event):
                counts[str(match.rule.id)] += 1
    return compatible, sorted((int(value) for value in counts.values()), reverse=True)


def _accepts(rule_key: tuple[str, str, str], event_key: tuple[str, str, str]) -> bool:
    for required, actual in zip(rule_key, event_key, strict=True):
        if required and required != actual:
            return False
    return True


def _ranked(counter: Counter[str]) -> dict[str, int]:
    ordered = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    return dict(ordered)


def _stamp(value: object) -> datetime:
    if isinstance(value, str):
        text = value.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            parsed = None
        if parsed is not None:
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=UTC)
            return parsed
    return datetime(2026, 12, 15, tzinfo=UTC)


if __name__ == "__main__":
    raise SystemExit(main())
