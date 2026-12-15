"""Shared paths and pack builders."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WIN = {"category": "process_creation", "product": "windows"}
SPEC_URL = (
    "https://github.com/SigmaHQ/sigma-specification/blob/main/"
    "specification/sigma-rules-specification.md"
)


def write_pack(
    tmp_path: Path,
    rule_text: str,
    samples: list[dict[str, object]],
    name: str = "rule",
) -> tuple[Path, Path]:
    rules = tmp_path / "rules"
    sample_dir = tmp_path / "samples"
    rules.mkdir(exist_ok=True)
    sample_dir.mkdir(exist_ok=True)
    (rules / f"{name}.yml").write_text(rule_text, encoding="utf-8")
    lines: list[str] = []
    for index, sample in enumerate(samples, start=1):
        payload: dict[str, object] = {
            "label": sample["label"],
            "event": sample["event"],
        }
        payload["name"] = sample.get("name", f"case-{index}")
        for key in ("timestamp", "logsource", "rule_id", "note"):
            if key in sample:
                payload[key] = sample[key]
        lines.append(json.dumps(payload))
    (sample_dir / f"{name}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rules, sample_dir


def feature_rule(detection: str, extra: str = "") -> str:
    if not detection.endswith("\n"):
        detection += "\n"
    return (
        "title: Feature Probe\n"
        "id: 11111111-1111-4111-8111-111111111111\n"
        "status: experimental\n"
        "description: Evaluator probe. Not a detection to deploy.\n"
        "author: Vivek Asokan\n"
        "date: 2026-12-15\n"
        "references:\n"
        f"    - {SPEC_URL}\n"
        "falsepositives:\n"
        "    - Synthetic probe.\n"
        "tags:\n"
        "    - attack.execution\n"
        "    - attack.t1059\n"
        "logsource:\n"
        "    category: process_creation\n"
        "    product: windows\n"
        f"{extra}"
        "detection:\n"
        f"{detection}"
        "level: low\n"
    )
