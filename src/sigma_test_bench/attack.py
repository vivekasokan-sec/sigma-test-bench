"""Enterprise ATT&CK snapshot used to check technique and tactic tags.

The snapshot is a derived index (ids, names, tactics, revoked and deprecated
flags). It is not the STIX bundle. Provenance is stored in the JSON header.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, cast


@dataclass(frozen=True)
class TechniqueRecord:
    technique_id: str
    name: str
    tactics: tuple[str, ...]
    revoked: bool
    deprecated: bool
    revoked_by: str | None


@dataclass(frozen=True)
class AttackCatalog:
    version: str
    retrieved: str
    source_repo: str
    source_file: str
    source_sha256: str
    tactics: dict[str, dict[str, str]]
    techniques: dict[str, TechniqueRecord]
    legacy_tactics: dict[str, dict[str, str]]

    def tactic_ids(self) -> dict[str, str]:
        return {short: meta["id"] for short, meta in self.tactics.items()}


def catalog_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "enterprise_attack_20_1.json"


@lru_cache(maxsize=1)
def load_catalog() -> AttackCatalog:
    raw = json.loads(catalog_path().read_text(encoding="utf-8"))
    techniques: dict[str, TechniqueRecord] = {}
    blob = cast(dict[str, Any], raw["techniques"])
    for technique_id, item in blob.items():
        record = cast(dict[str, Any], item)
        tactics = tuple(str(name) for name in cast(list[object], record["tactics"]))
        revoked_by = record.get("revoked_by")
        techniques[technique_id] = TechniqueRecord(
            technique_id=technique_id,
            name=str(record["name"]),
            tactics=tactics,
            revoked=bool(record["revoked"]),
            deprecated=bool(record["deprecated"]),
            revoked_by=str(revoked_by) if revoked_by else None,
        )
    return AttackCatalog(
        version=str(raw["version"]),
        retrieved=str(raw["retrieved"]),
        source_repo=str(raw["source_repo"]),
        source_file=str(raw["source_file"]),
        source_sha256=str(raw["source_sha256"]),
        tactics=cast(dict[str, dict[str, str]], raw["tactics"]),
        techniques=techniques,
        legacy_tactics=cast(dict[str, dict[str, str]], raw["legacy_tactic_names"]),
    )
