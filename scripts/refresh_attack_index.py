"""Rebuild the vendored Enterprise ATT&CK index from a STIX bundle.

The linter never downloads ATT&CK. Pass a bundle you already trust:

    python scripts/refresh_attack_index.py --stix enterprise-attack-20.1.json --check

``--check`` exits 1 when the derived index would differ and writes nothing.
Without ``--check`` the script rewrites the JSON file under
``src/sigma_test_bench/data/``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

LEGACY_TACTIC_NAMES = {
    "defense-evasion": {
        "message": (
            "Enterprise ATT&CK v19 retired the Defense Evasion tactic name. "
            "TA0005 now uses the shortname stealth. Defense Impairment is a "
            "separate tactic, shortname defense-impairment (TA0112). A rule has "
            "to use the tactic shortname of the technique it cites, not defense-evasion."
        ),
        "source": "https://attack.mitre.org/resources/updates/updates-april-2026/",
    }
}

DEFAULT_OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "sigma_test_bench"
    / "data"
    / "enterprise_attack_20_1.json"
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stix", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--version", default="20.1")
    parser.add_argument("--retrieved", default="2026-12-15")
    parser.add_argument(
        "--source-file",
        default="enterprise-attack/enterprise-attack-20.1.json",
    )
    parser.add_argument(
        "--source-release",
        default="https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1",
    )
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    payload = build_index(
        args.stix,
        version=args.version,
        retrieved=args.retrieved,
        source_file=args.source_file,
        source_release=args.source_release,
    )
    rendered = json.dumps(payload, indent=2) + "\n"
    if args.check:
        current = args.output.read_text(encoding="utf-8")
        if current != rendered:
            print(f"index differs from {args.stix}", file=sys.stderr)
            return 1
        print(f"index matches {args.output}")
        return 0
    args.output.write_text(rendered, encoding="utf-8")
    print(f"wrote {args.output}")
    return 0


def build_index(
    stix_path: Path,
    *,
    version: str,
    retrieved: str,
    source_file: str,
    source_release: str,
) -> dict[str, Any]:
    raw_bytes = stix_path.read_bytes()
    bundle = json.loads(raw_bytes)
    objects = bundle["objects"]
    by_id = {item["id"]: item for item in objects}
    revoked_by = {
        item["source_ref"]: item["target_ref"]
        for item in objects
        if item.get("type") == "relationship" and item.get("relationship_type") == "revoked-by"
    }
    tactics: dict[str, dict[str, str]] = {}
    techniques: dict[str, dict[str, Any]] = {}
    for item in objects:
        if item.get("type") == "x-mitre-tactic":
            short = str(item["x_mitre_shortname"])
            tactics[short] = {"id": _external_id(item), "name": str(item["name"])}
        elif item.get("type") == "attack-pattern":
            technique_id = _external_id(item)
            if not technique_id.startswith("T"):
                continue
            replacement = None
            target = revoked_by.get(item["id"])
            if target is not None:
                replacement = _external_id(by_id[target])
            phases = sorted(
                {
                    phase["phase_name"]
                    for phase in item.get("kill_chain_phases") or []
                    if phase.get("kill_chain_name") == "mitre-attack"
                }
            )
            techniques[technique_id] = {
                "name": str(item["name"]),
                "tactics": phases,
                "revoked": bool(item.get("revoked")),
                "deprecated": bool(item.get("x_mitre_deprecated")),
                "revoked_by": replacement,
            }
    return {
        "schema_version": 1,
        "domain": "enterprise-attack",
        "version": version,
        "retrieved": retrieved,
        "source_repo": "https://github.com/mitre-attack/attack-stix-data",
        "source_file": source_file,
        "source_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "source_release": source_release,
        "legacy_tactic_names": LEGACY_TACTIC_NAMES,
        "tactics": dict(sorted(tactics.items())),
        "techniques": dict(sorted(techniques.items())),
    }


def _external_id(item: dict[str, Any]) -> str:
    for reference in item.get("external_references") or []:
        if reference.get("source_name") == "mitre-attack" and reference.get("external_id"):
            return str(reference["external_id"])
    raise ValueError(f"{item.get('id')} has no mitre-attack external id")


if __name__ == "__main__":
    raise SystemExit(main())
