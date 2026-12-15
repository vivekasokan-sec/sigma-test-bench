"""Constants taken from the Sigma specification, not invented locally.

Sources, both read on 2026-12-15:

- Sigma rules specification 2.1.0, released 2025-08-02
  https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- Sigma modifiers appendix 2.1.0, released 2025-08-02
  https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md
- Sigma tags appendix 2.1.0, released 2025-08-02
  https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md
- Specification v1 to v2 migration notes
  https://github.com/SigmaHQ/sigma-specification/blob/main/other/version-1.0-2.0.md
- Sigma correlation rules specification (the v1 aggregation condition is obsolete)
  https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md

pySigma 2.4.0 accepts three long aliases for the ``re`` flags (``ignorecase``,
``multiline``, ``dotall``). The appendix spells those flags ``i``, ``m``, and ``s``.
The aliases are warnings, not unknown modifiers, because the matcher honours them.
"""

from __future__ import annotations

SPEC_VERSION = "2.1.0"
SPEC_RELEASED = "2025-08-02"
PYSIGMA_VERSION = "2.4.0"

# Appendix 2.1.0 modifier names, including the re sub-modifiers i, m, and s.
SPEC_MODIFIERS = frozenset(
    {
        "all",
        "startswith",
        "endswith",
        "contains",
        "exists",
        "cased",
        "neq",
        "windash",
        "re",
        "i",
        "m",
        "s",
        "base64",
        "base64offset",
        "utf16",
        "utf16le",
        "utf16be",
        "wide",
        "lt",
        "lte",
        "gt",
        "gte",
        "minute",
        "hour",
        "day",
        "week",
        "month",
        "year",
        "cidr",
        "expand",
        "fieldref",
    }
)

RE_FLAGS = frozenset({"i", "m", "s"})

# pySigma 2.4.0 sigma/modifiers.py aliases. Value is the appendix spelling.
ALIAS_MODIFIERS = {
    "ignorecase": "i",
    "multiline": "m",
    "dotall": "s",
}

STATUSES = frozenset({"stable", "test", "experimental", "deprecated", "unsupported"})
LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
RELATED_TYPES = frozenset({"derived", "obsolete", "merged", "renamed", "similar", "correlation"})

TITLE_MAX = 256
DESCRIPTION_MAX = 65535
MAX_RULE_BYTES = 256 * 1024
MAX_SAMPLE_LINE_BYTES = 256 * 1024
YAML_NODE_LIMIT = 10_000

# Attack object prefixes the tags appendix defines but this bench does not
# resolve against a snapshot. Technique ids and tactic shortnames are resolved.
UNVERIFIED_ATTACK_PREFIXES = ("ds", "g", "s", "m", "a")
