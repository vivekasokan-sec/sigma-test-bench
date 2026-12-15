"""The vendored Enterprise ATT&CK index matches the v20.1 facts we rely on."""

from __future__ import annotations

from sigma_test_bench.attack import load_catalog


def test_catalog_header_and_coverage() -> None:
    catalog = load_catalog()
    assert catalog.version == "20.1"
    assert catalog.retrieved == "2026-12-15"
    assert len(catalog.source_sha256) == 64
    assert catalog.source_sha256 == (
        "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
    )
    assert len(catalog.tactics) == 15
    assert len(catalog.techniques) == 867


def test_tactic_rename_and_revocation() -> None:
    catalog = load_catalog()
    assert catalog.tactics["stealth"]["id"] == "TA0005"
    assert catalog.tactics["defense-impairment"]["id"] == "TA0112"
    assert "defense-evasion" not in catalog.tactics
    assert "defense-evasion" in catalog.legacy_tactics
    powershell = catalog.techniques["T1059.001"]
    assert powershell.name == "PowerShell"
    assert powershell.tactics == ("execution",)
    assert powershell.revoked is False
    assert powershell.deprecated is False
    regsvr = catalog.techniques["T1218.010"]
    assert regsvr.name == "Regsvr32"
    assert regsvr.tactics == ("stealth",)
    revoked = catalog.techniques["T1562"]
    assert revoked.revoked is True
    assert revoked.revoked_by == "T1685"
    assert catalog.techniques["T1685"].revoked is False
    assert catalog.techniques["T1685"].tactics == ("defense-impairment",)
    assert catalog.techniques["T1043"].deprecated is True
    assert catalog.techniques["T1548.003"].tactics == ("privilege-escalation",)
