# ATT&CK tags

## In plain words

MITRE ATT&CK is a public catalog of attacker techniques. A Sigma tag such as `attack.t1059.001` says which technique the rule is about. A tag such as `attack.execution` says which tactic. This bench checks those tags against a copy of Enterprise ATT&CK v20.1 that is stored in the package, so the check does not call the network.

The source STIX bundle SHA-256 is `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`, retrieved 2026-12-15. The index has 15 tactics and 867 techniques. It stores ids, names, tactic shortnames, and revoked or deprecated flags. It does not store technique descriptions.

## A simple example

Enterprise ATT&CK v19 renamed the tactic that used to be called defense-evasion. TA0005 is now `stealth`. Defense Impairment is a different tactic, `defense-impairment` (TA0112). The linter rejects `attack.defense-evasion` (code STB123) and does not rewrite it for you. Source: [Updates April 2026](https://attack.mitre.org/resources/updates/updates-april-2026/).

A technique that moved has to be tagged with a tactic the snapshot lists for that technique. T1548.003 is privilege-escalation only. T1574.006 is execution and stealth. T1053.005 is execution, persistence, and privilege-escalation.

Revoked technique T1562 points at T1685 (`revoked_by` in the snapshot). Deprecated technique T1043 is rejected. An underscore tactic such as `attack.credential_access` is the pre-2.0 spelling and is rejected (STB124).

Group, software, mitigation, data-source, and asset ids (`g`, `s`, `ds`, `m`, `a` plus four digits) are checked for shape only. They do not satisfy the requirement for a technique tag.

## Why it matters

A rule tagged with a retired tactic looks current and is not. The snapshot is pinned so a tag that passed yesterday does not start failing because a website changed, and a tag that is wrong does not pass because the linter is trusting an old Sigma appendix.
