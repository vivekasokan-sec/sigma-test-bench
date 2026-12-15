# sigma-test-bench

[![CI](https://github.com/vivekasokan-sec/sigma-test-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/sigma-test-bench/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

sigma-test-bench checks a [Sigma](docs/explained/sigma.md) rule against labelled events on your own machine, and tells you what matched and what missed.

Authorized use only. Run sigma-test-bench on rules and events from systems or code you own or are authorized to assess. The tool reads local files and does not connect to hosts.

## The problem

[CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) (Log4Shell), published 10 December 2021, let an attacker who could control a log message run code, because Apache Log4j looked up a JNDI address inside that message ([Apache Logging security page](https://logging.apache.org/security.html#CVE-2021-44228)). A detection rule for a string like that is a guess until you show it one attack log and one ordinary log.

## Why it matters now

The [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification) reached version 2.1.0 on 2 August 2025. On 28 April 2026, Enterprise ATT&CK v19 split the Defense Evasion tactic into Stealth and Defense Impairment ([April 2026 update](https://attack.mitre.org/resources/updates/updates-april-2026/)). A tactic tag that was valid before that split is now the wrong name.

On 22 May 2026, OMB memorandum M-26-14 told US federal civilian agencies to keep an Agency Logging Plan. CISA's [Logging Reference Architecture](https://www.cisa.gov/resources-tools/resources/logging-reference-architecture) (20 August 2026), written for that memorandum, says those agencies should measure monitoring coverage against ATT&CK and use the gaps to decide which detections to build next. A rule that has never been shown a labelled attack and a labelled ordinary event does not answer that measurement.

## The gap

A rule file can live in a repository and still never be checked against an event that should match and an event that should not. Searching a pile of logs can show that something fired. That search does not record, for each rule, which labelled cases were supposed to match.

## Where this fits

sigma-test-bench complements that repository check with a different question: of the labelled attacks, how many matched, and of the labelled ordinary events, how many matched by mistake. It can fail the check when recall drops, and it can fail the check when false positives rise, against a saved [baseline](docs/explained/baseline.md). It reads local files and does not hunt a network.

## Findings

Measured on 15 December 2026. Commands, tables, and misses are in [VALIDATION.md](VALIDATION.md).

The 14 original rules and 70 labelled events in this repository:

```text
tp=28 fp=0 tn=42 fn=0 precision=1.0000 recall=1.0000 false_positive_rate=0.0000
```

Vivek A built a 3-machine lab: `VIVEKA-DC`, `VIVEKA-FTS`, and `VIVEKA-CL1`. Six Linux rules and 12 captured commands scored `tp=6 fp=0 tn=6 fn=0 precision=1.0000 recall=1.0000 false_positive_rate=0.0000`. `net ads testjoin` printed `Join is OK`. The client name was not registered in DNS.

The public corpus, same day: 3163 rule files seen, 3162 parsed, 2256 with a compatible event, 311 with a match, and 1073 matches. 7840 events had a channel. 29524 empty-channel records were skipped. Lint findings: 806. A hit there is an unlabelled trace match, not a confirmed true positive. The result file stores match counts, not rule ids or titles.

![Quick start recording of the sample-pack command](docs/demo/quickstart.gif)

## Quick start

You need Python 3.11 or newer.

1. Get this repository, enter its directory, and install the tool:

```bash
python -m pip install -e ".[dev]"
```

Expected output ends with a line like `Successfully installed sigma-test-bench-0.1.0` (the other package names on that line can vary).

2. Run the shipped rules and [labelled samples](docs/explained/labelled-samples.md):

```bash
sigma-test-bench run --rules rules --samples samples
```

Expected output includes this line. Yours should match it:

```text
tp=28 fp=0 tn=42 fn=0 precision=1.0000 recall=1.0000 false_positive_rate=0.0000
```

That is agreement with those labels. It is not a study of production logs. The [false-positive rate](docs/explained/false-positive.md) on this pack is 0.0000 (0 false positives out of 42 labelled negatives). How to read each word is in [precision and recall](docs/explained/precision-recall.md). The picture above is a recording of this command. The full table is in [the sample report](docs/sample-output/sample-pack.md).

3. Lint, evaluate, and compare the saved baseline:

```bash
sigma-test-bench check \
  --rules rules \
  --samples samples \
  --baseline baselines/sample-pack.json \
  --strict \
  --junit report.xml \
  --sarif report.sarif
```

Expected output includes the same counts line, and the command exits 0. `report.xml` is [JUnit](docs/explained/junit.md). `report.sarif` is a [SARIF file](docs/explained/sarif.md). Exit code 0 means no false positive, no false negative, and no evaluation error. Exit code 1 means a real miss or a bad match. Exit code 2 means the command itself could not run (missing folder, unreadable baseline). What the runner does internally is in [how it works](docs/explained/how-it-works.md).

If a command fails, see [troubleshooting](docs/troubleshooting.md). Rebuild steps for the lab are in [the lab setup](docs/lab-setup.md). Short answers are in the [FAQ](docs/faq.md).

## Problem background

- NVD record for CVE-2021-44228, the example used in the quick start. https://nvd.nist.gov/vuln/detail/CVE-2021-44228
- Sigma specification (SigmaHQ). https://sigmahq.io/sigma-specification/specification/sigma-rules-specification
- MITRE ATT&CK, enterprise v20.1, for technique and tactic checks. https://attack.mitre.org/
- Tim Nary, "Don't Fear the Zero: A Test-Driven Approach to Detection Engineering", Splunk .conf25 (SEC1665). https://conf.splunk.com/files/2025/slides/SEC1665.pdf

## Our approach

Treats a Sigma rule like code: it lints the rule, matches it against labelled positive and negative events, and reports misses and false hits per rule. Rules and sample events in this repository are original.

## Third-party components and data

Details are in [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md).

- pySigma, LGPL-2.1-only, imported as a library and not modified or bundled.
- src/sigma_test_bench/data/enterprise_attack_20_1.json: an index of ATT&CK technique ids, names and tactic shortnames derived from attack-stix-data v20.1. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
- PyYAML, MIT. python-evtx, Apache-2.0 (optional).

## Related open-source tools

sigma-cli (LGPL-2.1), Chainsaw (GPL-3.0) and Zircolite (LGPL) run Sigma rules against logs. This project is not affiliated with them and contains none of their code.

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Known limits

- The sample-pack false-positive rate above is label agreement. It is not a production false-positive rate.
- There is no field-mapping pipeline. A rule that says `Image` does not see a Windows field named `NewProcessName`. See [log source](docs/explained/logsource.md).
- `|base64` matches the whole field, and `|re` is an unanchored search. Details and a short example are in [matching](docs/explained/matching.md).
- Correlation rules, filter documents, and `action: global` are refused. Scoring them as one-event true/false would be wrong.
- The public rule corpus in VALIDATION.md is unlabelled attack traces. A hit there is not a confirmed true positive, and a miss is not a confirmed false negative.

## More

- [Lint codes](docs/explained/lint.md), including every `STB` id
- [ATT&CK tags](docs/explained/attack.md)
- [FAQ](docs/faq.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Citation](CITATION.cff)
- [Roadmap](ROADMAP.md)

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.
