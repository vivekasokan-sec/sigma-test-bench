# Validation

Date: 2026-12-15. Authorized use only. The lab is containers on a machine this project owns. The public corpus is two pinned archives downloaded for the benchmark. No live third-party system was scanned.

## Test lab

Vivek A built a 3-machine lab: a domain controller, a file server, and a client. All three are containers from `ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391`, which is Ubuntu 24.04.5 LTS.

```mermaid
flowchart LR
  CL1["VIVEKA-CL1 client"]
  DC["VIVEKA-DC domain controller"]
  FTS["VIVEKA-FTS file server"]
  CL1 -->|"LDAP and Kerberos"| DC
  CL1 -->|"HTTP port 8080"| FTS
```

| Name | Role | OS / image | What was planted |
| --- | --- | --- | --- |
| `VIVEKA-DC` (`viveka-dc`) | Active Directory. DNS `viveka.lab`, NetBIOS `VIVEKA` | Ubuntu 24.04.5, Samba `2:4.19.5+dfsg-4ubuntu9.10` (`samba -V` reports `Version 4.19.5-Ubuntu`) | Domain provisioned with `samba-tool`. `samba-tool domain info` reported forest `viveka.lab`, NetBIOS `VIVEKA`, DC `VIVEKA-DC` |
| `VIVEKA-FTS` (`viveka-fts`) | HTTP file server | Ubuntu 24.04.5, Python 3.12.3 | `/srv/payload.sh` prints `viveka-lab-ok`. Served on port 8080. The client fetched that body |
| `VIVEKA-CL1` (`viveka-cl1`) | Client | Ubuntu 24.04.5, Python 3.12.3, curl 8.5.0 | Account `viveka.admin`. One attack command and one ordinary command for each of the six Linux rules. Command lines were read from `/proc/<pid>/cmdline` |

`VIVEKA-CA`, `VIVEKA-WEB`, and `VIVEKA-SQL` were not started. `VIVEKA-CL2` is only a host name in the synthetic sample pack.

### Domain join

`host -t SRV _ldap._tcp.viveka.lab 172.18.0.2` returned an SRV record for `viveka-dc.viveka.lab` port 389.

`kinit Administrator@VIVEKA.LAB` succeeded. `net ads join` then printed `Joined 'VIVEKA-CL1' to dns domain 'viveka.lab'`, and `net ads testjoin` printed `Join is OK`.

The same command also printed `DNS update failed: NT_STATUS_INVALID_PARAMETER` and `No DNS domain configured for viveka-cl1`. The account join succeeded. The client name was not registered in DNS. `lab/run_lab.py` reads `LAB_PASSWORD` from the environment and otherwise generates a throwaway password for the run. `lab/inventory.json` stores `[lab-password]`. That value is not a credential for any other system.

### Commands

```bash
python3 lab/run_lab.py
sigma-test-bench run --rules rules/linux --samples lab/samples/linux
```

### Lab result

```text
tp=6 fp=0 tn=6 fn=0 precision=1.0000 recall=1.0000 false_positive_rate=0.0000
```

| Rule | Labelled attack | Ordinary command | Result |
| --- | --- | --- | --- |
| Download piped into a shell | `curl` of the file server, piped to `bash` | `curl` writing a file, no pipe | tp 1, tn 1 |
| Authorized keys | `>>` into `authorized_keys` | `cat` of that file | tp 1, tn 1 |
| Cron temp payload | append to `/etc/cron.d/labjob` naming `/tmp/lab-payload` | `crontab -l` | tp 1, tn 1 |
| Sudoers NOPASSWD | write `NOPASSWD` under `/etc/sudoers.d/` | sudoers drop-in without `NOPASSWD` | tp 1, tn 1 |
| LD_PRELOAD | `LD_PRELOAD=/tmp/labpreload.so` | `LD_PRELOAD` under `/usr/lib` | tp 1, tn 1 |
| Python socket and subprocess | `python3.12` command line containing `socket`, `subprocess`, and `connect` | socket import only | tp 1, tn 1 |

Nothing in the lab was missed by those six rules. The false-positive rate on these six ordinary commands is 0.0000. That is a different measurement from the 14-rule sample pack, which stayed `tp=28 fp=0 tn=42 fn=0`.

## Public corpus

Not a labelled test. SigmaHQ rules are under the Detection Rule License. The EVTX files are GPL-3.0. Neither tree is in this repository. `scripts/public_corpus.py` downloads the pinned commits into `.cache/public/` (gitignored) and writes counts only.

| Input | Pin |
| --- | --- |
| SigmaHQ/sigma | `97a340da810a1dc0a0f937caf462c912a9923528` (2026-12-10) |
| sbousseaden/EVTX-ATTACK-SAMPLES | `4ceed2f4706daf601c212a8f91c113dd85349a2c` (2023-01-24) |

Tools: Python 3.12.3, pySigma 2.4.0, python-evtx 0.8.0. No Sigma pipeline. Security 4688 keeps `NewProcessName`. It is not copied to `Image`.

```bash
python3 scripts/public_corpus.py
```

### Corpus result

| Count | Value |
| --- | --- |
| Rule files seen | 3163 |
| Rules parsed | 3162 |
| Rules with at least one compatible event | 2256 |
| Rules with at least one match | 311 |
| Rule matches (one event can match more than one rule) | 1073 |
| Events with a channel | 7840 |
| Records with an empty channel, skipped | 29524 |
| EVTX files that failed to open | 0 |
| Lint findings | 806 |

Lint codes: STB102 × 1, STB120 × 345, STB125 × 391, STB126 × 31, STB128 × 38.

Channels among the 7840 events: Sysmon 3241, Security 1577, Bits-Client 1548, RemoteDesktopServices-RdpCoreTS 794, Application 393, TerminalServices-RemoteConnectionManager 228, System 17, Windows Defender 11, PowerShell 7, WinRM 7, Application-Experience telemetry 7, Windows PowerShell 4, Program-Compatibility-Assistant 4, Winsock-WS2HELP 2.

`baselines/public-corpus.json` stores the 311 match counts and the totals above. It does not store rule ids, rule titles, event bodies, user names, or host names from the public samples.

### What did not match, and why

- 29,524 records have an empty `<Channel>` and EventID 0. They are Windows processing-error records, not a log source. They were counted and not matched.
- 906 parsed rules had no event whose log source was specific enough (other products, or a category this converter does not assign).
- 1,945 rules had a compatible log source and still did not match. The EVTX set is not a labelled sample for those rules, so a miss here is not a false negative and a hit is not a confirmed true positive.
- Rules that require `Image` do not see Security 4688 `NewProcessName`. Sysmon process-creation events already carry `Image`, and those can match. This bench does not rename fields.
- One SigmaHQ file, `driver_load_win_vuln_drivers.yml`, is larger than this bench's 256 KiB rule cap (STB102). It was not parsed. That is a limit of the bench.
- STB120 (345) is a missing ATT&CK technique tag. STB125 (391) is a tactic tag that Enterprise ATT&CK v20.1 does not list for the cited technique. STB126 and STB128 are warnings (recommended field, UUID version). These are this bench's lint profile. The string `defense-evasion` appears in reference URLs in that tree, not as a tactic tag, so STB123 is 0. None of these counts is a claim that the public projects are vulnerable.

## Sample pack

Unchanged by the lab rename:

```bash
sigma-test-bench run --rules rules --samples samples
```

```text
tp=28 fp=0 tn=42 fn=0 precision=1.0000 recall=1.0000 false_positive_rate=0.0000
```

False-positive rate 0.0000 means 0 of 42 labelled ordinary events matched. It is not a production rate.
