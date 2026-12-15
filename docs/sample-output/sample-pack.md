# sigma-test-bench

Authorized use only. Run sigma-test-bench on rules and events from systems or code you own or are authorized to assess. The tool reads local files and does not connect to hosts.

## Summary

- Rules: 14
- Untested rules: 0
- Labelled cases: 70
- Counts: tp=28 fp=0 tn=42 fn=0 errors=0
- Precision: 1.0000
- Recall (detection rate): 1.0000
- False-positive rate: 0.0000

Rates use labelled cases only. An evaluation error is inconclusive and is not a true negative.

## Rules

| Rule | TP | FP | TN | FN | Errors | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Append Or Tee Into Authorized Keys | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Certutil URL Cache Download With Split | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Cron Entry Pointing At Temp Payload | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Download Piped Into A Shell | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| LD_PRELOAD From World-Writable Path | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Mshta Script Protocol With Remote URL | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| PowerShell Encoded Command With Hidden Window | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Python Socket Tied To Subprocess Or Pty | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Regsvr32 Scrobj With Remote Scriptlet | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Rundll32 Comsvcs MiniDump | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Scheduled Task Create Action In Public Path | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Service Installed From Temp Path | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Sudoers Drop-In Grants NOPASSWD | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |
| Wmic Process Call Create | 2 | 0 | 3 | 0 | 0 | 1.0000 | 1.0000 |

## Untested

None.

## Findings

None.
