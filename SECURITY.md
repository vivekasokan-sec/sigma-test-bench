# Security

sigma-test-bench reads local Sigma rules and local JSONL events. It does not
open a connection to a host, a SIEM, or an update server. Use it only on rules
and events from systems or code you own or are authorized to assess.

## Reporting a vulnerability

Use the private vulnerability reporting feature of the repository that hosts
this code. Do not open a public issue for a suspected vulnerability, and do
not attach real logs, command lines, or hostnames to a report. A synthetic
rule and a synthetic event are enough to reproduce a parser or matcher bug.

There is no separate security email for this project.

## What a review should look at

- Rule regular expressions are compiled by pySigma's default RE2 engine. RE2
  rejects backreferences and is less exposed to catastrophic backtracking than
  Python's `re` module. There is no additional timeout.
- Reports name the sample and its file location. They do not copy the event
  body. A report is still only as sensitive as the paths you pass in.
- Rule YAML is loaded with a safe loader, a 256 KiB file cap, and a 10,000
  node cap. Duplicate keys are rejected. pySigma applies its own alias
  expansion limit when it parses the same text. Those controls bound the
  documents this tool accepts. They are not a proof against every YAML bomb.
- Sample lines are capped at 256 KiB. Unknown keys are rejected.
- The `sigma-test-bench` command does not make network calls. The ATT&CK
  index is a file in the package. pySigma's dependency tree includes an HTTP
  library that this tool does not call. `scripts/public_corpus.py` and
  `lab/run_lab.py` are separate: the first downloads two pinned public
  archives when you run it, and the second builds local containers.
- A type mismatch between a numeric modifier and a string field is reported as
  an evaluation error. It is not recorded as a true negative.
