# Lint codes

## In plain words

The linter reads a rule and reports structural problems before, and alongside, the match. `--strict` turns warnings into errors. `sigma-test-bench check --strict` does that for the sample pack.

```bash
sigma-test-bench lint --rules rules --strict
```

Expected result on the shipped rules: no findings, exit 0.

## Codes

There is no STB212.

| Code | Severity | Meaning |
| --- | --- | --- |
| STB100 | error | Required field missing (`title`, `logsource`, `detection`, `condition`) |
| STB101 | error | A field value is invalid, or a rule id is duplicated |
| STB102 | error | The file could not be parsed |
| STB110 | error | Modifier is not in the 2.1.0 appendix, or it is not lowercase |
| STB111 | error | Retired aggregation pipe or top-level `timeframe` |
| STB112 | error | `all` used on a single value |
| STB113 | warning | pySigma alias (`ignorecase`, `multiline`, `dotall`) instead of `i`, `m`, `s` |
| STB114 | error | An `re` flag without `re` |
| STB115 | error | `related.type: obsoletes` (the 2.0 name is `obsolete`) |
| STB120 | error | No ATT&CK technique tag |
| STB121 | error | Technique or tactic is not in the v20.1 snapshot |
| STB122 | error | Technique is revoked or deprecated. Revoked techniques include `revoked_by` when the snapshot has it |
| STB123 | error | Retired tactic shortname. `attack.defense-evasion` lands here |
| STB124 | error | Pre-2.0 underscore tactic, such as `attack.credential_access` |
| STB125 | warning | Tactic tag is not a tactic of the cited technique |
| STB126 | warning | Recommended field missing (`id`, `description`, `author`, `status`, `level`, `date`, `references`, `falsepositives`, or a tactic shortname when a technique is present) |
| STB127 | warning | Date uses `YYYY/MM/DD` |
| STB128 | warning | `id` is a UUID and not version 4 |
| STB129 | warning | Logsource value is not lowercase |
| STB130 | error | Correlation rule |
| STB131 | error | Filter document |
| STB132 | error | Collection action |
| STB200 | error | Labelled negative matched |
| STB201 | error | Labelled positive did not match |
| STB202 | error | Sample could not be evaluated |
| STB203 | warning | Rule has no labelled samples. An error under `--fail-on-untested`, `regress`, or `check` |
| STB204 | error | Sample file could not be loaded |
| STB210 | error | Recall dropped against the baseline |
| STB211 | error | False positives rose against the baseline |
| STB213 | warning | A baseline rule is absent from this run |

## Why it matters

A rule with a retired tactic or a `| count()` pipe can look fine in review and then fail open or fail closed in the matcher. The code is stable so a CI annotation can name it.

Dates are `YYYY-MM-DD`. A condition pipe (`| count()`, and the same shape for min, max, avg, sum, or near) and a top-level `timeframe` are the retired v1 aggregation syntax. pySigma parses the YAML and then fails while the matcher is built. This bench reports that as an evaluation error (and STB111 when the linter sees the pipe), not as a false negative.

## Commands

| Command | What you get | Exit 1 when |
| --- | --- | --- |
| `run` | Markdown counts | A false positive, a false negative, an evaluation error, or a load error. Untested rules are warnings unless `--fail-on-untested` |
| `lint` | Structure, modifiers, ATT&CK tags | Any error. `--strict` promotes warnings |
| `baseline` | A count file | A rule or sample fails to load, or a case errors |
| `regress` | A comparison | Recall drops, false positives rise, a case errors, or a rule is untested. `--allow-untested` waives the last one |
| `check` | Lint, evaluate, and optionally compare | The same failures as lint plus false positives, false negatives, evaluation errors, and untested rules |

Exit 2 means the arguments or the paths are unusable.

| Flag | Effect |
| --- | --- |
| `--markdown PATH` | Write Markdown. `-` keeps it on stdout |
| `--junit PATH` | JUnit XML |
| `--sarif PATH` | SARIF 2.1.0 |
| `--quiet` | Do not print Markdown. Files are still written |

`--help` on the program and on every command prints the authorized-use notice.
