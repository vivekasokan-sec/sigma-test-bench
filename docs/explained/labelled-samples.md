# Labelled samples

## In plain words

A labelled sample is one log event plus a decision you made before the test ran. `positive` means "this is the activity the rule should catch". `negative` means "this is ordinary, and the rule should stay quiet".

The bench does not decide the label. You do. If the label is wrong, the count is wrong.

## A simple example

One JSON object per line. This is JSON Lines (JSONL), not one big JSON array.

```json
{"name":"encoded-and-windowstyle-hidden","label":"positive","timestamp":"2026-12-15T12:00:00Z","logsource":{"category":"process_creation","product":"windows"},"event":{"Hostname":"VIVEKA-CL1.viveka.lab","User":"viveka.admin","Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA"}}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `label` | yes | `positive` or `negative` |
| `event` | yes | The log fields. Names match the rule. Numbers stay numbers |
| `name` | no | Shown in reports. Defaults to the line number |
| `logsource` | no | When omitted, the rule's log source is used |
| `timestamp` | no | Timezone-aware ISO-8601. Default `2026-12-15T00:00:00Z` |
| `rule_id` | no | Must be that rule's UUID when you set it |
| `note` | no | Ignored by the matcher. Use it to explain a known gap |

Unknown keys are a load error. A line may be at most 256 KiB.

Samples live next to rules by relative path: `rules/linux/foo.yml` pairs with `samples/linux/foo.jsonl`.

## Why it matters

Without both labels you can count detections and still have no idea about false positives. The 14-rule pack has two positives and three negatives per rule (28 and 42). Host names in that pack are `VIVEKA-CL1.viveka.lab` and `VIVEKA-CL2.viveka.lab`. The account is `viveka.admin`. Addresses are the documentation ranges `192.0.2.10` and `203.0.113.20` (TEST-NET, RFC 5737). None of these are a real person's machine.

Two gaps are intentional, and both have a labelled negative:

- The PowerShell rule requires `-EncodedCommand` plus a hidden window. It does not look for `-enc`, because that text is also a prefix of `-Encoding`.
- The authorized-keys rule matches `>>` and `tee `. A single `>` is out of scope. The sample `single-redirect-out-of-scope` is a negative for that reason.
