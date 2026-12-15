# Baseline

## In plain words

A baseline is a JSON file of the last counts you accepted: true positives, false positives, true negatives, false negatives, per rule and for the pack. The next run is compared with that file. The tool writes the file. Do not edit the counts by hand.

## A simple example

```bash
sigma-test-bench baseline \
  --rules rules \
  --samples samples \
  --output baselines/sample-pack.json
```

The command refuses to write a baseline when a rule or a sample fails to load, or when a case errors. False positives and false negatives may be saved. The command prints a note when it does that.

Compare:

```bash
sigma-test-bench regress \
  --rules rules \
  --samples samples \
  --baseline baselines/sample-pack.json
```

Recall dropped when `current.tp * baseline_positives < baseline.tp * current_positives`. A baseline with no positives cannot drop. A current run with no positives, after a baseline that had some, is a drop. False positives rose when `current.fp > baseline.fp`. Both the pack and each rule (UUID, otherwise relative path) are compared. A rule that disappeared is warning STB213. A new rule affects the pack total only.

## Why it matters

A green test on today's labels does not tell you that yesterday's detection got worse. The inequality uses counts, so adding a new labelled event does not look like a recall drop when the same share of positives still match.
