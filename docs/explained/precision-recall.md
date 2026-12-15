# Precision and recall

## In plain words

Precision answers: "when the rule fired, how often was it right?"
Recall answers: "of the attacks we labelled, how many did the rule fire on?"
Recall is the detection rate in the report.

The false-positive rate answers a different question: "of the ordinary events, how often did the rule fire?"

## A simple example

The sample pack, measured 2026-12-15:

```text
tp=28 fp=0 tn=42 fn=0 precision=1.0000 recall=1.0000 false_positive_rate=0.0000
```

- 28 true positives, so precision is 28 / (28 + 0) = 1
- 28 true positives and 0 false negatives, so recall is 28 / (28 + 0) = 1
- 0 false positives out of 42 labelled negatives, so the false-positive rate is 0

Reproduce it:

```bash
sigma-test-bench run --rules rules --samples samples
```

## Why it matters

A rule can have perfect recall and still be useless if it also matches the ordinary events. A rule can be perfectly precise on a tiny set and still miss the next attack. You want both numbers, and you want them from labels you can re-run, not from a one-off hunt.

These formulas use the labels in the file. They do not know if a label was wrong. The public EVTX corpus in VALIDATION.md has no negative labels, so this bench does not invent a false-positive rate for it.
