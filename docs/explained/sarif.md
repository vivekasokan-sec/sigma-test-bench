# What is a SARIF file?

## In plain words

SARIF (Static Analysis Results Interchange Format) is a JSON file that code scanners use to list findings. GitHub code scanning and many IDEs know how to read it. Version 2.1.0 is the version this bench writes.

The file describes rules (`STB100`, `STB200`, and the rest) and results (which file, which line, which code). It does not contain the event body. A command line from your sample stays in the sample file.

## A simple example

```bash
sigma-test-bench check \
  --rules rules \
  --samples samples \
  --baseline baselines/sample-pack.json \
  --strict \
  --sarif report.sarif
```

Open `report.sarif`. The schema URI inside the file is:

`https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json`

On the sample pack the run exits 0, so the results list is empty. A false positive is result code `STB200`. A false negative is `STB201`. The code list is in [lint codes](lint.md).

## Why it matters

JUnit is what a test runner shows. SARIF is what a security pipeline shows. Writing both means the same check can fail a unit-test job and appear in code scanning, without a second copy of the log.
