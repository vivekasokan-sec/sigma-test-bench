# What is a JUnit file?

## In plain words

JUnit XML is the file format many CI systems already understand for test results. Each labelled sample becomes one test case. A false positive or a false negative is a failure. An evaluation error is an error. A rule with no samples is skipped.

## A simple example

```bash
sigma-test-bench run --rules rules --samples samples --junit report.xml
```

A CI job can publish `report.xml` as a test report. The case name is the sample name. The message names the file and the line. It does not paste the command line.

## Why it matters

People already know how to read a red test. Putting detection checks in that format means a recall miss shows up next to a failing unit test, not only in a chat message.
