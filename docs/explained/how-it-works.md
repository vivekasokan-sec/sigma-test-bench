# How it works

## In plain words

A Sigma rule is a written description of a suspicious log line. A labelled event is a log line you have already decided is an attack (`positive`) or ordinary (`negative`). The bench asks pySigma, the library many teams use to convert Sigma, whether that rule matches that one event. It then counts the agreements and the disagreements.

## A simple example

Rule idea: "the command line contains `LAB-MARKER`".

Positive event: `CommandLine` is `xx LAB-MARKER yy`. The matcher says yes. That is a true positive.

Negative event: `CommandLine` is `nothing to see`. The matcher says no. That is a true negative.

If you later change the rule and the positive event stops matching, recall drops. `sigma-test-bench regress` compares the new counts with a [baseline](baseline.md) and fails the run.

## Why it matters

A rule that matched last quarter can miss a renamed flag, or start matching a new administrator script, and nobody notices until an incident review. Counting labelled cases on every change is the same habit as a unit test.

## What the pieces do

1. Load each rule file. One Sigma document per file. The loader rejects duplicate YAML keys, files over 256 KiB, and documents over 10,000 nodes.
2. Pair `rules/windows/foo.yml` with `samples/windows/foo.jsonl`. Each line of the JSONL file is one labelled event.
3. Build one pySigma `SigmaMatcher` per rule. A positive sample for rule A cannot satisfy rule B.
4. If the matcher reports an error while it is built (for example a retired `| count()` pipe), every sample of that rule is an evaluation error, not a false negative.
5. Write Markdown, [JUnit](junit.md), and [SARIF](sarif.md). Reports name the sample file and the line. They do not copy the event body.

Matching is pySigma 2.4.0, unmodified. This project does not ship a second matcher. The supported behaviour is whatever that version does for one rule and one event, minus correlation rules, filter documents, and collection actions (`action: global` or `repeat`).

There is no field-mapping pipeline and no network call. The [ATT&CK](attack.md) check uses a file shipped inside the package.
