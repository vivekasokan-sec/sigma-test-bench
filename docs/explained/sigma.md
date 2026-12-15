# What is Sigma?

## In plain words

Sigma is a YAML format for detection rules. You describe a log source and a condition ("command line contains these words") once. Other tools turn that YAML into a query for a SIEM, or match it against events directly. This bench does the second job, as a test: it does not convert the rule into a search query.

The specification used here is Sigma 2.1.0, released 2025-08-02. A rule file needs `title`, `logsource` (at least one of `category`, `product`, `service`), and `detection` with a `condition`. This bench also requires an [ATT&CK technique tag](attack.md). That last requirement is stricter than the specification, on purpose.

## A simple example

```yaml
title: Lab marker
id: 11111111-1111-4111-8111-111111111111
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: LAB-MARKER
  condition: selection
tags:
  - attack.execution
  - attack.t1059
```

`|contains` means "the field includes this text". It does not have to be the whole field. The modifiers this bench accepts are the ones in the Sigma 2.1.0 appendix, checked by the [linter](lint.md).

## Why it matters

The rule is the thing you are testing. The event is the fixture. If the two disagree, you fix the rule or you fix the label. You do not need a SIEM for that argument.

The example rules under `rules/` were written for this repository. They are `status: experimental`. They are not a production detection set, and they are not copies of another pack.
