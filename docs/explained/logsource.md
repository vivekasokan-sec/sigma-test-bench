# Log source

## In plain words

The log source says what kind of event a rule is about: product (`windows` or `linux`), category (`process_creation`), and sometimes service (`sysmon`, `security`, `system`). The matcher only compares a rule with an event whose log source is the same, or more specific.

If the sample omits `logsource`, the rule's log source is used. If the sample includes a log source object, that object is used as written. Missing fields are not filled in from the rule. An empty event log source matches nothing.

## A simple example

A rule with `category: process_creation` and `product: windows` matches an event that also has `service: sysmon`. It does not match an event that only says `product: windows`.

A Windows Security 4688 event stores the new process in `NewProcessName`. A Sigma rule written for Sysmon asks for `Image`. This bench does not rename `NewProcessName` to `Image`. The rule misses, and the miss is visible. Copying the field would hide the gap.

The Linux example rules use `Image` and `CommandLine` too. That is the rule's field names. It is not raw auditd, and it is not ECS.

## Why it matters

A quiet rule is not the same as a working rule. If the event never had the field the rule names, you want an explained miss, not a renamed field that makes the test look green.
