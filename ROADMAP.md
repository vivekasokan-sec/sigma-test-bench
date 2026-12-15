# Roadmap

Versions after 0.1.0. Nothing here is a promise of a date.

## 0.2.0

An explicit, reviewed mapping file for Windows Security 4688, so a test can opt in to copying `NewProcessName` to `Image` and `SubjectUserName` to `User`. The default matcher stays unmapped. A test that uses the mapping says so in the report.

## 0.3.0

Correlation rules as multi-event tests. A case names an ordered set of events and a correlation document. One-event true/false scoring stays refused for those documents.

## 0.4.0

A local EVTX directory reader with the same reviewed mapping file. The reader is off unless you pass the directory. Public corpora stay download-at-verify, not vendored.
