# Matching behaviour

These limits are pySigma 2.4.0 behaviour, locked in by tests. They are easy to misread.

## `|re` is an unanchored search

`A[0-9]{2}` matches `xx A12 yy`. Anchor with `^` and `$` when the whole field must match. The engine is RE2. RE2 has no backreferences. A pattern that needs them fails to compile, and the case is an evaluation error, not a false negative.

## Numbers are not strings

`EventID|gt: 7000` matches the JSON number `7045`. It is an evaluation error on the JSON string `"7045"`. The bench does not coerce. An error is not a true negative and not a false negative.

## `|exists` and `|neq`

`|exists: true` matches an empty string and a JSON null when the key is present. A missing key does not match. `|neq` matches a missing field. `field: null` matches a missing field and JSON null.

## Case

String comparison is case-insensitive unless the modifier chain contains `|cased`.

## `|base64` matches the whole field

`|base64` replaces the value with its Base64 encoding and matches the whole field. `abc` becomes `YWJj`. That matches a field whose value is `YWJj`. It does not match `xxYWJjyy`.

`|base64offset` tries the three byte alignments and matches the same way (whole field).

Put `|contains` after the encoding modifier when the encoded text is only part of the field: `|base64|contains`. `|contains|base64` is rejected, because the wildcard would be encoded.

## Keywords and structure

A fieldless list (keywords) is searched across string fields in the event. A list-valued field matches if any element matches. Nested objects and dotted keys both match `process.command_line`. `1 of selection*`, `all of them`, parentheses, and a condition written as a list (OR) are supported. `windash` treats `-`, `/`, en dash, and em dash as the same dash. Field names are matched without case sensitivity.

## Why it matters

A test that "fails" because the sample stored `"7045"` as text is a data bug. A test that "passes" `|base64` against a longer string would be a lie about this matcher. The cases in `tests/test_evaluate.py` pin the behaviour above so a library upgrade cannot change it quietly.
