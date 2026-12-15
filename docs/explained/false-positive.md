# False positive

## In plain words

A false positive is a labelled ordinary event that the rule matched anyway. In the counts line it is `fp`. The false-positive rate is `fp / (fp + tn)`: ordinary events that matched, divided by all ordinary events.

A false negative is the opposite mistake: a labelled attack the rule missed (`fn`).

## A simple example

The authorized-keys rule should match `echo ... >> authorized_keys`. It should not match `cat authorized_keys`. If `cat` matched, that case would be a false positive and `sigma-test-bench check` would exit 1.

On the shipped sample pack the measured false-positive rate is 0.0000. Command:

```bash
sigma-test-bench run --rules rules --samples samples
```

That number is the pack agreeing with its own labels. It is not a claim about your production logs.

## Why it matters

After an incident like [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228), teams add rules quickly. A rule that matches the exploit string and also matches a harmless ticket that quotes the same string will page people all week. A labelled negative is how you notice that before the rule is trusted.

If a negative in your pack is supposed to match, change the label to `positive` or narrow the rule. Do not delete the event to make the rate look better.
