# FAQ

## What problem does this solve?

A detection rule can rot the way untested code does. [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) is a public example of an attack that shows up as text in a log. You want to know whether a rule matches an attack line and stays quiet on an ordinary line. The bench does that locally. See the [README](../README.md).

## Who is it for?

Detection engineers, and anyone learning detection, who keep Sigma rules in git. It is not a hunt tool.

## What does it not do?

It does not hunt. It does not read EVTX, MFT, or a live agent as part of the product command. It does not convert a rule into a search query. It does not apply Sigma pipelines. It does not score correlation rules. The CLI does not open a network connection. `scripts/public_corpus.py` is a separate benchmark: when you run it, it downloads two pinned public archives.

## Related open-source tools

sigma-cli (LGPL-2.1), Chainsaw (GPL-3.0) and Zircolite (LGPL) run Sigma rules against logs. This project is not affiliated with them and contains none of their code.

## Is the false-positive rate a production number?

No. `false_positive_rate=0.0000` means none of the 42 labelled ordinary events in `samples/` matched. Your production rate will differ. The public EVTX set has no negative labels, so VALIDATION.md does not invent a rate for it.

## Why did `|base64` miss a longer field?

pySigma 2.4.0 matches the encoded value against the whole field. `abc` becomes `YWJj`, which does not match `xxYWJjyy`. Use `|base64|contains` for a substring. Details are in [matching](explained/matching.md).

## Why is a numeric compare an error instead of a miss?

`EventID|gt: 7000` matches a JSON number. The JSON string `"7045"` is a type error. The bench does not coerce, because a coerced pass would hide a bad sample.

## Why was `attack.defense-evasion` rejected?

Enterprise ATT&CK v19 retired that shortname. TA0005 is `stealth`. The linter reports STB123 and does not rewrite the tag. See [ATT&CK tags](explained/attack.md).

## Why did a Sysmon-style rule miss a Security 4688 event?

4688 stores the process in `NewProcessName`. The rule asks for `Image`. This bench does not rename fields. See [log source](explained/logsource.md).

## Can I test the public SigmaHQ rules?

Yes, as a benchmark, not as vendored content. SigmaHQ rules are under the Detection Rule License, and the EVTX sample set is GPL-3.0. Neither tree is copied into this repository. `make verify` downloads the pinned commits and writes only aggregate counts. Do not commit event bodies from that set.

## What are the lab names?

Display name Vivek A. Shell prompt `viveka@viveka-lab:~$`. DNS `viveka.lab`, NetBIOS `VIVEKA`. The three machines that were built are `VIVEKA-DC`, `VIVEKA-FTS`, and `VIVEKA-CL1`. Accounts look like `viveka.admin`. The sample pack also uses `VIVEKA-CL2` as a second host name in one synthetic event. `VIVEKA-CA`, `VIVEKA-WEB`, and `VIVEKA-SQL` are names reserved for later labs; they were not started for this release.

## What is the lab password?

`lab/run_lab.py` reads `LAB_PASSWORD` from the environment. If that variable is unset or empty, the script generates a throwaway value for that run and does not write it into the repository. `lab/inventory.json` stores the placeholder `[lab-password]`. The value exists inside the containers created by that run. It is not a credential for any other system.

## Where do reports go?

Markdown on stdout, or `--markdown`. JUnit with `--junit`. SARIF with `--sarif`. Reports name the sample. They do not copy the event.

## Which license?

This project is MIT. pySigma is LGPL-2.1-only and is used unmodified. See [NOTICE](../NOTICE) and [THIRD_PARTY.md](../THIRD_PARTY.md).

## Who wrote it?

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.
