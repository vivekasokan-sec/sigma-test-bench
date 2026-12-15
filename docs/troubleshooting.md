# Troubleshooting

Authorized use only. Run these commands on rules and events from systems or code you own or are authorized to assess.

## The quickstart counts do not match

From the repository root, with the tool installed:

```bash
sigma-test-bench run --rules rules --samples samples
```

You should see:

```text
tp=28 fp=0 tn=42 fn=0 precision=1.0000 recall=1.0000 false_positive_rate=0.0000
```

If a single rule moved, the Markdown table names it. A false negative is STB201. A false positive is STB200. Fix the rule or the label, then rewrite the baseline only when you mean to accept the new counts:

```bash
sigma-test-bench baseline --rules rules --samples samples --output baselines/sample-pack.json
```

The baseline command exits 1 and writes nothing if a file fails to load or a case errors.

## Exit code 2

The path is wrong, the folder has no rules, or the baseline file was not written by this tool. `sigma-test-bench --help` prints the authorized-use notice and the command list. Exit 1 is a failed detection test. Exit 2 is a bad invocation.

## `check` fails and `run` looked fine

`check` also lints, and `--strict` promotes warnings. Run the linter on its own:

```bash
sigma-test-bench lint --rules rules --strict
```

STB126 means a recommended field is missing. STB111 means a retired `| count()` style pipe or a top-level `timeframe`. That pipe also becomes an evaluation error if you only `run`, because pySigma fails while the matcher is built.

## A number in the event is really a string

`"EventID": "7045"` against `EventID|gt: 7000` is an evaluation error, not a true negative. Use a JSON number: `"EventID": 7045`.

## Recall dropped after I added samples

Recall uses `current.tp * baseline_positives < baseline.tp * current_positives`. Adding negatives does not change it. Adding positives that do not match does. If you intended the new labels, write a new baseline and say so in the commit.

## Containers cannot install packages

On this kind of host, Docker may write firewall rules in one iptables backend while the kernel still enforces the legacy table, whose FORWARD policy is DROP. `lab/run_lab.py` adds a legacy masquerade and forward rule for the `viveka` bridge when `iptables-legacy` exists. If you built the containers by hand, check from inside one:

```bash
timeout 8 bash -c 'echo >/dev/tcp/archive.ubuntu.com/443' && echo open || echo closed
```

`open` means the mirror is reachable. `closed` means the bridge is still filtered.

## Samba says the hosts file is busy

Docker mounts `/etc/hosts`. Replacing it with `mv` fails with "Device or resource busy". The lab script bind-mounts a new file over it on `VIVEKA-DC`, which is started with `--privileged` so that mount is allowed. Do not claim the domain is up until `samba-tool domain info 127.0.0.1` prints the domain.

## The domain join did not stick

Read `lab/inventory.json` field `join_output`. If it says the KDC could not be contacted, the client did not join. DNS SRV output is in `ldap_srv`. VALIDATION.md records only what that file shows.

## `/proc/<pid>/exe` is permission denied

After a process drops privileges, a container root often cannot read that link (the process is no longer dumpable). The lab recorder runs as the same user as the command and reads `/proc` before the process exits. It does not call `setuid` in the child.

## The public corpus check is slow or empty

The first run downloads and parses hundreds of EVTX files. Later runs use `.cache/public/`, which is gitignored. `baselines/public-corpus.json` stores match counts, not rule ids or titles. If that file differs, the script exits 1. Do not paste event bodies into an issue.

## Reports contain a command line

They should not. A report that echoes an event body is a bug. Open a bug with a synthetic rule and a synthetic event. Do not attach a real log.
