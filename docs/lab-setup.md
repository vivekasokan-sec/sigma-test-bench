# Lab setup

Vivek A built this lab on one computer with Docker. Three containers share a network named `viveka`. The image is Ubuntu 24.04, pinned by digest in `lab/run_lab.py`. The script is the rebuild. This page is the same procedure in order, with the output to expect.

Authorized use only. Run it on a machine you own. The script reads `LAB_PASSWORD` from the environment and, if that variable is unset, generates a throwaway Samba password for the run. It writes `[lab-password]` into `lab/inventory.json`. That value is not a credential for any other system.

| Container | Hostname | Role |
| --- | --- | --- |
| `viveka-dc` | `VIVEKA-DC` | Active Directory domain controller. DNS `viveka.lab`, NetBIOS `VIVEKA` |
| `viveka-fts` | `VIVEKA-FTS` | HTTP file server on port 8080 |
| `viveka-cl1` | `VIVEKA-CL1` | Client. Account `viveka.admin` runs the planted commands |

`VIVEKA-CL2` appears only as a host name in the synthetic sample pack. `VIVEKA-CA`, `VIVEKA-WEB`, and `VIVEKA-SQL` are not created.

## 1. Start Docker

```bash
docker info
```

Expected output includes `Server Version:`. If that fails with a permission error, the lab script retries with `sudo`.

## 2. Build the three machines

From the repository root:

```bash
python3 lab/run_lab.py
```

What the script does, in order:

1. Removes any previous `viveka-dc`, `viveka-fts`, and `viveka-cl1` containers and the `viveka` network.
2. Creates the network. If this host enforces `iptables-legacy` with FORWARD DROP, it adds a masquerade and a forward rule for the new bridge so the containers can reach the package mirror. See [troubleshooting](troubleshooting.md).
3. Starts `viveka-dc` (privileged, so Samba can bind-mount `/etc/hosts`), `viveka-fts`, and `viveka-cl1` from the pinned Ubuntu image. Each hostname is the `VIVEKA-*` name above.
4. On `VIVEKA-DC`, installs Samba and provisions the domain:

```bash
samba-tool domain provision --use-rfc2307 \
  --realm=VIVEKA.LAB --domain=VIVEKA --server-role=dc \
  --dns-backend=SAMBA_INTERNAL
```

Expected success output from `samba-tool domain info 127.0.0.1` includes `Domain           : VIVEKA`. The script stores that text in `lab/inventory.json`. If provision fails, `provision_rc` is not 0 and `provision_error` has the reason. Do not describe the domain as up in that case.

5. On `VIVEKA-FTS`, writes `/srv/payload.sh` (it only prints `viveka-lab-ok`) and serves it with `python3 -m http.server`. Expected body:

```text
#!/bin/sh
echo viveka-lab-ok
```

6. On `VIVEKA-CL1`, creates the account `viveka.admin`, points `viveka-fts.viveka.lab` and `VIVEKA-DC.viveka.lab` at the container addresses, and runs the planted commands. User commands run as `viveka.admin`. Writes to `/etc/cron.d` and `/etc/sudoers.d` run as root. For each command the script reads `/proc/<pid>/exe` and `/proc/<pid>/cmdline` and writes JSONL under `lab/samples/linux/`.
7. Asks `VIVEKA-DC` for `_ldap._tcp.viveka.lab`. Writes a member `smb.conf` (`security = ADS`, realm `VIVEKA.LAB`) and joins with the lab Kerberos ticket. Expected output from `net ads testjoin` is `Join is OK`. A DNS update of the client name can fail on its own; the join result is the testjoin line.

## 3. Score the captured events

```bash
sigma-test-bench run --rules rules/linux --samples lab/samples/linux
```

The counts are the lab result. They are separate from the 14-rule sample pack. Read them in [VALIDATION.md](../VALIDATION.md), which is updated from the same run as `lab/inventory.json`.

## 4. Stop

The containers keep running so you can inspect them. Remove them with:

```bash
docker rm -f viveka-dc viveka-fts viveka-cl1
docker network rm viveka
```

Nothing in this lab is a production directory. Do not point it at a network you do not own.
