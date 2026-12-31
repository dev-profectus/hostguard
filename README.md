# hostguard

> Read-only hardening audit for Linux hosts, written in C11 with no dependencies: 18 rules (`HG001–HG018`) on listening sockets, accounts, sudo, the SSH server, kernel settings and world-writable paths, with a 0–100 score and text, JSON, SARIF or Markdown output.

[![CI & Security](https://github.com/dev-profectus/hostguard/actions/workflows/ci.yml/badge.svg)](https://github.com/dev-profectus/hostguard/actions/workflows/ci.yml)
[![C11](https://img.shields.io/badge/C11-POSIX%20%2F%20Linux-A8B9CC?style=flat-square&logo=c&logoColor=white)](Makefile)
[![License: MIT](https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square)](LICENSE)

---

## Quick start

It needs Linux, GNU make and GCC or Clang.

```bash
make
sudo ./build/hostguard
```

```text
hostguard 0.1.0 - /

FAIL     HG001  medium    TCP sockets on every interface
           - tcp 0.0.0.0:22
           - tcp [::]:22
           > Bind the service to 127.0.0.1 or to one address, or declare the port with --allow-listen.
PASS     HG002  low       UDP sockets on every interface
PASS     HG003  critical  Permissions of /etc/shadow
...
Score: 92/100 | 17 passed, 1 failed, 0 ignored, 0 skipped, 0 with errors
```

Run it as root. Without root some files cannot be read; the rules that need them end in `ERROR`, never in `PASS`.

```bash
# Declare what is expected on this host, and fail on medium findings too
sudo ./build/hostguard --allow-listen tcp/22 --ignore HG008 --fail-on medium

# JSON for another program
sudo ./build/hostguard --format json --fail-on none > report.json

# A mounted disk or an unpacked image, instead of the running system
sudo ./build/hostguard --root /mnt/disk
```

| Option | Default | |
| :--- | :--- | :--- |
| `--root <dir>` | | Audit the system tree in this directory instead of the running one |
| `--format <format>` | `text` | `text`, `json`, `markdown` or `sarif` |
| `--fail-on <severity>` | `high` | `none`, `low`, `medium`, `high` or `critical` |
| `--allow-listen <port>` | | Port that may listen on every interface (`tcp/22`, `udp/53`); can be repeated |
| `--ignore <rule>` | | Accept the risk of a rule; can be repeated, and the report shows it as `IGNORED` |
| `--list-rules`, `--version`, `--help` | | Show it and exit |

| Exit code | Meaning |
| :--- | :--- |
| `0` | Nothing at the `--fail-on` severity or above |
| `1` | Something at that severity or above. It wins over `3` |
| `2` | Wrong usage, or a `--root` that cannot be opened |
| `3` | The audit is incomplete: something could not be read or understood, or no rule applied |

---

## Rules

| Rule | Severity | Fails when |
| :--- | :--- | :--- |
| **`HG001`** | `MEDIUM` | A TCP socket listens on `0.0.0.0` or `[::]` and its port is not in `--allow-listen` |
| **`HG002`** | `LOW` | The same for a UDP socket that is not connected to a peer |
| **`HG003`** | `CRITICAL` | `/etc/shadow` is not owned by root, is open to every user, is writable by its group, or is readable by a group other than `root` or `shadow` |
| **`HG004`** | `HIGH` | `sshd_config`, a file it includes, or the directory of one of them is not owned by root, or is writable by its group or by every user |
| **`HG005`** | `HIGH` | `PermitRootLogin yes`. The other values pass, `prohibit-password` included |
| **`HG006`** | `MEDIUM` | SSH accepts passwords: `PasswordAuthentication yes`, or `KbdInteractiveAuthentication yes` together with `UsePAM yes` |
| **`HG007`** | `CRITICAL` | `PermitEmptyPasswords yes` |
| **`HG008`** | `MEDIUM` | The kernel forwards IPv4 or IPv6 packets |
| **`HG009`** | `MEDIUM` | `rp_filter` is `0` on an interface. As in the kernel, the higher of `all` and the interface counts; `2` (loose) passes |
| **`HG010`** | `LOW` | `kptr_restrict` or `dmesg_restrict` is `0` |
| **`HG011`** | `MEDIUM` | `ptrace_scope` is `0`, or the kernel runs without Yama |
| **`HG012`** | `HIGH` | Every user can write to `/`, `/usr`, `/usr/local`, or to something in `/etc`, `/boot`, the systemd units or the system directories of programs (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`) |
| **`HG013`** | `MEDIUM` | An interface accepts ICMP redirects or source-routed packets, over IPv4 or IPv6 |
| **`HG014`** | `MEDIUM` | `unprivileged_bpf_disabled` or `kexec_load_disabled` is `0` |
| **`HG015`** | `HIGH` | `protected_hardlinks` or `protected_symlinks` is `0`, or `suid_dumpable` is `1` or `2` |
| **`HG016`** | `MEDIUM` | `X11Forwarding yes`, `AllowTcpForwarding yes`, or `MaxAuthTries` above 4. `DisableForwarding yes` turns off the first two |
| **`HG017`** | `CRITICAL` | `NOPASSWD: ALL` or `Defaults !authenticate` in `sudoers`, or that file, one it includes or the directory of one of them is not owned by root or is writable by its group or by every user |
| **`HG018`** | `CRITICAL` | An account other than `root` has UID 0, or the password field of an account in `/etc/passwd` is not `x` |

**Score:** 100 minus 25, 15, 8 or 3 for each rule that fails (critical, high, medium, low), and never below 0. A rule counts once, however many findings it has.

### Choices you may want to know about

- **No port is expected by default**, not even 22. Declare yours with `--allow-listen`.
- **HG006 also fails when nothing is set**, because the default of OpenSSH is `yes`. `AuthenticationMethods` is not considered: with a second factor through PAM, use `--ignore HG006`.
- **HG004 accepts mode `0644`**, because `sshd_config` holds no secrets. The CIS benchmarks ask for `0600`.
- **HG008 fails on every router and Docker host.** That is what `--ignore HG008` is for.
- **`Match` blocks count.** A weak value in one of them is a finding, because some connection can get it. `Match all` replaces the global value, as in sshd.
- **HG013 follows the kernel, not one file.** A redirect over IPv4 is accepted if `all` or the interface says so, and with forwarding only if both do. Over IPv6 only the interface counts, so `all` set to `0` does not turn it off.
- **HG013 and HG014 fail on most hosts that nobody has hardened.** The defaults of the kernel accept redirects and kexec.
- **HG015 fails with `suid_dumpable` at `2`**, that writes the core dumps for root only. systemd-coredump sets it: on a host that wants those dumps, use `--ignore HG015`.
- **HG016 also fails when nothing is set**, as HG006 does: OpenSSH allows TCP forwarding and 6 attempts. `local` and `remote`, for one direction only, pass.
- **HG017 is about `ALL`.** An alias that has it counts, and `NOPASSWD` for some commands passes, even if one of them can start a shell. Many cloud images come with `NOPASSWD: ALL` for their first user, and fail.
- **HG018 also reports `*` and `!`**, that only lock the account, as the CIS benchmarks do. The report has the name and the line, never the field.

---

## What it does and does not do

**It never changes anything.** It opens files only for reading, runs no program and opens no socket; the CI checks the functions that the binary imports. `/etc/shadow` is never opened: its owner and mode are enough.

**It does not trust what it reads.**
- With `--root`, every path is resolved one component at a time inside that directory, as in a chroot: neither `..` nor a symbolic link leaves it.
- It reads only regular files, so a FIFO cannot block it. File sizes, `Include` levels and directory trees have limits, and to go over one is an error, not a shorter result.
- Names from the system are escaped, so they cannot send control sequences to the terminal, break the JSON or add links to the Markdown.

**The same system gives the same report, byte by byte.** There is no date or host name in it, and everything is sorted.

**Limits:**
- It is a snapshot of a few settings, not a certification. A score of 100 does not mean that a host is secure.
- It reads the running kernel, not `/etc/sysctl.d`: a value set by hand may not survive a reboot.
- It does not look at the firewall. A port in HG001 may not be reachable from outside.
- It does not look at POSIX ACLs, only at owners and modes.
- In a container it sees the network of the container, not that of the host.
- Programs open UDP ports for a moment, so HG002 can change between two runs.
- HG017 reads the `sudoers` files, and not the rules of LDAP or SSSD, nor `/etc/sudoers-rs`. An `@include` with `%h` is reported as an error.
- HG018 cannot see an empty password inside `/etc/shadow`, that is never opened, nor the accounts that are not in `/etc/passwd`.
- `Include` with a wildcard in a directory (`/etc/*/x.conf`) and the options in the command line of `sshd` are not followed. The first is reported as an error; the second is not.

---

## JSON

```json
{
  "schema_version": 1,
  "tool": "hostguard",
  "tool_version": "0.1.0",
  "root": "/",
  "score": 92,
  "complete": true,
  "summary": {"pass": 17, "fail": 1, "ignored": 0, "skipped": 0, "error": 0},
  "rules": [
    {
      "id": "HG001",
      "severity": "medium",
      "status": "fail",
      "title": "TCP sockets on every interface",
      "fix": "Bind the service to 127.0.0.1 or to one address, or declare the port with --allow-listen.",
      "evidence": [
        "tcp 0.0.0.0:22",
        "tcp [::]:22"
      ],
      "evidence_total": 2,
      "errors": [],
      "errors_total": 0
    }
  ]
}
```

- `rules` always has every rule, in order. New versions can add rules without a new `schema_version`.
- `status` is `pass`, `fail`, `ignored`, `skipped` (it does not apply, as with no SSH server) or `error` (it applies, but something could not be read).
- `complete` is `false` when any rule has errors, also one that failed. Check it before you trust the score.
- `evidence` and `errors` hold 20 items at most; the `_total` fields count all of them.
- The output is always valid UTF-8. A byte that is not becomes `U+FFFD`.

## SARIF and Markdown

`--format sarif` writes SARIF 2.1.0 with one result for each finding, up to 1000 for each rule. The paths are relative to the root of the audited system, so GitHub code scanning shows the alerts but not the lines, as those files are not in the repository. Fingerprints leave out the line number: a finding that moves is still the same alert.

```yaml
permissions:
  security-events: write
steps:
  - run: sudo ./build/hostguard --root image --format sarif --fail-on none > hostguard.sarif
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: hostguard.sarif
      category: hostguard
```

An alert closes when its finding is not in the next report. A report that is not complete says so in `executionSuccessful` and in one notification for each error, and `properties` has the score and the status of each rule.

`--format markdown` writes a table with every rule and the findings below it, for an issue or for the summary of a job:

```bash
sudo ./build/hostguard --format markdown --fail-on none >> "$GITHUB_STEP_SUMMARY"
```

---

## Development

```bash
make check                  # the tests
sudo make check             # also the ownership rules and the reference reports
make clean
make check SANITIZE=1       # with AddressSanitizer and UndefinedBehaviorSanitizer
```

The tests change only a copy of `tests/fixtures` in a temporary directory; on the system itself they run the same read-only audit. The CI builds with GCC and Clang (`-Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion`, stack protector, `_FORTIFY_SOURCE=2`, PIE, full RELRO) on Ubuntu 24.04, and runs the tests as a normal user and as root, with both sanitizers and with Valgrind. It also runs cppcheck and Gitleaks.

## Security

See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
