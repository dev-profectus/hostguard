# hostguard

> Read-only hardening audit for Linux hosts, written in C11 with no dependencies: 12 rules (`HG001–HG012`) on listening sockets, `/etc/shadow`, the SSH server, kernel settings and world-writable paths, with a 0–100 score and text or JSON output.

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
hostguard 0.1.0-dev - /

FAIL     HG001  medium    TCP sockets on every interface
           - tcp 0.0.0.0:22
           - tcp [::]:22
           > Bind the service to 127.0.0.1 or to one address, or declare the port with --allow-listen.
PASS     HG002  low       UDP sockets on every interface
PASS     HG003  critical  Permissions of /etc/shadow
...
Score: 92/100 | 11 passed, 1 failed, 0 ignored, 0 skipped, 0 with errors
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
| `--format <text\|json>` | `text` | Output format |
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

**Score:** 100 minus 25, 15, 8 or 3 for each rule that fails (critical, high, medium, low), and never below 0. A rule counts once, however many findings it has.

### Choices you may want to know about

- **No port is expected by default**, not even 22. Declare yours with `--allow-listen`.
- **HG006 also fails when nothing is set**, because the default of OpenSSH is `yes`. `AuthenticationMethods` is not considered: with a second factor through PAM, use `--ignore HG006`.
- **HG004 accepts mode `0644`**, because `sshd_config` holds no secrets. The CIS benchmarks ask for `0600`.
- **HG008 fails on every router and Docker host.** That is what `--ignore HG008` is for.
- **`Match` blocks count.** A weak value in one of them is a finding, because some connection can get it. `Match all` replaces the global value, as in sshd.

---

## What it does and does not do

**It never changes anything.** It opens files only for reading, runs no program and opens no socket; the CI checks the functions that the binary imports. `/etc/shadow` is never opened: its owner and mode are enough.

**It does not trust what it reads.**
- With `--root`, every path is resolved one component at a time inside that directory, as in a chroot: neither `..` nor a symbolic link leaves it.
- It reads only regular files, so a FIFO cannot block it. File sizes, `Include` levels and directory trees have limits, and to go over one is an error, not a shorter result.
- Names from the system are escaped, so they cannot send control sequences to the terminal or break the JSON.

**The same system gives the same report, byte by byte.** There is no date or host name in it, and everything is sorted.

**Limits:**
- It is a snapshot of 12 settings, not a certification. A score of 100 does not mean that a host is secure.
- It reads the running kernel, not `/etc/sysctl.d`: a value set by hand may not survive a reboot.
- It does not look at the firewall. A port in HG001 may not be reachable from outside.
- It does not look at POSIX ACLs, only at owners and modes.
- In a container it sees the network of the container, not that of the host.
- Programs open UDP ports for a moment, so HG002 can change between two runs.
- `Include` with a wildcard in a directory (`/etc/*/x.conf`) and the options in the command line of `sshd` are not followed. The first is reported as an error; the second is not.

---

## JSON

```json
{
  "schema_version": 1,
  "tool": "hostguard",
  "tool_version": "0.1.0-dev",
  "root": "/",
  "score": 92,
  "complete": true,
  "summary": {"pass": 11, "fail": 1, "ignored": 0, "skipped": 0, "error": 0},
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

- `rules` always has the 12 rules, in order.
- `status` is `pass`, `fail`, `ignored`, `skipped` (it does not apply, as with no SSH server) or `error` (it applies, but something could not be read).
- `complete` is `false` when any rule has errors, also one that failed. Check it before you trust the score.
- `evidence` and `errors` hold 20 items at most; the `_total` fields count all of them.
- The output is always valid UTF-8. A byte that is not becomes `U+FFFD`.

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
