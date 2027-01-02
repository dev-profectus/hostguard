# hostguard

> Read-only hardening audit for Linux hosts, written in C11 with no dependencies: 34 rules (`HG001–HG034`) on listening sockets, accounts, PAM, sudo, cron, systemd and inetd services, the SSH server and its keys, kernel settings and modules, mount options and world-writable paths, with profiles for servers, containers and workstations, a 0–100 score, a baseline for what is already known, and text, JSON, SARIF, Markdown or HTML output.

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
hostguard 0.5.0 - /
Profile: server

FAIL     HG001  medium    TCP sockets on every interface
           - tcp 0.0.0.0:22
           - tcp [::]:22
           > Bind the service to 127.0.0.1 or to one address, or declare the port with --allow-listen.
PASS     HG002  low       UDP sockets on every interface
PASS     HG003  critical  Permissions of /etc/shadow
...
Score: 92/100 | 33 passed, 1 failed, 0 ignored, 0 skipped, 0 with errors
```

Run it as root. Without root some files cannot be read; the rules that need them end in `ERROR`, never in `PASS`.

```bash
# Declare what is expected on this host, and fail on medium findings too
sudo ./build/hostguard --allow-listen tcp/22 --ignore HG008 --fail-on medium

# JSON for another program
sudo ./build/hostguard --format json --fail-on none > report.json

# One page for a browser, that loads nothing from the network
sudo ./build/hostguard --format html --fail-on none > report.html

# A mounted disk or an unpacked image, instead of the running system
sudo ./build/hostguard --root /mnt/disk

# The image of a container, without the rules about the kernel of its host
sudo ./build/hostguard --root image --profile container

# Fail only on what is not in an earlier report
sudo ./build/hostguard --baseline report.json

# Only some rules, and what one of them is about
sudo ./build/hostguard --only HG005,HG025
./build/hostguard --explain HG025
```

In a workflow, see [GitHub Action](#github-action).

| Option | Default | |
| :--- | :--- | :--- |
| `--root <dir>` | | Audit the system tree in this directory instead of the running one |
| `--format <format>` | `text` | `text`, `json`, `markdown`, `sarif` or `html`. See [HTML report](#html-report) |
| `--fail-on <severity>` | `high` | `none`, `low`, `medium`, `high` or `critical` |
| `--profile <profile>` | `server` | `server`, `container` or `workstation`. See [Profiles](#profiles) |
| `--allow-listen <port>` | | Port that may listen on every interface (`tcp/22`, `udp/53`); can be repeated |
| `--ignore <rule>` | | Accept the risk of a rule; can be repeated, and the report shows it as `IGNORED` |
| `--baseline <file>` | | Accept the findings of an earlier report in JSON. See [Baseline](#baseline) |
| `--only <rules>` | | Run only these rules (`HG005` or `HG005,HG025`); can be repeated. See [Some rules only](#some-rules-only) |
| `--explain <rule>` | | Show why a rule matters, its severity, its CIS and CWE references and how to fix it, and exit. It reads nothing from the system |
| `--list-rules`, `--version`, `--help` | | Show it and exit |

| Exit code | Meaning |
| :--- | :--- |
| `0` | Nothing at the `--fail-on` severity or above |
| `1` | Something at that severity or above. It wins over `3` |
| `2` | Wrong usage, an unknown rule or profile, a `--root` that cannot be opened, or a `--baseline` that cannot be read or is not a report |
| `3` | The audit is incomplete: something could not be read or understood, or no rule applied |

---

## Rules

| Rule | Severity | Fails when |
| :--- | :--- | :--- |
| **`HG001`** | `MEDIUM` | A TCP socket listens on `0.0.0.0` or `[::]` and its port is not in `--allow-listen` |
| **`HG002`** | `LOW` | The same for a UDP socket that is not connected to a peer |
| **`HG003`** | `CRITICAL` | `/etc/shadow` is not owned by root, is open to every user, is writable by its group, or is readable by a group other than `root` or `shadow` |
| **`HG004`** | `HIGH` | `sshd_config`, a file it includes, or a directory on the way to one of them is not owned by root, or is writable by its group or by every user |
| **`HG005`** | `HIGH` | `PermitRootLogin yes`. The other values pass, `prohibit-password` included |
| **`HG006`** | `MEDIUM` | SSH accepts passwords: `PasswordAuthentication yes`, or `KbdInteractiveAuthentication yes` together with `UsePAM yes` |
| **`HG007`** | `CRITICAL` | `PermitEmptyPasswords yes` |
| **`HG008`** | `MEDIUM` | The kernel forwards IPv4 packets, also if only from one interface, or IPv6 packets |
| **`HG009`** | `MEDIUM` | `rp_filter` is `0` on an interface. As in the kernel, the higher of `all` and the interface counts; `2` (loose) passes |
| **`HG010`** | `LOW` | `kptr_restrict` or `dmesg_restrict` is `0` |
| **`HG011`** | `MEDIUM` | `ptrace_scope` is `0`, or the kernel runs without Yama |
| **`HG012`** | `HIGH` | Every user can write to `/`, `/usr`, `/usr/local`, or to something in `/etc`, `/boot`, the systemd units or the system directories of programs (`/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`) |
| **`HG013`** | `MEDIUM` | An interface accepts ICMP redirects or source-routed packets, over IPv4 or IPv6 |
| **`HG014`** | `MEDIUM` | `unprivileged_bpf_disabled` or `kexec_load_disabled` is `0` |
| **`HG015`** | `HIGH` | `protected_hardlinks` or `protected_symlinks` is `0`, or `suid_dumpable` is `1` or `2` |
| **`HG016`** | `MEDIUM` | `X11Forwarding yes`, `AllowTcpForwarding yes`, or `MaxAuthTries` above 4. `DisableForwarding yes` turns off the first two |
| **`HG017`** | `CRITICAL` | `NOPASSWD: ALL` or `Defaults !authenticate` in `sudoers`, or that file, one it includes or a directory on the way to one of them is not owned by root or is writable by its group or by every user |
| **`HG018`** | `CRITICAL` | An account other than `root` has UID 0, or the password field of an account in `/etc/passwd` is not `x` |
| **`HG019`** | `HIGH` | `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.{d,hourly,daily,weekly,monthly,yearly}`, a file in them, or a directory on the way to one of them is not owned by root, or is writable by its group or by every user |
| **`HG020`** | `MEDIUM` | `/tmp` or `/dev/shm` is a mount point without `noexec`, `nosuid` or `nodev` |
| **`HG021`** | `MEDIUM` | `randomize_va_space` is below `2`, or `tcp_syncookies` is `0` |
| **`HG022`** | `LOW` | A `UMASK` in `/etc/login.defs` lets through something that `027` takes away, as `022` does, or is not set |
| **`HG023`** | `HIGH` | `/etc/passwd` or `/etc/group` is not owned by root, or is writable by its group or by every user; the same for `/etc/gshadow`, that also fails if it is open to every user or readable by a group other than `root` or `shadow`. So does a directory on the way to one of them |
| **`HG024`** | `MEDIUM` | `icmp_echo_ignore_broadcasts` or `tcp_rfc1337` is `0` |
| **`HG025`** | `MEDIUM` | `LoginGraceTime` is above 60 seconds or `0`, that is no limit, or `ClientAliveInterval` is above 300 seconds, `0` or not set |
| **`HG026`** | `HIGH` | The program of an `ExecStart`, or of another command such as `ExecStartPre` or `ExecStop`, in `/etc/systemd/system/*.service` or in a drop-in (`*.service.d/*.conf`) is in `/tmp` or `/dev/shm`; or one of those files, or a directory on the way to it, is not owned by root or is writable by its group or by every user |
| **`HG027`** | `HIGH` | A PAM service checks passwords without `pam_faillock` or `pam_tally2` to lock the account, or `deny` is `0` or above 5, in a line of PAM or in `/etc/security/faillock.conf` |
| **`HG028`** | `MEDIUM` | The host sends ICMP redirects: `send_redirects` is `1` in `all`, `default` or an interface |
| **`HG029`** | `MEDIUM` | `cramfs`, `freevxfs`, `hfs`, `hfsplus`, `jffs2` or `udf` has neither `install <module> /bin/false` (or `/bin/true`) nor `blacklist` in the `modprobe.d` directories |
| **`HG030`** | `HIGH` | `/etc/hosts.equiv` exists, or `telnet`, `rsh`, `rlogin`, `rexec` or `tftp` is enabled in `/etc/inetd.conf`, `/etc/inetd.d`, `/etc/xinetd.conf` or `/etc/xinetd.d` |
| **`HG031`** | `HIGH` | An account of the system (UID under 1000, or 65534) has a shell other than `nologin` or `false`. `root` passes, and so do `sync`, `shutdown` and `halt` with the command of that name |
| **`HG032`** | `MEDIUM` | `icmp_ignore_bogus_error_responses` is `0`, or `all`, `default` or an interface accepts IPv6 router advertisements: `accept_ra` other than `0`, or `2` with forwarding |
| **`HG033`** | `HIGH` | A private host key, `/etc/ssh/ssh_host_*_key`, is not owned by root or is more open than `0600`, or than `0640` with the group `ssh_keys`; or a directory on the way to it can be changed by others |
| **`HG034`** | `MEDIUM` | `PermitUserEnvironment` is not `no`, or `LogLevel` is not `INFO` or `VERBOSE` |

**Score:** 100 minus 25, 15, 8 or 3 for each rule that fails (critical, high, medium, low), and never below 0. A rule counts once, however many findings it has.

### Choices you may want to know about

- **No port is expected by default**, not even 22. Declare yours with `--allow-listen`.
- **HG006 also fails when nothing is set**, because the default of OpenSSH is `yes`. `AuthenticationMethods` is not considered: with a second factor through PAM, use `--ignore HG006`.
- **HG004 accepts mode `0644`**, because `sshd_config` holds no secrets. The CIS benchmarks ask for `0600`.
- **HG004 and HG017 follow the links.** A file of root can be replaced by whoever owns a directory on the way to it. `namei -l <path>` shows all of them. A directory with the sticky bit, where nobody can replace what belongs to root, passes.
- **HG008 fails on every router and Docker host.** That is what `--ignore HG008` is for.
- **`Match` blocks count.** A weak value in one of them is a finding, because some connection can get it. `Match all` replaces the global value, as in sshd.
- **HG013 follows the kernel, not one file.** A redirect over IPv4 is accepted if `all` or the interface says so, and with forwarding only if both do. Over IPv6 only the interface counts, so `all` set to `0` does not turn it off.
- **HG013 and HG014 fail on most hosts that nobody has hardened.** The defaults of the kernel accept redirects and kexec.
- **HG015 fails with `suid_dumpable` at `2`**, that writes the core dumps for root only. systemd-coredump sets it: on a host that wants those dumps, use `--ignore HG015`.
- **HG016 also fails when nothing is set**, as HG006 does: OpenSSH allows TCP forwarding and 6 attempts. `local` and `remote`, for one direction only, pass.
- **HG017 is about `ALL`.** An alias that has it counts, and `NOPASSWD` for some commands passes, even if one of them can start a shell. Many cloud images come with `NOPASSWD: ALL` for their first user, and fail.
- **HG018 also reports `*` and `!`**, that only lock the account, as the CIS benchmarks do. The report has the name and the line, never the field.
- **HG019 looks at every name** in those directories, also at the ones that cron leaves out, as `.placeholder`. A job that is a link is judged by its target.
- **HG020 is skipped when neither is a mount point.** As a directory of another file system, `/tmp` cannot have options of its own, and this rule does not ask for a mount. It fails on most hosts with systemd, that mounts `/dev/shm` without `noexec`.
- **HG022 fails on most hosts that nobody has hardened**, as the default of Debian and Ubuntu is `022`. `27`, without the `0`, also fails: PAM reads it as octal, and useradd as decimal. Every `UMASK` of the file counts, as PAM uses the first one and useradd the last.
- **HG024 fails on almost every host**, as the default of the kernel for `tcp_rfc1337` is `0`. Its documentation describes the setting the other way around: in the code, `1` is the value that protects connections in TIME-WAIT from a reset.
- **HG025 also fails when nothing is set**, as HG006 does: OpenSSH waits 120 seconds for a login and never looks for lost clients. `LoginGraceTime 0` is the mitigation of CVE-2024-6387 for an sshd that cannot be updated: there, use `--ignore HG025`.
- **HG026 looks at the program, not at its arguments.** `/bin/sh -c /tmp/job` passes. A path is judged as it is written, after `.` and `%T`, without following its links. With a `..` that does not lead to `/tmp` or `/dev/shm` by itself it is an error, as a link before it can lead there. The report has the path and never the arguments, that can have a password.
- **HG027 fails on most hosts that nobody has hardened**, as Debian and Ubuntu come without a lock. It needs a part that counts the failures (`authfail`) and one that refuses, in the service or in what it includes. Without `deny` the limit is 3, as in pam_faillock. Services that never ask for a password, as `cron`, do not count.
- **HG028 also fails with the defaults of the kernel.** One of `all` and the interface is enough to send them.
- **HG029 asks for the configuration, not for the module.** It also fails if the kernel does not have that module, and is skipped where there are neither modules nor `modprobe.d`. An `install` with another command does not count, as it can load the module. Azure needs `udf`: there, use `--ignore HG029`.
- **HG030 reports `/etc/hosts.equiv` also when it is empty**, as nothing should need it. A link to `/dev/null` passes. A service counts by its name, its port or its program, also behind `tcpd`, and whether inetd is running or not.
- **HG031 accepts two programs, and not a list of shells.** What is not `nologin` or `false`, in the directories of the system, is a finding: also `/bin/true`, `git-shell` or an empty field, that means `/bin/sh`. PostgreSQL comes with `/bin/bash` for its account in many distributions: there, use a baseline. The limit of 1000 is fixed, and does not come from `login.defs`.
- **HG032 fails on most hosts that nobody has hardened**, as the kernel accepts router advertisements. Turn them off only where the address and the route are static. The kernel never looks at `all`, so each interface is judged too, and a router only fails with `2`.
- **HG033 does not accept `0640` with the group `root`**, as sshd then refuses the key. It looks at the owner and the mode, and never opens the file.
- **HG034 also fails with a list of variables** in `PermitUserEnvironment`, as the CIS benchmarks do. With nothing set it passes, as the defaults of OpenSSH are `no` and `INFO`. `SILENT`, that only Debian and Ubuntu accept, is `QUIET`.

---

## Profiles

Not every rule fits every system. `--profile` says which kind it is, and only you can say it: nothing in the audited tree can change it.

| Profile | What changes |
| :--- | :--- |
| `server` | Nothing. It is the default |
| `container` | `HG008`, `HG009`, `HG010`, `HG011`, `HG013`, `HG014`, `HG015`, `HG021`, `HG024`, `HG028`, `HG029` and `HG032` are `SKIPPED`, and nothing is read for them: the kernel, its settings and its modules belong to the host |
| `workstation` | `HG008` accepts IPv4 forwarding, that containers and virtual machines need, and still fails with IPv6. `HG015` accepts `suid_dumpable` at `2`, that systemd-coredump sets, and still fails with `1` |

- **Every format says it.** The report has the profile, and a note in each rule that the profile skips or changes:

```text
SKIPPED  HG008  medium    Packet forwarding between interfaces
           ~ container: the kernel is the one of the host, so audit the host for this
```

- **A rule that is skipped is not a `PASS`**, and takes nothing from the score. If the profile skips everything that `--only` names, the code is `3`.
- **Audit the host too.** A container with its own network can have other values than the host in `HG008`, `HG009`, `HG013`, `HG028` and `HG032`. To see them, use the default profile inside it.
- **The other rules stay as they are.** For an image without logins, `--ignore HG027` may also make sense.
- **A SARIF report with `container` closes the alerts of the rules that it skips** in GitHub code scanning, unless it has a `category` of its own.

---

## Some rules only

`--only` runs the rules that it names and no other: nothing else is read from the system, and nothing else counts for the exit code or the score. `--only HG005,HG025` is the same as `--only HG005 --only HG025`, and an unknown rule ends with code `2`.

- **With `--ignore`**, a rule in both is `IGNORED`. If nothing else is left, no rule applied and the code is `3`. To ignore a rule that `--only` leaves out changes nothing.
- **With `--baseline`**, only the findings of those rules are compared. The baseline can come from a full report. One made with `--only` accepts nothing of the other rules, so do not use it for a full audit.
- **In the report**, text, Markdown and HTML leave out the other rules and the score line says how many were not run. JSON and SARIF keep them, with the status `not_run`.
- **A SARIF report made with `--only` closes the alerts of the other rules** in GitHub code scanning, unless it has a `category` of its own.

---

## Baseline

On a host that already has findings, a baseline accepts the ones that it has today and still fails on the next one:

```bash
sudo ./build/hostguard --format json --fail-on none > baseline.json
sudo ./build/hostguard --baseline baseline.json --fail-on low
```

```text
BASELINE HG005  high      SSH root login
           = /etc/ssh/sshd_config:12: PermitRootLogin yes
FAIL     HG015  high      Protected links and SUID core dumps
           - fs.suid_dumpable = 2
           = fs.protected_hardlinks = 0
           > Set fs.protected_hardlinks and fs.protected_symlinks to 1, and fs.suid_dumpable to 0. systemd-coredump sets the last one to 2.
...
Score: 85/100 | 28 passed, 1 failed, 0 ignored, 0 skipped, 0 with errors, 1 in the baseline
```

- **Nothing is hidden.** Every format still shows what is in the baseline, marked as such. It only stops counting for `--fail-on` and for the score.
- **A finding is the same with the same rule and the same text.** Only the number of its line can change, and each finding of the baseline counts once: a second line with the same problem is new. A file with another mode or owner is also new. The same with the users, the hosts or the runas of a line of `sudoers`, and with what a `Match` block of sshd selects.
- **What a finding does not say can change:** which program listens on a port of HG001, who is in a group or an alias of HG017, the `Match` block around an `Include` of another one, or the arguments of a program of HG026.
- **Errors are never accepted.** What could not be read then is not read now either, so the audit is incomplete and ends with code `3`.
- **The file has to be a report of hostguard in JSON**, of 16 MiB at most. Anything else ends with code `2`, also with `--fail-on none`. A report made with `--baseline` is a valid one too, with everything that it shows.
- **Some findings cannot be in one:** the ones after the first 1000 of a rule, that are not in the report, and the ones with a name that is not valid UTF-8, where two names can look the same.
- **Whoever can change the file can hide a finding.** Review it like code, and do not write it in the same command that reads it.

---

## What it does and does not do

**It never changes anything.** It opens files only for reading, runs no program and opens no socket; the CI checks the functions that the binary imports. `/etc/shadow` is never opened: its owner and mode are enough.

**It does not trust what it reads.**
- With `--root`, every path is resolved one component at a time inside that directory, as in a chroot: neither `..` nor a symbolic link leaves it.
- It reads only regular files, so a FIFO cannot block it. File sizes, `Include` levels, directory trees and the memory of the findings have limits, and to go over one is an error, not a shorter result.
- Names from the system are escaped, so they cannot send control sequences to the terminal, hide characters, break the JSON or add links to the Markdown and tags to the HTML.

[docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) has the review of the code as an attacker would do it, how each rule was compared with the real programs, and where they differ.

**The same system gives the same report, byte by byte.** There is no date or host name in it, and everything is sorted.

**Limits:**
- It is a snapshot of a few settings, not a certification. A score of 100 does not mean that a host is secure.
- It reads the running kernel, not `/etc/sysctl.d`: a value set by hand may not survive a reboot.
- It does not look at the firewall. A port in HG001 may not be reachable from outside.
- It does not look at POSIX ACLs, only at owners and modes.
- In a container it sees the network of the container, not that of the host.
- Programs open UDP ports for a moment, so HG002 can change between two runs.
- There is no time limit: a tree on a network or FUSE file system can block it. Use `timeout` for one that you do not trust.
- HG017 reads the `sudoers` files, and not the rules of LDAP or SSSD, nor `/etc/sudoers-rs`. An `@include` with `%h` is reported as an error.
- HG019 does not look at the jobs of each user in `/var/spool/cron`, nor at the programs that a job runs.
- HG020 reads how the file systems are mounted now, not `/etc/fstab`.
- HG022 reads `/etc/login.defs`, or `/usr/etc/login.defs` without it, but not `/etc/login.defs.d`. A shell, PAM or a service can set another umask.
- HG024 reads IPv4 settings. Linux has no such setting for IPv6.
- HG025 does not look at `ClientAliveCountMax`: with `0` there, OpenSSH 8.2 and later never close a lost connection.
- HG026 reads the commands in the `.service` files of `/etc/systemd/system` and in their drop-ins, each file by itself: what a drop-in takes away with an empty `ExecStart=` is still reported in the unit. It does not read the units of packages in `/usr/lib/systemd`, the ones in `/run` or of each user, nor the commands of other types of unit, as sockets. `/var/tmp` does not count, and neither does a path that a specifier chooses, as `%h/job`. An escape (`\x2f`) in the path of a program and a link to a unit that does not exist are reported as errors. Units and drop-ins masked with a link to `/dev/null` are left out.
- HG027 does not look at the order of the lines of PAM, nor at the jumps over some of them: a lock in the wrong place passes. It knows the usual modules that check passwords, as `pam_unix` and `pam_sss`, and not others. A file with a dot or a `~` in its name only counts if another includes it, and the old `/etc/pam.conf` is an error.
- HG029 does not read `modprobe.blacklist` of the command line of the kernel, and cannot see a module that is built into it.
- HG030 does not read the sockets of systemd, nor the `.rhosts` of each user. A service that only `disabled` in the `defaults` of xinetd turns off is still reported, and an `include` of another path is an error.
- HG031 reads `/etc/passwd`, and not the accounts of LDAP, SSSD or systemd-homed. It does not look at the password or the keys of the account: one that is locked and has a shell is also a finding.
- HG032 is about the kernel. NetworkManager and systemd-networkd can read the router advertisements by themselves, with `accept_ra` at `0`.
- HG033 looks at the names that `ssh-keygen -A` gives, and not at the files that a `HostKey` line names in another place, nor at copies such as `ssh_host_rsa_key.old`.
- HG018 cannot see an empty password inside `/etc/shadow`, that is never opened, nor the accounts that are not in `/etc/passwd`.
- `Include` with a wildcard in a directory (`/etc/*/x.conf`) and the options in the command line of `sshd` are not followed. The first is reported as an error; the second is not.

---

## JSON

```json
{
  "schema_version": 1,
  "tool": "hostguard",
  "tool_version": "0.5.0",
  "root": "/",
  "profile": "server",
  "score": 92,
  "complete": true,
  "summary": {"pass": 29, "fail": 1, "ignored": 0, "skipped": 0, "error": 0},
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
- `status` is `pass`, `fail`, `ignored`, `skipped` (it does not apply, as with no SSH server) or `error` (it applies, but something could not be read). With `--baseline` it can also be `baseline`, and with `--only`, `not_run`.
- `profile` is the one of `--profile`. A rule that it skips or changes also has `profile_note`, that says how.
- `complete` is `false` when any rule has errors, also one that failed. Check it before you trust the score.
- `evidence` and `errors` hold 1000 items at most; the `_total` fields count all of them.
- With `--baseline`, each rule also has `baseline` and `baseline_total`, with what was accepted, and `evidence` only has what is new. A rule where nothing is new has the status `baseline`, that `summary` counts.
- The output is always valid UTF-8. A byte that is not becomes `U+FFFD`, and a character that cannot be seen is a `\u` escape.

---

## GitHub Action

It audits a root file system that the workflow has built or unpacked, or the runner itself. It builds hostguard from the source of the same commit, and uses no other action.

```yaml
permissions:
  contents: read
steps:
  - uses: dev-profectus/hostguard@<commit>
    with:
      root: image
      profile: container
      fail-on: high
      ignore: HG027
```

Instead of `<commit>`, put the full SHA of the commit of a release, so that what runs cannot change later. This prints the one of `v0.5.0`:

```bash
git ls-remote https://github.com/dev-profectus/hostguard 'refs/tags/v0.5.0^{}'
```

| Input | Default | |
| :--- | :--- | :--- |
| `root` | | Directory to audit, instead of the runner |
| `fail-on` | `high` | The step fails from this severity on. An audit that is not complete fails always |
| `format` | `text` | Format of the report in the log. With `markdown`, it is also in the summary of the job |
| `profile` | `server` | `server`, `container` or `workstation`. See [Profiles](#profiles) |
| `ignore` | | Rules, separated by spaces, commas or new lines |
| `allow-listen` | | Ports such as `tcp/22`, separated in the same way |
| `baseline` | | Earlier report in JSON. The step fails only on what is not in it. It cannot be the `report-file` or the `sarif-file` |
| `report-file` | | File for a copy of the report |
| `sarif-file` | | File for a SARIF report, from a second audit with the same options |
| `sudo` | `true` | Use `sudo` if it needs no password |

To accept what an image has today, run the action once with `format: json`, `fail-on: none` and a `report-file`, and commit that file:

```yaml
  - uses: dev-profectus/hostguard@<commit>
    with:
      root: image
      baseline: .hostguard-baseline.json
```

The output `exit-code` has the exit code of hostguard. It needs Linux, `make` and a C compiler, as the Ubuntu runners of GitHub have.

- **The runner of GitHub fails** with the default inputs: its user has `NOPASSWD: ALL` (HG017).
- **Unpack the image as root**, as in `sudo tar -x --numeric-owner`. Without the real owners, HG003, HG004, HG017, HG019, HG023, HG026 and HG033 fail.
- **An input is never part of a script.** Each one goes to hostguard as a value, and a wrong one ends with code `2`.
- **The report cannot send commands to the runner.** The name of a file could be one, such as `##[add-mask]a`: the action turns them off while it shows the report. If you run the binary yourself over files that you do not trust, write the report to a file instead of the log.

## SARIF and Markdown

`--format sarif` writes SARIF 2.1.0 with one result for each finding, up to 1000 for each rule. The paths are relative to the root of the audited system, so GitHub code scanning shows the alerts but not the lines, as those files are not in the repository. Fingerprints leave out the line number: a finding that moves is still the same alert.

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: dev-profectus/hostguard@<commit>
    with:
      root: image
      sarif-file: hostguard.sarif
  - uses: github/codeql-action/upload-sarif@v4
    if: ${{ !cancelled() }} # also when there are findings, and the step before fails
    with:
      sarif_file: hostguard.sarif
      category: hostguard
```

Without the action, `hostguard --format sarif --fail-on none > hostguard.sarif` writes the same file.

With `--baseline`, what is in it has a suppression (`suppressions`), and what is new comes first. Not every viewer hides a result with one.

An alert closes when its finding is not in the next report. A report that is not complete says so in `executionSuccessful` and in one notification for each error, and `properties` has the profile with its notes, the score and the status of each rule.

`--format markdown` writes a table with every rule and the findings below it, for an issue or for the summary of a job:

```bash
sudo ./build/hostguard --format markdown --fail-on none >> "$GITHUB_STEP_SUMMARY"
```

## HTML report

`--format html` writes one page to open in a browser, to keep or to send: the score, the profile, if the audit is complete, how many rules of each severity passed or failed, a table with every rule, and the findings with how to fix them. As text and Markdown, it shows 20 findings of each list and says how many more there are.

```bash
sudo ./build/hostguard --format html --fail-on none > report.html
```

- **It loads nothing and runs nothing.** It is one file, without scripts, images, fonts or links to other pages. Its Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'`) makes the browser refuse them too.
- **What comes from the system is text.** It is printable ASCII, with `\xNN` for any other byte, and `&`, `<`, `>`, `"` and `'` are entities. The name of a file cannot be a tag, an attribute or a script.
- **It says where the host is weak.** Whoever has the page can read it, so treat it as you would the findings.

---

## Development

```bash
make check                  # the tests
sudo make check             # also the ownership rules and the reference reports
make clean
make check SANITIZE=1       # with AddressSanitizer and UndefinedBehaviorSanitizer
```

The tests change only a copy of `tests/fixtures` in a temporary directory; on the system itself they run the same read-only audit. The CI builds with GCC and Clang (`-Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion`, stack protector, `_FORTIFY_SOURCE=2`, PIE, full RELRO) on Ubuntu 24.04, and runs the tests as a normal user and as root, with both sanitizers and with Valgrind. It also runs cppcheck and Gitleaks, and uses the action of the same commit.

## Security

See [SECURITY.md](SECURITY.md) for how to report a problem, and [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) for the last review. [docs/ARCHITECTURE_DEEP_DIVE.md](docs/ARCHITECTURE_DEEP_DIVE.md), in Portuguese, explains how the code works and why.

## License

[MIT](LICENSE)
