# Security audit

A review of all the C code of hostguard, done as an attacker would, on 2027-01-01 over the code after `0.1.0` (`128fd16`). It is a review by the project itself, and not by an independent third party. The fixes are in `0.2.0`.

## Who the attacker is

hostguard runs as root and reads files that others may control. Two cases matter:

- **A hostile tree.** `--root` points to an image or a disk that someone else prepared: every name, link, mode and byte in it is chosen by the attacker. They want to run code, read outside the tree, use up the machine, or write in the terminal or in the report.
- **A user of the audited system.** They want a rule to say `pass` for something that lets them become root.

Whoever can already write as root on the running system is out of scope: they do not need hostguard.

Severity: `P0` runs code or leaves the tree. `P1` uses up the machine, or hides from a rule what the rule is about. `P2` is a wrong or misleading result with less at stake.

## Findings

No `P0` was found. All of these are fixed, each one in its own commit with a test that failed before.

| | Severity | Where | Problem |
| :--- | :--- | :--- | :--- |
| [H1](#h1) | `P1` | `sudoers.c`, `sshconf.c` | A small hostile file uses up the memory |
| [H2](#h2) | `P1` | `audit.c`, `rootfs.c` | An `Include` can take hours |
| [H3](#h3) | `P1` | `findings.c` | The list of findings has no limit |
| [H4](#h4) | `P1` | `audit.c`, `rootfs.c` | HG004 and HG017 pass when another user can replace the file |
| [H5](#h5) | `P2` | `audit.c` | The owner and the text come from two looks at the file |
| [H6](#h6) | `P2` | `audit.c` | HG008 passes on a host that forwards packets |
| [H7](#h7) | `P2` | `report.c` | Hidden characters reach the JSON |
| [H8](#h8) | `P2` | `audit.c` | The names of VLAN interfaces do not exist for `sysctl` |
| [H9](#h9) | `P2` | `sudoers.c` | Findings are one line too early after a joined line |
| [H10](#h10) | `P2` | `sshconf.c` | A value that no connection gets is reported |

### H1
**A small hostile file uses up the memory.** Each command of `sudoers` and each setting of `sshd_config` had its own copy of the name of its file, and of its alias.

- **Proof:** one alias with a name of 400 KB and 100,000 commands, or an `@include` with a path of 800 KB, in a file under 1 MB. The process went over the 6 GB that the test allowed.
- **Fix:** one copy of each name, that all of them share. The same file now takes 11 MB.
- **Test:** `test_long_names()` and `test_ssh_limits()`.

### H2
**An `Include` can take hours.** The limits counted the files that were read, but not the names that were compared, and a path could be as long as the file.

- **Proof:** 250 times `Include /d/*[bbb...` with a pattern of 4 KB, over a directory with 10,000 names. It was stopped after 90 seconds.
- **Fix:** a path has 4095 bytes at most, as in the kernel, and a wildcard 255. The names of all the directories included count together, up to 10,000. Over that it is an error, never a shorter result. The same tree now takes less than 0.1 seconds.
- **Test:** `test_slow_includes()`.

### H3
**The list of findings has no limit.** Each finding has its path twice, and a path can be long.

- **Proof:** 150,000 writable files, 30 directories deep with names of 250 bytes: 2.1 GB.
- **Fix:** 32 MB for the texts of each list. A rule that needs more keeps its findings and adds an error, so the audit is incomplete. The same tree now takes 34 MB.
- **Test:** `test_full_lists()` and `test_too_many_defaults()`.

### H4
**HG004 and HG017 pass when another user can replace the file.** They looked at the owner and mode of the file and of the directory in its name, and not at the rest of the way.

- **Proof:** `/etc/ssh/sshd_config` as a link to a file of root in `/home/u`, that belongs to `u`. That user can put another file there, and both rules passed. The same with `/etc` owned by another user, in HG004, and with `/usr/etc/ssh`, whose directory was never looked at.
- **Fix:** every directory where a name is looked up counts, also those that a link goes through. With the sticky bit, as in `/tmp`, what belongs to root is safe and passes.
- **Test:** `test_ways()` and `test_replaceable()`.

### H5
**The owner and the text come from two looks at the file.** Between them someone could swap it, and the rule saw the mode of one file and the text of another.

- **Proof:** a file with `NOPASSWD: ALL` and another one with mode `0666`, swapped without stopping during 300 audits. Each of them fails HG017, and some audits passed.
- **Fix:** the owner and the mode come from the descriptor that is read. It is a `P2` because whoever can swap the file can write to its directory, and that was a finding of its own.
- **Test:** `test_swapped_file()`.

### H6
**HG008 passes on a host that forwards packets.** It only looked at `net.ipv4.ip_forward`, and the kernel looks at the value of the interface where the packet arrives.

- **Proof:** three network namespaces, with `ip_forward` at `0` and `conf.<interface>.forwarding` at `1` in the one in the middle. `ping` went through, and HG008 passed.
- **Fix:** with `ip_forward` at `0`, each interface is looked at. For IPv6 the kernel uses `all`, as before.
- **Test:** `test_kernel_rules()`.

### H7
**Hidden characters reach the JSON.** ASCII and C1 controls were escaped, but a right-to-left override (`U+202E`), a character with no width or `U+2028` went as they were. On a terminal, `cat report.json` could show another file name.

- **Fix:** they are `\uXXXX` escapes, which mean the same for a JSON reader. The text, the Markdown and the messages of the SARIF only ever had printable ASCII.
- **Test:** `test_escaping()`.

### H8
**The names of VLAN interfaces do not exist for `sysctl`.** `eth0.100` was reported as `net.ipv4.conf.eth0.100.rp_filter`, which `sysctl` reads as another path. It is now `net.ipv4.conf.eth0/100.rp_filter`.

- **Test:** `test_kernel_rules()`.

### H9
**Findings are one line too early after a joined line.** In `Defaults:user\`, with the settings in the next line, the line break was skipped without being counted.

- **Test:** `test_defaults()`.

### H10
**A value that no connection gets is reported.** In each `Match` block sshd uses the first value of a setting, and hostguard reported the others too: `PermitRootLogin no` and then `yes` failed HG005.

- **Proof:** a random configuration, compared with `sshd -T`.
- **Test:** `test_ssh()`.

## What was looked for and not found

| Area | How |
| :--- | :--- |
| Overflows and reads out of bounds | Read line by line; libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer over the five parsers and the four reports; 20,000 rounds of broken inputs in `make check` |
| Leaks of memory and descriptors | Valgrind and LeakSanitizer over every test, as a user and as root; the tests count the open descriptors |
| Leaving the `--root` tree | 4,500 random trees of links compared with the kernel in a `chroot`: the same file, or an error where the kernel gives one. The only difference is that a file is also read with a `/` after its name. Every component is opened with `O_NOFOLLOW` from the descriptor of the one before |
| Blocking on a FIFO or a device | Checked before opening, and opened with `O_NONBLOCK` |
| NUL bytes and invalid UTF-8 | A NUL is an error of the file; an invalid byte is `U+FFFD` in the JSON and `\xNN` in the rest |
| Injection into the SARIF and the Markdown | Every report was parsed by the fuzzer, and the SARIF validated with the official schema, with hostile file names |
| Writing or running anything | `strace` of a full audit, and the list of functions that the binary imports, checked in the CI |

## How each rule was checked

The rules were compared with the programs that use the same settings, on Ubuntu 24.04:

| Rules | Compared with |
| :--- | :--- |
| HG001, HG002 | `ss` |
| HG003 | `open()` as other users, over 66 owners and modes |
| HG005 to HG007, HG016 | `sshd -T` of OpenSSH 9.6, with random files, users and addresses |
| HG008 to HG011, HG013 to HG015 | Values written to the running kernel, 550 times |
| HG012 | `find` |
| HG017 | `cvtsudoers` of sudo 1.9.15 |
| HG018 | `fgetpwent()` of glibc |

The code was also broken on purpose in 339 ways, over the 18 rules, the reader of files and the reports. The tests notice 336. The other three change nothing: a check of the length of a link that the kernel already limits, a mask with one bit more than needed, and a condition on the `Match` blocks that an earlier one already covers.

These programs are not in the repository. What they found is in the tests of `make check`.

## Limits

Where hostguard and the real program differ, it is on purpose the stricter of the two, or it says that it could not tell:

- **`sshd`:** each `Match` block is judged on its own, so a value that an earlier block always hides is reported. `MaxAuthTries +3` is valid for sshd and an error here.
- **`sudo`:** `!!sha224:...` before a command is valid for sudo and an error here. An alias defined twice counts both times. A rule that takes back an earlier `NOPASSWD: ALL` does not hide it.
- **HG003** also fails with mode `0601`, where nobody can read the file yet.

And what it cannot see:

- POSIX ACLs, capabilities and the rules of SELinux or AppArmor.
- `Defaults exempt_group`, or `NOPASSWD` for a command that can run any other one.
- The firewall, the options in the command line of `sshd`, and `force_forwarding` of IPv6 in new kernels.
- The directories above `/etc/shadow` and `/etc/passwd`, unless every user can write to them (HG012).
- What changes while it runs. Each file is read once and whole, but two files may be from different moments.

Reading a tree from a network or FUSE file system can block for as long as that file system wants: there is no time limit. Use `timeout` for one that you do not trust.
