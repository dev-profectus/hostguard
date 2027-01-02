# Security audit

Five reviews of hostguard, done as an attacker would, on 2027-01-01 and 2027-01-02. They are by the project itself, and not by an independent third party.

- **[First](#findings):** all the C code after `0.1.0` (`128fd16`), with 18 rules. The fixes are in `0.2.0`.
- **[Second](#second-review-030):** what came after `0.2.0` (`556cc02`): `--baseline`, HG019 to HG022 and the input `baseline` of the GitHub Action, and what they share with the rest. The fixes are in `0.3.0`.
- **[Third](#third-review-040):** what came after `0.3.0`, up to `834acef`: `--only`, `--explain` and HG023 to HG026, and what they share with the rest. The fixes are in `0.4.0`.
- **[Fourth](#fourth-review-050):** what came after `0.4.0` (`51e8e81`): `--profile`, HG027 to HG030 and the input `profile` of the GitHub Action, and what they share with the rest. The fixes are in `0.5.0`.
- **[Fifth](#fifth-review-unreleased):** what came after `0.5.0` (`5d37fbc`): `--format html`, HG031 to HG034, and what they share with the rest. The fixes are in no release yet.

## Who the attacker is

hostguard runs as root and reads files that others may control. Two cases matter:

- **A hostile tree.** `--root` points to an image or a disk that someone else prepared: every name, link, mode and byte in it is chosen by the attacker. They want to run code, read outside the tree, use up the machine, or write in the terminal or in the report, and run a script in the browser of whoever opens it.
- **A user of the audited system.** They want a rule to say `pass` for something that lets them become root.

Whoever can already write as root on the running system is out of scope: they do not need hostguard.

Severity: `P0` runs code or leaves the tree. `P1` uses up the machine, or hides from a rule what the rule is about. `P2` is a wrong or misleading result with less at stake, and `P3` a gap that few systems have.

The baseline brings a third case: **whoever proposes a change to an audited tree**, as in a pull request, wants something new to pass as something that was already accepted. Whoever can change the baseline itself needs no trick, so it has to be reviewed like code.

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

## Second review (`0.3.0`)

No `P0` was found. All of these are fixed, each one in its own commit with a test that fails without the fix. H11, H13, H14 and H15 also were in `0.2.0`, where there was no baseline to hide them.

| | Severity | Where | Problem |
| :--- | :--- | :--- | :--- |
| [H11](#h11) | `P1` | `rootfs.c` | The links of a directory of cron can take hours |
| [H12](#h12) | `P2` | `baseline.c` | Line numbers with thousands of digits take minutes |
| [H13](#h13) | `P2` | `audit.c`, `rootfs.c` | Only the first directory that others can change is reported |
| [H14](#h14) | `P2` | `sudoers.c` | A baseline accepts `NOPASSWD: ALL` for another user |
| [H15](#h15) | `P2` | `sshconf.c` | A baseline accepts another `Match` block |
| [H16](#h16) | `P2` | `logindefs.c` | HG022 passes with an open umask in each session |
| [H17](#h17) | `P3` | `audit.c` | HG022 is skipped on openSUSE |
| [H18](#h18) | `P3` | `audit.c` | HG019 does not look at `/etc/anacrontab` and `/etc/cron.yearly` |
| [H19](#h19) | `P2` | `action.sh` | The action can write over its own baseline, and hide what is new |

### H11
**The links of a directory of cron can take hours.** Each path has 40 links at most, as in the kernel, but each link can have 2000 steps and a directory 10,000 names.

- **Proof:** 200 links in `/etc/cron.daily` to a chain of 39 links of 1600 steps: 23 seconds. With 10,000 in each of the directories it would be more than an hour. The same in `/etc/sudoers.d`.
- **Fix:** one million steps through links for the whole audit. Over that, each path with a link is an error. The same tree now takes 2 seconds.
- **Test:** `test_slow_links()`.

### H12
**Line numbers with thousands of digits take minutes.** To see if a finding only moved, the number of the line is skipped in each text of the baseline, for each finding.

- **Proof:** a baseline of 8 MB with 1000 lines of 8000 digits, and a `sudoers` with 200,000 rules: 20 seconds, and it grows with both files.
- **Fix:** a line number has 20 digits at most, as the largest one that there can be. The same files now take less than a second.
- **Test:** `test_long_lines()`.

### H13
**Only the first directory that others can change is reported.** On the way to a file there can be two of them. With the first one in the baseline, the second was never seen.

- **Proof:** `/etc` with mode `0775` in the baseline, and then a new job that is a link into a directory of another user. The audit passed with `--fail-on low`.
- **Fix:** all of them are reported, each one once for each rule, up to 1000.
- **Test:** `test_cron()` and `test_many_ways()`.

### H14
**A baseline accepts `NOPASSWD: ALL` for another user.** The finding only said the file and the line.

- **Proof:** with `deploy ALL=(ALL) NOPASSWD: ALL` in the baseline, the same line for `mallory` passed. So did `(www)` changed to `(ALL)`, and `Defaults:deploy !authenticate` changed to another user.
- **Fix:** the finding has the users, the hosts and the runas, as in `/etc/sudoers:5: deploy ALL = (ALL) NOPASSWD: ALL`.
- **Test:** `test_who()`.

### H15
**A baseline accepts another `Match` block.** The finding said "in a Match block", and not which one.

- **Proof:** `PermitRootLogin yes` for `Match Address 10.0.0.1` in the baseline, changed to `Match Address *`. It passed.
- **Fix:** the finding has what the block selects, as it is written.
- **Test:** `test_ssh_match()` and `test_ssh_forwarding()`.

### H16
**HG022 passes with an open umask in each session.** It took the last `UMASK` of the file, as useradd does. `pam_umask` takes the first one, in any case, also with a `=`, and ignores a value in quotes.

- **Proof:** `UMASK 022` and then `UMASK 027`, on Ubuntu 24.04: `su - user` had `0002`, and HG022 passed.
- **Fix:** every line that one of the two could use has to be strict, or it is a finding or an error.
- **Test:** `test_umask()`.

### H17
**HG022 is skipped on openSUSE.** Its file is `/usr/etc/login.defs`, with `UMASK 022`, and `/etc/login.defs` does not exist.

- **Fix:** it is read when the other one does not exist, as with `sshd_config` and `sudoers`.
- **Test:** `test_umask()`.

### H18
**HG019 does not look at `/etc/anacrontab` and `/etc/cron.yearly`.** Debian 13 has both, and they also run as root.

- **Test:** `test_cron()`.

### H19
**The action can write over its own baseline, and hide what is new.** With the same file as `baseline` and `report-file`, the new report replaced the baseline before the second audit, the one of the `sarif-file`.

- **Proof:** a tree with one new finding. The step failed, but in the SARIF file all the results had a suppression, and the next run would pass.
- **Fix:** the action ends with code `2` if `report-file` or `sarif-file` is the file of the baseline, also by another name.
- **Test:** the step "A report over its own baseline" of the CI.

### What was looked for and not found

| Area | How |
| :--- | :--- |
| Overflows, leaks and crashes | libFuzzer with both sanitizers over the baseline, `sshd_config`, `sudoers`, `login.defs`, `/proc/mounts` and the four reports: 110,000 inputs |
| JSON that another reader would read in another way | 12,000 broken baselines, compared with `json` of Python: accepted only when it is valid and has the keys of a report once. NUL bytes, invalid UTF-8, half of a surrogate pair and more than 16 levels are refused |
| Memory | 16 MiB for the file, 2000 findings for each rule |
| A finding that a report hides | Every report in JSON is read back as a baseline in the fuzzer, and only the names that are not valid UTF-8 stay as new |
| A file swapped while it is read | The type is checked before and after opening it, also for the baseline. In cron, whoever can swap a file can write to its directory, and that is a finding |
| The input `baseline` as an option or a script | It goes through the environment and after a `=` |

HG020 and HG021 were compared with `findmnt` and the running kernel, and HG022 with `useradd` and `su`. The code of the fixes was broken on purpose in 51 ways, and the tests did not notice five. Two of them showed a case without a test, that now has one; the other three change no result.

### Limits

- A baseline compares what a finding says. Who is in a group or in an alias of `sudoers`, which program listens on a port, and the `Match` block around an `Include` of a file with its own are not in it.
- Two users of `sudoers` in quotes that only differ in the number of spaces are the same text.
- HG020 looks at the names `/tmp` and `/dev/shm`. If one is a link, the mount point has another name, and it is not judged.
- HG021 does not ask for SYN cookies in a kernel that was built without them.
- HG022 does not read `/etc/login.defs.d` of openSUSE, nor the options of `pam_umask`. With `USERGROUPS_ENAB yes`, PAM gives the group the same access as the user when it is their own group.
- `/proc/mounts` is read in pieces: a file system mounted at that moment may not be there.

## Third review (`0.4.0`)

No `P0` or `P1` was found. The four below are all in HG026, that was in no release yet, and are fixed with tests that fail without each fix.

| | Severity | Where | Problem |
| :--- | :--- | :--- | :--- |
| [H20](#h20) | `P2` | `audit.c` | HG026 does not read the drop-ins of the services |
| [H21](#h21) | `P2` | `units.c` | HG026 only looks at `ExecStart` |
| [H22](#h22) | `P3` | `units.c` | A `..` after a link leads to `/tmp`, and HG026 passes |
| [H23](#h23) | `P3` | `units.c` | A byte order mark that is not at the start hides a section |

### H20
**HG026 does not read the drop-ins of the services.** `systemctl edit` writes in `/etc/systemd/system/<unit>.service.d/`, and what is there changes the unit as much as its own file. It was a known limit, but it is the usual way to change the unit of a package.

- **Proof:** `ExecStart=` and `ExecStart=/tmp/a` in `app.service.d/override.conf`, or that directory with mode `0777`. HG026 passed.
- **Fix:** it reads the `.conf` files of each `*.service.d`, also of a prefix (`app-.service.d`) and of all the services (`service.d`), and checks who can change them. The limits of 10,000 names and 16 MiB are for all the directories together.
- **Test:** `test_unit_drop_ins()`.

### H21
**HG026 only looks at `ExecStart`.** The other commands of a service run in the same way, and with a `+` as root also when the service has another user.

- **Proof:** `ExecStartPre=+/tmp/a` passed.
- **Fix:** `ExecCondition`, `ExecStartPre`, `ExecStartPost`, `ExecReload`, `ExecStop` and `ExecStopPost` count too. An empty value only takes away the commands of its own list, as in systemd.
- **Test:** `test_units()` of `test_unit.c`.

### H22
**A `..` after a link leads to `/tmp`, and HG026 passes.** The path was made shorter as text. The kernel follows the link first, and systemd does not change a `..`.

- **Proof:** `ExecStart=/var/run/../tmp/a` was read as `/var/tmp/a`. `/var/run` is a link to `/run`, so what runs is `/tmp/a`.
- **Fix:** if the text does not lead to `/tmp` or `/dev/shm` by itself, a `..` in the path of a program is an error.
- **Test:** `test_units()` of `test_unit.c`.

### H23
**A byte order mark that is not at the start hides a section.** systemd skips the first one that is at the start of any line, and not only of the first line.

- **Proof:** `[Unit]`, and then a mark and `[Service]` in the next line, with `ExecStart=/tmp/a`. For hostguard it was not a section, and HG026 passed.
- **Fix:** the same as in systemd.
- **Test:** `test_units()` of `test_unit.c`.

### What was looked for and not found

| Area | How |
| :--- | :--- |
| Another way to hide a command | The code of systemd 255 that reads a unit was written again as a second parser, and libFuzzer compared both: 190,000 inputs without a difference. With the code before the fixes, the same program finds H21, H22 and H23 |
| Overflows and crashes | The same inputs, and the whole suite, with AddressSanitizer. The values of `LoginGraceTime` too: 60 times the largest number is an error, and never a negative one |
| A directory or a file swapped while it is read | The owner, the mode and the text come from one descriptor. A drop-in that becomes a link to `/dev/null` between two looks needs someone who can write to the directory, and that is a finding |
| A tree that never ends | 16 MiB of commands, and 4990 directories with one drop-in each: two seconds at most |
| `--only` and `--explain` | Empty, unknown and repeated rules, all of them ignored, and no rule that applies: none of these is a success. A rule that did not run is never a `pass`, in any of the four formats |
| A baseline made with `--only` | The rules that did not run have no findings in it, so they are new in the next report |
| Permissions in HG023 | Read again for links, sticky directories, lines of `/etc/group` that are not valid and a file that is not there |

The code was broken on purpose in 74 ways. Three of them were not noticed, each one showed a case without a test, and now all are.

These checks ran on Windows, over an emulation of the file system of POSIX in memory, as root and as another user. The sanitizer of undefined behaviour and the comparison with a real systemd did not run over these fixes.

### Limits

- HG026 judges each file by itself. A drop-in that takes away the command of a unit does not take away its finding.
- The program can be a link into `/tmp`, or its path can come from a specifier as `%h`. Neither is followed.
- The commands of `.socket`, `.mount` and `.swap` units, the arguments of a shell and `RootDirectory=` are not looked at.
- The units in `/etc/systemd/system.control` and `/etc/systemd/system.attached`, that `systemctl` and `portablectl` write, are not read.
- HG023 does not look at the copies that end in `-`, as `/etc/gshadow-`.
- `LoginGraceTime -0` is valid for sshd, and here it is an error.
- A mask has to be a link to `/dev/null` by its full path. Another one that leads there is an error.

## Fourth review (`0.5.0`)

No `P0`, `P1` or `P2` was found. The two below are in rules that were in no release yet, and are fixed with tests that fail without each fix.

| | Severity | Where | Problem |
| :--- | :--- | :--- | :--- |
| [H24](#h24) | `P3` | `audit.c` | HG029 does not read the `.alias` files of `modprobe.d` |
| [H25](#h25) | `P3` | `inetd.c` | HG030 reports a service that xinetd does not start |

### H24
**HG029 does not read the `.alias` files of `modprobe.d`.** kmod reads the names that end in `.conf` and also the ones that end in `.alias`, with the same syntax.

- **Proof:** `install cramfs /bin/false` in `a.conf`, and `install cramfs /sbin/modprobe -i cramfs` in `b.alias`. The second one can be the command that runs, and HG029 passed.
- **Fix:** it reads both.
- **Test:** `test_old_file_systems()`.

### H25
**HG030 reports a service that xinetd does not start.** With a line that it does not understand, as `disable=yes` without spaces or `disable = YES`, xinetd does not start the service. HG030 had the error, and also said that the service was enabled.

- **Proof:** in 120 of 400 random files, hostguard named a service that the real xinetd did not start.
- **Fix:** a section with such a line only has the error. The result is never a `pass`.
- **Test:** `test_xinetd()` of `test_parsers.c`.

### What was looked for and not found

| Area | How |
| :--- | :--- |
| A `pass` that the real program contradicts | 4000 random PAM services with the real libpam, where test modules play an account that is locked and a wrong password; 4000 random `modprobe.d` directories with `modprobe --showconfig`; and 400 random files with `xinetd -d`. None after the fixes, and no finding too many in a service where a login works |
| Overflows, crashes and results that change | libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer over the five new parsers: 6 million inputs, each one read twice |
| A tree that never ends | 256 services of PAM that include each other, 4 MiB of patterns for `fnmatch()` and 4 MiB of lines for inetd: less than two seconds each |
| A profile that hides something | It comes only from the command line, and every format names it. A rule that is skipped is never a `pass`, and with nothing else to judge the code is `3`. A baseline made with one profile accepts nothing that only another one sees |
| An input of the action that is another option | `profile: container --fail-on=none` is an unknown profile, with the code `2` |
| Text of the files in the report | The findings of the new rules have the names of hostguard for services and modules, and a number for `deny`. The name that an `include` has goes through the same escapes as any other |
| A file swapped while it is read | The new rules read through `rootfs.c`, and judge nothing that came from another look |

623 small faults were put in the new code, one at a time, and the suite ran with each one, as root. Eight showed a case without a test, and now have one. Eleven are still not noticed, and none of them changes a result: they only repeat work, or change a value that nothing reads.

### Limits

- HG027 was compared with libpam with the lines in their usual order. It does not judge the order, nor the jumps over some lines, and a lock in the wrong place passes.
- HG027 does not know every module that checks a password, nor if `unlock_time` is so short that the lock has no effect.
- HG029 does not read the command line of the kernel. HG030 does not read the sockets of systemd or the `.rhosts` of each user, and its reading of `inetd.conf` was compared only with the code of GNU inetd, not with the program.
- The values of a container with its own network can be different from the ones of the host, and the profile `container` skips them.

## Fifth review (Unreleased)

No `P0`, `P1` or `P2` was found. The two below are in rules that were in no release yet, and are fixed with tests that fail without each fix.

| | Severity | Where | Problem |
| :--- | :--- | :--- | :--- |
| [H26](#h26) | `P3` | `passwd.c` | HG031 accepts any account with the name `root` |
| [H27](#h27) | `P3` | `sshconf.c` | HG034 does not know `LogLevel SILENT`, that Debian and Ubuntu accept |

### H26
**HG031 accepts any account with the name `root`.** It left out every line with that name, and not only the one with UID 0. Another one, with the UID of a service and a shell, was in no finding.

- **Proof:** `root:x:5:5::/root:/bin/sh` after the real one. The C library gives that account, with its shell, for UID 5; HG031 passed. In 326,712 random accounts, this was the only difference from what the C library reads.
- **Fix:** only the `root` with UID 0 is left out.
- **Test:** `test_shells()` of `test_unit.c`.

### H27
**HG034 does not know `LogLevel SILENT`.** The code of OpenSSH does not have this name of `QUIET`, but the packages of Debian and Ubuntu add it. With it, sshd works and logs nothing, but hostguard said that sshd does not accept the value: the seven rules about sshd ended in `error`, and not in the finding.

- **Proof:** `LogLevel SILENT`, and `sshd -T` of Ubuntu 24.04 answers `loglevel QUIET`. It was behind 162 of the 163 differences in 4000 random configurations.
- **Fix:** it is read as `QUIET`. An sshd without that name does not start, so there the finding is not a wrong `pass` either.
- **Test:** `test_ssh_sessions()` and `test_ssh()`.

### What was looked for and not found

| Area | How |
| :--- | :--- |
| A tag, an attribute or a script in the HTML | 33 known payloads and every byte, in each place that a name can be: the page has the same tags, quotes and entities as with the name `x`. libFuzzer did the same with any bytes |
| A browser that reads it in another way | Chrome opened the page of a tree with scripts in the names of files, of an account, of a `Match` block and of the `--root` itself. It had the tags that hostguard wrote and no other, and no script changed the title |
| UTF-8 that is not valid, UTF-7 and characters that change the direction | Nothing but printable ASCII reaches the page, that also declares its encoding before any text of the system |
| A page that never ends | A name of 1 MB, a `Match` of 500 KB with 30,000 lines and 9000 host keys: 6 MB of HTML in 0.2 seconds and 21 MB of memory |
| A `pass` that the real program contradicts | HG031 with `fgetpwent()` of glibc, HG034 with `sshd -T` of Ubuntu for three users, HG033 with the modes that `sshd -t` refuses, and HG032 with a network namespace of the kernel. None after the fixes. One of the 4000 configurations still differs: with `no` and then a list of variables after `Match all`, `sshd -T` shows the list, but the code of OpenSSH does not use it, as the option stays off |
| Overflows, crashes and accounts that one rule sees and another does not | libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer over the readers of `/etc/passwd` and `sshd_config`. HG018 and HG031 always find the same errors |
| The content of a private key in the report | HG033 never opens one. The fixtures have no key either |

299 small faults were put in the new code, one at a time, and the suite ran with each one, as root. The ones that showed a case without a test now have one. In the last run, fourteen were not noticed. One is in a case that root never reaches, and its test runs as a normal user. Eight free no memory or read one place too many, which is what the jobs with the sanitizers and Valgrind are for. The other five change no result.

### Limits

- HG031 judges the shell, and not if the account can log in: a locked one with a shell is a finding, and one with a key and `nologin` is not.
- HG032 was compared with the kernel by its settings and its code. No router advertisement was sent.
- HG033 does not follow the `HostKey` lines, so a key in another place is not judged. It is stricter than sshd with a key that is executable (`0700`), that sshd accepts.
- The page was opened in Chrome and Edge, and not in Firefox or Safari.
