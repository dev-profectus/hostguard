# Changelog

## [Unreleased]
A host that passed with `0.5.0` can now fail with the same options: `HG031` and `HG033` are high, and `HG032` and `HG034` count with `--fail-on medium`. `HG031` fails with the account of PostgreSQL in many distributions, and `HG032` with the default of the kernel. Use `--baseline` or `--ignore` for what you accept.

### Added
- `--format html`: one page with the score, the profile, whether the audit is complete, the rules by severity, every rule and its findings. It has no scripts and loads nothing, and its Content-Security-Policy says so to the browser. The GitHub Action has it in the input `format`.
- Accounts of the system with a login shell (`HG031`).
- Bogus ICMP errors that fill the log, and IPv6 router advertisements that the host accepts (`HG032`). The profile `container` skips it, so it now skips 12 rules.
- Private SSH host keys that someone other than root can read or change (`HG033`).
- `PermitUserEnvironment`, and a `LogLevel` other than `INFO` and `VERBOSE` (`HG034`).
- `docs/SECURITY_AUDIT.md` has a fifth review, of this code.

## [0.5.0] - 2027-01-02
A host that passed with `0.4.0` can now fail with the same options: `HG027` and `HG030` are high, and `HG028` and `HG029` count with `--fail-on medium`. `HG027` fails with the PAM configuration that Debian and Ubuntu bring, `HG028` with the default of the kernel, and `HG029` where nobody has disabled those modules. Use `--baseline` or `--ignore` for what you accept.

### Added
- `--profile`: `server`, `container` or `workstation`. `container` skips the 11 rules about the kernel of the host, and `workstation` accepts IPv4 forwarding in `HG008` and `suid_dumpable = 2` in `HG015`. Every format names the profile and each rule that it changes. The GitHub Action has it as the input `profile`.
- Logins without a lock after too many failed passwords, or with a limit of `0` or above 5 (`HG027`).
- ICMP redirects sent to other hosts (`HG028`).
- Kernel modules of old file systems that can be loaded (`HG029`).
- `/etc/hosts.equiv`, and telnet, rsh, rlogin, rexec and tftp in inetd or xinetd (`HG030`).
- `docs/SECURITY_AUDIT.md` has a fourth review, and `docs/ARCHITECTURE_DEEP_DIVE.md` explains the code, in Portuguese.

### Changed
- The text report has a line with the profile after the first one, and the Markdown one before the score.

## [0.4.0] - 2027-01-02
A host that passed with `0.3.0` can now fail with the same options: `HG023` and `HG026` are high, and `HG024` and `HG025` count with `--fail-on medium` or `low`. `HG024` fails with the default of the kernel, and `HG025` with the ones of OpenSSH. Use `--baseline` or `--ignore` for what you accept.

### Added
- `--only`: run only some rules. Text and Markdown leave out the others, and JSON and SARIF keep them with the status `not_run`.
- `--explain`: why a rule matters, its severity, its CIS and CWE references and how to fix it.
- `/etc/passwd`, `/etc/group` and `/etc/gshadow` that someone other than root can change, and `/etc/gshadow` that others can read (`HG023`).
- Answers to broadcast pings, and resets that end connections in TIME-WAIT (`HG024`).
- SSH logins with more than 60 seconds or no limit, and lost clients that sshd does not look for within 300 seconds (`HG025`).
- systemd services that run a program from `/tmp` or `/dev/shm`, or that someone other than root can change (`HG026`). It reads the drop-ins (`*.service.d/*.conf`) and all the commands of a service, such as `ExecStartPre` and `ExecStop`.
- `docs/SECURITY_AUDIT.md` has a third review, of the code of this version.

## [0.3.0] - 2027-01-01
A host that passed with `0.2.0` can now fail with the same options: `HG019` is high, and `HG020` to `HG022` count with `--fail-on medium` or `low`. `HG020` fails where systemd mounts `/dev/shm`, as it does not use `noexec`, and `HG022` with the default umask of most distributions. Use `--baseline` or `--ignore` for what you accept.

### Added
- `--baseline`: the findings of an earlier report in JSON stay in the new one, marked, but only what is new counts for `--fail-on` and the score. The GitHub Action has it as the input `baseline`.
- Cron jobs that someone other than root can change (`HG019`).
- `/tmp` and `/dev/shm` mounted without `noexec`, `nosuid` or `nodev` (`HG020`).
- Partial address space randomization and SYN cookies that are off (`HG021`).
- A default `UMASK` more open than `027`, or not set (`HG022`).
- `docs/SECURITY_AUDIT.md` has a second review, of the code of this version.

### Changed
- The JSON has up to 1000 findings and errors of each rule, as the SARIF. It had 20.
- The findings of `HG017` say who can use sudo, where and as whom, and the ones of a `Match` block say which one. With a report of `0.2.0` as the baseline they are new, and GitHub code scanning opens their alerts again.

### Security
- Many links through long paths, in the directories of cron or `sudoers`, could keep the audit busy for hours. Over one million steps for the whole audit, they are now errors.

### Fixed
- Only the first directory that others can change was reported on the way to a file, for `HG004` and `HG017`. Now all of them are.

## [0.2.0] - 2027-01-01
A host that passed with `0.1.0` can now fail, also with the default `--fail-on high`: `HG015` fails where systemd-coredump is in use, and `HG017` with the `NOPASSWD: ALL` of many cloud images. Without root, `HG017` ends in an error, because only root can read `sudoers`. Use `--ignore` for what you accept.

### Added
- Kernel rules: ICMP redirects and source routing over IPv4 and IPv6 (`HG013`), unprivileged BPF and kexec (`HG014`), and protected links and SUID core dumps (`HG015`).
- SSH forwarding and `MaxAuthTries` (`HG016`), with the defaults of OpenSSH.
- `NOPASSWD: ALL`, `!authenticate` and the owner and mode of the `sudoers` files (`HG017`).
- Other accounts with UID 0 and passwords outside `/etc/shadow` (`HG018`).
- `--format sarif` for GitHub code scanning and other tools, and `--format markdown` for issues and job summaries.
- A GitHub Action (`action.yml`), with a SARIF file for code scanning.
- `docs/SECURITY_AUDIT.md`: a review of the code, and how each rule was compared with the real programs.

### Security
- A hostile tree in `--root` can no longer use up the memory or keep the audit busy for hours, with long names in `sudoers` or `sshd_config`, slow wildcards or deep directories. Paths over 4095 bytes, wildcards over 255 and more than 10,000 names in the directories included are now errors.
- `HG004` and `HG017` passed when a directory on the way to a file, or the target of a link, belonged to another user. They also take the owner and the text of each file from one look at it.
- Characters that cannot be seen, such as a right-to-left override, are escaped in the JSON.

### Fixed
- `HG008` passed with `net.ipv4.ip_forward` at `0` and forwarding on for one interface.
- Only the first value of a setting counts in each `Match` block, as in sshd.
- Interfaces with a dot, such as VLANs, are written as `sysctl` reads them: `net.ipv4.conf.eth0/100.rp_filter`.
- The line of the findings in `sudoers` after a `Defaults` whose users end in a joined line.

## [0.1.0] - 2026-12-31
### Added
- Read-only audit of the running system or of the tree in `--root`, with 12 rules: listening sockets (`HG001`, `HG002`), `/etc/shadow` (`HG003`), the SSH server (`HG004` to `HG007`), kernel settings (`HG008` to `HG011`) and world-writable paths (`HG012`).
- Score from 0 to 100, text and JSON output, `--fail-on`, `--allow-listen` and `--ignore`.
- What cannot be read or understood is an error of its rule, never a pass: the report says that it is incomplete and the exit code is 3.
