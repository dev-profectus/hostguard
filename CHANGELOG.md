# Changelog

## [Unreleased]
A host that passed with `0.1.0` can now fail, also with the default `--fail-on high`: `HG015` fails where systemd-coredump is in use, and `HG017` with the `NOPASSWD: ALL` of many cloud images. Without root, `HG017` ends in an error, because only root can read `sudoers`. Use `--ignore` for what you accept.

### Added
- Kernel rules: ICMP redirects and source routing over IPv4 and IPv6 (`HG013`), unprivileged BPF and kexec (`HG014`), and protected links and SUID core dumps (`HG015`).
- SSH forwarding and `MaxAuthTries` (`HG016`), with the defaults of OpenSSH.
- `NOPASSWD: ALL`, `!authenticate` and the owner and mode of the `sudoers` files (`HG017`).
- Other accounts with UID 0 and passwords outside `/etc/shadow` (`HG018`).
- `--format sarif` for GitHub code scanning and other tools, and `--format markdown` for issues and job summaries.

## [0.1.0] - 2026-12-31
### Added
- Read-only audit of the running system or of the tree in `--root`, with 12 rules: listening sockets (`HG001`, `HG002`), `/etc/shadow` (`HG003`), the SSH server (`HG004` to `HG007`), kernel settings (`HG008` to `HG011`) and world-writable paths (`HG012`).
- Score from 0 to 100, text and JSON output, `--fail-on`, `--allow-listen` and `--ignore`.
- What cannot be read or understood is an error of its rule, never a pass: the report says that it is incomplete and the exit code is 3.
