# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-31
### Added
- Read-only audit of the running system or of the tree in `--root`, with 12 rules: listening sockets (`HG001`, `HG002`), `/etc/shadow` (`HG003`), the SSH server (`HG004` to `HG007`), kernel settings (`HG008` to `HG011`) and world-writable paths (`HG012`).
- Score from 0 to 100, text and JSON output, `--fail-on`, `--allow-listen` and `--ignore`.
- What cannot be read or understood is an error of its rule, never a pass: the report says that it is incomplete and the exit code is 3.
