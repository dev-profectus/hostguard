# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via **GitHub Security Advisories** (`Security -> Advisories -> Report a vulnerability`) rather than opening a public issue.

- **Acknowledgment target:** within 72 hours.
- **In scope:** memory errors, a path that leaves the `--root` directory, any write to the audited system, terminal or JSON injection through its files, and a rule that says `pass` for something it could not read.
