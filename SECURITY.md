# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.5.x` | Yes |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via **GitHub Security Advisories** (`Security -> Advisories -> Report a vulnerability`) rather than opening a public issue.

- **Acknowledgment target:** within 72 hours.
- **In scope:** memory errors, a path that leaves the `--root` directory, any write to the audited system, a tree that uses up the memory or never ends, injection through its files into the terminal, the JSON, the SARIF, the Markdown, the HTML or the log of a workflow, an input of the GitHub Action that runs something, a password field of `/etc/passwd` in a report, a new finding that a baseline without it hides, and a rule that says `pass` for something it could not read.

The last review of the code is in [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md), with what is already known to be out of reach.
