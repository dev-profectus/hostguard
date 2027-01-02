## hostguard @VERSION@: `ssh-include`

Profile: server

Score: 36/100 | 5 passed, 5 failed, 0 ignored, 24 skipped, 0 with errors

| Rule | Severity | Status | Check |
| --- | --- | --- | --- |
| HG001 | medium | skipped | TCP sockets on every interface |
| HG002 | low | skipped | UDP sockets on every interface |
| HG003 | critical | skipped | Permissions of /etc/shadow |
| HG004 | high | pass | Permissions of the SSH server configuration |
| HG005 | high | fail | SSH root login |
| HG006 | medium | fail | SSH password login |
| HG007 | critical | fail | SSH empty passwords |
| HG008 | medium | skipped | Packet forwarding between interfaces |
| HG009 | medium | skipped | Source address validation (rp_filter) |
| HG010 | low | skipped | Kernel addresses and log hidden from users |
| HG011 | medium | skipped | Restricted ptrace (Yama) |
| HG012 | high | pass | World-writable critical paths |
| HG013 | medium | skipped | ICMP redirects and source routing |
| HG014 | medium | skipped | Unprivileged BPF and kexec disabled |
| HG015 | high | skipped | Protected links and SUID core dumps |
| HG016 | medium | fail | SSH forwarding and login attempts |
| HG017 | critical | skipped | Sudo without a password and sudoers permissions |
| HG018 | critical | skipped | Other accounts with UID 0 and passwords in /etc/passwd |
| HG019 | high | skipped | Permissions of the cron jobs |
| HG020 | medium | skipped | Mount options of /tmp and /dev/shm |
| HG021 | medium | skipped | Random addresses (ASLR) and TCP SYN cookies |
| HG022 | low | skipped | Default umask in /etc/login.defs |
| HG023 | high | pass | Permissions of the account files |
| HG024 | medium | skipped | Answers to broadcast pings and resets in TIME-WAIT |
| HG025 | medium | fail | SSH time limits for logins and lost clients |
| HG026 | high | skipped | Service units that others can change or that run from /tmp |
| HG027 | high | skipped | Account lock after too many failed passwords |
| HG028 | medium | skipped | ICMP redirects sent to other hosts |
| HG029 | medium | skipped | Kernel modules for old file systems |
| HG030 | high | pass | Services without encryption and /etc/hosts.equiv |
| HG031 | high | skipped | System accounts with a login shell |
| HG032 | medium | skipped | Bogus ICMP errors and IPv6 router advertisements |
| HG033 | high | skipped | Permissions of the private SSH host keys |
| HG034 | medium | pass | SSH user environment and log level |

### HG005: SSH root login

- `/etc/ssh/sshd_config.d/10-first.conf:3: PermitRootLogin yes, in Match Address 192.0.2.0/24`

Set PermitRootLogin to no or prohibit-password.

### HG006: SSH password login

- `/etc/ssh/sshd_config:9: PasswordAuthentication yes, in Match User backup`
- `KbdInteractiveAuthentication is not set (default: yes), and UsePAM is yes`

Set PasswordAuthentication and KbdInteractiveAuthentication to no, and log in with keys.

### HG007: SSH empty passwords

- `/etc/ssh/match.inc:1: PermitEmptyPasswords yes, in Match User backup`
- `/etc/ssh/sshd_config:11: PermitEmptyPasswords yes`

Set PermitEmptyPasswords to no.

### HG016: SSH forwarding and login attempts

- `/etc/ssh/match.inc:2: AllowTcpForwarding yes, in Match User backup`

Set X11Forwarding and AllowTcpForwarding to no, or DisableForwarding to yes, and MaxAuthTries to 4 or less.

### HG025: SSH time limits for logins and lost clients

- `ClientAliveInterval is not set (default: 0)`
- `LoginGraceTime is not set (default: 120)`

Set LoginGraceTime to 60 or less, but not to 0, that means no limit, and ClientAliveInterval to a value from 1 to 300.
