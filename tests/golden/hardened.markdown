## hostguard @VERSION@: `hardened`

Profile: server

Score: 100/100 | 34 passed, 0 failed, 0 ignored, 0 skipped, 0 with errors

| Rule | Severity | Status | Check |
| --- | --- | --- | --- |
| HG001 | medium | pass | TCP sockets on every interface |
| HG002 | low | pass | UDP sockets on every interface |
| HG003 | critical | pass | Permissions of /etc/shadow |
| HG004 | high | pass | Permissions of the SSH server configuration |
| HG005 | high | pass | SSH root login |
| HG006 | medium | pass | SSH password login |
| HG007 | critical | pass | SSH empty passwords |
| HG008 | medium | pass | Packet forwarding between interfaces |
| HG009 | medium | pass | Source address validation (rp_filter) |
| HG010 | low | pass | Kernel addresses and log hidden from users |
| HG011 | medium | pass | Restricted ptrace (Yama) |
| HG012 | high | pass | World-writable critical paths |
| HG013 | medium | pass | ICMP redirects and source routing |
| HG014 | medium | pass | Unprivileged BPF and kexec disabled |
| HG015 | high | pass | Protected links and SUID core dumps |
| HG016 | medium | pass | SSH forwarding and login attempts |
| HG017 | critical | pass | Sudo without a password and sudoers permissions |
| HG018 | critical | pass | Other accounts with UID 0 and passwords in /etc/passwd |
| HG019 | high | pass | Permissions of the cron jobs |
| HG020 | medium | pass | Mount options of /tmp and /dev/shm |
| HG021 | medium | pass | Random addresses (ASLR) and TCP SYN cookies |
| HG022 | low | pass | Default umask in /etc/login.defs |
| HG023 | high | pass | Permissions of the account files |
| HG024 | medium | pass | Answers to broadcast pings and resets in TIME-WAIT |
| HG025 | medium | pass | SSH time limits for logins and lost clients |
| HG026 | high | pass | Service units that others can change or that run from /tmp |
| HG027 | high | pass | Account lock after too many failed passwords |
| HG028 | medium | pass | ICMP redirects sent to other hosts |
| HG029 | medium | pass | Kernel modules for old file systems |
| HG030 | high | pass | Services without encryption and /etc/hosts.equiv |
| HG031 | high | pass | System accounts with a login shell |
| HG032 | medium | pass | Bogus ICMP errors and IPv6 router advertisements |
| HG033 | high | pass | Permissions of the private SSH host keys |
| HG034 | medium | pass | SSH user environment and log level |
