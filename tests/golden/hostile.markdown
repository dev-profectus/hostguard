## hostguard @VERSION@: `hostile`

Profile: server

Score: 0/100 | 2 passed, 8 failed, 0 ignored, 2 skipped, 22 with errors

Incomplete: something could not be read, so the score is not final. Was it run as root?

| Rule | Severity | Status | Check |
| --- | --- | --- | --- |
| HG001 | medium | fail | TCP sockets on every interface |
| HG002 | low | fail | UDP sockets on every interface |
| HG003 | critical | fail | Permissions of /etc/shadow |
| HG004 | high | error | Permissions of the SSH server configuration |
| HG005 | high | fail | SSH root login |
| HG006 | medium | error | SSH password login |
| HG007 | critical | error | SSH empty passwords |
| HG008 | medium | error | Packet forwarding between interfaces |
| HG009 | medium | error | Source address validation (rp_filter) |
| HG010 | low | error | Kernel addresses and log hidden from users |
| HG011 | medium | error | Restricted ptrace (Yama) |
| HG012 | high | pass | World-writable critical paths |
| HG013 | medium | fail | ICMP redirects and source routing |
| HG014 | medium | error | Unprivileged BPF and kexec disabled |
| HG015 | high | error | Protected links and SUID core dumps |
| HG016 | medium | error | SSH forwarding and login attempts |
| HG017 | critical | fail | Sudo without a password and sudoers permissions |
| HG018 | critical | fail | Other accounts with UID 0 and passwords in /etc/passwd |
| HG019 | high | skipped | Permissions of the cron jobs |
| HG020 | medium | error | Mount options of /tmp and /dev/shm |
| HG021 | medium | error | Random addresses (ASLR) and TCP SYN cookies |
| HG022 | low | error | Default umask in /etc/login.defs |
| HG023 | high | pass | Permissions of the account files |
| HG024 | medium | error | Answers to broadcast pings and resets in TIME-WAIT |
| HG025 | medium | error | SSH time limits for logins and lost clients |
| HG026 | high | error | Service units that others can change or that run from /tmp |
| HG027 | high | error | Account lock after too many failed passwords |
| HG028 | medium | error | ICMP redirects sent to other hosts |
| HG029 | medium | error | Kernel modules for old file systems |
| HG030 | high | error | Services without encryption and /etc/hosts.equiv |
| HG031 | high | fail | System accounts with a login shell |
| HG032 | medium | error | Bogus ICMP errors and IPv6 router advertisements |
| HG033 | high | skipped | Permissions of the private SSH host keys |
| HG034 | medium | error | SSH user environment and log level |

### HG001: TCP sockets on every interface

- `tcp 0.0.0.0:22`
- Error: `/proc/net/tcp6:1: not in the format of the kernel`
- Error: `/proc/net/tcp:3: not in the format of the kernel`

Bind the service to 127.0.0.1 or to one address, or declare the port with --allow-listen.

### HG002: UDP sockets on every interface

- `udp [::]:53`
- Error: `/proc/net/udp:1: not in the format of the kernel`

Bind the service to 127.0.0.1 or to one address, or declare the port with --allow-listen.

### HG003: Permissions of /etc/shadow

- `/etc/shadow: open to every user (mode 0644, uid 0, gid 0)`

chown root:shadow /etc/shadow && chmod 0640 /etc/shadow (root:root and 0600 where there is no shadow group).

### HG004: Permissions of the SSH server configuration

- Error: `/etc/ssh/self.conf: too many nested Include levels`
- Error: `/etc/ssh/self.conf:1: too many included files`
- Error: `/etc/ssh/sshd_config:2: Include of a path that is not supported`
- Error: `/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported`
- Error: `/etc/ssh/sshd_config:3: unbalanced quotes`
- Error: `/etc/ssh/sshd_config:4: sshd does not accept this value`
- Error: `/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block`
- Error: `/etc/ssh/sshd_config:7: sshd does not accept this value`

### HG005: SSH root login

- `/etc/ssh/sshd_config:1: PermitRootLogin yes`
- Error: `/etc/ssh/self.conf: too many nested Include levels`
- Error: `/etc/ssh/self.conf:1: too many included files`
- Error: `/etc/ssh/sshd_config:2: Include of a path that is not supported`
- Error: `/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported`
- Error: `/etc/ssh/sshd_config:3: unbalanced quotes`
- Error: `/etc/ssh/sshd_config:4: sshd does not accept this value`
- Error: `/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block`
- Error: `/etc/ssh/sshd_config:7: sshd does not accept this value`

Set PermitRootLogin to no or prohibit-password.

### HG006: SSH password login

- Error: `/etc/ssh/self.conf: too many nested Include levels`
- Error: `/etc/ssh/self.conf:1: too many included files`
- Error: `/etc/ssh/sshd_config:2: Include of a path that is not supported`
- Error: `/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported`
- Error: `/etc/ssh/sshd_config:3: unbalanced quotes`
- Error: `/etc/ssh/sshd_config:4: sshd does not accept this value`
- Error: `/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block`
- Error: `/etc/ssh/sshd_config:7: sshd does not accept this value`

### HG007: SSH empty passwords

- Error: `/etc/ssh/self.conf: too many nested Include levels`
- Error: `/etc/ssh/self.conf:1: too many included files`
- Error: `/etc/ssh/sshd_config:2: Include of a path that is not supported`
- Error: `/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported`
- Error: `/etc/ssh/sshd_config:3: unbalanced quotes`
- Error: `/etc/ssh/sshd_config:4: sshd does not accept this value`
- Error: `/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block`
- Error: `/etc/ssh/sshd_config:7: sshd does not accept this value`

### HG008: Packet forwarding between interfaces

- Error: `/proc/sys/net/ipv4/ip_forward: not a number`
- Error: `/proc/sys/net/ipv6/conf/all/forwarding: not a number`

### HG009: Source address validation (rp_filter)

- Error: `/proc/sys/net/ipv4/conf/all/rp_filter: not a number`

### HG010: Kernel addresses and log hidden from users

- Error: `/proc/sys/kernel/kptr_restrict: not a number`

### HG011: Restricted ptrace (Yama)

- Error: `/proc/sys/kernel/yama/ptrace_scope: not a number`

### HG013: ICMP redirects and source routing

- `net.ipv4.conf.eth0.accept_redirects = 1`
- Error: `/proc/sys/net/ipv4/conf/all/accept_redirects: not a number`
- Error: `/proc/sys/net/ipv4/conf/all/accept_source_route: not a number`
- Error: `/proc/sys/net/ipv6/conf/eth0/disable_ipv6: not a number`

Set accept_redirects and accept_source_route to 0 in net.ipv4.conf.all and net.ipv6.conf.all, and in each interface listed: IPv6 does not look at net.ipv6.conf.all.accept_redirects.

### HG014: Unprivileged BPF and kexec disabled

- Error: `/proc/sys/kernel/kexec_load_disabled: not a number`
- Error: `/proc/sys/kernel/unprivileged_bpf_disabled: not a number`

### HG015: Protected links and SUID core dumps

- Error: `/proc/sys/fs/suid_dumpable: not a number`

### HG016: SSH forwarding and login attempts

- Error: `/etc/ssh/self.conf: too many nested Include levels`
- Error: `/etc/ssh/self.conf:1: too many included files`
- Error: `/etc/ssh/sshd_config:2: Include of a path that is not supported`
- Error: `/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported`
- Error: `/etc/ssh/sshd_config:3: unbalanced quotes`
- Error: `/etc/ssh/sshd_config:4: sshd does not accept this value`
- Error: `/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block`
- Error: `/etc/ssh/sshd_config:7: sshd does not accept this value`

### HG017: Sudo without a password and sudoers permissions

- `/etc/sudoers:1: %wheel ALL = (ALL) NOPASSWD: ALL`
- Error: `/etc/self: too many nested include levels`
- Error: `/etc/self:1: too many included files`
- Error: `/etc/sudoers:1: syntax that is not supported`
- Error: `/etc/sudoers:2: an include with the host name is not supported`
- Error: `/etc/sudoers:3: syntax that is not supported`

Take out !authenticate and the NOPASSWD of ALL, or give NOPASSWD only to the commands that need it. chown root:root and chmod go-w each path listed.

### HG018: Other accounts with UID 0 and passwords in /etc/passwd

- `/etc/passwd:2: \x60\x7c<img src=x>@admin [a](b)#1\x1b[2J has UID 0`
- Error: `/etc/passwd:3: NIS entries are not supported`
- Error: `/etc/passwd:4: not in the format of passwd(5)`

Give another UID to each account with UID 0, or remove it. Move the passwords to /etc/shadow with pwconv, and lock the accounts without one.

### HG020: Mount options of /tmp and /dev/shm

- Error: `/proc/mounts:2: not in the format of the kernel`

### HG021: Random addresses (ASLR) and TCP SYN cookies

- Error: `/proc/sys/kernel/randomize_va_space: not a number`
- Error: `/proc/sys/net/ipv4/tcp_syncookies: not a number`

### HG022: Default umask in /etc/login.defs

- Error: `/etc/login.defs:2: UMASK is not an octal number up to 0777`

### HG024: Answers to broadcast pings and resets in TIME-WAIT

- Error: `/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts: not a number`
- Error: `/proc/sys/net/ipv4/tcp_rfc1337: not a number`

### HG025: SSH time limits for logins and lost clients

- Error: `/etc/ssh/self.conf: too many nested Include levels`
- Error: `/etc/ssh/self.conf:1: too many included files`
- Error: `/etc/ssh/sshd_config:2: Include of a path that is not supported`
- Error: `/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported`
- Error: `/etc/ssh/sshd_config:3: unbalanced quotes`
- Error: `/etc/ssh/sshd_config:4: sshd does not accept this value`
- Error: `/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block`
- Error: `/etc/ssh/sshd_config:7: sshd does not accept this value`

### HG026: Service units that others can change or that run from /tmp

- Error: `/etc/systemd/system/app.service:1: not the name of a section`
- Error: `/etc/systemd/system/app.service:4: unbalanced quotes in a command`
- Error: `/etc/systemd/system/app.service:5: an escape in the path of a program is not supported`

### HG027: Account lock after too many failed passwords

- Error: `/etc/pam.d/sshd: includes ../../../../etc/none, that does not exist`
- Error: `/etc/pam.d/sshd:2: deny is not a number up to 65535`
- Error: `/etc/pam.d/sshd:2: the control of this lock is not supported`
- Error: `/etc/pam.d/sshd:5: the file ends in the middle of a line`

### HG028: ICMP redirects sent to other hosts

- Error: `/proc/sys/net/ipv4/conf/all/send_redirects: not a number`

### HG029: Kernel modules for old file systems

- Error: `/etc/modprobe.d/a.conf: contains NUL bytes`

### HG030: Services without encryption and /etc/hosts.equiv

- Error: `/etc/inetd.conf: contains NUL bytes`
- Error: `/etc/xinetd.d/a:3: not an attribute of xinetd`
- Error: `/etc/xinetd.d/a:4: not an attribute of xinetd`
- Error: `/etc/xinetd.d/a:6: a section that does not end`

### HG031: System accounts with a login shell

- `/etc/passwd:2: \x60\x7c<img src=x>@admin [a](b)#1\x1b[2J has the login shell /bin/sh`
- Error: `/etc/passwd:3: NIS entries are not supported`
- Error: `/etc/passwd:4: not in the format of passwd(5)`

Give each account listed /usr/sbin/nologin as its shell, with usermod -s, or a UID from 1000 on if a person uses it.

### HG032: Bogus ICMP errors and IPv6 router advertisements

- Error: `/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses: not a number`
- Error: `/proc/sys/net/ipv6/conf/all/forwarding: not a number`
- Error: `/proc/sys/net/ipv6/conf/default/accept_ra: not a number`
- Error: `/proc/sys/net/ipv6/conf/eth0/disable_ipv6: not a number`

### HG034: SSH user environment and log level

- Error: `/etc/ssh/self.conf: too many nested Include levels`
- Error: `/etc/ssh/self.conf:1: too many included files`
- Error: `/etc/ssh/sshd_config:2: Include of a path that is not supported`
- Error: `/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported`
- Error: `/etc/ssh/sshd_config:3: unbalanced quotes`
- Error: `/etc/ssh/sshd_config:4: sshd does not accept this value`
- Error: `/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block`
- Error: `/etc/ssh/sshd_config:7: sshd does not accept this value`
