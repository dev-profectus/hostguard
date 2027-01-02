## hostguard @VERSION@: `weak`

Profile: workstation

Score: 0/100 | 0 passed, 34 failed, 0 ignored, 0 skipped, 0 with errors

| Rule | Severity | Status | Check |
| --- | --- | --- | --- |
| HG001 | medium | fail | TCP sockets on every interface |
| HG002 | low | fail | UDP sockets on every interface |
| HG003 | critical | fail | Permissions of /etc/shadow |
| HG004 | high | fail | Permissions of the SSH server configuration |
| HG005 | high | fail | SSH root login |
| HG006 | medium | fail | SSH password login |
| HG007 | critical | fail | SSH empty passwords |
| HG008 | medium | fail | Packet forwarding between interfaces |
| HG009 | medium | fail | Source address validation (rp_filter) |
| HG010 | low | fail | Kernel addresses and log hidden from users |
| HG011 | medium | fail | Restricted ptrace (Yama) |
| HG012 | high | fail | World-writable critical paths |
| HG013 | medium | fail | ICMP redirects and source routing |
| HG014 | medium | fail | Unprivileged BPF and kexec disabled |
| HG015 | high | fail | Protected links and SUID core dumps |
| HG016 | medium | fail | SSH forwarding and login attempts |
| HG017 | critical | fail | Sudo without a password and sudoers permissions |
| HG018 | critical | fail | Other accounts with UID 0 and passwords in /etc/passwd |
| HG019 | high | fail | Permissions of the cron jobs |
| HG020 | medium | fail | Mount options of /tmp and /dev/shm |
| HG021 | medium | fail | Random addresses (ASLR) and TCP SYN cookies |
| HG022 | low | fail | Default umask in /etc/login.defs |
| HG023 | high | fail | Permissions of the account files |
| HG024 | medium | fail | Answers to broadcast pings and resets in TIME-WAIT |
| HG025 | medium | fail | SSH time limits for logins and lost clients |
| HG026 | high | fail | Service units that others can change or that run from /tmp |
| HG027 | high | fail | Account lock after too many failed passwords |
| HG028 | medium | fail | ICMP redirects sent to other hosts |
| HG029 | medium | fail | Kernel modules for old file systems |
| HG030 | high | fail | Services without encryption and /etc/hosts.equiv |
| HG031 | high | fail | System accounts with a login shell |
| HG032 | medium | fail | Bogus ICMP errors and IPv6 router advertisements |
| HG033 | high | fail | Permissions of the private SSH host keys |
| HG034 | medium | fail | SSH user environment and log level |

- HG008, workstation: IPv4 forwarding is accepted, as containers and virtual machines need it
- HG015, workstation: fs.suid_dumpable = 2 is accepted, as systemd-coredump needs it

### HG001: TCP sockets on every interface

- `tcp 0.0.0.0:22`
- `tcp 0.0.0.0:8080`
- `tcp [::]:22`
- `tcp [::]:3000`

Bind the service to 127.0.0.1 or to one address, or declare the port with --allow-listen.

### HG002: UDP sockets on every interface

- `udp 0.0.0.0:111`
- `udp [::]:5353`

Bind the service to 127.0.0.1 or to one address, or declare the port with --allow-listen.

### HG003: Permissions of /etc/shadow

- `/etc/shadow: not owned by root (mode 0666, uid 1000, gid 1000)`
- `/etc/shadow: open to every user (mode 0666, uid 1000, gid 1000)`
- `/etc/shadow: readable by a group other than root or shadow (mode 0666, uid 1000, gid 1000)`
- `/etc/shadow: writable by its group (mode 0666, uid 1000, gid 1000)`

chown root:shadow /etc/shadow && chmod 0640 /etc/shadow (root:root and 0600 where there is no shadow group).

### HG004: Permissions of the SSH server configuration

- `/etc/ssh/sshd_config: writable by every user (mode 0666, uid 0, gid 0)`
- `/etc/ssh/sshd_config: writable by its group (mode 0666, uid 0, gid 0)`

chown root:root and chmod go-w each file listed.

### HG005: SSH root login

- `/etc/ssh/sshd_config:1: PermitRootLogin yes`

Set PermitRootLogin to no or prohibit-password.

### HG006: SSH password login

- `/etc/ssh/sshd_config:2: PasswordAuthentication yes`
- `KbdInteractiveAuthentication is not set (default: yes), and UsePAM is yes`

Set PasswordAuthentication and KbdInteractiveAuthentication to no, and log in with keys.

### HG007: SSH empty passwords

- `/etc/ssh/sshd_config:3: PermitEmptyPasswords yes`

Set PermitEmptyPasswords to no.

### HG008: Packet forwarding between interfaces

- `net.ipv6.conf.all.forwarding = 1`

Set each value listed to 0. Routers and container hosts need it: use --ignore HG008.

### HG009: Source address validation (rp_filter)

- `net.ipv4.conf.eth0.rp_filter = 0`
- `net.ipv4.conf.wlan0.rp_filter = 0`

Set net.ipv4.conf.all.rp_filter to 1, or to 2 with asymmetric routes.

### HG010: Kernel addresses and log hidden from users

- `kernel.dmesg_restrict = 0`
- `kernel.kptr_restrict = 0`

Set kernel.kptr_restrict and kernel.dmesg_restrict to 1.

### HG011: Restricted ptrace (Yama)

- `kernel.yama.ptrace_scope = 0`

Enable the Yama security module and set kernel.yama.ptrace_scope to 1.

### HG012: World-writable critical paths

- `/etc/cron.d (mode 0777)`
- `/etc/cron.d/job (mode 0666)`
- `/etc/shadow (mode 0666)`
- `/etc/ssh/sshd_config (mode 0666)`
- `/usr/bin/tool (mode 0777)`

chmod o-w each path listed.

### HG013: ICMP redirects and source routing

- `net.ipv4.conf.all.accept_source_route = 1`
- `net.ipv4.conf.eth0.accept_redirects = 1`
- `net.ipv4.conf.wlan0.accept_source_route = 1`
- `net.ipv6.conf.all.accept_source_route = 1`
- `net.ipv6.conf.eth0.accept_redirects = 1`
- `net.ipv6.conf.eth0.accept_source_route = 1`

Set accept_redirects and accept_source_route to 0 in net.ipv4.conf.all and net.ipv6.conf.all, and in each interface listed: IPv6 does not look at net.ipv6.conf.all.accept_redirects.

### HG014: Unprivileged BPF and kexec disabled

- `kernel.kexec_load_disabled = 0`
- `kernel.unprivileged_bpf_disabled = 0`

Set kernel.unprivileged_bpf_disabled and kernel.kexec_load_disabled to 1. Neither can go back to 0 without a reboot, and kdump has to load its kernel before.

### HG015: Protected links and SUID core dumps

- `fs.protected_hardlinks = 0`
- `fs.protected_symlinks = 0`

Set fs.protected_hardlinks and fs.protected_symlinks to 1, and fs.suid_dumpable to 0. systemd-coredump sets the last one to 2.

### HG016: SSH forwarding and login attempts

- `/etc/ssh/sshd_config:5: X11Forwarding yes`
- `/etc/ssh/sshd_config:6: MaxAuthTries 10`
- `AllowTcpForwarding is not set (default: yes)`

Set X11Forwarding and AllowTcpForwarding to no, or DisableForwarding to yes, and MaxAuthTries to 4 or less.

### HG017: Sudo without a password and sudoers permissions

- `/etc/sudoers: writable by its group (mode 0664, uid 0, gid 0)`
- `/etc/sudoers:1: Defaults:operator !authenticate`
- `/etc/sudoers:2: %sudo ALL = (ALL:ALL) NOPASSWD: ALL`

Take out !authenticate and the NOPASSWD of ALL, or give NOPASSWD only to the commands that need it. chown root:root and chmod go-w each path listed.

### HG018: Other accounts with UID 0 and passwords in /etc/passwd

- `/etc/passwd:2: toor has UID 0`
- `/etc/passwd:3: guest has no password`
- `/etc/passwd:4: old has a password field that is not x`

Give another UID to each account with UID 0, or remove it. Move the passwords to /etc/shadow with pwconv, and lock the accounts without one.

### HG019: Permissions of the cron jobs

- `/etc/cron.d/: writable by every user (mode 0777, uid 0, gid 0)`
- `/etc/cron.d/: writable by its group (mode 0777, uid 0, gid 0)`
- `/etc/cron.d/job: writable by every user (mode 0666, uid 0, gid 0)`
- `/etc/cron.d/job: writable by its group (mode 0666, uid 0, gid 0)`

chown root:root and chmod go-w each path listed: cron runs them as root.

### HG020: Mount options of /tmp and /dev/shm

- `/dev/shm: mounted without noexec`
- `/tmp: mounted without noexec, nosuid, nodev`

Add noexec, nosuid and nodev to the options of each one, in /etc/fstab or in tmp.mount of systemd. Some installers run programs from /tmp, and need another TMPDIR.

### HG021: Random addresses (ASLR) and TCP SYN cookies

- `kernel.randomize_va_space = 1`
- `net.ipv4.tcp_syncookies = 0`

Set kernel.randomize_va_space to 2 and net.ipv4.tcp_syncookies to 1.

### HG022: Default umask in /etc/login.defs

- `/etc/login.defs:2: UMASK 022`

Set UMASK to 027 or 077, with the 0. Files that already exist keep their mode.

### HG023: Permissions of the account files

- `/etc/group: writable by its group (mode 0664, uid 0, gid 0)`
- `/etc/gshadow: open to every user (mode 0644, uid 0, gid 0)`

chown root:root and chmod 0644 /etc/passwd and /etc/group, and chown root:shadow and chmod 0640 /etc/gshadow (root:root and 0600 where there is no shadow group).

### HG024: Answers to broadcast pings and resets in TIME-WAIT

- `net.ipv4.icmp_echo_ignore_broadcasts = 0`
- `net.ipv4.tcp_rfc1337 = 0`

Set net.ipv4.icmp_echo_ignore_broadcasts and net.ipv4.tcp_rfc1337 to 1.

### HG025: SSH time limits for logins and lost clients

- `/etc/ssh/sshd_config:7: LoginGraceTime 120`
- `ClientAliveInterval is not set (default: 0)`

Set LoginGraceTime to 60 or less, but not to 0, that means no limit, and ClientAliveInterval to a value from 1 to 300.

### HG026: Service units that others can change or that run from /tmp

- `/etc/systemd/system/app.service.d/override.conf:4: ExecStartPre runs /tmp/pre`
- `/etc/systemd/system/app.service: writable by its group (mode 0664, uid 0, gid 0)`
- `/etc/systemd/system/app.service:7: ExecStart runs /tmp/app/run`
- `/etc/systemd/system/app.service:8: ExecStart runs /dev/shm/x y`

Move the program to a directory of root, as /usr/local/sbin, and change the unit. chown root:root and chmod go-w each path listed.

### HG027: Account lock after too many failed passwords

- `/etc/pam.d/common-auth:1: pam_unix without a lock after too many failed passwords`
- `/etc/pam.d/login:1: pam_faillock with deny=0`
- `/etc/security/faillock.conf:1: deny = 20`

Add pam_faillock to the auth lines of each service, with preauth before the module that checks the password and authfail after it, and set deny in /etc/security/faillock.conf to a value from 1 to 5. On Debian and Ubuntu, a profile of pam-auth-update does it for all the services.

### HG028: ICMP redirects sent to other hosts

- `net.ipv4.conf.all.send_redirects = 1`
- `net.ipv4.conf.default.send_redirects = 1`

Set net.ipv4.conf.all.send_redirects and net.ipv4.conf.default.send_redirects to 0, and also the value of each interface listed, as sysctl.

### HG029: Kernel modules for old file systems

- `/etc/modprobe.d: cramfs is not disabled`
- `/etc/modprobe.d: freevxfs is not disabled`
- `/etc/modprobe.d: hfs is not disabled`
- `/etc/modprobe.d: hfsplus is not disabled`
- `/etc/modprobe.d: jffs2 is not disabled`
- `/etc/modprobe.d: udf is not disabled`

For each module listed, as cramfs, add the lines install cramfs /bin/false and blacklist cramfs to a file as /etc/modprobe.d/old-fs.conf. Keep udf if the host reads DVDs or runs on Azure.

### HG030: Services without encryption and /etc/hosts.equiv

- `/etc/hosts.equiv: lets users of other hosts in without a password`
- `/etc/inetd.conf:1: telnet is enabled`
- `/etc/inetd.conf:2: rsh is enabled`
- `/etc/xinetd.d/files:2: tftp is enabled`

Remove /etc/hosts.equiv and the packages of the services listed, or disable them in /etc/inetd.conf and with disable = yes in /etc/xinetd.d. Use SSH in their place.

### HG031: System accounts with a login shell

- `/etc/passwd:2: toor has the login shell /bin/sh`
- `/etc/passwd:6: backup has the login shell /bin/bash`

Give each account listed /usr/sbin/nologin as its shell, with usermod -s, or a UID from 1000 on if a person uses it.

### HG032: Bogus ICMP errors and IPv6 router advertisements

- `net.ipv4.icmp_ignore_bogus_error_responses = 0`
- `net.ipv6.conf.default.accept_ra = 1`
- `net.ipv6.conf.eth0.accept_ra = 1`

Set net.ipv4.icmp_ignore_bogus_error_responses = 1, and net.ipv6.conf.all.accept_ra = 0 and the same for default and each interface listed, as the kernel only looks at the one of the interface. First give a static address and route to a host that gets them from router advertisements.

### HG033: Permissions of the private SSH host keys

- `/etc/ssh/ssh_host_rsa_key: open to every user (mode 0644, uid 0, gid 0)`

chown root:root and chmod 600 each file listed. If other users could read one, delete it with its .pub file, run ssh-keygen -A and restart sshd, as a key that was seen is no longer secret.

### HG034: SSH user environment and log level

- `/etc/ssh/sshd_config:8: PermitUserEnvironment yes`
- `/etc/ssh/sshd_config:9: LogLevel QUIET`

Set PermitUserEnvironment no and LogLevel INFO or VERBOSE.
