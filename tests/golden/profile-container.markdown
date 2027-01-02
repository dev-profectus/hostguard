## hostguard @VERSION@: `weak`

Profile: container

Score: 0/100 | 0 passed, 22 failed, 0 ignored, 12 skipped, 0 with errors

| Rule | Severity | Status | Check |
| --- | --- | --- | --- |
| HG001 | medium | fail | TCP sockets on every interface |
| HG002 | low | fail | UDP sockets on every interface |
| HG003 | critical | fail | Permissions of /etc/shadow |
| HG004 | high | fail | Permissions of the SSH server configuration |
| HG005 | high | fail | SSH root login |
| HG006 | medium | fail | SSH password login |
| HG007 | critical | fail | SSH empty passwords |
| HG008 | medium | skipped | Packet forwarding between interfaces |
| HG009 | medium | skipped | Source address validation (rp_filter) |
| HG010 | low | skipped | Kernel addresses and log hidden from users |
| HG011 | medium | skipped | Restricted ptrace (Yama) |
| HG012 | high | fail | World-writable critical paths |
| HG013 | medium | skipped | ICMP redirects and source routing |
| HG014 | medium | skipped | Unprivileged BPF and kexec disabled |
| HG015 | high | skipped | Protected links and SUID core dumps |
| HG016 | medium | fail | SSH forwarding and login attempts |
| HG017 | critical | fail | Sudo without a password and sudoers permissions |
| HG018 | critical | fail | Other accounts with UID 0 and passwords in /etc/passwd |
| HG019 | high | fail | Permissions of the cron jobs |
| HG020 | medium | fail | Mount options of /tmp and /dev/shm |
| HG021 | medium | skipped | Random addresses (ASLR) and TCP SYN cookies |
| HG022 | low | fail | Default umask in /etc/login.defs |
| HG023 | high | fail | Permissions of the account files |
| HG024 | medium | skipped | Answers to broadcast pings and resets in TIME-WAIT |
| HG025 | medium | fail | SSH time limits for logins and lost clients |
| HG026 | high | fail | Service units that others can change or that run from /tmp |
| HG027 | high | fail | Account lock after too many failed passwords |
| HG028 | medium | skipped | ICMP redirects sent to other hosts |
| HG029 | medium | skipped | Kernel modules for old file systems |
| HG030 | high | fail | Services without encryption and /etc/hosts.equiv |
| HG031 | high | fail | System accounts with a login shell |
| HG032 | medium | skipped | Bogus ICMP errors and IPv6 router advertisements |
| HG033 | high | fail | Permissions of the private SSH host keys |
| HG034 | medium | fail | SSH user environment and log level |

- HG008, container: the kernel is the one of the host, so audit the host for this
- HG009, container: the kernel is the one of the host, so audit the host for this
- HG010, container: the kernel is the one of the host, so audit the host for this
- HG011, container: the kernel is the one of the host, so audit the host for this
- HG013, container: the kernel is the one of the host, so audit the host for this
- HG014, container: the kernel is the one of the host, so audit the host for this
- HG015, container: the kernel is the one of the host, so audit the host for this
- HG021, container: the kernel is the one of the host, so audit the host for this
- HG024, container: the kernel is the one of the host, so audit the host for this
- HG028, container: the kernel is the one of the host, so audit the host for this
- HG029, container: the kernel is the one of the host, so audit the host for this
- HG032, container: the kernel is the one of the host, so audit the host for this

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

### HG012: World-writable critical paths

- `/etc/cron.d (mode 0777)`
- `/etc/cron.d/job (mode 0666)`
- `/etc/shadow (mode 0666)`
- `/etc/ssh/sshd_config (mode 0666)`
- `/usr/bin/tool (mode 0777)`

chmod o-w each path listed.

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

### HG022: Default umask in /etc/login.defs

- `/etc/login.defs:2: UMASK 022`

Set UMASK to 027 or 077, with the 0. Files that already exist keep their mode.

### HG023: Permissions of the account files

- `/etc/group: writable by its group (mode 0664, uid 0, gid 0)`
- `/etc/gshadow: open to every user (mode 0644, uid 0, gid 0)`

chown root:root and chmod 0644 /etc/passwd and /etc/group, and chown root:shadow and chmod 0640 /etc/gshadow (root:root and 0600 where there is no shadow group).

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

### HG033: Permissions of the private SSH host keys

- `/etc/ssh/ssh_host_rsa_key: open to every user (mode 0644, uid 0, gid 0)`

chown root:root and chmod 600 each file listed. If other users could read one, delete it with its .pub file, run ssh-keygen -A and restart sshd, as a key that was seen is no longer secret.

### HG034: SSH user environment and log level

- `/etc/ssh/sshd_config:8: PermitUserEnvironment yes`
- `/etc/ssh/sshd_config:9: LogLevel QUIET`

Set PermitUserEnvironment no and LogLevel INFO or VERBOSE.
