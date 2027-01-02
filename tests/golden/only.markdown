## hostguard @VERSION@: `weak`

Profile: server

Score: 77/100 | 0 passed, 2 failed, 0 ignored, 0 skipped, 0 with errors, 1 in the baseline, 30 not run

| Rule | Severity | Status | Check |
| --- | --- | --- | --- |
| HG005 | high | baseline | SSH root login |
| HG009 | medium | fail | Source address validation (rp_filter) |
| HG015 | high | fail | Protected links and SUID core dumps |

### HG005: SSH root login

- In the baseline: `/etc/ssh/sshd_config:1: PermitRootLogin yes`

### HG009: Source address validation (rp_filter)

- `net.ipv4.conf.eth0.rp_filter = 0`
- `net.ipv4.conf.wlan0.rp_filter = 0`

Set net.ipv4.conf.all.rp_filter to 1, or to 2 with asymmetric routes.

### HG015: Protected links and SUID core dumps

- `fs.protected_symlinks = 0`
- `fs.suid_dumpable = 2`
- In the baseline: `fs.protected_hardlinks = 0`

Set fs.protected_hardlinks and fs.protected_symlinks to 1, and fs.suid_dumpable to 0. systemd-coredump sets the last one to 2.
