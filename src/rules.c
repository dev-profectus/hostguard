#include "rules.h"

#include <string.h>

const struct hg_rule hg_rules[HG_RULES] = {
    [HG_TCP_LISTEN] = {"HG001", HG_MEDIUM, "TCP sockets on every interface",
                       "Bind the service to 127.0.0.1 or to one address, or declare the port "
                       "with --allow-listen."},
    [HG_UDP_LISTEN] = {"HG002", HG_LOW, "UDP sockets on every interface",
                       "Bind the service to 127.0.0.1 or to one address, or declare the port "
                       "with --allow-listen."},
    [HG_SHADOW] = {"HG003", HG_CRITICAL, "Permissions of /etc/shadow",
                   "chown root:shadow /etc/shadow && chmod 0640 /etc/shadow (root:root and 0600 "
                   "where there is no shadow group)."},
    [HG_SSHD_FILE] = {"HG004", HG_HIGH, "Permissions of the SSH server configuration",
                      "chown root:root and chmod go-w each file listed."},
    [HG_SSH_ROOT] = {"HG005", HG_HIGH, "SSH root login",
                     "Set PermitRootLogin to no or prohibit-password."},
    [HG_SSH_PASSWORDS] = {"HG006", HG_MEDIUM, "SSH password login",
                          "Set PasswordAuthentication and KbdInteractiveAuthentication to no, "
                          "and log in with keys."},
    [HG_SSH_EMPTY] = {"HG007", HG_CRITICAL, "SSH empty passwords",
                      "Set PermitEmptyPasswords to no."},
    [HG_FORWARDING] = {"HG008", HG_MEDIUM, "Packet forwarding between interfaces",
                       "Set each value listed to 0. Routers and container hosts need it: use "
                       "--ignore HG008."},
    [HG_RP_FILTER] = {"HG009", HG_MEDIUM, "Source address validation (rp_filter)",
                      "Set net.ipv4.conf.all.rp_filter to 1, or to 2 with asymmetric routes."},
    [HG_KERNEL_LEAKS] = {"HG010", HG_LOW, "Kernel addresses and log hidden from users",
                         "Set kernel.kptr_restrict and kernel.dmesg_restrict to 1."},
    [HG_PTRACE] = {"HG011", HG_MEDIUM, "Restricted ptrace (Yama)",
                   "Enable the Yama security module and set kernel.yama.ptrace_scope to 1."},
    [HG_WORLD_WRITABLE] = {"HG012", HG_HIGH, "World-writable critical paths",
                           "chmod o-w each path listed."},
    [HG_REDIRECTS] = {"HG013", HG_MEDIUM, "ICMP redirects and source routing",
                      "Set accept_redirects and accept_source_route to 0 in net.ipv4.conf.all and "
                      "net.ipv6.conf.all, and in each interface listed: IPv6 does not look at "
                      "net.ipv6.conf.all.accept_redirects."},
    [HG_BPF_KEXEC] = {"HG014", HG_MEDIUM, "Unprivileged BPF and kexec disabled",
                      "Set kernel.unprivileged_bpf_disabled and kernel.kexec_load_disabled to 1. "
                      "Neither can go back to 0 without a reboot, and kdump has to load its kernel "
                      "before."},
    [HG_FILE_LINKS] = {"HG015", HG_HIGH, "Protected links and SUID core dumps",
                       "Set fs.protected_hardlinks and fs.protected_symlinks to 1, and "
                       "fs.suid_dumpable to 0. systemd-coredump sets the last one to 2."},
    [HG_SSH_FORWARDING] = {"HG016", HG_MEDIUM, "SSH forwarding and login attempts",
                           "Set X11Forwarding and AllowTcpForwarding to no, or DisableForwarding "
                           "to yes, and MaxAuthTries to 4 or less."},
    [HG_SUDOERS] = {"HG017", HG_CRITICAL, "Sudo without a password and sudoers permissions",
                    "Take out !authenticate and the NOPASSWD of ALL, or give NOPASSWD only to the "
                    "commands that need it. chown root:root and chmod go-w each path listed."},
    [HG_ACCOUNTS] = {"HG018", HG_CRITICAL, "Other accounts with UID 0 and passwords in /etc/passwd",
                     "Give another UID to each account with UID 0, or remove it. Move the "
                     "passwords to /etc/shadow with pwconv, and lock the accounts without one."},
    [HG_CRON] = {"HG019", HG_HIGH, "Permissions of the cron jobs",
                 "chown root:root and chmod go-w each path listed: cron runs them as root."},
    [HG_MOUNTS] = {"HG020", HG_MEDIUM, "Mount options of /tmp and /dev/shm",
                   "Add noexec, nosuid and nodev to the options of each one, in /etc/fstab or in "
                   "tmp.mount of systemd. Some installers run programs from /tmp, and need "
                   "another TMPDIR."},
    [HG_ASLR_COOKIES] = {"HG021", HG_MEDIUM, "Random addresses (ASLR) and TCP SYN cookies",
                         "Set kernel.randomize_va_space to 2 and net.ipv4.tcp_syncookies to 1."},
    [HG_UMASK] = {"HG022", HG_LOW, "Default umask in /etc/login.defs",
                  "Set UMASK to 027 or 077, with the 0. Files that already exist keep their mode."},
};

static const char *const SEVERITIES[] = {"low", "medium", "high", "critical"};
static const unsigned WEIGHTS[] = {3, 8, 15, 25};
static const char *const STATUSES[HG_STATUSES] = {"pass", "fail", "ignored", "skipped", "error",
                                                 "baseline", "not_run"};

const char *hg_severity_name(enum hg_severity severity)
{
    return SEVERITIES[severity];
}

bool hg_severity_parse(const char *name, enum hg_severity *severity)
{
    for (size_t i = 0; i < sizeof(SEVERITIES) / sizeof(SEVERITIES[0]); i++) {
        if (strcmp(name, SEVERITIES[i]) == 0) {
            *severity = (enum hg_severity)i;
            return true;
        }
    }
    return false;
}

bool hg_rule_find(const char *id, size_t *index)
{
    for (size_t i = 0; i < HG_RULES; i++) {
        if (strcmp(id, hg_rules[i].id) == 0) {
            *index = i;
            return true;
        }
    }
    return false;
}

const char *hg_status_name(enum hg_status status)
{
    return STATUSES[status];
}

void hg_settle(struct hg_result *result, bool applies)
{
    if (result->evidence.cut) {
        struct hg_buf text = {0};

        hg_buf_str(&text, "too many findings: some are not in this report");
        hg_find(&result->errors, (struct hg_place){"/", 0}, &text);
    }
    hg_findings_sort(&result->evidence);
    hg_findings_sort(&result->errors);
    if (result->evidence.len > 0) {
        result->status = HG_FAIL;
    } else if (result->errors.len > 0) {
        result->status = HG_ERROR;
    } else {
        result->status = applies ? HG_PASS : HG_SKIPPED;
    }
}

void hg_drop(struct hg_result *result, enum hg_status status)
{
    hg_findings_free(&result->evidence);
    hg_findings_free(&result->known);
    hg_findings_free(&result->errors);
    result->status = status;
}

size_t hg_count(const struct hg_report *report, enum hg_status status)
{
    size_t count = 0;

    for (size_t i = 0; i < HG_RULES; i++) {
        count += report->results[i].status == status ? 1U : 0U;
    }
    return count;
}

unsigned hg_score(const struct hg_report *report)
{
    unsigned penalty = 0;

    for (size_t i = 0; i < HG_RULES; i++) {
        if (report->results[i].status == HG_FAIL) {
            penalty += WEIGHTS[hg_rules[i].severity];
        }
    }
    return penalty > 100 ? 0 : 100 - penalty;
}

bool hg_complete(const struct hg_report *report)
{
    for (size_t i = 0; i < HG_RULES; i++) {
        if (report->results[i].errors.len > 0) {
            return false;
        }
    }
    return hg_count(report, HG_PASS) + hg_count(report, HG_FAIL) +
               hg_count(report, HG_BASELINE) > 0;
}

bool hg_failed_at(const struct hg_report *report, enum hg_severity threshold)
{
    for (size_t i = 0; i < HG_RULES; i++) {
        if (report->results[i].status == HG_FAIL && hg_rules[i].severity >= threshold) {
            return true;
        }
    }
    return false;
}

void hg_report_free(struct hg_report *report)
{
    for (size_t i = 0; i < HG_RULES; i++) {
        hg_findings_free(&report->results[i].evidence);
        hg_findings_free(&report->results[i].known);
        hg_findings_free(&report->results[i].errors);
    }
}
