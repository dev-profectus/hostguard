#include "rules.h"

#include <string.h>

const struct hg_rule hg_rules[HG_RULES] = {
    [HG_TCP_LISTEN] = {"HG001", HG_MEDIUM, "TCP sockets on every interface",
                       "Bind the service to 127.0.0.1 or to one address, or declare the port "
                       "with --allow-listen.",
                       "A service that listens on 0.0.0.0 or [::] can be reached through every "
                       "network of the host, also through the ones that are connected later. "
                       "Each one is code that a stranger can talk to, and many services trust "
                       "whoever connects because they expect only local programs.",
                       "2.1.4",
                       "CWE-1327: Binding to an Unrestricted IP Address"},
    [HG_UDP_LISTEN] = {"HG002", HG_LOW, "UDP sockets on every interface",
                       "Bind the service to 127.0.0.1 or to one address, or declare the port "
                       "with --allow-listen.",
                       "As HG001, for UDP. There is no handshake, so the source address can be "
                       "false: a service that answers with more than it gets can be used to "
                       "flood a third party.",
                       "2.1.4",
                       "CWE-1327: Binding to an Unrestricted IP Address"},
    [HG_SHADOW] = {"HG003", HG_CRITICAL, "Permissions of /etc/shadow",
                   "chown root:shadow /etc/shadow && chmod 0640 /etc/shadow (root:root and 0600 "
                   "where there is no shadow group).",
                   "It has the hashes of the passwords. Whoever can read them can guess the "
                   "passwords on another machine, without limits or traces, and whoever can "
                   "write to the file can set a new one for root.",
                   "7.1.5",
                   "CWE-732: Incorrect Permission Assignment for Critical Resource"},
    [HG_SSHD_FILE] = {"HG004", HG_HIGH, "Permissions of the SSH server configuration",
                      "chown root:root and chmod go-w each file listed.",
                      "Whoever can change these files, or the directories where they are, "
                      "decides who can log in and how: one more line allows root without a "
                      "password, or runs a command for each login.",
                      "5.1.1",
                      "CWE-732: Incorrect Permission Assignment for Critical Resource"},
    [HG_SSH_ROOT] = {"HG005", HG_HIGH, "SSH root login",
                     "Set PermitRootLogin to no or prohibit-password.",
                     "root exists on every system, so an attacker only has to find the password. "
                     "The log also does not say which person logged in as root.",
                     "5.1.20",
                     "CWE-250: Execution with Unnecessary Privileges"},
    [HG_SSH_PASSWORDS] = {"HG006", HG_MEDIUM, "SSH password login",
                          "Set PasswordAuthentication and KbdInteractiveAuthentication to no, "
                          "and log in with keys.",
                          "A password can be guessed, reused or stolen with a false login page. "
                          "A key cannot be guessed, and it never leaves the machine of its owner.",
                          NULL,
                          "CWE-307: Improper Restriction of Excessive Authentication Attempts"},
    [HG_SSH_EMPTY] = {"HG007", HG_CRITICAL, "SSH empty passwords",
                      "Set PermitEmptyPasswords to no.",
                      "Anyone who knows the name of an account without a password can log in "
                      "with it.",
                      "5.1.19",
                      "CWE-258: Empty Password in Configuration File"},
    [HG_FORWARDING] = {"HG008", HG_MEDIUM, "Packet forwarding between interfaces",
                       "Set each value listed to 0. Routers and container hosts need it: use "
                       "--ignore HG008.",
                       "A host that forwards packets is a router: someone in one of its networks "
                       "can reach another one through it, also where a firewall does not let "
                       "them in.",
                       "3.3.1.1, 3.3.1.2, 3.3.2.1",
                       "CWE-441: Unintended Proxy or Intermediary"},
    [HG_RP_FILTER] = {"HG009", HG_MEDIUM, "Source address validation (rp_filter)",
                      "Set net.ipv4.conf.all.rp_filter to 1, or to 2 with asymmetric routes.",
                      "Without this check, the kernel accepts a packet with a source address "
                      "that cannot be in the network that it comes from. With a false address, "
                      "an attacker can get past the rules that trust it, or hide where an attack "
                      "comes from.",
                      "3.3.1.12",
                      "CWE-290: Authentication Bypass by Spoofing"},
    [HG_KERNEL_LEAKS] = {"HG010", HG_LOW, "Kernel addresses and log hidden from users",
                         "Set kernel.kptr_restrict and kernel.dmesg_restrict to 1.",
                         "The addresses of the kernel and its log help an exploit: with them, it "
                         "knows where the code and the data are, and does not have to guess.",
                         "1.5.5, 1.5.8",
                         "CWE-497: Exposure of Sensitive System Information to an Unauthorized "
                         "Control Sphere"},
    [HG_PTRACE] = {"HG011", HG_MEDIUM, "Restricted ptrace (Yama)",
                   "Enable the Yama security module and set kernel.yama.ptrace_scope to 1.",
                   "Without this restriction, a program can read and change the memory of any "
                   "other one of the same user. One that is compromised can take the keys of the "
                   "SSH agent or the passwords of the browser.",
                   "1.5.3",
                   "CWE-668: Exposure of Resource to Wrong Sphere"},
    [HG_WORLD_WRITABLE] = {"HG012", HG_HIGH, "World-writable critical paths",
                           "chmod o-w each path listed.",
                           "root and the system services read or run what is in these paths. If "
                           "every user can write to one of them, any account or compromised "
                           "service can run code as root.",
                           "7.1.11",
                           "CWE-732: Incorrect Permission Assignment for Critical Resource"},
    [HG_REDIRECTS] = {"HG013", HG_MEDIUM, "ICMP redirects and source routing",
                      "Set accept_redirects and accept_source_route to 0 in net.ipv4.conf.all and "
                      "net.ipv6.conf.all, and in each interface listed: IPv6 does not look at "
                      "net.ipv6.conf.all.accept_redirects.",
                      "A redirect makes the host send its traffic through another router, and a "
                      "source-routed packet chooses its own way. Someone in the same network can "
                      "use them to read or change the traffic, or to get around a firewall.",
                      "3.3.1.8, 3.3.1.14, 3.3.2.3, 3.3.2.5",
                      "CWE-345: Insufficient Verification of Data Authenticity"},
    [HG_BPF_KEXEC] = {"HG014", HG_MEDIUM, "Unprivileged BPF and kexec disabled",
                      "Set kernel.unprivileged_bpf_disabled and kernel.kexec_load_disabled to 1. "
                      "Neither can go back to 0 without a reboot, and kdump has to load its kernel "
                      "before.",
                      "Many exploits for the kernel have used BPF programs loaded by a normal "
                      "user. With kexec, root can start another kernel that was not signed, and "
                      "get past Secure Boot and the lockdown mode.",
                      NULL,
                      "CWE-693: Protection Mechanism Failure"},
    [HG_FILE_LINKS] = {"HG015", HG_HIGH, "Protected links and SUID core dumps",
                       "Set fs.protected_hardlinks and fs.protected_symlinks to 1, and "
                       "fs.suid_dumpable to 0. systemd-coredump sets the last one to 2.",
                       "In a directory as /tmp, a user can leave a link with the name that a "
                       "program of root is going to use, and have it change another file. The "
                       "core dump of a SUID program can have passwords or keys of root.",
                       "1.5.1, 1.5.2, 1.5.4",
                       "CWE-59: Improper Link Resolution Before File Access; CWE-528: Exposure "
                       "of Core Dump File to an Unauthorized Control Sphere"},
    [HG_SSH_FORWARDING] = {"HG016", HG_MEDIUM, "SSH forwarding and login attempts",
                           "Set X11Forwarding and AllowTcpForwarding to no, or DisableForwarding "
                           "to yes, and MaxAuthTries to 4 or less.",
                           "With TCP forwarding, whoever can log in can reach the internal "
                           "network through the host. With X11 forwarding, a compromised server "
                           "can see the screen and the keys of the person who connects. Each "
                           "connection can try MaxAuthTries passwords.",
                           "5.1.8, 5.1.16",
                           "CWE-441: Unintended Proxy or Intermediary; CWE-307: Improper "
                           "Restriction of Excessive Authentication Attempts"},
    [HG_SUDOERS] = {"HG017", HG_CRITICAL, "Sudo without a password and sudoers permissions",
                    "Take out !authenticate and the NOPASSWD of ALL, or give NOPASSWD only to the "
                    "commands that need it. chown root:root and chmod go-w each path listed.",
                    "With NOPASSWD for every command, a stolen session or key of that user is "
                    "root at once. Whoever can write to the files of sudoers can give themselves "
                    "the same.",
                    "5.2.4, 5.2.5",
                    "CWE-306: Missing Authentication for Critical Function; CWE-732: Incorrect "
                    "Permission Assignment for Critical Resource"},
    [HG_ACCOUNTS] = {"HG018", HG_CRITICAL, "Other accounts with UID 0 and passwords in /etc/passwd",
                     "Give another UID to each account with UID 0, or remove it. Move the "
                     "passwords to /etc/shadow with pwconv, and lock the accounts without one.",
                     "The kernel only looks at the UID, so an account with UID 0 is root with "
                     "another name, and a common way to come back after an attack. A hash in "
                     "/etc/passwd can be read by every user, and an empty field means no "
                     "password.",
                     "5.4.2.1, 7.2.1",
                     "CWE-269: Improper Privilege Management; CWE-522: Insufficiently Protected "
                     "Credentials"},
    [HG_CRON] = {"HG019", HG_HIGH, "Permissions of the cron jobs",
                 "chown root:root and chmod go-w each path listed: cron runs them as root.",
                 "cron runs these files as root. Whoever can change one, or put another one in "
                 "its place, has a command of root a few minutes later.",
                 "2.4.1.2 to 2.4.1.8",
                 "CWE-732: Incorrect Permission Assignment for Critical Resource"},
    [HG_MOUNTS] = {"HG020", HG_MEDIUM, "Mount options of /tmp and /dev/shm",
                   "Add noexec, nosuid and nodev to the options of each one, in /etc/fstab or in "
                   "tmp.mount of systemd. Some installers run programs from /tmp, and need "
                   "another TMPDIR.",
                   "Every user can write to these directories. Without these options, they can "
                   "also hold programs that run, SUID files and devices: the first place where "
                   "an attack writes its tools.",
                   "1.1.2.1.2 to 1.1.2.1.4, 1.1.2.2.2 to 1.1.2.2.4",
                   "CWE-276: Incorrect Default Permissions"},
    [HG_ASLR_COOKIES] = {"HG021", HG_MEDIUM, "Random addresses (ASLR) and TCP SYN cookies",
                         "Set kernel.randomize_va_space to 2 and net.ipv4.tcp_syncookies to 1.",
                         "With random addresses, an exploit for a memory error has to guess "
                         "where the code is. With SYN cookies, a flood of connections that never "
                         "finish does not fill the queue, and the real ones still get in.",
                         "1.5.9, 3.3.1.18",
                         "CWE-693: Protection Mechanism Failure; CWE-770: Allocation of "
                         "Resources Without Limits or Throttling"},
    [HG_UMASK] = {"HG022", HG_LOW, "Default umask in /etc/login.defs",
                  "Set UMASK to 027 or 077, with the 0. Files that already exist keep their mode.",
                  "The umask takes permissions away from each new file. With 022, every user can "
                  "read what another one creates, as backups, logs or files with keys.",
                  "5.4.3.3",
                  "CWE-276: Incorrect Default Permissions"},
    [HG_ACCOUNT_FILES] = {"HG023", HG_HIGH, "Permissions of the account files",
                          "chown root:root and chmod 0644 /etc/passwd and /etc/group, and chown "
                          "root:shadow and chmod 0640 /etc/gshadow (root:root and 0600 where "
                          "there is no shadow group).",
                          "Whoever can write to /etc/passwd or /etc/group can become root: a new "
                          "UID, a hash or one more member of the sudo group is enough. "
                          "/etc/gshadow has the passwords of the groups, and who can manage each "
                          "one.",
                          "7.1.1, 7.1.3, 7.1.7",
                          "CWE-732: Incorrect Permission Assignment for Critical Resource"},
    [HG_BROADCASTS] = {"HG024", HG_MEDIUM, "Answers to broadcast pings and resets in TIME-WAIT",
                       "Set net.ipv4.icmp_echo_ignore_broadcasts and net.ipv4.tcp_rfc1337 to 1.",
                       "A ping to the broadcast address gets an answer from every host of the "
                       "network, all sent to the false source address of the packet: a smurf "
                       "attack. Without tcp_rfc1337, a reset can end the wait of a closed "
                       "connection too early, and its old packets can reach a new one with the "
                       "same ports.",
                       "3.3.1.7",
                       "CWE-406: Insufficient Control of Network Message Volume (Network "
                       "Amplification)"},
    [HG_SSH_TIMES] = {"HG025", HG_MEDIUM, "SSH time limits for logins and lost clients",
                      "Set LoginGraceTime to 60 or less, but not to 0, that means no limit, and "
                      "ClientAliveInterval to a value from 1 to 300.",
                      "LoginGraceTime is how long a connection can wait without a login: with a "
                      "long time, or with none, a few clients can hold all the places that sshd "
                      "has. Without ClientAliveInterval, sshd does not notice a client that is "
                      "gone, and its session stays open for whoever gets it.",
                      "5.1.7, 5.1.13",
                      "CWE-613: Insufficient Session Expiration; CWE-770: Allocation of "
                      "Resources Without Limits or Throttling"},
    [HG_UNITS] = {"HG026", HG_HIGH, "Service units that others can change or that run from /tmp",
                  "Move the program to a directory of root, as /usr/local/sbin, and change the "
                  "unit. chown root:root and chmod go-w each path listed.",
                  "systemd runs these services, mostly as root. Every user can write to /tmp and "
                  "/dev/shm, that are also empty after a reboot: the first one to create the "
                  "file of the program chooses what the service runs. Whoever can write to the "
                  "unit does not even have to wait for that.",
                  NULL,
                  "CWE-732: Incorrect Permission Assignment for Critical Resource; CWE-379: "
                  "Creation of Temporary File in Directory with Insecure Permissions"},
    [HG_PAM_LOCK] = {"HG027", HG_HIGH, "Account lock after too many failed passwords",
                     "Add pam_faillock to the auth lines of each service, with preauth before the "
                     "module that checks the password and authfail after it, and set deny in "
                     "/etc/security/faillock.conf to a value from 1 to 5. On Debian and Ubuntu, "
                     "a profile of pam-auth-update does it for all the services.",
                     "Without a lock, somebody who can reach a login can try passwords for as "
                     "long as they want, and a weak one falls in the end. MaxAuthTries of sshd "
                     "only ends the connection, and the next one starts again from zero. With a "
                     "lock, a few failures close the account for some minutes.",
                     "5.3.2.2, 5.3.3.1.1",
                     "CWE-307: Improper Restriction of Excessive Authentication Attempts"},
    [HG_SEND_REDIRECTS] = {"HG028", HG_MEDIUM, "ICMP redirects sent to other hosts",
                           "Set net.ipv4.conf.all.send_redirects and "
                           "net.ipv4.conf.default.send_redirects to 0, and also the value of "
                           "each interface listed, as sysctl.",
                           "Only a router has a reason to tell another host to use a different "
                           "way. Somebody who controls a host that sends redirects can move the "
                           "traffic of the neighbours through any machine, and read or change "
                           "it. The kernel sends them if either all or the interface is 1, and "
                           "1 is its default.",
                           "3.3.1.4, 3.3.1.5",
                           "CWE-16: Configuration"},
    [HG_OLD_FILE_SYSTEMS] = {"HG029", HG_MEDIUM, "Kernel modules for old file systems",
                             "For each module listed, as cramfs, add the lines install cramfs "
                             "/bin/false and blacklist cramfs to a file as "
                             "/etc/modprobe.d/old-fs.conf. Keep udf if the host reads DVDs or "
                             "runs on Azure.",
                             "The kernel loads the module of a file system when somebody mounts "
                             "it, and a USB stick or an image can be enough for that. These ones "
                             "are hardly used or looked after, and a broken image can use an "
                             "error in them to run code in the kernel.",
                             "1.1.1.1, 1.1.1.2, 1.1.1.3, 1.1.1.4, 1.1.1.5, 1.1.1.8",
                             "CWE-1188: Initialization of a Resource with an Insecure Default"},
    [HG_OLD_SERVICES] = {"HG030", HG_HIGH, "Services without encryption and /etc/hosts.equiv",
                         "Remove /etc/hosts.equiv and the packages of the services listed, or "
                         "disable them in /etc/inetd.conf and with disable = yes in "
                         "/etc/xinetd.d. Use SSH in their place.",
                         "telnet, rsh, rlogin and rexec send passwords and commands that anybody "
                         "on the way can read or change, and tftp has no login at all. "
                         "/etc/hosts.equiv lets the users of other hosts in without a password, "
                         "only for the name of the host, that an attacker can fake.",
                         "2.1.19, 2.1.20, 2.1.22",
                         "CWE-319: Cleartext Transmission of Sensitive Information; CWE-290: "
                         "Authentication Bypass by Spoofing"},
    [HG_SYSTEM_SHELLS] = {"HG031", HG_HIGH, "System accounts with a login shell",
                          "Give each account listed /usr/sbin/nologin as its shell, with usermod "
                          "-s, or a UID from 1000 on if a person uses it.",
                          "A system account exists to own files and processes, and nobody logs in "
                          "with it. With a shell, whoever gets a password, a key or a cron job "
                          "for it has a session that looks like part of the system.",
                          "5.4.2.7",
                          "CWE-1188: Initialization of a Resource with an Insecure Default; "
                          "CWE-250: Execution with Unnecessary Privileges"},
    [HG_ROUTER_ADS] = {"HG032", HG_MEDIUM, "Bogus ICMP errors and IPv6 router advertisements",
                       "Set net.ipv4.icmp_ignore_bogus_error_responses = 1, and "
                       "net.ipv6.conf.all.accept_ra = 0 and the same for default and each "
                       "interface listed, as the kernel only looks at the one of the interface. "
                       "First give a static address and route to a host that gets them from "
                       "router advertisements.",
                       "Nothing proves who sent a router advertisement: any host of the same "
                       "network can send one, to become the default router and read or change "
                       "the IPv6 traffic. Without the other setting, a host that answers "
                       "broadcasts with false errors can fill the log.",
                       "3.3.1.6, 3.3.2.7, 3.3.2.8",
                       "CWE-940: Improper Verification of Source of a Communication Channel; "
                       "CWE-779: Logging of Excessive Data"},
    [HG_HOST_KEYS] = {"HG033", HG_HIGH, "Permissions of the private SSH host keys",
                      "chown root:root and chmod 600 each file listed. If other users could read "
                      "one, delete it with its .pub file, run ssh-keygen -A and restart sshd, as "
                      "a key that was seen is no longer secret.",
                      "The host key is how a client knows that it talks to this host. Whoever can "
                      "read it can pretend to be the host, and get the passwords and the "
                      "commands of those who log in; whoever can change it can put a known one "
                      "there.",
                      "5.1.2",
                      "CWE-732: Incorrect Permission Assignment for Critical Resource"},
    [HG_SSH_SESSIONS] = {"HG034", HG_MEDIUM, "SSH user environment and log level",
                         "Set PermitUserEnvironment no and LogLevel INFO or VERBOSE.",
                         "With PermitUserEnvironment, a user sets variables such as LD_PRELOAD "
                         "for the sessions of their account, also where a forced command should "
                         "be all that runs. Below INFO, sshd does not log who logged in, and the "
                         "DEBUG levels log private data of the users.",
                         "5.1.14, 5.1.21",
                         "CWE-15: External Control of System or Configuration Setting; CWE-778: "
                         "Insufficient Logging"},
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
