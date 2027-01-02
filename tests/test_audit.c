#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "audit.h"
#include "fs.h"
#include "test.h"

static struct hg_options options;

static void audit_tree(const char *tree, struct hg_report *report)
{
    struct hg_root root;

    *report = (struct hg_report){.root = tree};
    CHECK_NUMBER(hg_root_open(&root, tree), HG_IO_OK);
    hg_audit(&root, &options, report);
    hg_root_close(&root);
}

/*
 * `expected` has the status of most rules and then, by number, the rules with another one: in
 * "P 9F" every rule passes and HG009 fails. The letters are Pass, Fail, Ignored, Skipped, Error
 * and Not run, for files that belong to root; without it, the rules in OWNERS also fail for the
 * owner.
 */
static void check_letters(const struct hg_report *report, const char *expected, int line)
{
    static const enum hg_rule_index OWNERS[] = {HG_SHADOW, HG_SSHD_FILE, HG_SUDOERS, HG_CRON,
                                               HG_ACCOUNT_FILES, HG_UNITS, HG_HOST_KEYS};
    char got[HG_RULES + 1] = {0};
    char wanted[HG_RULES + 1] = {0};
    const char *cursor = expected + 1;

    for (size_t i = 0; i < HG_RULES; i++) {
        got[i] = "PFISEBN"[report->results[i].status];
        wanted[i] = expected[0];
    }
    while (*cursor != '\0') {
        char *end;
        size_t rule = strtoul(cursor, &end, 10) - 1;

        CHECK(rule < HG_RULES);
        if (rule >= HG_RULES) {
            return;
        }
        wanted[rule] = *end;
        cursor = end + 1;
    }
    for (size_t i = 0; i < sizeof(OWNERS) / sizeof(OWNERS[0]); i++) {
        char *letter = &wanted[OWNERS[i]];

        if (geteuid() != 0 && (*letter == 'P' || *letter == 'E')) {
            *letter = 'F';
        }
    }
    test_text(got, wanted, __FILE__, line);
}

/* The evidence of a rule and then, after `!`, its errors. */
static void check_result(const struct hg_report *report, size_t rule, const char *expected,
                         int line)
{
    char *evidence = test_texts(&report->results[rule].evidence);
    char *errors = test_texts(&report->results[rule].errors);
    struct hg_buf got = {0};

    hg_buf_str(&got, evidence);
    hg_buf_str(&got, errors[0] == '\0' ? "" : "!");
    hg_buf_str(&got, errors);
    test_text(got.data, expected, __FILE__, line);
    hg_buf_free(&got);
    free(errors);
    free(evidence);
}

static void check_tree(const char *tree, const char *letters, size_t rule, const char *detail,
                       int line)
{
    struct hg_report report;

    audit_tree(tree, &report);
    check_letters(&report, letters, line);
    if (rule < HG_RULES) {
        check_result(&report, rule, detail, line);
    }
    hg_report_free(&report);
}

/* The files that the evidence of a rule points to. */
static void check_places(const char *tree, size_t rule, const char *expected, int line)
{
    struct hg_report report;
    char *got;

    audit_tree(tree, &report);
    got = test_places(&report.results[rule].evidence);
    test_text(got, expected, __FILE__, line);
    free(got);
    hg_report_free(&report);
}

/* Audits "hardened" with another text in one file, or without the file if it is NULL. */
static void check_change(const char *path, const char *text, const char *letters, size_t rule,
                         const char *detail, int line)
{
    struct hg_buf full = {0};
    char *before;

    hg_buf_str(&full, "hardened/");
    hg_buf_str(&full, path);
    before = fs_read(full.data);
    if (text == NULL) {
        fs_remove(full.data);
    } else {
        fs_file(full.data, text);
    }
    check_tree("hardened", letters, rule, detail, line);
    fs_file(full.data, before);
    free(before);
    hg_buf_free(&full);
}

/* What the tree "ssh-include" has. */
#define INCLUDED "S 4P 5F 6F 7F 12P 16F 23P 25F 30P 34P"
#define CHANGE(path, text, letters, rule, detail)                                                 \
    check_change(path, text, letters, rule, detail, __LINE__)
#define TREE(tree, letters, rule, detail) check_tree(tree, letters, rule, detail, __LINE__)
#define PLACES(tree, rule, expected) check_places(tree, rule, expected, __LINE__)

#define HEADING "  sl  local_address rem_address   st tx_queue\n"
#define V6_ANY "00000000000000000000000000000000"

static void test_network_rules(void)
{
    static const struct hg_port PORTS[] = {{HG_TCP, 22}, {HG_UDP, 53}};
    const char *tcp = HEADING "   0: 00000000:0016 00000000:0000 0A 0\n"
                              "   1: 00000000:0035 00000000:0000 0A 0\n";
    const char *udp = HEADING "   0: 00000000:0016 00000000:0000 07 0\n"
                              "   1: 00000000:0035 00000000:0000 07 0\n";

    CHANGE("proc/net/tcp", tcp, "P 1F", HG_TCP_LISTEN, "tcp 0.0.0.0:22|tcp 0.0.0.0:53");
    CHANGE("proc/net/udp", udp, "P 2F", HG_UDP_LISTEN, "udp 0.0.0.0:22|udp 0.0.0.0:53");
    CHANGE("proc/net/tcp6", HEADING "   0: " V6_ANY ":0050 " V6_ANY ":0000 0A 0\n",
           "P 1F", HG_TCP_LISTEN, "tcp [::]:80");
    CHANGE("proc/net/udp6", HEADING "   0: " V6_ANY ":0050 " V6_ANY ":0000 07 0\n",
           "P 2F", HG_UDP_LISTEN, "udp [::]:80");
    CHANGE("proc/net/tcp", "x\n", "P 1E", HG_TCP_LISTEN,
           "!/proc/net/tcp:1: not in the format of the kernel");
    CHANGE("proc/net/tcp6", NULL, "P", HG_TCP_LISTEN, ""); /* without IPv6 */

    /* A port is allowed for its own protocol. */
    options.allowed = PORTS;
    options.allowed_len = 2;
    CHANGE("proc/net/tcp", tcp, "P 1F", HG_TCP_LISTEN, "tcp 0.0.0.0:53");
    CHANGE("proc/net/udp", udp, "P 2F", HG_UDP_LISTEN, "udp 0.0.0.0:22");
    options.allowed_len = 0;
}

static void test_kernel_rules(void)
{
    CHANGE("proc/sys/net/ipv4/ip_forward", "1\n", "P 8F", HG_FORWARDING,
           "net.ipv4.ip_forward = 1");
    CHANGE("proc/sys/net/ipv6/conf/all/forwarding", "1\n", "P 8F", HG_FORWARDING,
           "net.ipv6.conf.all.forwarding = 1");
    CHANGE("proc/sys/net/ipv6/conf/all/forwarding", NULL, "P", HG_FORWARDING, "");
    /* One interface is enough, and for IPv6 it is not. */
    CHANGE("proc/sys/net/ipv4/conf/eth0/forwarding", "1\n", "P 8F", HG_FORWARDING,
           "net.ipv4.conf.eth0.forwarding = 1");
    CHANGE("proc/sys/net/ipv6/conf/eth0/forwarding", "1\n", "P", HG_FORWARDING, "");
    CHANGE("proc/sys/net/ipv4/conf/eth0/forwarding", NULL, "P", HG_FORWARDING, "");
    CHANGE("proc/sys/net/ipv4/conf/eth0/forwarding", "x\n", "P 8E", HG_FORWARDING,
           "!/proc/sys/net/ipv4/conf/eth0/forwarding: not a number");
    fs_file("hardened/proc/sys/net/ipv4/conf/eth0/forwarding", "1\n");
    CHANGE("proc/sys/net/ipv4/ip_forward", "1\n", "P 8F", HG_FORWARDING,
           "net.ipv4.ip_forward = 1"); /* it says it for all of them */
    fs_file("hardened/proc/sys/net/ipv4/conf/eth0/forwarding", "0\n");
    CHANGE("proc/sys/net/ipv4/ip_forward", "x\n", "P 8E", HG_FORWARDING,
           "!/proc/sys/net/ipv4/ip_forward: not a number");
    CHANGE("proc/sys/net/ipv4/ip_forward", "", "P 8E", HG_FORWARDING,
           "!/proc/sys/net/ipv4/ip_forward: not a number");

    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "P 9F", HG_RP_FILTER,
           "net.ipv4.conf.eth0.rp_filter = 0");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "2\n", "P", HG_RP_FILTER, "");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", NULL, "P 9E", HG_RP_FILTER,
           "!/proc/sys/net/ipv4/conf/all/rp_filter: not found");
    fs_file("hardened/proc/sys/net/ipv4/conf/eth0/rp_filter", "2\n");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "P", HG_RP_FILTER, "");
    fs_file("hardened/proc/sys/net/ipv4/conf/eth0/rp_filter", "0\n");

    /* One interface that cannot be judged does not hide the others. */
    fs_dir("hardened/proc/sys/net/ipv4/conf/a0");
    fs_file("hardened/proc/sys/net/ipv4/conf/a0/rp_filter", "x\n");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "P 9F", HG_RP_FILTER,
           "net.ipv4.conf.eth0.rp_filter = 0!"
           "/proc/sys/net/ipv4/conf/a0/rp_filter: not a number");
    fs_remove("hardened/proc/sys/net/ipv4/conf/a0/rp_filter");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "P 9F", HG_RP_FILTER,
           "net.ipv4.conf.eth0.rp_filter = 0"); /* it went away */
    fs_remove("hardened/proc/sys/net/ipv4/conf/a0");

    /* A VLAN has a dot in its name, and sysctl only finds it like this. */
    fs_dir("hardened/proc/sys/net/ipv4/conf/eth0.100");
    fs_file("hardened/proc/sys/net/ipv4/conf/eth0.100/rp_filter", "0\n");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "P 9F", HG_RP_FILTER,
           "net.ipv4.conf.eth0.rp_filter = 0|net.ipv4.conf.eth0/100.rp_filter = 0");
    fs_remove("hardened/proc/sys/net/ipv4/conf/eth0.100/rp_filter");
    fs_remove("hardened/proc/sys/net/ipv4/conf/eth0.100");

    CHANGE("proc/sys/kernel/kptr_restrict", "0\n", "P 10F", HG_KERNEL_LEAKS,
           "kernel.kptr_restrict = 0");
    CHANGE("proc/sys/kernel/kptr_restrict", "2\n", "P", HG_KERNEL_LEAKS, "");
    CHANGE("proc/sys/kernel/dmesg_restrict", "0\n", "P 10F", HG_KERNEL_LEAKS,
           "kernel.dmesg_restrict = 0");

    CHANGE("proc/sys/kernel/unprivileged_bpf_disabled", "0\n", "P 14F", HG_BPF_KEXEC,
           "kernel.unprivileged_bpf_disabled = 0");
    CHANGE("proc/sys/kernel/unprivileged_bpf_disabled", "1\n", "P", HG_BPF_KEXEC, "");
    CHANGE("proc/sys/kernel/unprivileged_bpf_disabled", NULL, "P", HG_BPF_KEXEC, "");
    CHANGE("proc/sys/kernel/kexec_load_disabled", "0\n", "P 14F", HG_BPF_KEXEC,
           "kernel.kexec_load_disabled = 0");
    /* A kernel that was built without both. */
    fs_remove("hardened/proc/sys/kernel/kexec_load_disabled");
    CHANGE("proc/sys/kernel/unprivileged_bpf_disabled", NULL, "P", HG_BPF_KEXEC, "");
    fs_file("hardened/proc/sys/kernel/kexec_load_disabled", "1\n");

    CHANGE("proc/sys/fs/protected_hardlinks", "0\n", "P 15F", HG_FILE_LINKS,
           "fs.protected_hardlinks = 0");
    CHANGE("proc/sys/fs/protected_symlinks", "0\n", "P 15F", HG_FILE_LINKS,
           "fs.protected_symlinks = 0");
    CHANGE("proc/sys/fs/suid_dumpable", "1\n", "P 15F", HG_FILE_LINKS, "fs.suid_dumpable = 1");
    CHANGE("proc/sys/fs/suid_dumpable", "2\n", "P 15F", HG_FILE_LINKS, "fs.suid_dumpable = 2");
    CHANGE("proc/sys/fs/suid_dumpable", "", "P 15E", HG_FILE_LINKS,
           "!/proc/sys/fs/suid_dumpable: not a number");
    CHANGE("proc/sys/fs/suid_dumpable", "-\n", "P 15E", HG_FILE_LINKS,
           "!/proc/sys/fs/suid_dumpable: not a number");

    CHANGE("proc/sys/kernel/randomize_va_space", "1\n", "P 21F", HG_ASLR_COOKIES,
           "kernel.randomize_va_space = 1");
    CHANGE("proc/sys/kernel/randomize_va_space", "0\n", "P 21F", HG_ASLR_COOKIES,
           "kernel.randomize_va_space = 0");
    CHANGE("proc/sys/kernel/randomize_va_space", "-2\n", "P 21F", HG_ASLR_COOKIES,
           "kernel.randomize_va_space = -2");
    CHANGE("proc/sys/kernel/randomize_va_space", "3\n", "P", HG_ASLR_COOKIES, "");
    CHANGE("proc/sys/kernel/randomize_va_space", "two\n", "P 21E", HG_ASLR_COOKIES,
           "!/proc/sys/kernel/randomize_va_space: not a number");
    CHANGE("proc/sys/net/ipv4/tcp_syncookies", "0\n", "P 21F", HG_ASLR_COOKIES,
           "net.ipv4.tcp_syncookies = 0");
    CHANGE("proc/sys/net/ipv4/tcp_syncookies", "2\n", "P", HG_ASLR_COOKIES, "");
    CHANGE("proc/sys/net/ipv4/tcp_syncookies", NULL, "P", HG_ASLR_COOKIES, "");

    CHANGE("proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", "0\n", "P 24F", HG_BROADCASTS,
           "net.ipv4.icmp_echo_ignore_broadcasts = 0");
    CHANGE("proc/sys/net/ipv4/tcp_rfc1337", "0\n", "P 24F", HG_BROADCASTS,
           "net.ipv4.tcp_rfc1337 = 0");
    CHANGE("proc/sys/net/ipv4/tcp_rfc1337", "\n", "P 24E", HG_BROADCASTS,
           "!/proc/sys/net/ipv4/tcp_rfc1337: not a number");
    CHANGE("proc/sys/net/ipv4/tcp_rfc1337", NULL, "P", HG_BROADCASTS, "");

    CHANGE("proc/sys/kernel/yama/ptrace_scope", "0\n", "P 11F", HG_PTRACE,
           "kernel.yama.ptrace_scope = 0");
    CHANGE("proc/sys/kernel/yama/ptrace_scope", "3\n", "P", HG_PTRACE, "");
    CHANGE("proc/sys/kernel/yama/ptrace_scope", NULL, "P 11F", HG_PTRACE,
           "the Yama security module is not enabled");
}

#define IPV4 "proc/sys/net/ipv4/conf/"
#define IPV6 "proc/sys/net/ipv6/conf/"
#define OWN_REDIRECTS "net.ipv4.conf.eth0.accept_redirects = 1"
#define ALL_REDIRECTS "net.ipv4.conf.all.accept_redirects = 1"
#define IPV6_REDIRECTS "net.ipv6.conf.eth0.accept_redirects = 1"

static void test_redirects(void)
{
    /* One of the two values is enough, unless the interface forwards packets. */
    CHANGE(IPV4 "eth0/accept_redirects", "1\n", "P 13F", HG_REDIRECTS, OWN_REDIRECTS);
    CHANGE(IPV4 "all/accept_redirects", "1\n", "P 13F", HG_REDIRECTS, ALL_REDIRECTS);
    fs_file("hardened/" IPV4 "eth0/forwarding", "1\n");
    CHANGE(IPV4 "eth0/accept_redirects", "1\n", "P 8F", HG_REDIRECTS, "");
    CHANGE(IPV4 "all/accept_redirects", "1\n", "P 8F", HG_REDIRECTS, "");
    fs_file("hardened/" IPV4 "eth0/accept_redirects", "1\n");
    CHANGE(IPV4 "all/accept_redirects", "1\n", "P 8F 13F", HG_REDIRECTS,
           ALL_REDIRECTS "|" OWN_REDIRECTS);
    /* Without that value there is no finding, and no pass. */
    CHANGE(IPV4 "eth0/forwarding", "x\n", "P 8E 13E", HG_REDIRECTS,
           "!/proc/sys/net/ipv4/conf/eth0/forwarding: not a number");
    fs_file("hardened/" IPV4 "eth0/forwarding", "0\n");
    CHANGE(IPV4 "all/accept_redirects", "x\n", "P 13F", HG_REDIRECTS,
           OWN_REDIRECTS "!/proc/sys/net/ipv4/conf/all/accept_redirects: not a number");
    fs_file("hardened/" IPV4 "eth0/accept_redirects", "0\n");
    CHANGE(IPV4 "eth0/accept_redirects", NULL, "P", HG_REDIRECTS, ""); /* it went away */

    /* Source routing always needs both. */
    CHANGE(IPV4 "all/accept_source_route", "1\n", "P 13F", HG_REDIRECTS,
           "net.ipv4.conf.all.accept_source_route = 1|"
           "net.ipv4.conf.eth0.accept_source_route = 1");
    fs_file("hardened/" IPV4 "eth0/accept_source_route", "0\n");
    CHANGE(IPV4 "all/accept_source_route", "1\n", "P", HG_REDIRECTS, "");
    fs_file("hardened/" IPV4 "eth0/accept_source_route", "1\n");

    /* In IPv6 the redirects of each interface are its own, and a router ignores them. */
    CHANGE(IPV6 "all/accept_redirects", "0\n", "P", HG_REDIRECTS, "");
    CHANGE(IPV6 "eth0/accept_redirects", "1\n", "P 13F", HG_REDIRECTS, IPV6_REDIRECTS);
    fs_file("hardened/" IPV6 "eth0/accept_redirects", "1\n");
    CHANGE(IPV6 "all/accept_redirects", "0\n", "P 13F", HG_REDIRECTS, IPV6_REDIRECTS);
    CHANGE(IPV6 "eth0/forwarding", "1\n", "P", HG_REDIRECTS, "");
    CHANGE(IPV6 "eth0/forwarding", "x\n", "P 13E", HG_REDIRECTS,
           "!/proc/sys/net/ipv6/conf/eth0/forwarding: not a number");
    CHANGE(IPV6 "eth0/disable_ipv6", "1\n", "P", HG_REDIRECTS, "");
    CHANGE(IPV6 "eth0/disable_ipv6", NULL, "P 13F", HG_REDIRECTS, IPV6_REDIRECTS);
    CHANGE(IPV6 "eth0/disable_ipv6", "x\n", "P 13E 32E", HG_REDIRECTS,
           "!/proc/sys/net/ipv6/conf/eth0/disable_ipv6: not a number");
    fs_file("hardened/" IPV6 "eth0/accept_redirects", "0\n");

    CHANGE(IPV6 "all/accept_source_route", "1\n", "P", HG_REDIRECTS, "");
    fs_file("hardened/" IPV6 "eth0/accept_source_route", "1\n");
    CHANGE(IPV6 "all/accept_source_route", "1\n", "P 13F", HG_REDIRECTS,
           "net.ipv6.conf.all.accept_source_route = 1|"
           "net.ipv6.conf.eth0.accept_source_route = 1");
    CHANGE(IPV6 "all/accept_source_route", "-1\n", "P", HG_REDIRECTS, "");
    fs_file("hardened/" IPV6 "eth0/accept_source_route", "0\n");

    /* A kernel without IPv6. */
    CHECK(rename("hardened/proc/sys/net/ipv6", "ipv6") == 0);
    TREE("hardened", "P", HG_REDIRECTS, "");
    CHECK(rename("ipv6", "hardened/proc/sys/net/ipv6") == 0);
}

#define SSHD "etc/ssh/sshd_config"
/* In a file of its own, so that a new rule does not move the lines that the tests expect. */
#define SAFE "Include safe.conf\n"
#define TIMES "LoginGraceTime 60\nClientAliveInterval 300\n"
#define WEAK "Match User a\nPermitRootLogin yes\n"

static void test_ssh_rules(void)
{
    fs_file("hardened/etc/ssh/safe.conf",
            "PasswordAuthentication no\nAllowTcpForwarding no\nMaxAuthTries 4\n" TIMES);
    CHANGE(SSHD, SAFE "PermitRootLogin yes\n", "P 5F", HG_SSH_ROOT,
           "/etc/ssh/sshd_config:2: PermitRootLogin yes");
    CHANGE(SSHD, SAFE "Include ~/a\n", "P 4E 5E 6E 7E 16E 25E 34E", HG_SSH_ROOT,
           "!/etc/ssh/sshd_config:2: Include of a path that is not supported");
    CHANGE(SSHD, SAFE "PermitEmptyPasswords yes\n", "P 7F", HG_SSH_EMPTY,
           "/etc/ssh/sshd_config:2: PermitEmptyPasswords yes");
    CHANGE(SSHD, SAFE "Match User a\nPermitRootLogin yes\n", "P 5F", HG_SSH_ROOT,
           "/etc/ssh/sshd_config:3: PermitRootLogin yes, in Match User a");
    /* `Match all` is for every connection, over the global value. */
    CHANGE(SSHD, SAFE "PermitRootLogin no\nMatch all\nPermitRootLogin yes\n", "P 5F",
           HG_SSH_ROOT, "/etc/ssh/sshd_config:4: PermitRootLogin yes");
    CHANGE(SSHD, SAFE "PermitRootLogin yes\nMatch all\nPermitRootLogin no\n", "P",
           HG_SSH_ROOT, "");
    CHANGE(SSHD, "Match all\n" SAFE, "P", HG_SSH_PASSWORDS, "");

    CHANGE(SSHD, SAFE, "P", HG_SSH_PASSWORDS, "");
    CHANGE(SSHD, "PasswordAuthentication yes\n", "P 6F 16F 25F", HG_SSH_PASSWORDS,
           "/etc/ssh/sshd_config:1: PasswordAuthentication yes");
    CHANGE(SSHD, "", "P 6F 16F 25F", HG_SSH_PASSWORDS,
           "PasswordAuthentication is not set (default: yes)");
    CHANGE(SSHD, SAFE "UsePAM yes\n", "P 6F", HG_SSH_PASSWORDS,
           "KbdInteractiveAuthentication is not set (default: yes), and UsePAM is yes");
    CHANGE(SSHD, SAFE "UsePAM yes\nChallengeResponseAuthentication yes\n", "P 6F",
           HG_SSH_PASSWORDS,
           "/etc/ssh/sshd_config:3: KbdInteractiveAuthentication yes, and UsePAM is yes");
    CHANGE(SSHD, SAFE "UsePAM yes\nKbdInteractiveAuthentication no\n", "P", HG_SSH_PASSWORDS, "");
    CHANGE(SSHD, SAFE "UsePAM no\nKbdInteractiveAuthentication yes\n", "P", HG_SSH_PASSWORDS, "");

    /* What is not understood is never a pass, and hides nothing that was found. */
    CHANGE(SSHD, "PermitRootLogin yes\nPasswordAuthentication \"no\n", "P 4E 5F 6E 7E 16E 25E 34E",
           HG_SSH_PASSWORDS, "!/etc/ssh/sshd_config:2: unbalanced quotes");
    CHANGE(SSHD, SAFE "Include */x.conf\n", "P 4E 5E 6E 7E 16E 25E 34E", HG_SSH_ROOT,
           "!/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported");
    CHANGE(SSHD, NULL, "P 4S 5S 6S 7S 16S 25S 34S", HG_SSH_ROOT, "");
    fs_dir("hardened/usr/etc");
    fs_dir("hardened/usr/etc/ssh");
    fs_file("hardened/usr/etc/ssh/sshd_config", SAFE "PermitRootLogin yes\n");
    CHANGE(SSHD, NULL, "P 5F", HG_SSH_ROOT, "/usr/etc/ssh/sshd_config:2: PermitRootLogin yes");
    TREE("hardened", "P", HG_SSH_ROOT, ""); /* the one in /etc is used instead */
    fs_remove("hardened/usr/etc/ssh/sshd_config");
    fs_remove("hardened/usr/etc/ssh");
    fs_remove("hardened/usr/etc");

    /* What the pattern of the Include leaves out. */
    fs_file("hardened/etc/ssh/sshd_config.d/20-old.conf.bak", WEAK);
    fs_file("hardened/etc/ssh/sshd_config.d/.20-new.conf", WEAK);
    TREE("hardened", "P", HG_SSH_ROOT, "");
    fs_remove("hardened/etc/ssh/sshd_config.d/20-old.conf.bak");
    fs_remove("hardened/etc/ssh/sshd_config.d/.20-new.conf");

    fs_remove("hardened/etc/ssh/safe.conf");

    /* As in Fedora, where one of the included files is a link. */
    fs_link("/etc/crypto/policy.config", "ssh-include/etc/ssh/sshd_config.d/15-link.conf");
    TREE("ssh-include", INCLUDED, HG_SSH_ROOT,
         "/etc/ssh/sshd_config.d/10-first.conf:3: PermitRootLogin yes, in Match Address "
         "192.0.2.0/24");
    TREE("ssh-include", INCLUDED, HG_SSH_PASSWORDS,
         "/etc/ssh/sshd_config:9: PasswordAuthentication yes, in Match User backup|"
         "KbdInteractiveAuthentication is not set (default: yes), and UsePAM is yes");
    TREE("ssh-include", INCLUDED, HG_SSH_EMPTY,
         "/etc/ssh/match.inc:1: PermitEmptyPasswords yes, in Match User backup|"
         "/etc/ssh/sshd_config:11: PermitEmptyPasswords yes");
}

#define FORWARD "PasswordAuthentication no\nInclude tries.conf\n"
#define TCP_DEFAULT "AllowTcpForwarding is not set (default: yes)"

static void test_ssh_forwarding(void)
{
    fs_file("hardened/etc/ssh/tries.conf", "MaxAuthTries 4\n" TIMES);
    CHANGE(SSHD, FORWARD, "P 16F", HG_SSH_FORWARDING, TCP_DEFAULT);
    CHANGE(SSHD, FORWARD "AllowTcpForwarding yes\nX11Forwarding yes\n", "P 16F",
           HG_SSH_FORWARDING,
           "/etc/ssh/sshd_config:3: AllowTcpForwarding yes|"
           "/etc/ssh/sshd_config:4: X11Forwarding yes");
    CHANGE(SSHD, FORWARD "AllowTcpForwarding all\n", "P 16F", HG_SSH_FORWARDING,
           "/etc/ssh/sshd_config:3: AllowTcpForwarding yes");
    CHANGE(SSHD, FORWARD "AllowTcpForwarding no\nX11Forwarding no\n", "P", HG_SSH_FORWARDING, "");
    CHANGE(SSHD, FORWARD "AllowTcpForwarding local\n", "P", HG_SSH_FORWARDING, "");
    CHANGE(SSHD, FORWARD "AllowTcpForwarding remote\n", "P", HG_SSH_FORWARDING, "");
    /* The first value wins, and a Match block can bring its own. */
    CHANGE(SSHD, FORWARD "AllowTcpForwarding no\nAllowTcpForwarding yes\n", "P",
           HG_SSH_FORWARDING, "");
    CHANGE(SSHD, FORWARD "AllowTcpForwarding no\nMatch User a\nX11Forwarding yes\n", "P 16F",
           HG_SSH_FORWARDING, "/etc/ssh/sshd_config:5: X11Forwarding yes, in Match User a");

    /* As it is written, without what is around it. In another block it is another finding. */
    CHANGE(SSHD, FORWARD "AllowTcpForwarding no\nmatch = User \"a\" \t address 10.0.0.0/8 \r\n"
           "X11Forwarding yes\nMatch User b\nMatch User c\nX11Forwarding yes\n", "P 16F",
           HG_SSH_FORWARDING,
           "/etc/ssh/sshd_config:5: X11Forwarding yes, in Match User \"a\" \t address 10.0.0.0/8|"
           "/etc/ssh/sshd_config:8: X11Forwarding yes, in Match User c");

    /* DisableForwarding is over both of them, unless some connection does not get it. */
    CHANGE(SSHD, FORWARD "X11Forwarding yes\nDisableForwarding yes\n", "P", HG_SSH_FORWARDING,
           "");
    CHANGE(SSHD, FORWARD "DisableForwarding no\n", "P 16F", HG_SSH_FORWARDING, TCP_DEFAULT);
    CHANGE(SSHD, FORWARD "DisableForwarding yes\nMatch User a\nDisableForwarding no\n", "P 16F",
           HG_SSH_FORWARDING, TCP_DEFAULT);
    CHANGE(SSHD, FORWARD "Match User a\nDisableForwarding yes\n", "P 16F", HG_SSH_FORWARDING,
           TCP_DEFAULT);
    CHANGE(SSHD, FORWARD "DisableForwarding no\nMatch all\nDisableForwarding yes\n", "P",
           HG_SSH_FORWARDING, "");
    TREE("ssh-include", INCLUDED, HG_SSH_FORWARDING,
         "/etc/ssh/match.inc:2: AllowTcpForwarding yes, in Match User backup");
    fs_remove("hardened/etc/ssh/tries.conf");
}

#define TRIES "Include times.conf\nDisableForwarding yes\n"

static void test_ssh_tries(void)
{
    fs_file("hardened/etc/ssh/times.conf", "PasswordAuthentication no\n" TIMES);
    CHANGE(SSHD, TRIES, "P 16F", HG_SSH_FORWARDING, "MaxAuthTries is not set (default: 6)");
    CHANGE(SSHD, TRIES "MaxAuthTries 5\n", "P 16F", HG_SSH_FORWARDING,
           "/etc/ssh/sshd_config:3: MaxAuthTries 5");
    CHANGE(SSHD, TRIES "MaxAuthTries 4\n", "P", HG_SSH_FORWARDING, "");
    CHANGE(SSHD, TRIES "MaxAuthTries 0\n", "P", HG_SSH_FORWARDING, "");
    CHANGE(SSHD, TRIES "MaxAuthTries 4\nMaxAuthTries 9\n", "P", HG_SSH_FORWARDING, "");
    CHANGE(SSHD, TRIES "MaxAuthTries 4\nMatch User a\nMaxAuthTries 100\n", "P 16F",
           HG_SSH_FORWARDING, "/etc/ssh/sshd_config:5: MaxAuthTries 100, in Match User a");
    CHANGE(SSHD, TRIES "MaxAuthTries yes\n", "P 4E 5E 6E 7E 16E 25E 34E", HG_SSH_FORWARDING,
           "!/etc/ssh/sshd_config:3: sshd does not accept this value");
    fs_remove("hardened/etc/ssh/times.conf");
}

#define ALIVE "Include other.conf\nClientAliveInterval 300\n"
#define GRACE "Include other.conf\nLoginGraceTime 60\n"

static void test_ssh_times(void)
{
    fs_file("hardened/etc/ssh/other.conf",
            "PasswordAuthentication no\nAllowTcpForwarding no\nMaxAuthTries 4\n");
    CHANGE(SSHD, "Include other.conf\n", "P 25F", HG_SSH_TIMES,
           "ClientAliveInterval is not set (default: 0)|"
           "LoginGraceTime is not set (default: 120)");
    CHANGE(SSHD, ALIVE "LoginGraceTime 1m\n", "P", HG_SSH_TIMES, "");
    CHANGE(SSHD, ALIVE "LoginGraceTime 1\n", "P", HG_SSH_TIMES, "");
    CHANGE(SSHD, ALIVE "LoginGraceTime 61\n", "P 25F", HG_SSH_TIMES,
           "/etc/ssh/sshd_config:3: LoginGraceTime 61");
    CHANGE(SSHD, ALIVE "LoginGraceTime 1m1s\n", "P 25F", HG_SSH_TIMES,
           "/etc/ssh/sshd_config:3: LoginGraceTime 61");
    CHANGE(SSHD, ALIVE "LoginGraceTime 0\n", "P 25F", HG_SSH_TIMES, /* without a limit */
           "/etc/ssh/sshd_config:3: LoginGraceTime 0");
    CHANGE(SSHD, ALIVE "LoginGraceTime 1x\n", "P 4E 5E 6E 7E 16E 25E 34E", HG_SSH_TIMES,
           "!/etc/ssh/sshd_config:3: sshd does not accept this value");

    CHANGE(SSHD, GRACE, "P 25F", HG_SSH_TIMES, "ClientAliveInterval is not set (default: 0)");
    CHANGE(SSHD, GRACE "ClientAliveInterval 0\n", "P 25F", HG_SSH_TIMES,
           "/etc/ssh/sshd_config:3: ClientAliveInterval 0");
    CHANGE(SSHD, GRACE "ClientAliveInterval 1\n", "P", HG_SSH_TIMES, "");
    CHANGE(SSHD, GRACE "ClientAliveInterval 5m\n", "P", HG_SSH_TIMES, "");
    CHANGE(SSHD, GRACE "ClientAliveInterval 301\n", "P 25F", HG_SSH_TIMES,
           "/etc/ssh/sshd_config:3: ClientAliveInterval 301");
    /* Some connections can have another one, but not another LoginGraceTime. */
    CHANGE(SSHD, GRACE "ClientAliveInterval 60\nMatch User a\nClientAliveInterval 0\n", "P 25F",
           HG_SSH_TIMES, "/etc/ssh/sshd_config:5: ClientAliveInterval 0, in Match User a");
    CHANGE(SSHD, GRACE "Match User a\nClientAliveInterval 60\n", "P 25F", HG_SSH_TIMES,
           "ClientAliveInterval is not set (default: 0)");
    CHANGE(SSHD, ALIVE "Match User a\nLoginGraceTime 0\n", "P 4E 5E 6E 7E 16E 25E 34E",
           HG_SSH_TIMES,
           "!/etc/ssh/sshd_config:4: sshd does not accept LoginGraceTime inside a Match block");
    fs_remove("hardened/etc/ssh/other.conf");
}

static void test_ssh_sessions(void)
{
    fs_file("hardened/etc/ssh/safe.conf",
            "PasswordAuthentication no\nAllowTcpForwarding no\nMaxAuthTries 4\n" TIMES);
    TREE("weak", "F", HG_SSH_SESSIONS,
         "/etc/ssh/sshd_config:8: PermitUserEnvironment yes|"
         "/etc/ssh/sshd_config:9: LogLevel QUIET");
    CHANGE(SSHD, SAFE, "P", HG_SSH_SESSIONS, ""); /* the defaults are right */
    CHANGE(SSHD, SAFE "PermitUserEnvironment no\nLogLevel INFO\n", "P", HG_SSH_SESSIONS, "");
    CHANGE(SSHD, SAFE "LogLevel verbose\nLogLevel QUIET\n", "P", HG_SSH_SESSIONS, "");
    CHANGE(SSHD, SAFE "LogLevel error\n", "P 34F", HG_SSH_SESSIONS,
           "/etc/ssh/sshd_config:2: LogLevel ERROR");
    CHANGE(SSHD, SAFE "LogLevel SILENT\n", "P 34F", HG_SSH_SESSIONS,
           "/etc/ssh/sshd_config:2: LogLevel QUIET");
    CHANGE(SSHD, SAFE "LogLevel DEBUG\n", "P 34F", HG_SSH_SESSIONS,
           "/etc/ssh/sshd_config:2: LogLevel DEBUG");
    CHANGE(SSHD, SAFE "LogLevel INFO\nMatch User a\nLogLevel DEBUG3\nMatch User b\n"
           "LogLevel VERBOSE\n", "P 34F", HG_SSH_SESSIONS,
           "/etc/ssh/sshd_config:4: LogLevel DEBUG3, in Match User a");
    CHANGE(SSHD, SAFE "LogLevel 3\n", "P 4E 5E 6E 7E 16E 25E 34E", HG_SSH_SESSIONS,
           "!/etc/ssh/sshd_config:2: sshd does not accept this value");

    CHANGE(SSHD, SAFE "PermitUserEnvironment yes\nPermitUserEnvironment no\n", "P 34F",
           HG_SSH_SESSIONS, "/etc/ssh/sshd_config:2: PermitUserEnvironment yes");
    /* The list is not in the report: it can have anything. */
    CHANGE(SSHD, SAFE "PermitUserEnvironment LANG,LC_*\n", "P 34F", HG_SSH_SESSIONS,
           "/etc/ssh/sshd_config:2: PermitUserEnvironment with a list of variables");
    CHANGE(SSHD, SAFE "Match User a\nPermitUserEnvironment no\n", "P 4E 5E 6E 7E 16E 25E 34E",
           HG_SSH_SESSIONS,
           "!/etc/ssh/sshd_config:3: sshd does not accept PermitUserEnvironment inside a Match "
           "block");
    fs_remove("hardened/etc/ssh/safe.conf");
}

#define SUDOERS "etc/sudoers"
/* Without root, the evidence has the owner of every file. */
#define SUDO_RULE (geteuid() == 0 ? HG_SUDOERS : HG_RULES)

/* Each file is small enough, but not all of them together. */
static void test_sudoers_size(void)
{
    char path[] = "hardened/etc/sudoers.d/m0";
    char *digit = &path[sizeof(path) - 2];
    struct hg_buf text = {0};

    for (size_t i = 0; i < 100000; i++) {
        hg_buf_str(&text, "##########");
    }
    for (; *digit < '5'; (*digit)++) {
        fs_file(path, text.data);
    }
    TREE("hardened", "P 17E", SUDO_RULE, "!/etc/sudoers.d/m4: too many included files");
    while (*digit > '0') {
        (*digit)--;
        fs_remove(path);
    }
    hg_buf_free(&text);
}

static void test_sudoers_files(void)
{
    static const char PIECE[] = "hardened/etc/sudoers.d/backup";

    CHANGE(SUDOERS, NULL, "P 17S", HG_SUDOERS, "");
    CHANGE(SUDOERS, "", "P", SUDO_RULE, "");
    CHANGE(SUDOERS, "@include %h\n", "P 17E", SUDO_RULE,
           "!/etc/sudoers:1: an include with the host name is not supported");
    CHANGE(SUDOERS, "@include sudoers.d\n", "P 17E", SUDO_RULE,
           "!/etc/sudoers.d: not a regular file");
    CHANGE(SUDOERS, "@include sudoers\n", "P 17E", SUDO_RULE,
           "!/etc/sudoers: too many nested include levels");
    /* What is not there cannot add a rule. */
    CHANGE(SUDOERS, "@include a\n@includedir /b\n@includedir /etc/shadow\n", "P", SUDO_RULE, "");

    /* The last one is in a file that sorts after the other. */
    fs_file("hardened/etc/sudoers.d/z", "a ALL=NOPASSWD: ALL\n");
    CHANGE(SUDOERS, "b ALL=(ALL) NOPASSWD: ALL\n@includedir sudoers.d\n", "P 17F", SUDO_RULE,
           "/etc/sudoers.d/z:1: a ALL = NOPASSWD: ALL|"
           "/etc/sudoers:1: b ALL = (ALL) NOPASSWD: ALL");
    fs_file("hardened/etc/sudoers.d/z", "Cmnd_Alias Z = ALL\nDefaults:a !authenticate\n");
    CHANGE(SUDOERS, "b ALL=(ALL) NOPASSWD: Z\n@includedir sudoers.d\n", "P 17F", SUDO_RULE,
           "/etc/sudoers.d/z:2: Defaults:a !authenticate|"
           "/etc/sudoers:1: b ALL = (ALL) NOPASSWD: ALL, through an alias");
    fs_remove("hardened/etc/sudoers.d/z");
    CHANGE(SUDOERS, "b ALL=NOPASSWD: ls\n", "P 17E", SUDO_RULE,
           "!/etc/sudoers:1: syntax that is not supported");

    if (geteuid() == 0) {
        fs_mode("hardened/etc/sudoers", 0460);
        TREE("hardened", "P 17F", HG_SUDOERS,
             "/etc/sudoers: writable by its group (mode 0460, uid 0, gid 0)");
        fs_mode("hardened/etc/sudoers", 0440);
        CHECK(chown(PIECE, 1234, 0) == 0);
        TREE("hardened", "P 17F", HG_SUDOERS,
             "/etc/sudoers.d/backup: not owned by root (mode 0644, uid 1234, gid 0)");
        CHANGE(SUDOERS, "@include sudoers.d/backup\n", "P 17F", HG_SUDOERS,
               "/etc/sudoers.d/backup: not owned by root (mode 0644, uid 1234, gid 0)");
        CHANGE(SUDOERS, "@includedir sudoers.d/\n", "P 17F", HG_SUDOERS,
               "/etc/sudoers.d/backup: not owned by root (mode 0644, uid 1234, gid 0)");
        CHANGE(SUDOERS, "", "P", HG_SUDOERS, "");
        /* The names that sudo leaves out, and what is not a file. */
        CHECK(rename(PIECE, "hardened/etc/sudoers.d/backup.old") == 0);
        TREE("hardened", "P", HG_SUDOERS, "");
        fs_mode("hardened/etc/sudoers.d", 0775); /* someone could add a file */
        TREE("hardened", "P 17F", HG_SUDOERS,
             "/etc/sudoers.d/: writable by its group (mode 0775, uid 0, gid 0)");
        fs_mode("hardened/etc/sudoers.d", 0755);
        CHECK(rename("hardened/etc/sudoers.d/backup.old", "hardened/etc/sudoers.d/backup~") == 0);
        TREE("hardened", "P", HG_SUDOERS, "");
        CHECK(rename("hardened/etc/sudoers.d/backup~", PIECE) == 0);
        CHECK(chown(PIECE, 0, 0) == 0);
        fs_fifo("hardened/etc/sudoers.d/pipe");
        TREE("hardened", "P", HG_SUDOERS, "");
        fs_mode("hardened/etc/sudoers.d/pipe", 0664);
        CHANGE(SUDOERS, "@include sudoers.d/pipe\n", "P 17F", HG_SUDOERS,
               "/etc/sudoers.d/pipe: writable by its group (mode 0664, uid 0, gid 0)"
               "!/etc/sudoers.d/pipe: not a regular file");
        fs_remove("hardened/etc/sudoers.d/pipe");

        fs_mode("hardened/etc/sudoers.d", 0775);
        TREE("hardened", "P 17F", HG_SUDOERS,
             "/etc/sudoers.d/: writable by its group (mode 0775, uid 0, gid 0)");
        fs_mode("hardened/etc/sudoers.d", 0755);
        fs_mode("hardened/etc", 0775);
        TREE("hardened", "P 4F 17F 19F 23F 26F 33F", HG_SUDOERS,
             "/etc/: writable by its group (mode 0775, uid 0, gid 0)");
        fs_mode("hardened/etc", 0755);
    }

    fs_dir("hardened/usr/etc");
    fs_file("hardened/usr/etc/sudoers", "@include %h\n");
    CHANGE(SUDOERS, NULL, "P 17E", SUDO_RULE,
           "!/usr/etc/sudoers:1: an include with the host name is not supported");
    TREE("hardened", "P", SUDO_RULE, ""); /* the one in /etc is used instead */
    fs_remove("hardened/usr/etc/sudoers");
    fs_remove("hardened/usr/etc");
}

/* `count` times `piece` between the other two, in `path` of "hardened". */
static void check_long(const char *path, const char *before, const char *piece, size_t count,
                       const char *after, const char *letters, size_t rule, const char *detail,
                       int line)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, before);
    for (size_t i = 0; i < count; i++) {
        hg_buf_str(&text, piece);
    }
    hg_buf_str(&text, after);
    check_change(path, text.data, letters, rule, detail, line);
    hg_buf_free(&text);
}

#define LONG(path, before, piece, count, after, letters, rule, detail)                            \
    check_long(path, before, piece, count, after, letters, rule, detail, __LINE__)
#define SSH_ERRORS "P 4E 5E 6E 7E 16E 25E 34E"

/* Each of these took minutes or gigabytes. */
static void test_slow_includes(void)
{
    fs_file("hardened/etc/ssh/safe.conf",
            "PasswordAuthentication no\nAllowTcpForwarding no\nMaxAuthTries 4\n" TIMES);
    LONG(SUDOERS, "@include /", "./", 2047, "x\n", "P 17E", SUDO_RULE,
         "!/etc/sudoers:1: an include with a path that is too long");
    LONG(SUDOERS, "@include /", "./", 2046, "ab\n", "P", SUDO_RULE, ""); /* 4095 bytes */
    LONG(SSHD, "Include /", "./", 2048, "x\n", SSH_ERRORS, HG_SSH_ROOT,
         "!/etc/ssh/sshd_config:1: Include of a path that is not supported");
    LONG(SSHD, SAFE "Include /etc/", "?", 255, "\n", "P", HG_SSH_ROOT, "");
    LONG(SSHD, SAFE "Include /etc/", "?", 256, "\n", SSH_ERRORS, HG_SSH_ROOT,
         "!/etc/ssh/sshd_config:2: Include with a wildcard in a name that is too long");

    /* The names of a directory count again each time that it is included. */
    fs_dir("hardened/many");
    for (int i = 0; i < 101; i++) {
        char name[32];

        snprintf(name, sizeof(name), "hardened/many/%d", i);
        fs_dir(name);
    }
    LONG(SUDOERS, "", "@includedir /many\n", 99, "", "P", SUDO_RULE, "");
    LONG(SUDOERS, "", "@includedir /many\n", 100, "", "P 17E", SUDO_RULE,
         "!/many/: too many included files");
    LONG(SSHD, SAFE, "Include /many/x*\n", 99, "", "P", HG_SSH_ROOT, "");
    LONG(SSHD, SAFE, "Include /many/x*\n", 100, "", SSH_ERRORS, HG_SSH_ROOT,
         "!/many/: too many included files");
    for (int i = 0; i < 101; i++) {
        char name[32];

        snprintf(name, sizeof(name), "hardened/many/%d", i);
        fs_remove(name);
    }
    fs_remove("hardened/many");
    fs_remove("hardened/etc/ssh/safe.conf");
}

/*
 * One file is bad for its text and the other for its mode, and another process puts now one and
 * now the other in the same place. No audit may take the text of one and the mode of the other.
 */
static void test_swapped_file(void)
{
    static const char *const NAMES[] = {"text", "mode"};
    size_t passed = 0;
    char *before = fs_read("hardened/" SUDOERS);
    pid_t child;

    if (geteuid() != 0) { /* without root, HG017 always fails for the owner */
        free(before);
        return;
    }
    fs_file("text", "a ALL=NOPASSWD: ALL\n");
    fs_file("mode", "a ALL=ALL\n");
    fs_mode("mode", 0666);
    CHECK(link("text", "next") == 0 && rename("next", "hardened/" SUDOERS) == 0);
    child = fork();
    if (child == 0) {
        for (size_t i = 1;; i++) {
            if (link(NAMES[i % 2], "next") != 0 || rename("next", "hardened/" SUDOERS) != 0) {
                _exit(1);
            }
        }
    }
    CHECK(child > 0);
    for (int i = 0; i < 300; i++) {
        struct hg_report report;

        audit_tree("hardened", &report);
        passed += report.results[HG_SUDOERS].status == HG_PASS ? 1U : 0U;
        hg_report_free(&report);
    }
    CHECK_NUMBER(passed, 0);
    CHECK(kill(child, SIGKILL) == 0 && waitpid(child, NULL, 0) == child);
    fs_remove("text");
    fs_remove("mode");
    remove("next"); /* if it was between the two calls */
    fs_remove("hardened/" SUDOERS);
    fs_file("hardened/" SUDOERS, before);
    free(before);
}

#define PASSWD "etc/passwd"
#define ROOT_LINE "root:x:0:0:root:/root:/bin/bash\n"

static void test_accounts(void)
{
    CHANGE(PASSWD, NULL, "P 18S 31S", HG_ACCOUNTS, "");
    CHANGE(PASSWD, "", "P", HG_ACCOUNTS, "");
    CHANGE(PASSWD, ROOT_LINE "a:x:0:0::/:/bin/sh\n", "P 18F 31F", HG_ACCOUNTS,
           "/etc/passwd:2: a has UID 0");
    CHANGE(PASSWD, ROOT_LINE "a:x:0:0::/:/bin/sh\n+\n", "P 18F 31F", HG_ACCOUNTS,
           "/etc/passwd:2: a has UID 0!/etc/passwd:3: NIS entries are not supported");
    CHANGE(PASSWD, "root::0:0::/root:/bin/sh\n", "P 18F", HG_ACCOUNTS,
           "/etc/passwd:1: root has no password");
    CHANGE(PASSWD, ROOT_LINE "+@staff::::::\n", "P 18E 31E", HG_ACCOUNTS,
           "!/etc/passwd:2: NIS entries are not supported");
    fs_mode("hardened/etc/passwd", 0);
    if (geteuid() != 0) {
        TREE("hardened", "P 18E 31E", HG_ACCOUNTS, "!/etc/passwd: Permission denied");
        TREE("hardened", "P 18E 31E", HG_SYSTEM_SHELLS, "!/etc/passwd: Permission denied");
    }
    fs_mode("hardened/etc/passwd", 0644);
    PLACES("weak", HG_ACCOUNTS, "/etc/passwd:2|/etc/passwd:3|/etc/passwd:4");

    TREE("weak", "F", HG_SYSTEM_SHELLS,
         "/etc/passwd:2: toor has the login shell /bin/sh|"
         "/etc/passwd:6: backup has the login shell /bin/bash");
    PLACES("weak", HG_SYSTEM_SHELLS, "/etc/passwd:2|/etc/passwd:6");
    CHANGE(PASSWD, ROOT_LINE "a:x:999:999::/:/bin/sh\nb:x:1000:1000::/:/bin/sh\n", "P 31F",
           HG_SYSTEM_SHELLS, "/etc/passwd:2: a has the login shell /bin/sh");
    CHANGE(PASSWD, ROOT_LINE "a:x:1:1\n-b\n", "P 18E 31F", HG_SYSTEM_SHELLS,
           "/etc/passwd:2: a has no shell, so it gets /bin/sh!"
           "/etc/passwd:3: NIS entries are not supported");
}

static void test_account_files(void)
{
    static const char GSHADOW[] = "hardened/etc/gshadow";

    if (geteuid() != 0) {
        return;
    }
    TREE("weak", "F", HG_ACCOUNT_FILES,
         "/etc/group: writable by its group (mode 0664, uid 0, gid 0)|"
         "/etc/gshadow: open to every user (mode 0644, uid 0, gid 0)");
    fs_mode("hardened/etc/passwd", 0646);
    TREE("hardened", "P 12F 23F", HG_ACCOUNT_FILES,
         "/etc/passwd: writable by every user (mode 0646, uid 0, gid 0)");
    fs_mode("hardened/etc/passwd", 0644);
    CHECK(chown("hardened/etc/group", 1000, 0) == 0);
    TREE("hardened", "P 23F", HG_ACCOUNT_FILES,
         "/etc/group: not owned by root (mode 0644, uid 1000, gid 0)");
    CHECK(chown("hardened/etc/group", 0, 0) == 0);

    /* Nobody else may read this one, and its group only if it is the one of the passwords. */
    fs_mode(GSHADOW, 0644);
    TREE("hardened", "P 23F", HG_ACCOUNT_FILES,
         "/etc/gshadow: open to every user (mode 0644, uid 0, gid 42)");
    fs_mode(GSHADOW, 0640);
    CHECK(chown(GSHADOW, 0, 1000) == 0);
    TREE("hardened", "P 23F", HG_ACCOUNT_FILES,
         "/etc/gshadow: readable by a group other than root or shadow (mode 0640, uid 0, "
         "gid 1000)");
    fs_mode(GSHADOW, 0600);
    TREE("hardened", "P", HG_ACCOUNT_FILES, "");
    fs_remove(GSHADOW); /* not every system has it */
    TREE("hardened", "P", HG_ACCOUNT_FILES, "");

    /* A link counts by its target and by the way to it, and has to lead to a file. */
    fs_link("none", GSHADOW);
    TREE("hardened", "P 23E", HG_ACCOUNT_FILES, "!/etc/gshadow: dangling symbolic link");
    fs_remove(GSHADOW);
    fs_fifo(GSHADOW);
    TREE("hardened", "P 23E", HG_ACCOUNT_FILES, "!/etc/gshadow: not a regular file");
    fs_remove(GSHADOW);
    fs_dir("hardened/opt");
    fs_file("hardened/opt/file", "root:*::\nadm:*::\nshadow:*::\n");
    fs_mode("hardened/opt/file", 0600);
    fs_link("/opt/file", GSHADOW);
    TREE("hardened", "P", HG_ACCOUNT_FILES, "");
    CHECK(chown("hardened/opt", 1000, 0) == 0);
    TREE("hardened", "P 23F", HG_ACCOUNT_FILES,
         "/etc/gshadow: goes through a directory not owned by root (mode 0755, uid 1000, gid 0)");
    fs_remove(GSHADOW);
    CHECK(rename("hardened/opt/file", GSHADOW) == 0);
    fs_remove("hardened/opt");
    fs_mode(GSHADOW, 0640);
    CHECK(chown(GSHADOW, 0, 42) == 0);
}

#define KEY "hardened/etc/ssh/ssh_host_ed25519_key"

static void test_host_keys(void)
{
    struct hg_report report;

    if (geteuid() != 0) {
        fs_mode("hardened/etc/ssh", 0);
        audit_tree("hardened", &report);
        check_result(&report, HG_HOST_KEYS, "!/etc/ssh/: Permission denied", __LINE__);
        hg_report_free(&report);
        fs_mode("hardened/etc/ssh", 0755);
        return;
    }
    TREE("weak", "F", HG_HOST_KEYS,
         "/etc/ssh/ssh_host_rsa_key: open to every user (mode 0644, uid 0, gid 0)");
    fs_mode(KEY, 0640); /* sshd does not use it like this */
    TREE("hardened", "P 33F", HG_HOST_KEYS,
         "/etc/ssh/ssh_host_ed25519_key: readable by a group other than ssh_keys (mode 0640, "
         "uid 0, gid 0)");
    CHECK(chown(KEY, 0, 101) == 0);
    CHANGE("etc/group", "shadow:x:42:\nssh_keys:x:101:\n", "P", HG_HOST_KEYS, "");
    CHANGE("etc/group", "shadow:x:42:\nssh_keys:x:102:\n", "P 33F", HG_HOST_KEYS,
           "/etc/ssh/ssh_host_ed25519_key: readable by a group other than ssh_keys (mode 0640, "
           "uid 0, gid 101)");
    /* Without knowing the group, the key is not right either. */
    CHECK(rename("hardened/etc/group", "group") == 0);
    fs_dir("hardened/etc/group");
    audit_tree("hardened", &report);
    check_result(&report, HG_HOST_KEYS,
                 "/etc/ssh/ssh_host_ed25519_key: readable by a group other than ssh_keys (mode "
                 "0640, uid 0, gid 101)!/etc/group: not a regular file", __LINE__);
    hg_report_free(&report);
    fs_remove("hardened/etc/group");
    CHECK(rename("group", "hardened/etc/group") == 0);
    CHECK(chown(KEY, 1000, 0) == 0);
    fs_mode(KEY, 0600);
    TREE("hardened", "P 33F", HG_HOST_KEYS,
         "/etc/ssh/ssh_host_ed25519_key: not owned by root (mode 0600, uid 1000, gid 0)");
    CHECK(chown(KEY, 0, 0) == 0);

    /* Without one, or with names that sshd-keygen does not use. */
    CHECK(rename(KEY, "key") == 0);
    fs_file("hardened/etc/ssh/ssh_host_key_old", "");
    fs_file("hardened/etc/ssh/my_ssh_host_rsa_key", "");
    TREE("hardened", "P 33S", HG_HOST_KEYS, "");
    fs_remove("hardened/etc/ssh/ssh_host_key_old");
    fs_remove("hardened/etc/ssh/my_ssh_host_rsa_key");

    /* A link counts by its target and by the way to it, and has to lead to a file. */
    fs_link("none", KEY);
    TREE("hardened", "P 33E", HG_HOST_KEYS,
         "!/etc/ssh/ssh_host_ed25519_key: dangling symbolic link");
    fs_remove(KEY);
    fs_fifo(KEY);
    TREE("hardened", "P 33E", HG_HOST_KEYS, "!/etc/ssh/ssh_host_ed25519_key: not a regular file");
    fs_remove(KEY);
    fs_dir("hardened/opt");
    CHECK(rename("key", "hardened/opt/key") == 0);
    fs_link("/opt/key", KEY);
    TREE("hardened", "P", HG_HOST_KEYS, "");
    CHECK(chown("hardened/opt", 1000, 0) == 0);
    TREE("hardened", "P 33F", HG_HOST_KEYS,
         "/etc/ssh/ssh_host_ed25519_key: goes through a directory not owned by root (mode 0755, "
         "uid 1000, gid 0)");
    fs_remove(KEY);
    CHECK(rename("hardened/opt/key", KEY) == 0);
    fs_remove("hardened/opt");

    /* The name can be anything that fits. */
    fs_file("hardened/etc/ssh/ssh_host_\n\x1b[2J_key", "");
    TREE("hardened", "P 33F", HG_HOST_KEYS,
         "/etc/ssh/ssh_host_\n\x1b[2J_key: open to every user (mode 0644, uid 0, gid 0)");
    fs_remove("hardened/etc/ssh/ssh_host_\n\x1b[2J_key");
}

#define ROOT_MODE " (mode 0755, uid 1000, gid 0)"
#define NOT_OWNED "goes through a directory not owned by root" ROOT_MODE

#define CRONTAB "etc/crontab"
/* Without root, the evidence has the owner of every file. */
#define CRON_RULE (geteuid() == 0 ? HG_CRON : HG_RULES)

static void test_cron(void)
{
    static const char *const DIRS[] = {"cron.d", "cron.daily", "cron.hourly", "cron.monthly",
                                       "cron.weekly", "cron.yearly"};
    static const char *const FILES[] = {"job", "clean", "", "", "", ""};

    TREE("ssh-include", INCLUDED, HG_CRON, "");
    CHANGE(CRONTAB, NULL, "P", CRON_RULE, "");
    CHECK(rename("hardened/etc/cron.daily", "hardened/etc/other") == 0);
    fs_link("nothing", "hardened/etc/cron.daily");
    TREE("hardened", "P 19E", CRON_RULE, "!/etc/cron.daily/: dangling symbolic link");
    fs_remove("hardened/etc/cron.daily");
    fs_file("hardened/etc/cron.daily", ""); /* not a directory */
    TREE("hardened", "P", CRON_RULE, "");
    fs_remove("hardened/etc/cron.daily");
    CHECK(rename("hardened/etc/other", "hardened/etc/cron.daily") == 0);
    fs_link("nothing", "hardened/etc/cron.d/link");
    TREE("hardened", "P 19E", CRON_RULE, "!/etc/cron.d/link: dangling symbolic link");
    fs_remove("hardened/etc/cron.d/link");

    if (geteuid() != 0) {
        fs_mode("hardened/etc/cron.d", 0);
        TREE("hardened", "P 12E 19F", HG_RULES, "");
        fs_mode("hardened/etc/cron.d", 0755);
        return;
    }
    fs_mode("hardened/" CRONTAB, 0664);
    TREE("hardened", "P 19F", HG_CRON,
         "/etc/crontab: writable by its group (mode 0664, uid 0, gid 0)");
    fs_mode("hardened/" CRONTAB, 0600);
    TREE("hardened", "P", HG_CRON, "");
    fs_mode("hardened/" CRONTAB, 0646);
    TREE("hardened", "P 12F 19F", HG_CRON,
         "/etc/crontab: writable by every user (mode 0646, uid 0, gid 0)");
    fs_mode("hardened/" CRONTAB, 0644);

    fs_file("hardened/etc/anacrontab", "");
    TREE("hardened", "P", HG_CRON, "");
    CHECK(chown("hardened/etc/anacrontab", 1000, 0) == 0);
    TREE("hardened", "P 19F", HG_CRON,
         "/etc/anacrontab: not owned by root (mode 0644, uid 1000, gid 0)");
    fs_remove("hardened/etc/anacrontab");

    /* Each of the directories, and what is inside. */
    for (size_t i = 0; i < sizeof(DIRS) / sizeof(DIRS[0]); i++) {
        struct hg_buf dir = {0};
        struct hg_buf file = {0};
        struct hg_buf detail = {0};

        hg_buf_str(&dir, "hardened/etc/");
        hg_buf_str(&dir, DIRS[i]);
        hg_buf_str(&file, dir.data);
        hg_buf_str(&file, "/");
        hg_buf_str(&file, FILES[i][0] == '\0' ? "a.b~" : FILES[i]);
        if (FILES[i][0] == '\0') {
            fs_dir(dir.data);
            fs_file(file.data, "");
        }
        CHECK(chown(file.data, 1000, 0) == 0);
        fs_mode(dir.data, 0775);
        hg_buf_str(&detail, file.data + strlen("hardened"));
        hg_buf_str(&detail, ": not owned by root (mode 0644, uid 1000, gid 0)");
        {
            struct hg_buf whole = {0};

            hg_buf_str(&whole, dir.data + strlen("hardened"));
            hg_buf_str(&whole, "/: writable by its group (mode 0775, uid 0, gid 0)|");
            hg_buf_str(&whole, detail.data);
            TREE("hardened", "P 19F", HG_CRON, whole.data);
            hg_buf_free(&whole);
        }
        fs_mode(dir.data, 0755);
        TREE("hardened", "P 19F", HG_CRON, detail.data);
        CHECK(chown(file.data, 0, 0) == 0);
        TREE("hardened", "P", HG_CRON, "");
        if (FILES[i][0] == '\0') {
            fs_remove(file.data);
            fs_remove(dir.data);
        }
        hg_buf_free(&dir);
        hg_buf_free(&file);
        hg_buf_free(&detail);
    }

    /* A job can be a link, and then its target counts, and the way to it. */
    fs_dir("hardened/opt");
    fs_file("hardened/opt/run", "");
    fs_link("/opt/run", "hardened/etc/cron.daily/link");
    TREE("hardened", "P", HG_CRON, "");
    fs_mode("hardened/opt/run", 0775);
    TREE("hardened", "P 19F", HG_CRON,
         "/etc/cron.daily/link: writable by its group (mode 0775, uid 0, gid 0)");
    fs_mode("hardened/opt/run", 0755);
    CHECK(chown("hardened/opt", 1000, 0) == 0);
    TREE("hardened", "P 19F", HG_CRON, "/etc/cron.daily/link: " NOT_OWNED);
    fs_mode("hardened/etc", 0775); /* two of them, and a baseline can have only one */
    TREE("hardened", "P 4F 17F 19F 23F 26F 33F", HG_CRON,
         "/etc/cron.daily/link: " NOT_OWNED "|/etc/crontab: goes through a directory that others "
         "can write to (mode 0775, uid 0, gid 0)");
    fs_mode("hardened/etc", 0755);
    fs_remove("hardened/etc/cron.daily/link");
    fs_remove("hardened/opt/run");
    fs_remove("hardened/opt");

    /* What is not a file does not run. */
    fs_fifo("hardened/etc/cron.daily/pipe");
    CHECK(chown("hardened/etc/cron.daily/pipe", 1000, 0) == 0);
    fs_dir("hardened/etc/cron.daily/sub");
    fs_mode("hardened/etc/cron.daily/sub", 0775);
    TREE("hardened", "P", HG_CRON, "");
    fs_remove("hardened/etc/cron.daily/pipe");
    fs_remove("hardened/etc/cron.daily/sub");
}

/* A chain of 39 links of 1600 steps, for 30 names: with 10,000 names it took hours. */
static void test_slow_links(void)
{
    struct hg_report report;
    struct hg_buf name = {0};
    struct hg_buf target = {0};

    fs_dir("hardened/l");
    fs_dir("hardened/l/d");
    fs_file("hardened/l/39", "");
    for (unsigned i = 0; i < 69; i++) {
        hg_buf_str(&name, i < 39 ? "hardened/l/" : "hardened/etc/cron.daily/");
        hg_buf_uint(&name, i);
        hg_buf_str(&target, i < 39 ? "" : "/l/");
        for (unsigned j = 0; i < 39 && j < 800; j++) {
            hg_buf_str(&target, "d/../");
        }
        hg_buf_uint(&target, i < 39 ? i + 1 : 0);
        fs_link(target.data, name.data);
        hg_buf_free(&target);
        hg_buf_free(&name);
    }
    audit_tree("hardened", &report);
    CHECK(report.results[HG_CRON].errors.len > 0 && report.results[HG_CRON].errors.len < 30);
    for (size_t i = 0; i < report.results[HG_CRON].errors.len; i++) {
        CHECK(strstr(report.results[HG_CRON].errors.items[i].text,
                     ": too many steps through symbolic links") != NULL);
    }
    CHECK(!hg_complete(&report));
    hg_report_free(&report);
    for (unsigned i = 0; i < 69; i++) {
        hg_buf_str(&name, i < 39 ? "hardened/l/" : "hardened/etc/cron.daily/");
        hg_buf_uint(&name, i);
        fs_remove(name.data);
        hg_buf_free(&name);
    }
    fs_remove("hardened/l/39");
    fs_remove("hardened/l/d");
    fs_remove("hardened/l");
}

/* Each job is a link into a directory of another user. */
static void test_many_ways(void)
{
    struct hg_report report;
    struct hg_buf name = {0};

    if (geteuid() != 0) {
        return;
    }
    fs_dir("hardened/w");
    for (unsigned i = 0; i < 1001; i++) {
        struct hg_buf job = {0};

        hg_buf_str(&name, "hardened/w/");
        hg_buf_uint(&name, 1000 + i);
        fs_dir(name.data);
        CHECK(chown(name.data, 1000, 0) == 0);
        hg_buf_str(&job, "hardened/etc/cron.daily/");
        hg_buf_uint(&job, 1000 + i);
        hg_buf_str(&name, "/job");
        fs_file(name.data, "");
        fs_link(name.data + strlen("hardened"), job.data);
        hg_buf_free(&job);
        hg_buf_free(&name);
    }
    audit_tree("hardened", &report);
    CHECK_NUMBER(report.results[HG_CRON].evidence.len, 1000);
    check_result(&(struct hg_report){.results[0].errors = report.results[HG_CRON].errors}, 0,
                 "!/etc/cron.daily/2000: too many directories that others can change",
                 __LINE__);
    hg_report_free(&report);
    for (unsigned i = 0; i < 1001; i++) {
        hg_buf_str(&name, "hardened/etc/cron.daily/");
        hg_buf_uint(&name, 1000 + i);
        fs_remove(name.data);
        hg_buf_free(&name);
        hg_buf_str(&name, "hardened/w/");
        hg_buf_uint(&name, 1000 + i);
        hg_buf_str(&name, "/job");
        fs_remove(name.data);
        name.data[name.len - 4] = '\0';
        fs_remove(name.data);
        hg_buf_free(&name);
    }
    fs_remove("hardened/w");
}

#define LOGIN "etc/login.defs"

static void test_umask(void)
{
    CHANGE(LOGIN, "UMASK 022\n", "P 22F", HG_UMASK, "/etc/login.defs:1: UMASK 022");
    CHANGE(LOGIN, "#UMASK 027\n", "P 22F", HG_UMASK, "UMASK is not set (default: 022)");
    CHANGE(LOGIN, "UMASK x\n", "P 22E", HG_UMASK,
           "!/etc/login.defs:1: UMASK is not an octal number up to 0777");
    CHANGE(LOGIN, NULL, "P 22S", HG_UMASK, "");
    /* The one of openSUSE, used while the other does not exist. */
    fs_dir("hardened/usr/etc");
    fs_file("hardened/usr/etc/login.defs", "UMASK 022\n");
    TREE("hardened", "P", HG_UMASK, "");
    CHANGE(LOGIN, NULL, "P 22F", HG_UMASK, "/usr/etc/login.defs:1: UMASK 022");
    fs_remove("hardened/usr/etc/login.defs");
    fs_remove("hardened/usr/etc");
    fs_mode("hardened/" LOGIN, 0);
    if (geteuid() != 0) {
        TREE("hardened", "P 22E", HG_UMASK, "!/etc/login.defs: Permission denied");
    }
    fs_mode("hardened/" LOGIN, 0644);
    PLACES("weak", HG_UMASK, "/etc/login.defs:2");
}

#define MOUNTS "proc/mounts"
#define ROOT_MOUNT "/dev/vda1 / ext4 rw,relatime 0 0\n"
#define SAFE_TMP "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\n"
#define WEAK_TMP "tmpfs /tmp tmpfs rw 0 0\n"

static void test_mounts(void)
{
    TREE("weak", "F", HG_MOUNTS,
         "/dev/shm: mounted without noexec|/tmp: mounted without noexec, nosuid, nodev");
    PLACES("weak", HG_MOUNTS, "/dev/shm|/tmp");
    /* A directory of the root file system has no options of its own. */
    CHANGE(MOUNTS, ROOT_MOUNT, "P 20S", HG_MOUNTS, "");
    CHANGE(MOUNTS, ROOT_MOUNT SAFE_TMP, "P", HG_MOUNTS, "");
    CHANGE(MOUNTS, NULL, "P 20S", HG_MOUNTS, "");
    CHANGE(MOUNTS, "tmpfs /dev/shm tmpfs rw,nosuid,noexec 0 0\n", "P 20F", HG_MOUNTS,
           "/dev/shm: mounted without nodev");
    /* The one on top is the last one. */
    CHANGE(MOUNTS, SAFE_TMP WEAK_TMP, "P 20F", HG_MOUNTS,
           "/tmp: mounted without noexec, nosuid, nodev");
    CHANGE(MOUNTS, WEAK_TMP SAFE_TMP, "P", HG_MOUNTS, "");
    /* What is not understood could be one of the two. */
    CHANGE(MOUNTS, SAFE_TMP "x\n", "P 20E", HG_MOUNTS,
           "!/proc/mounts:2: not in the format of the kernel");
    CHANGE(MOUNTS, "x\n" WEAK_TMP, "P 20F", HG_MOUNTS,
           "/tmp: mounted without noexec, nosuid, nodev!"
           "/proc/mounts:1: not in the format of the kernel");

    /* On a running system it is a link. */
    CHECK(rename("hardened/" MOUNTS, "hardened/proc/real") == 0);
    fs_link("real", "hardened/" MOUNTS);
    TREE("hardened", "P", HG_MOUNTS, "");
    fs_remove("hardened/" MOUNTS);
    fs_dir("hardened/" MOUNTS);
    TREE("hardened", "P 20E", HG_MOUNTS, "!/proc/mounts: not a regular file");
    fs_remove("hardened/" MOUNTS);
    CHECK(rename("hardened/proc/real", "hardened/" MOUNTS) == 0);
}

/* The files belong to root, but not every directory that leads to them. */
static void test_ways(void)
{
    if (geteuid() != 0) {
        return;
    }
    CHECK(chown("hardened/etc", 1000, 0) == 0);
    TREE("hardened", "P 4F 17F 19F 23F 26F 33F", HG_SSHD_FILE, "/etc/ssh/: " NOT_OWNED);
    TREE("hardened", "P 4F 17F 19F 23F 26F 33F", HG_SUDOERS, "/etc/: not owned by root" ROOT_MODE);
    TREE("hardened", "P 4F 17F 19F 23F 26F 33F", HG_CRON, "/etc/crontab: " NOT_OWNED);
    CHECK(chown("hardened/etc", 0, 0) == 0);

    fs_dir("hardened/home");
    fs_dir("hardened/home/u");
    fs_dir("hardened/home/u/d");
    CHECK(rename("hardened/" SSHD, "hardened/home/u/d/ssh") == 0);
    CHECK(rename("hardened/" SUDOERS, "hardened/home/u/d/sudo") == 0);
    fs_link("/home/u/d/ssh", "hardened/" SSHD);
    fs_link("../home/u/d/sudo", "hardened/" SUDOERS);
    TREE("hardened", "P", HG_RULES, "");
    CHECK(chown("hardened/home/u", 1000, 0) == 0);
    TREE("hardened", "P 4F 17F", HG_SSHD_FILE, "/etc/ssh/sshd_config: " NOT_OWNED);
    TREE("hardened", "P 4F 17F", HG_SUDOERS, "/etc/sudoers: " NOT_OWNED);
    CHECK(chown("hardened/home/u", 0, 0) == 0);
    fs_mode("hardened/home", 0775);
    TREE("hardened", "P 4F 17F", HG_SUDOERS,
         "/etc/sudoers: goes through a directory that others can write to (mode 0775, uid 0, "
         "gid 0)");
    fs_mode("hardened/home", 01777); /* there, nobody else can replace what belongs to root */
    TREE("hardened", "P", HG_RULES, "");
    fs_mode("hardened/home", 0755);
    fs_remove("hardened/" SSHD);
    fs_remove("hardened/" SUDOERS);
    CHECK(rename("hardened/home/u/d/ssh", "hardened/" SSHD) == 0);
    CHECK(rename("hardened/home/u/d/sudo", "hardened/" SUDOERS) == 0);
    fs_remove("hardened/home/u/d");
    fs_remove("hardened/home/u");
    fs_remove("hardened/home");

    /* The directory of the other sshd_config counts too. */
    fs_dir("hardened/usr/etc");
    fs_dir("hardened/usr/etc/ssh");
    CHECK(rename("hardened/" SSHD, "ssh") == 0);
    fs_file("hardened/usr/etc/ssh/sshd_config",
            "PasswordAuthentication no\nAllowTcpForwarding no\nMaxAuthTries 4\n" TIMES);
    CHECK(chown("hardened/usr/etc/ssh", 1000, 0) == 0);
    TREE("hardened", "P 4F", HG_SSHD_FILE, "/usr/etc/ssh/: not owned by root" ROOT_MODE);
    /* And also the one where someone could add a sshd_config that is used before it. */
    CHECK(chown("hardened/usr/etc/ssh", 0, 0) == 0);
    CHECK(chown("hardened/etc/ssh", 1000, 0) == 0);
    TREE("hardened", "P 4F 33F", HG_SSHD_FILE, "/etc/ssh/: not owned by root" ROOT_MODE);
    CHECK(chown("hardened/etc/ssh", 0, 0) == 0);

    /* A directory included without any file yet. */
    fs_dir("hardened/usr/etc/ssh/d");
    fs_mode("hardened/usr/etc/ssh/d", 0775);
    fs_file("hardened/usr/etc/ssh/sshd_config",
            "Include /usr/etc/ssh/d/*.conf\nPasswordAuthentication no\nAllowTcpForwarding no\n"
            "MaxAuthTries 4\n" TIMES);
    TREE("hardened", "P 4F", HG_SSHD_FILE,
         "/usr/etc/ssh/d/: writable by its group (mode 0775, uid 0, gid 0)");
    fs_remove("hardened/usr/etc/ssh/d");
    fs_remove("hardened/usr/etc/ssh/sshd_config");
    CHECK(rename("ssh", "hardened/" SSHD) == 0);
    fs_remove("hardened/usr/etc/ssh");
    fs_remove("hardened/usr/etc");
}

static void test_permission_rules(void)
{
    static const char STRANGE[] = "hardened/etc/a\x1b[2J\"\\\n\xff";
    struct hg_report report;

    if (geteuid() == 0) {
        fs_mode("hardened/etc/shadow", 0644);
        TREE("hardened", "P 3F", HG_SHADOW,
             "/etc/shadow: open to every user (mode 0644, uid 0, gid 42)");
        fs_mode("hardened/etc/shadow", 0640);
        CHANGE("etc/group", "root:x:0:\n", "P 3F 23F", HG_SHADOW,
               "/etc/shadow: readable by a group other than root or shadow (mode 0640, uid 0, "
               "gid 42)");
        CHANGE("etc/group", NULL, "P 3F 23F", HG_SHADOW,
               "/etc/shadow: readable by a group other than root or shadow (mode 0640, uid 0, "
               "gid 42)");

        CHECK(rename("hardened/etc/shadow", "shadow") == 0);
        fs_dir("hardened/etc/shadow");
        TREE("hardened", "P 3E", HG_SHADOW, "!/etc/shadow: not a regular file");
        fs_remove("hardened/etc/shadow");
        CHECK(rename("shadow", "hardened/etc/shadow") == 0);

        /* The files that sshd_config includes count too. */
        fs_mode("hardened/etc/ssh/sshd_config.d/10-hardening.conf", 0664);
        TREE("hardened", "P 4F", HG_SSHD_FILE,
             "/etc/ssh/sshd_config.d/10-hardening.conf: writable by its group (mode 0664, uid 0, "
             "gid 0)");
        fs_mode("hardened/etc/ssh/sshd_config.d/10-hardening.conf", 0644);
        /* And so do the directories, where a file can be replaced or added. */
        fs_mode("hardened/etc/ssh/sshd_config.d", 0775);
        TREE("hardened", "P 4F", HG_SSHD_FILE,
             "/etc/ssh/sshd_config.d/: writable by its group (mode 0775, uid 0, gid 0)");
        fs_mode("hardened/etc/ssh/sshd_config.d", 0755);
        fs_mode("ssh-include/etc/crypto", 0775);
        TREE("ssh-include", "S 4F 5F 6F 7F 12P 16F 23P 25F 30P 34P", HG_SSHD_FILE,
             "/etc/crypto/: writable by its group (mode 0775, uid 0, gid 0)|"
             "/etc/ssh/sshd_config.d/15-link.conf: goes through a directory that others can "
             "write to (mode 0775, uid 0, gid 0)");
        fs_mode("ssh-include/etc/crypto", 0755);
        CHECK(chown("hardened/etc/ssh", 1234, 0) == 0);
        TREE("hardened", "P 4F 33F", HG_SSHD_FILE,
             "/etc/ssh/: not owned by root (mode 0755, uid 1234, gid 0)");
        CHECK(chown("hardened/etc/ssh", 0, 0) == 0);
        CHECK(chown("hardened/etc/ssh/sshd_config", 1234, 0) == 0);
        TREE("hardened", "P 4F", HG_SSHD_FILE,
             "/etc/ssh/sshd_config: not owned by root (mode 0644, uid 1234, gid 0)");
        CHECK(chown("hardened/etc/ssh/sshd_config", 0, 0) == 0);
    } else {
        /* /etc/shadow is judged without opening it; sshd_config has to be read. */
        fs_mode("hardened/etc/shadow", 0);
        fs_mode("hardened/etc/ssh/sshd_config", 0);
        fs_mode("hardened/etc/sudoers.d", 0);
        audit_tree("hardened", &report);
        check_letters(&report, "P 3F 4F 5E 6E 7E 12E 16E 25E 34E", __LINE__);
        check_result(&report, HG_SSH_ROOT, "!/etc/ssh/sshd_config: Permission denied", __LINE__);
        CHECK_NUMBER(report.results[HG_SHADOW].errors.len, 0);
        CHECK_NUMBER(report.results[HG_SUDOERS].errors.len, 1);
        CHECK(!hg_complete(&report));
        hg_report_free(&report);
        fs_mode("hardened/etc/sudoers.d", 0755);
        fs_mode("hardened/etc/ssh/sshd_config", 0644);
        fs_mode("hardened/etc/shadow", 0640);
    }

    fs_mode("hardened/usr/bin/tool", 0757);
    TREE("hardened", "P 12F", HG_WORLD_WRITABLE, "/usr/bin/tool (mode 0757)");
    fs_mode("hardened/usr/bin/tool", 0755);
    fs_mode("hardened/usr/bin", 01777); /* the sticky bit does not stop new files */
    TREE("hardened", "P 12F", HG_WORLD_WRITABLE, "/usr/bin (mode 1777)");
    fs_mode("hardened/usr/bin", 0755);
    fs_mode("hardened", 0777);
    TREE("hardened", "P 4F 12F 17F 19F 23F 26F 33F", HG_WORLD_WRITABLE, "/ (mode 0777)");
    fs_mode("hardened", 0755);

    /* A link has mode 0777 and means nothing; /bin is /usr/bin, and is not listed twice. */
    fs_link("usr/bin", "hardened/bin");
    fs_link("tool", "hardened/usr/bin/link");
    TREE("hardened", "P", HG_WORLD_WRITABLE, "");
    fs_mode("hardened/usr/bin/tool", 0757);
    TREE("hardened", "P 12F", HG_WORLD_WRITABLE, "/usr/bin/tool (mode 0757)");
    fs_mode("hardened/usr/bin/tool", 0755);
    fs_remove("hardened/usr/bin/link");
    fs_remove("hardened/bin");

    /* Any byte but `/` and NUL can be in a name. */
    fs_file(STRANGE, "");
    fs_mode(STRANGE, 0666);
    TREE("hardened", "P 12F", HG_WORLD_WRITABLE, "/etc/a\x1b[2J\"\\\n\xff (mode 0666)");
    fs_remove(STRANGE);
}

/* Each critical path with a file that anyone can change, and another one a level below. */
static void test_critical_paths(void)
{
    static const char *const DIRS[] = {
        "", "/etc", "/usr", "/usr/bin", "/usr/sbin", "/usr/local", "/usr/local/bin",
        "/usr/local/sbin", "/usr/lib", "/usr/lib/systemd", "/usr/lib/systemd/system", "/bin",
        "/sbin", "/lib", "/lib/systemd", "/lib/systemd/system",
        "/boot",
    };

    for (size_t i = 0; i < sizeof(DIRS) / sizeof(DIRS[0]); i++) {
        static const char *const NAMES[] = {"", "/file", "/sub", "/sub/low"};

        for (size_t j = 0; j < sizeof(NAMES) / sizeof(NAMES[0]); j++) {
            struct hg_buf path = {0};

            hg_buf_str(&path, "paths");
            hg_buf_str(&path, DIRS[i]);
            hg_buf_str(&path, NAMES[j]);
            if (j % 2 == 0) {
                fs_dir(path.data);
            } else {
                fs_file(path.data, "");
                fs_mode(path.data, 0666);
            }
            hg_buf_free(&path);
        }
    }
    fs_mode("paths/usr", 0777);
    fs_mode("paths/usr/local", 0777);
    TREE("paths", "S 12F 30P", HG_WORLD_WRITABLE,
         "/bin/file (mode 0666)|/boot/file (mode 0666)|/boot/sub/low (mode 0666)|"
         "/etc/file (mode 0666)|/etc/sub/low (mode 0666)|"
         "/lib/systemd/system/file (mode 0666)|/lib/systemd/system/sub/low (mode 0666)|"
         "/sbin/file (mode 0666)|/usr (mode 0777)|/usr/bin/file (mode 0666)|"
         "/usr/lib/systemd/system/file (mode 0666)|"
         "/usr/lib/systemd/system/sub/low (mode 0666)|/usr/local (mode 0777)|"
         "/usr/local/bin/file (mode 0666)|/usr/local/sbin/file (mode 0666)|"
         "/usr/sbin/file (mode 0666)");
}

static void test_whole_trees(void)
{
    TREE("hardened", "P", HG_RULES, "");
    TREE("weak", "F", HG_RP_FILTER,
         "net.ipv4.conf.eth0.rp_filter = 0|net.ipv4.conf.wlan0.rp_filter = 0");
    TREE("weak", "F", HG_TCP_LISTEN, "tcp 0.0.0.0:22|tcp 0.0.0.0:8080|tcp [::]:22|tcp [::]:3000");
    TREE("hostile", "E 1F 2F 3F 5F 12P 13F 17F 18F 19S 23P 31F 33S", HG_SSH_PASSWORDS,
         "!/etc/ssh/self.conf: too many nested Include levels|"
         "/etc/ssh/self.conf:1: too many included files|"
         "/etc/ssh/sshd_config:2: Include of a path that is not supported|"
         "/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported|"
         "/etc/ssh/sshd_config:3: unbalanced quotes|"
         "/etc/ssh/sshd_config:4: sshd does not accept this value|"
         "/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block|"
         "/etc/ssh/sshd_config:7: sshd does not accept this value");

    /* Nothing there: on a tree the rules do not apply, on the running system it is an error. */
    fs_dir("void");
    TREE("void", "S", HG_RULES, "");
    options.live = true;
    TREE("void", "S 1E 2E 8E 9E 10E 11E 13E 14E 15E 20E 21E 24E 28E 32E", HG_TCP_LISTEN,
         "!/proc/net/tcp: not found; is /proc mounted?");
    options.live = false;

    options.ignored[HG_TCP_LISTEN] = true;
    options.ignored[HG_WORLD_WRITABLE] = true;
    TREE("weak", "F 1I 12I", HG_TCP_LISTEN, "");
    options.ignored[HG_TCP_LISTEN] = false;
    options.ignored[HG_WORLD_WRITABLE] = false;
}

static size_t count_steps(const char *tree)
{
    struct hg_report report = {.root = tree};
    struct hg_root root;
    size_t steps;

    CHECK_NUMBER(hg_root_open(&root, tree), HG_IO_OK);
    hg_audit(&root, &options, &report);
    steps = root.steps;
    hg_root_close(&root);
    hg_report_free(&report);
    return steps;
}

static void test_only(void)
{
    options.has_only = true;
    TREE("weak", "N", HG_TCP_LISTEN, ""); /* the command line never asks for none */

    /* One of the rules that share their files does not bring the others, or their errors. */
    options.only[HG_SSH_ROOT] = true;
    TREE("weak", "N 5F", HG_SSH_ROOT, "/etc/ssh/sshd_config:1: PermitRootLogin yes");
    TREE("weak", "N 5F", HG_SSH_EMPTY, "");
    TREE("hostile", "N 5F", HG_SSH_PASSWORDS, "");
    TREE("void", "N 5S", HG_SSH_ROOT, "");
    options.only[HG_RP_FILTER] = true;
    options.ignored[HG_RP_FILTER] = true;
    options.ignored[HG_TCP_LISTEN] = true; /* it does not run, so there is nothing to ignore */
    TREE("weak", "N 5F 9I", HG_RP_FILTER, "");
    options.ignored[HG_RP_FILTER] = false;
    options.ignored[HG_TCP_LISTEN] = false;
    options.only[HG_SSH_ROOT] = false;

    /* What was not chosen is not even read. */
    fs_link("clean", "hardened/etc/cron.daily/link");
    CHECK_NUMBER(count_steps("hardened"), 0);
    options.only[HG_CRON] = true;
    CHECK(count_steps("hardened") > 0);
    fs_remove("hardened/etc/cron.daily/link");
    options.only[HG_CRON] = false;
    options.only[HG_RP_FILTER] = false;
    options.has_only = false;
}

/* What a container gets from its host. */
#define OF_HOST " 8S 9S 10S 11S 13S 14S 15S 21S 24S 28S 29S 32S"

static void test_profiles(void)
{
    options.profile = HG_CONTAINER;
    TREE("weak", "F" OF_HOST, HG_FORWARDING, "");
    TREE("hardened", "P" OF_HOST, HG_OLD_FILE_SYSTEMS, "");
    /* What is skipped is not read, so it has no errors. */
    TREE("hostile", "E 1F 2F 3F 5F 12P 17F 18F 19S 23P 31F 33S" OF_HOST, HG_KERNEL_LEAKS, "");
    options.live = true;
    TREE("void", "S 1E 2E 20E", HG_BPF_KEXEC, "");
    options.live = false;
    options.ignored[HG_PTRACE] = true;
    TREE("weak", "F" OF_HOST " 11I", HG_PTRACE, "");
    options.ignored[HG_PTRACE] = false;

    options.profile = HG_WORKSTATION;
    TREE("weak", "F", HG_FORWARDING, "net.ipv6.conf.all.forwarding = 1");
    TREE("weak", "F", HG_FILE_LINKS, "fs.protected_hardlinks = 0|fs.protected_symlinks = 0");
    TREE("hardened", "P", HG_RULES, "");
    CHANGE("proc/sys/net/ipv4/ip_forward", "1\n", "P", HG_FORWARDING, "");
    CHANGE("proc/sys/net/ipv4/conf/eth0/forwarding", "1\n", "P", HG_FORWARDING, "");
    CHANGE("proc/sys/net/ipv6/conf/all/forwarding", "1\n", "P 8F", HG_FORWARDING,
           "net.ipv6.conf.all.forwarding = 1");
    CHANGE("proc/sys/net/ipv4/ip_forward", "x\n", "P 8E", HG_FORWARDING,
           "!/proc/sys/net/ipv4/ip_forward: not a number");
    CHANGE("proc/sys/fs/suid_dumpable", "2\n", "P", HG_FILE_LINKS, "");
    CHANGE("proc/sys/fs/suid_dumpable", "1\n", "P 15F", HG_FILE_LINKS, "fs.suid_dumpable = 1");
    CHANGE("proc/sys/fs/suid_dumpable", "3\n", "P 15F", HG_FILE_LINKS, "fs.suid_dumpable = 3");
    options.profile = HG_SERVER;
}

static void test_places_of_findings(void)
{
    PLACES("weak", HG_TCP_LISTEN, "/proc/net/tcp|/proc/net/tcp|/proc/net/tcp6|/proc/net/tcp6");
    PLACES("weak", HG_SSH_ROOT, "/etc/ssh/sshd_config:1");
    PLACES("weak", HG_FORWARDING,
           "/proc/sys/net/ipv4/ip_forward|/proc/sys/net/ipv6/conf/all/forwarding");
    PLACES("weak", HG_RP_FILTER,
           "/proc/sys/net/ipv4/conf/eth0/rp_filter|/proc/sys/net/ipv4/conf/wlan0/rp_filter");
    PLACES("weak", HG_REDIRECTS,
           "/proc/sys/net/ipv4/conf/all/accept_source_route|"
           "/proc/sys/net/ipv4/conf/eth0/accept_redirects|"
           "/proc/sys/net/ipv4/conf/wlan0/accept_source_route|"
           "/proc/sys/net/ipv6/conf/all/accept_source_route|"
           "/proc/sys/net/ipv6/conf/eth0/accept_redirects|"
           "/proc/sys/net/ipv6/conf/eth0/accept_source_route");
    PLACES("weak", HG_PTRACE, "/proc/sys/kernel/yama/ptrace_scope");
    PLACES("weak", HG_WORLD_WRITABLE,
           "/etc/cron.d|/etc/cron.d/job|/etc/shadow|/etc/ssh/sshd_config|/usr/bin/tool");
    if (geteuid() == 0) {
        PLACES("weak", HG_SSHD_FILE, "/etc/ssh/sshd_config|/etc/ssh/sshd_config");
        PLACES("weak", HG_SUDOERS, "/etc/sudoers|/etc/sudoers:1|/etc/sudoers:2");
        PLACES("weak", HG_CRON, "/etc/cron.d/|/etc/cron.d/|/etc/cron.d/job|/etc/cron.d/job");
    }
    /* What is not set has a file, but no line. */
    PLACES("ssh-include", HG_SSH_PASSWORDS, "/etc/ssh/sshd_config:9|/etc/ssh/sshd_config");
}

#define UNIT "etc/systemd/system/app.service"
#define UNIT_DIR "hardened/etc/systemd/system/"
/* Without root, the evidence has the owner of every file. */
#define UNIT_RULE (geteuid() == 0 ? HG_UNITS : HG_RULES)

/* What `systemctl edit` writes changes the unit as much as its own file. */
static void test_unit_drop_ins(void)
{
    static const char TEXT[] = "[Service]\nExecStart=\nExecStart=/tmp/a\n";
    static const char *const DIRS[] = {UNIT_DIR "app.service.d/", UNIT_DIR "b-.service.d/",
                                       UNIT_DIR "service.d/"};

    for (size_t i = 0; i < sizeof(DIRS) / sizeof(DIRS[0]); i++) {
        struct hg_buf path = {0};
        struct hg_buf expected = {0};

        if (i > 0) {
            fs_dir(DIRS[i]);
        }
        hg_buf_str(&path, DIRS[i]);
        hg_buf_str(&path, "a.conf");
        hg_buf_str(&expected, path.data + strlen("hardened"));
        hg_buf_str(&expected, ":3: ExecStart runs /tmp/a");
        fs_file(path.data, TEXT);
        TREE("hardened", "P 26F", UNIT_RULE, expected.data);
        fs_remove(path.data);
        if (i > 0) {
            fs_remove(DIRS[i]);
        }
        hg_buf_free(&path);
        hg_buf_free(&expected);
    }

    /* What systemd does not read, and what is masked. */
    fs_file(UNIT_DIR "app.service.d/a.conf.bak", TEXT);
    fs_link("/dev/null", UNIT_DIR "app.service.d/b.conf");
    fs_dir(UNIT_DIR "a.timer.d");
    fs_file(UNIT_DIR "a.timer.d/a.conf", TEXT);
    fs_dir(UNIT_DIR "xservice.d");
    fs_file(UNIT_DIR "xservice.d/a.conf", TEXT);
    fs_file(UNIT_DIR "b.service.d", TEXT);
    TREE("hardened", "P", UNIT_RULE, "");
    fs_remove(UNIT_DIR "app.service.d/a.conf.bak");
    fs_remove(UNIT_DIR "app.service.d/b.conf");
    fs_remove(UNIT_DIR "a.timer.d/a.conf");
    fs_remove(UNIT_DIR "a.timer.d");
    fs_remove(UNIT_DIR "xservice.d/a.conf");
    fs_remove(UNIT_DIR "xservice.d");
    fs_remove(UNIT_DIR "b.service.d");

    /* The names of all the directories count together. */
    for (size_t i = 0; i < 9996; i++) { /* and 4 more */
        char name[sizeof(UNIT_DIR) + 40];

        snprintf(name, sizeof(name), UNIT_DIR "app.service.d/%zu", i);
        fs_file(name, "");
    }
    fs_dir(UNIT_DIR "b.service.d");
    TREE("hardened", "P", UNIT_RULE, "");
    fs_file(UNIT_DIR "b.service.d/a", "");
    TREE("hardened", "P 26E", UNIT_RULE, "!/etc/systemd/system/b.service.d/: too many entries");
    fs_remove(UNIT_DIR "b.service.d/a");
    fs_remove(UNIT_DIR "b.service.d");
    for (size_t i = 0; i < 9996; i++) {
        char name[sizeof(UNIT_DIR) + 40];

        snprintf(name, sizeof(name), UNIT_DIR "app.service.d/%zu", i);
        fs_remove(name);
    }

    if (geteuid() != 0) {
        return;
    }
    fs_mode(UNIT_DIR "app.service.d", 0775);
    TREE("hardened", "P 26F", HG_UNITS,
         "/etc/systemd/system/app.service.d/: writable by its group (mode 0775, uid 0, gid 0)");
    fs_mode(UNIT_DIR "app.service.d", 0755);
    fs_mode(UNIT_DIR "app.service.d/limits.conf", 0664);
    TREE("hardened", "P 26F", HG_UNITS,
         "/etc/systemd/system/app.service.d/limits.conf: writable by its group (mode 0664, "
         "uid 0, gid 0)");
    fs_mode(UNIT_DIR "app.service.d/limits.conf", 0644);
}

static void test_units(void)
{
    static const char TEXT[] = "[Service]\nExecStart=/tmp/a\n";
    struct hg_buf big = {0};

    TREE("ssh-include", INCLUDED, HG_UNITS, "");
    TREE("hostile", "E 1F 2F 3F 5F 12P 13F 17F 18F 19S 23P 31F 33S", UNIT_RULE,
         "!/etc/systemd/system/app.service:1: not the name of a section|"
         "/etc/systemd/system/app.service:4: unbalanced quotes in a command|"
         "/etc/systemd/system/app.service:5: an escape in the path of a program is not "
         "supported");
    CHANGE(UNIT, NULL, "P", UNIT_RULE, "");
    CHANGE(UNIT, "", "P", UNIT_RULE, ""); /* masked too */
    CHANGE(UNIT, TEXT, "P 26F", UNIT_RULE,
           "/etc/systemd/system/app.service:2: ExecStart runs /tmp/a");

    /* Only services, and not what is in other directories. */
    fs_file(UNIT_DIR "a.timer", TEXT);
    fs_file(UNIT_DIR ".service", TEXT);
    fs_file(UNIT_DIR "a.service.bak", TEXT);
    fs_dir(UNIT_DIR "a.target.wants");
    TREE("hardened", "P", UNIT_RULE, "");
    fs_remove(UNIT_DIR "a.timer");
    fs_remove(UNIT_DIR ".service");
    fs_remove(UNIT_DIR "a.service.bak");
    fs_remove(UNIT_DIR "a.target.wants");

    /* There is no /dev in this tree, and only that target masks a unit. */
    fs_link("/dev/null", UNIT_DIR "a@.service");
    TREE("hardened", "P", UNIT_RULE, "");
    fs_remove(UNIT_DIR "a@.service");
    fs_link("/dev/nul", UNIT_DIR "a.service");
    TREE("hardened", "P 26E", UNIT_RULE, "!/etc/systemd/system/a.service: dangling symbolic link");
    fs_remove(UNIT_DIR "a.service");
    fs_link("/dev/null/and/a/path/that/is/longer/than/the/buffer", UNIT_DIR "a.service");
    TREE("hardened", "P 26E", UNIT_RULE, "!/etc/systemd/system/a.service: dangling symbolic link");
    fs_remove(UNIT_DIR "a.service");
    fs_fifo(UNIT_DIR "a.service");
    TREE("hardened", "P 26E", UNIT_RULE, "!/etc/systemd/system/a.service: not a regular file");
    fs_remove(UNIT_DIR "a.service");

    /* An alias is a link, and runs what its target says. */
    fs_file("hardened/usr/a.service", TEXT);
    fs_link("../../../usr/a.service", UNIT_DIR "b.service");
    TREE("hardened", "P 26F", UNIT_RULE,
         "/etc/systemd/system/b.service:2: ExecStart runs /tmp/a");
    fs_remove("hardened/usr/a.service");
    fs_remove(UNIT_DIR "b.service");

    test_unit_drop_ins();

    /* Each file is small enough, but not all of them together. */
    for (size_t i = 0; i < 100000; i++) {
        hg_buf_str(&big, "##########");
    }
    for (char c = 'a'; c <= 'q'; c++) {
        char name[] = UNIT_DIR "0.service";

        name[sizeof(UNIT_DIR) - 1] = c;
        fs_file(name, big.data);
    }
    TREE("hardened", "P 26E", UNIT_RULE,
         "!/etc/systemd/system/q.service: too much text in all the units");
    for (char c = 'a'; c <= 'q'; c++) {
        char name[] = UNIT_DIR "0.service";

        name[sizeof(UNIT_DIR) - 1] = c;
        fs_remove(name);
    }
    hg_buf_free(&big);

    if (geteuid() != 0) {
        return;
    }
    TREE("weak", "F", HG_UNITS,
         "/etc/systemd/system/app.service.d/override.conf:4: ExecStartPre runs /tmp/pre|"
         "/etc/systemd/system/app.service: writable by its group (mode 0664, uid 0, gid 0)|"
         "/etc/systemd/system/app.service:7: ExecStart runs /tmp/app/run|"
         "/etc/systemd/system/app.service:8: ExecStart runs /dev/shm/x y");
    fs_mode("hardened/" UNIT, 0646);
    TREE("hardened", "P 12F 26F", HG_UNITS,
         "/etc/systemd/system/app.service: writable by every user (mode 0646, uid 0, gid 0)");
    fs_mode("hardened/" UNIT, 0644);
    CHECK(chown("hardened/" UNIT, 1000, 0) == 0);
    TREE("hardened", "P 26F", HG_UNITS,
         "/etc/systemd/system/app.service: not owned by root (mode 0644, uid 1000, gid 0)");
    CHECK(chown("hardened/" UNIT, 0, 0) == 0);
    fs_mode("hardened/etc/systemd/system", 0775);
    TREE("hardened", "P 26F", HG_UNITS,
         "/etc/systemd/system/: writable by its group (mode 0775, uid 0, gid 0)");
    fs_mode("hardened/etc/systemd/system", 0755);

    /* A unit of root, in a directory of somebody else. */
    fs_dir("hardened/opt");
    fs_file("hardened/opt/a.service", "");
    fs_link("/opt/a.service", UNIT_DIR "a.service");
    CHECK(chown("hardened/opt", 1000, 0) == 0);
    TREE("hardened", "P 26F", HG_UNITS, "/etc/systemd/system/a.service: " NOT_OWNED);
    fs_remove(UNIT_DIR "a.service");
    fs_remove("hardened/opt/a.service");
    fs_remove("hardened/opt");
}

static void test_send_redirects(void)
{
    CHANGE(IPV4 "all/send_redirects", "1\n", "P 28F", HG_SEND_REDIRECTS,
           "net.ipv4.conf.all.send_redirects = 1");
    CHANGE(IPV4 "default/send_redirects", "1\n", "P 28F", HG_SEND_REDIRECTS,
           "net.ipv4.conf.default.send_redirects = 1");
    CHANGE(IPV4 "default/send_redirects", NULL, "P", HG_SEND_REDIRECTS, "");
    CHANGE(IPV4 "eth0/send_redirects", "1\n", "P 28F", HG_SEND_REDIRECTS,
           "net.ipv4.conf.eth0.send_redirects = 1");
    CHANGE(IPV4 "eth0/send_redirects", NULL, "P", HG_SEND_REDIRECTS, ""); /* it went away */
    CHANGE(IPV4 "eth0/send_redirects", "x\n", "P 28E", HG_SEND_REDIRECTS,
           "!/proc/sys/net/ipv4/conf/eth0/send_redirects: not a number");
    fs_file("hardened/" IPV4 "eth0/send_redirects", "1\n");
    CHANGE(IPV4 "all/send_redirects", "1\n", "P 28F", HG_SEND_REDIRECTS,
           "net.ipv4.conf.all.send_redirects = 1"); /* it says it for all of them */
    CHANGE(IPV4 "all/send_redirects", "x\n", "P 28E", HG_SEND_REDIRECTS,
           "!/proc/sys/net/ipv4/conf/all/send_redirects: not a number");
    fs_file("hardened/" IPV4 "eth0/send_redirects", "0\n");
}

#define OLD_FS "etc/modprobe.d/old-fs.conf"
#define NOT_OFF(name) "/etc/modprobe.d: " name " is not disabled"

static void test_router_ads(void)
{
    static const char BOGUS[] = "proc/sys/net/ipv4/icmp_ignore_bogus_error_responses";

    TREE("weak", "F", HG_ROUTER_ADS,
         "net.ipv4.icmp_ignore_bogus_error_responses = 0|net.ipv6.conf.default.accept_ra = 1|"
         "net.ipv6.conf.eth0.accept_ra = 1");
    CHANGE(BOGUS, "0\n", "P 32F", HG_ROUTER_ADS,
           "net.ipv4.icmp_ignore_bogus_error_responses = 0");
    CHANGE(BOGUS, "x\n", "P 32E", HG_ROUTER_ADS,
           "!/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses: not a number");
    CHANGE(BOGUS, NULL, "P", HG_ROUTER_ADS, "");

    CHANGE(IPV6 "all/accept_ra", "1\n", "P 32F", HG_ROUTER_ADS, "net.ipv6.conf.all.accept_ra = 1");
    CHANGE(IPV6 "all/accept_ra", "2\n", "P 32F", HG_ROUTER_ADS, "net.ipv6.conf.all.accept_ra = 2");
    CHANGE(IPV6 "all/accept_ra", NULL, "P", HG_ROUTER_ADS, "");
    CHANGE(IPV6 "default/accept_ra", "1\n", "P 32F", HG_ROUTER_ADS,
           "net.ipv6.conf.default.accept_ra = 1");
    /* With "all" at 0, an interface can still accept them. */
    fs_file("hardened/" IPV6 "eth0/accept_ra", "1\n");
    CHANGE(IPV6 "eth0/disable_ipv6", "0\n", "P 32F", HG_ROUTER_ADS,
           "net.ipv6.conf.eth0.accept_ra = 1");
    CHANGE(IPV6 "eth0/forwarding", "1\n", "P", HG_ROUTER_ADS, "");
    CHANGE(IPV6 "eth0/forwarding", "x\n", "P 32E", HG_ROUTER_ADS,
           "!/proc/sys/net/ipv6/conf/eth0/forwarding: not a number");
    CHANGE(IPV6 "eth0/disable_ipv6", "1\n", "P", HG_ROUTER_ADS, "");
    CHANGE(IPV6 "eth0/disable_ipv6", "x\n", "P 13E 32E", HG_ROUTER_ADS,
           "!/proc/sys/net/ipv6/conf/eth0/disable_ipv6: not a number");
    fs_file("hardened/" IPV6 "eth0/accept_ra", "2\n"); /* also as a router */
    CHANGE(IPV6 "eth0/forwarding", "1\n", "P 32F", HG_ROUTER_ADS,
           "net.ipv6.conf.eth0.accept_ra = 2");
    fs_file("hardened/" IPV6 "eth0/accept_ra", "0\n");
    CHANGE(IPV6 "eth0/accept_ra", "\n", "P 32E", HG_ROUTER_ADS,
           "!/proc/sys/net/ipv6/conf/eth0/accept_ra: not a number");

    /* A kernel without IPv4, and one without IPv6. */
    fs_dir("half");
    fs_dir("half/proc");
    fs_dir("half/proc/sys");
    fs_dir("half/proc/sys/net");
    fs_dir("half/proc/sys/net/ipv6");
    fs_dir("half/proc/sys/net/ipv6/conf");
    TREE("half", "S 13P 32P", HG_ROUTER_ADS, "");
    fs_remove("half/proc/sys/net/ipv6/conf");
    fs_remove("half/proc/sys/net/ipv6");
    fs_dir("half/proc/sys/net/ipv4");
    fs_file("half/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses", "1\n");
    TREE("half", "S 32P", HG_ROUTER_ADS, "");
    fs_remove("half/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses");
    fs_remove("half/proc/sys/net/ipv4");
    fs_remove("half/proc/sys/net");
    fs_remove("half/proc/sys");
    fs_remove("half/proc");
    fs_remove("half");
}

static void test_old_file_systems(void)
{
    char *good = fs_read("hardened/" OLD_FS);

    TREE("weak", "F", HG_OLD_FILE_SYSTEMS,
         NOT_OFF("cramfs") "|" NOT_OFF("freevxfs") "|" NOT_OFF("hfs") "|" NOT_OFF("hfsplus") "|"
         NOT_OFF("jffs2") "|" NOT_OFF("udf"));
    TREE("hostile", "E 1F 2F 3F 5F 12P 13F 17F 18F 19S 23P 31F 33S", HG_OLD_FILE_SYSTEMS,
         "!/etc/modprobe.d/a.conf: contains NUL bytes");

    /* What is missing in one file can be in another, but only in a .conf or an .alias. */
    CHANGE(OLD_FS, "install * /bin/false\n", "P", HG_OLD_FILE_SYSTEMS, "");
    CHANGE(OLD_FS, "install [!u]* /bin/false\n", "P 29F", HG_OLD_FILE_SYSTEMS, NOT_OFF("udf"));
    fs_file("hardened/etc/modprobe.d/b", "blacklist udf\n");
    fs_file("hardened/etc/modprobe.d/.b.conf", "blacklist udf\n");
    CHANGE(OLD_FS, "install [!u]* /bin/false\n", "P 29F", HG_OLD_FILE_SYSTEMS, NOT_OFF("udf"));
    fs_remove("hardened/etc/modprobe.d/b");
    fs_remove("hardened/etc/modprobe.d/.b.conf");
    fs_file("hardened/etc/modprobe.d/b.alias", "install cramfs /sbin/modprobe -i cramfs\n");
    TREE("hardened", "P 29F", HG_OLD_FILE_SYSTEMS, NOT_OFF("cramfs"));
    fs_remove("hardened/etc/modprobe.d/b.alias");

    /* What the distribution brings, unless a file of /etc hides it. */
    fs_dir("hardened/usr/lib");
    fs_dir("hardened/usr/lib/modprobe.d");
    fs_file("hardened/usr/lib/modprobe.d/a.conf", "blacklist udf\n");
    CHANGE(OLD_FS, "install [!u]* /bin/false\n", "P", HG_OLD_FILE_SYSTEMS, "");
    fs_link("/dev/null", "hardened/etc/modprobe.d/a.conf");
    CHANGE(OLD_FS, "install [!u]* /bin/false\n", "P 29F", HG_OLD_FILE_SYSTEMS, NOT_OFF("udf"));
    fs_remove("hardened/etc/modprobe.d/a.conf");
    fs_link("none", "hardened/etc/modprobe.d/a.conf");
    TREE("hardened", "P 29E", HG_OLD_FILE_SYSTEMS,
         "!/etc/modprobe.d/a.conf: dangling symbolic link");
    fs_remove("hardened/etc/modprobe.d/a.conf");

    /* Without modules there is nothing to load. */
    fs_remove("hardened/" OLD_FS);
    fs_remove("hardened/etc/modprobe.d");
    TREE("hardened", "P 29F", HG_RULES, "");
    fs_remove("hardened/usr/lib/modprobe.d/a.conf");
    fs_remove("hardened/usr/lib/modprobe.d");
    TREE("hardened", "P 29S", HG_OLD_FILE_SYSTEMS, "");
    fs_dir("hardened/usr/lib/modules");
    TREE("hardened", "P 29F", HG_RULES, "");
    fs_remove("hardened/usr/lib/modules");
    fs_remove("hardened/usr/lib");
    fs_dir("hardened/etc/modprobe.d");
    fs_file("hardened/" OLD_FS, good);
    free(good);
}

#define INETD "etc/inetd.conf"
#define TELNET "telnet stream tcp nowait root /a a\n"

static void test_old_services(void)
{
    const char *trust = "/etc/hosts.equiv: lets users of other hosts in without a password";

    TREE("weak", "F", HG_OLD_SERVICES,
         "/etc/hosts.equiv: lets users of other hosts in without a password|"
         "/etc/inetd.conf:1: telnet is enabled|/etc/inetd.conf:2: rsh is enabled|"
         "/etc/xinetd.d/files:2: tftp is enabled");
    TREE("hostile", "E 1F 2F 3F 5F 12P 13F 17F 18F 19S 23P 31F 33S", HG_OLD_SERVICES,
         "!/etc/inetd.conf: contains NUL bytes|"
         "/etc/xinetd.d/a:3: not an attribute of xinetd|"
         "/etc/xinetd.d/a:4: not an attribute of xinetd|"
         "/etc/xinetd.d/a:6: a section that does not end");
    TREE("ssh-include", INCLUDED, HG_OLD_SERVICES, "");

    fs_file("hardened/etc/hosts.equiv", "");
    TREE("hardened", "P 30F", HG_OLD_SERVICES, trust);
    fs_remove("hardened/etc/hosts.equiv");
    /* What nobody can write in, to be sure that the file does not come back. */
    fs_dir("hardened/etc/hosts.equiv");
    TREE("hardened", "P", HG_OLD_SERVICES, "");
    fs_remove("hardened/etc/hosts.equiv");
    fs_link("/dev/null", "hardened/etc/hosts.equiv");
    TREE("hardened", "P", HG_OLD_SERVICES, "");
    fs_remove("hardened/etc/hosts.equiv");
    fs_link("none", "hardened/etc/hosts.equiv");
    TREE("hardened", "P 30E", HG_OLD_SERVICES, "!/etc/hosts.equiv: dangling symbolic link");
    fs_remove("hardened/etc/hosts.equiv");

    CHANGE(INETD, TELNET, "P 30F", HG_OLD_SERVICES, "/etc/inetd.conf:1: telnet is enabled");
    CHANGE(INETD, NULL, "P", HG_OLD_SERVICES, "");
    CHANGE("etc/xinetd.conf", NULL, "P", HG_OLD_SERVICES, "");
    CHANGE("etc/xinetd.conf", "service telnet\n{\n}\nincludedir /etc/xinetd.d/\n", "P 30F",
           HG_OLD_SERVICES, "/etc/xinetd.conf:1: telnet is enabled");
    CHANGE("etc/xinetd.conf", "include /opt/a\n", "P 30E", HG_OLD_SERVICES,
           "!/etc/xinetd.conf:1: not a section of xinetd, or an include of another path");
    /* xinetd does not read the copies, and inetd reads every file. */
    fs_file("hardened/etc/xinetd.d/a.bak", "service telnet\n{\n}\n");
    fs_file("hardened/etc/xinetd.d/a~", "service telnet\n{\n}\n");
    fs_dir("hardened/etc/xinetd.d/old");
    TREE("hardened", "P", HG_OLD_SERVICES, "");
    fs_remove("hardened/etc/xinetd.d/old");
    fs_remove("hardened/etc/xinetd.d/a~");
    fs_remove("hardened/etc/xinetd.d/a.bak");
    fs_dir("hardened/etc/inetd.d");
    fs_dir("hardened/etc/inetd.d/old");
    fs_file("hardened/etc/inetd.d/a.bak", TELNET);
    TREE("hardened", "P 30F", HG_OLD_SERVICES, "/etc/inetd.d/a.bak:1: telnet is enabled");
    fs_remove("hardened/etc/inetd.d/a.bak");
    fs_link("none", "hardened/etc/inetd.d/a");
    TREE("hardened", "P 30E", HG_OLD_SERVICES, "!/etc/inetd.d/a: dangling symbolic link");
    fs_remove("hardened/etc/inetd.d/a");
    fs_remove("hardened/etc/inetd.d/old");
    fs_remove("hardened/etc/inetd.d");
}

#define PAM "etc/pam.d/"
#define LOCK "auth required pam_faillock.so "
#define NO_LOCK ": pam_unix without a lock after too many failed passwords"

static void test_pam_files(void)
{
    const char *good = LOCK "preauth\nauth required pam_unix.so\n" LOCK "authfail\n";

    TREE("weak", "F", HG_PAM_LOCK,
         "/etc/pam.d/common-auth:1" NO_LOCK "|"
         "/etc/pam.d/login:1: pam_faillock with deny=0|"
         "/etc/security/faillock.conf:1: deny = 20");
    TREE("hostile", "E 1F 2F 3F 5F 12P 13F 17F 18F 19S 23P 31F 33S", HG_PAM_LOCK,
         "!/etc/pam.d/sshd: includes ../../../../etc/none, that does not exist|"
         "/etc/pam.d/sshd:2: deny is not a number up to 65535|"
         "/etc/pam.d/sshd:2: the control of this lock is not supported|"
         "/etc/pam.d/sshd:5: the file ends in the middle of a line");
    CHANGE(PAM "common-auth", "auth required pam_unix.so\n", "P 27F", HG_PAM_LOCK,
           "/etc/pam.d/common-auth:1" NO_LOCK);
    CHANGE(PAM "common-auth", NULL, "P 27E", HG_PAM_LOCK,
           "!/etc/pam.d/sshd: includes common-auth, that does not exist");
    CHANGE("etc/security/faillock.conf", "deny = 0\n", "P 27F", HG_PAM_LOCK,
           "/etc/security/faillock.conf:1: deny = 0");
    CHANGE("etc/security/faillock.conf", NULL, "P", HG_PAM_LOCK, ""); /* then it is 3 */

    /* Another file with the limit, and one that has it in each line. */
    CHANGE(PAM "sshd", "auth include common-auth\n" LOCK "conf=/etc/lock.conf\n", "P 27E",
           HG_PAM_LOCK, "!/etc/lock.conf: not found, and a pam_faillock uses it");
    fs_file("hardened/etc/lock.conf", "deny = 9\n");
    CHANGE(PAM "sshd", "auth include common-auth\n" LOCK "conf=/etc/lock.conf\n", "P 27F",
           HG_PAM_LOCK, "/etc/lock.conf:1: deny = 9");
    fs_remove("hardened/etc/lock.conf");
    fs_file("hardened/etc/security/faillock.conf", "deny = 9\n");
    CHANGE(PAM "common-auth",
           LOCK "deny=3\nauth required pam_unix.so\n" LOCK "authfail deny=3\n", "P", HG_PAM_LOCK,
           "");
    CHANGE(PAM "common-auth", "auth required pam_tally2.so deny=3\nauth required pam_unix.so\n",
           "P", HG_PAM_LOCK, ""); /* this one never reads that file */
    /* Without any lock, the limit says what the next one would do. */
    CHANGE(PAM "common-auth", "auth required pam_permit.so\n", "P 27F", HG_PAM_LOCK,
           "/etc/security/faillock.conf:1: deny = 9");
    fs_file("hardened/etc/security/faillock.conf", "# Every service.\ndeny = 5\n"
                                                   "unlock_time = 900\n");

    /* Copies, and what is not a file. */
    fs_file("hardened/" PAM "sshd.dpkg-old", "auth required pam_unix.so\n");
    fs_file("hardened/" PAM "sshd~", "auth required pam_unix.so\n");
    fs_dir("hardened/" PAM "old");
    TREE("hardened", "P", HG_PAM_LOCK, "");
    CHANGE(PAM "sshd", "auth include sshd.dpkg-old\n", "P 27F", HG_PAM_LOCK,
           "/etc/pam.d/sshd.dpkg-old:1" NO_LOCK);
    CHANGE(PAM "sshd", "auth include /etc/pam.d/sshd~\n", "P 27F", HG_PAM_LOCK,
           "/etc/pam.d/sshd~:1" NO_LOCK);
    fs_remove("hardened/" PAM "old");
    fs_remove("hardened/" PAM "sshd~");
    fs_remove("hardened/" PAM "sshd.dpkg-old");
    fs_link("none", "hardened/" PAM "login");
    TREE("hardened", "P 27E", HG_PAM_LOCK, "!/etc/pam.d/login: dangling symbolic link");
    fs_remove("hardened/" PAM "login");

    /* What could not be read may have the lock, so it is an error and not a finding. */
    CHANGE(PAM "sshd", "auth include none\nauth required pam_unix.so\n", "P 27E", HG_PAM_LOCK,
           "!/etc/pam.d/sshd: includes none, that does not exist");
    fs_fifo("hardened/" PAM "part");
    CHANGE(PAM "sshd", "auth include part\nauth required pam_unix.so\n", "P 27E", HG_PAM_LOCK,
           "!/etc/pam.d/part: not a regular file");
    fs_remove("hardened/" PAM "part");
    /* The lock of a service that includes another is not a lock for the other. */
    fs_file("hardened/" PAM "a", LOCK "preauth\nauth include sshd\n" LOCK "authfail\n");
    CHANGE(PAM "sshd", "auth required pam_unix.so\n", "P 27F", HG_PAM_LOCK,
           "/etc/pam.d/sshd:1" NO_LOCK);
    fs_remove("hardened/" PAM "a");

    /* What the distribution brings, while /etc does not have another with its name. */
    fs_dir("hardened/usr/lib");
    fs_dir("hardened/usr/lib/pam.d");
    fs_file("hardened/usr/lib/pam.d/login", "auth required pam_unix.so\n");
    fs_file("hardened/usr/lib/pam.d/common-auth", "auth required pam_unix.so\n");
    TREE("hardened", "P 27F", HG_PAM_LOCK, "/usr/lib/pam.d/login:1" NO_LOCK);
    CHANGE(PAM "common-auth", NULL, "P 27F", HG_PAM_LOCK,
           "/usr/lib/pam.d/common-auth:1" NO_LOCK "|/usr/lib/pam.d/login:1" NO_LOCK);
    fs_file("hardened/" PAM "login", good);
    TREE("hardened", "P", HG_PAM_LOCK, "");
    fs_remove("hardened/" PAM "login");
    fs_remove("hardened/usr/lib/pam.d/login");
    fs_remove("hardened/usr/lib/pam.d/common-auth");
    fs_remove("hardened/usr/lib/pam.d");
    fs_remove("hardened/usr/lib");

    /* Without any service, and with the file of old systems. */
    CHECK(rename("hardened/etc/pam.d", "pam.d") == 0);
    TREE("hardened", "P", HG_PAM_LOCK, "");
    CHANGE("etc/security/faillock.conf", NULL, "P 27S", HG_PAM_LOCK, "");
    fs_file("hardened/etc/pam.conf", "");
    CHANGE("etc/security/faillock.conf", NULL, "P 27E", HG_PAM_LOCK,
           "!/etc/pam.conf: without /etc/pam.d, this file is not supported");
    fs_remove("hardened/etc/pam.conf");
    CHECK(rename("pam.d", "hardened/etc/pam.d") == 0);

    /* As many files as the limit, with the two of the tree and faillock.conf, and one more. */
    for (size_t i = 0; i < 254; i++) {
        char name[] = "hardened/" PAM "a000";

        snprintf(name + sizeof(name) - 4, 4, "%03zu", i);
        fs_file(name, good);
        if (i == 252) {
            TREE("hardened", "P", HG_PAM_LOCK, "");
        }
    }
    TREE("hardened", "P 27E", HG_PAM_LOCK,
         "!/etc/security/faillock.conf: too many included files");
    for (size_t i = 0; i < 254; i++) {
        char name[] = "hardened/" PAM "a000";

        snprintf(name + sizeof(name) - 4, 4, "%03zu", i);
        fs_remove(name);
    }
}

/* What Git does not keep of the fixtures. */
static void prepare(void)
{
    fs_mode("hardened/etc/shadow", 0640);
    fs_mode("hardened/etc/gshadow", 0640);
    fs_mode("hostile/etc/shadow", 0644);
    fs_mode("hardened/etc/ssh/ssh_host_ed25519_key", 0600);
    fs_mode("weak/etc/shadow", 0666);
    fs_mode("weak/etc/ssh/sshd_config", 0666);
    fs_mode("weak/etc/group", 0664);
    fs_mode("weak/etc/sudoers", 0664);
    fs_mode("weak/etc/cron.d", 0777);
    fs_mode("weak/etc/cron.d/job", 0666);
    fs_mode("weak/" UNIT, 0664);
    fs_mode("weak/usr/bin/tool", 0777);
    if (geteuid() == 0) {
        CHECK(chown("hardened/etc/shadow", 0, 42) == 0);
        CHECK(chown("hardened/etc/gshadow", 0, 42) == 0);
        CHECK(chown("weak/etc/shadow", 1000, 1000) == 0);
    }
}

void test_audit(void)
{
    int before = fs_open_descriptors();

    CHECK(chdir("fixtures") == 0);
    prepare();
    test_whole_trees();
    test_places_of_findings();
    test_only();
    test_profiles();
    test_network_rules();
    test_kernel_rules();
    test_redirects();
    test_ssh_rules();
    test_ssh_forwarding();
    test_ssh_tries();
    test_ssh_times();
    test_ssh_sessions();
    test_sudoers_files();
    test_sudoers_size();
    test_slow_includes();
    test_swapped_file();
    test_accounts();
    test_account_files();
    test_host_keys();
    test_cron();
    test_slow_links();
    test_many_ways();
    test_mounts();
    test_umask();
    test_units();
    test_pam_files();
    test_send_redirects();
    test_router_ads();
    test_old_file_systems();
    test_old_services();
    test_permission_rules();
    test_critical_paths();
    test_ways();
    TREE("hardened", "P", HG_RULES, ""); /* every change was undone */
    CHECK(chdir("..") == 0);
    CHECK_NUMBER(fs_open_descriptors(), before);
}
