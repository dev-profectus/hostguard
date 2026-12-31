#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
 * One letter per rule, HG001 first: Pass, Fail, Ignored, Skipped or Error. The expected letters
 * are those of files that belong to root; without it, HG003 and HG004 also fail for the owner.
 */
static void check_letters(const struct hg_report *report, const char *expected, int line)
{
    char got[HG_RULES + 1] = {0};
    char *wanted = hg_copy(expected, strlen(expected));

    for (size_t i = 0; i < HG_RULES; i++) {
        got[i] = "PFISE"[report->results[i].status];
    }
    for (size_t i = HG_SHADOW; i <= HG_SSHD_FILE; i++) {
        if (geteuid() != 0 && (wanted[i] == 'P' || wanted[i] == 'E')) {
            wanted[i] = 'F';
        }
    }
    test_text(got, wanted, __FILE__, line);
    free(wanted);
}

/* The evidence of a rule and then, after `!`, its errors. */
static void check_result(const struct hg_report *report, size_t rule, const char *expected,
                         int line)
{
    char *evidence = test_join(&report->results[rule].evidence);
    char *errors = test_join(&report->results[rule].errors);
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

#define CHANGE(path, text, letters, rule, detail)                                                 \
    check_change(path, text, letters, rule, detail, __LINE__)
#define TREE(tree, letters, rule, detail) check_tree(tree, letters, rule, detail, __LINE__)

#define HEADING "  sl  local_address rem_address   st tx_queue\n"
#define V6_ANY "00000000000000000000000000000000"

static void test_network_rules(void)
{
    static const struct hg_port PORTS[] = {{HG_TCP, 22}, {HG_UDP, 53}};
    const char *tcp = HEADING "   0: 00000000:0016 00000000:0000 0A 0\n"
                              "   1: 00000000:0035 00000000:0000 0A 0\n";
    const char *udp = HEADING "   0: 00000000:0016 00000000:0000 07 0\n"
                              "   1: 00000000:0035 00000000:0000 07 0\n";

    CHANGE("proc/net/tcp", tcp, "FPPPPPPPPPPP", HG_TCP_LISTEN, "tcp 0.0.0.0:22|tcp 0.0.0.0:53");
    CHANGE("proc/net/udp", udp, "PFPPPPPPPPPP", HG_UDP_LISTEN, "udp 0.0.0.0:22|udp 0.0.0.0:53");
    CHANGE("proc/net/tcp6", HEADING "   0: " V6_ANY ":0050 " V6_ANY ":0000 0A 0\n",
           "FPPPPPPPPPPP", HG_TCP_LISTEN, "tcp [::]:80");
    CHANGE("proc/net/udp6", HEADING "   0: " V6_ANY ":0050 " V6_ANY ":0000 07 0\n",
           "PFPPPPPPPPPP", HG_UDP_LISTEN, "udp [::]:80");
    CHANGE("proc/net/tcp", "x\n", "EPPPPPPPPPPP", HG_TCP_LISTEN,
           "!/proc/net/tcp:1: not in the format of the kernel");
    CHANGE("proc/net/tcp6", NULL, "PPPPPPPPPPPP", HG_TCP_LISTEN, ""); /* without IPv6 */

    /* A port is allowed for its own protocol. */
    options.allowed = PORTS;
    options.allowed_len = 2;
    CHANGE("proc/net/tcp", tcp, "FPPPPPPPPPPP", HG_TCP_LISTEN, "tcp 0.0.0.0:53");
    CHANGE("proc/net/udp", udp, "PFPPPPPPPPPP", HG_UDP_LISTEN, "udp 0.0.0.0:22");
    options.allowed_len = 0;
}

static void test_kernel_rules(void)
{
    CHANGE("proc/sys/net/ipv4/ip_forward", "1\n", "PPPPPPPFPPPP", HG_FORWARDING,
           "net.ipv4.ip_forward = 1");
    CHANGE("proc/sys/net/ipv6/conf/all/forwarding", "1\n", "PPPPPPPFPPPP", HG_FORWARDING,
           "net.ipv6.conf.all.forwarding = 1");
    CHANGE("proc/sys/net/ipv6/conf/all/forwarding", NULL, "PPPPPPPPPPPP", HG_FORWARDING, "");
    CHANGE("proc/sys/net/ipv4/ip_forward", "x\n", "PPPPPPPEPPPP", HG_FORWARDING,
           "!/proc/sys/net/ipv4/ip_forward: not a number");
    CHANGE("proc/sys/net/ipv4/ip_forward", "", "PPPPPPPEPPPP", HG_FORWARDING,
           "!/proc/sys/net/ipv4/ip_forward: not a number");

    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "PPPPPPPPFPPP", HG_RP_FILTER,
           "net.ipv4.conf.eth0.rp_filter = 0");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "2\n", "PPPPPPPPPPPP", HG_RP_FILTER, "");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", NULL, "PPPPPPPPEPPP", HG_RP_FILTER,
           "!/proc/sys/net/ipv4/conf/all/rp_filter: not found");
    fs_file("hardened/proc/sys/net/ipv4/conf/eth0/rp_filter", "2\n");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "PPPPPPPPPPPP", HG_RP_FILTER, "");
    fs_file("hardened/proc/sys/net/ipv4/conf/eth0/rp_filter", "0\n");

    /* One interface that cannot be judged does not hide the others. */
    fs_dir("hardened/proc/sys/net/ipv4/conf/a0");
    fs_file("hardened/proc/sys/net/ipv4/conf/a0/rp_filter", "x\n");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "PPPPPPPPFPPP", HG_RP_FILTER,
           "net.ipv4.conf.eth0.rp_filter = 0!"
           "/proc/sys/net/ipv4/conf/a0/rp_filter: not a number");
    fs_remove("hardened/proc/sys/net/ipv4/conf/a0/rp_filter");
    CHANGE("proc/sys/net/ipv4/conf/all/rp_filter", "0\n", "PPPPPPPPFPPP", HG_RP_FILTER,
           "net.ipv4.conf.eth0.rp_filter = 0"); /* it went away */
    fs_remove("hardened/proc/sys/net/ipv4/conf/a0");

    CHANGE("proc/sys/kernel/kptr_restrict", "0\n", "PPPPPPPPPFPP", HG_KERNEL_LEAKS,
           "kernel.kptr_restrict = 0");
    CHANGE("proc/sys/kernel/kptr_restrict", "2\n", "PPPPPPPPPPPP", HG_KERNEL_LEAKS, "");
    CHANGE("proc/sys/kernel/dmesg_restrict", "0\n", "PPPPPPPPPFPP", HG_KERNEL_LEAKS,
           "kernel.dmesg_restrict = 0");

    CHANGE("proc/sys/kernel/yama/ptrace_scope", "0\n", "PPPPPPPPPPFP", HG_PTRACE,
           "kernel.yama.ptrace_scope = 0");
    CHANGE("proc/sys/kernel/yama/ptrace_scope", "3\n", "PPPPPPPPPPPP", HG_PTRACE, "");
    CHANGE("proc/sys/kernel/yama/ptrace_scope", NULL, "PPPPPPPPPPFP", HG_PTRACE,
           "the Yama security module is not enabled");
}

#define SSHD "etc/ssh/sshd_config"
#define SAFE "PasswordAuthentication no\n"
#define WEAK "Match User a\nPermitRootLogin yes\n"

static void test_ssh_rules(void)
{
    CHANGE(SSHD, SAFE "PermitRootLogin yes\n", "PPPPFPPPPPPP", HG_SSH_ROOT,
           "/etc/ssh/sshd_config:2: PermitRootLogin yes");
    CHANGE(SSHD, SAFE "PermitEmptyPasswords yes\n", "PPPPPPFPPPPP", HG_SSH_EMPTY,
           "/etc/ssh/sshd_config:2: PermitEmptyPasswords yes");
    CHANGE(SSHD, SAFE "Match User a\nPermitRootLogin yes\n", "PPPPFPPPPPPP", HG_SSH_ROOT,
           "/etc/ssh/sshd_config:3: PermitRootLogin yes, in a Match block");
    /* `Match all` is for every connection, over the global value. */
    CHANGE(SSHD, SAFE "PermitRootLogin no\nMatch all\nPermitRootLogin yes\n", "PPPPFPPPPPPP",
           HG_SSH_ROOT, "/etc/ssh/sshd_config:4: PermitRootLogin yes");
    CHANGE(SSHD, SAFE "PermitRootLogin yes\nMatch all\nPermitRootLogin no\n", "PPPPPPPPPPPP",
           HG_SSH_ROOT, "");
    CHANGE(SSHD, "Match all\n" SAFE, "PPPPPPPPPPPP", HG_SSH_PASSWORDS, "");

    CHANGE(SSHD, SAFE, "PPPPPPPPPPPP", HG_SSH_PASSWORDS, "");
    CHANGE(SSHD, "PasswordAuthentication yes\n", "PPPPPFPPPPPP", HG_SSH_PASSWORDS,
           "/etc/ssh/sshd_config:1: PasswordAuthentication yes");
    CHANGE(SSHD, "", "PPPPPFPPPPPP", HG_SSH_PASSWORDS,
           "PasswordAuthentication is not set (default: yes)");
    CHANGE(SSHD, SAFE "UsePAM yes\n", "PPPPPFPPPPPP", HG_SSH_PASSWORDS,
           "KbdInteractiveAuthentication is not set (default: yes), and UsePAM is yes");
    CHANGE(SSHD, SAFE "UsePAM yes\nChallengeResponseAuthentication yes\n", "PPPPPFPPPPPP",
           HG_SSH_PASSWORDS,
           "/etc/ssh/sshd_config:3: KbdInteractiveAuthentication yes, and UsePAM is yes");
    CHANGE(SSHD, SAFE "UsePAM yes\nKbdInteractiveAuthentication no\n", "PPPPPPPPPPPP",
           HG_SSH_PASSWORDS, "");
    CHANGE(SSHD, SAFE "UsePAM no\nKbdInteractiveAuthentication yes\n", "PPPPPPPPPPPP",
           HG_SSH_PASSWORDS, "");

    /* What is not understood is never a pass, and hides nothing that was found. */
    CHANGE(SSHD, "PermitRootLogin yes\nPasswordAuthentication \"no\n", "PPPEFEEPPPPP",
           HG_SSH_PASSWORDS, "!/etc/ssh/sshd_config:2: unbalanced quotes");
    CHANGE(SSHD, SAFE "Include */x.conf\n", "PPPEEEEPPPPP", HG_SSH_ROOT,
           "!/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported");
    CHANGE(SSHD, NULL, "PPPSSSSPPPPP", HG_SSH_ROOT, "");
    fs_dir("hardened/usr/etc");
    fs_dir("hardened/usr/etc/ssh");
    fs_file("hardened/usr/etc/ssh/sshd_config", SAFE "PermitRootLogin yes\n");
    CHANGE(SSHD, NULL, "PPPPFPPPPPPP", HG_SSH_ROOT,
           "/usr/etc/ssh/sshd_config:2: PermitRootLogin yes");
    TREE("hardened", "PPPPPPPPPPPP", HG_SSH_ROOT, ""); /* the one in /etc is used instead */
    fs_remove("hardened/usr/etc/ssh/sshd_config");
    fs_remove("hardened/usr/etc/ssh");
    fs_remove("hardened/usr/etc");

    /* What the pattern of the Include leaves out. */
    fs_file("hardened/etc/ssh/sshd_config.d/20-old.conf.bak", WEAK);
    fs_file("hardened/etc/ssh/sshd_config.d/.20-new.conf", WEAK);
    TREE("hardened", "PPPPPPPPPPPP", HG_SSH_ROOT, "");
    fs_remove("hardened/etc/ssh/sshd_config.d/20-old.conf.bak");
    fs_remove("hardened/etc/ssh/sshd_config.d/.20-new.conf");

    /* As in Fedora, where one of the included files is a link. */
    fs_link("/etc/crypto/policy.config", "ssh-include/etc/ssh/sshd_config.d/15-link.conf");
    TREE("ssh-include", "SSSPFFFSSSSP", HG_SSH_ROOT,
         "/etc/ssh/sshd_config.d/10-first.conf:3: PermitRootLogin yes, in a Match block");
    TREE("ssh-include", "SSSPFFFSSSSP", HG_SSH_PASSWORDS,
         "/etc/ssh/sshd_config:9: PasswordAuthentication yes, in a Match block|"
         "KbdInteractiveAuthentication is not set (default: yes), and UsePAM is yes");
    TREE("ssh-include", "SSSPFFFSSSSP", HG_SSH_EMPTY,
         "/etc/ssh/match.inc:1: PermitEmptyPasswords yes, in a Match block|"
         "/etc/ssh/sshd_config:11: PermitEmptyPasswords yes");
}

static void test_permission_rules(void)
{
    static const char STRANGE[] = "hardened/etc/a\x1b[2J\"\\\n\xff";
    struct hg_report report;

    if (geteuid() == 0) {
        fs_mode("hardened/etc/shadow", 0644);
        TREE("hardened", "PPFPPPPPPPPP", HG_SHADOW,
             "/etc/shadow: open to every user (mode 0644, uid 0, gid 42)");
        fs_mode("hardened/etc/shadow", 0640);
        CHANGE("etc/group", "root:x:0:\n", "PPFPPPPPPPPP", HG_SHADOW,
               "/etc/shadow: readable by a group other than root or shadow (mode 0640, uid 0, "
               "gid 42)");
        CHANGE("etc/group", NULL, "PPFPPPPPPPPP", HG_SHADOW,
               "/etc/shadow: readable by a group other than root or shadow (mode 0640, uid 0, "
               "gid 42)");

        CHECK(rename("hardened/etc/shadow", "shadow") == 0);
        fs_dir("hardened/etc/shadow");
        TREE("hardened", "PPEPPPPPPPPP", HG_SHADOW, "!/etc/shadow: not a regular file");
        fs_remove("hardened/etc/shadow");
        CHECK(rename("shadow", "hardened/etc/shadow") == 0);

        /* The files that sshd_config includes count too. */
        fs_mode("hardened/etc/ssh/sshd_config.d/10-hardening.conf", 0664);
        TREE("hardened", "PPPFPPPPPPPP", HG_SSHD_FILE,
             "/etc/ssh/sshd_config.d/10-hardening.conf: writable by its group (mode 0664, uid 0, "
             "gid 0)");
        fs_mode("hardened/etc/ssh/sshd_config.d/10-hardening.conf", 0644);
        /* And so do the directories, where a file can be replaced or added. */
        fs_mode("hardened/etc/ssh/sshd_config.d", 0775);
        TREE("hardened", "PPPFPPPPPPPP", HG_SSHD_FILE,
             "/etc/ssh/sshd_config.d/: writable by its group (mode 0775, uid 0, gid 0)");
        fs_mode("hardened/etc/ssh/sshd_config.d", 0755);
        fs_mode("ssh-include/etc/crypto", 0775);
        TREE("ssh-include", "SSSFFFFSSSSP", HG_SSHD_FILE,
             "/etc/crypto/: writable by its group (mode 0775, uid 0, gid 0)");
        fs_mode("ssh-include/etc/crypto", 0755);
        CHECK(chown("hardened/etc/ssh", 1234, 0) == 0);
        TREE("hardened", "PPPFPPPPPPPP", HG_SSHD_FILE,
             "/etc/ssh/: not owned by root (mode 0755, uid 1234, gid 0)");
        CHECK(chown("hardened/etc/ssh", 0, 0) == 0);
        CHECK(chown("hardened/etc/ssh/sshd_config", 1234, 0) == 0);
        TREE("hardened", "PPPFPPPPPPPP", HG_SSHD_FILE,
             "/etc/ssh/sshd_config: not owned by root (mode 0644, uid 1234, gid 0)");
        CHECK(chown("hardened/etc/ssh/sshd_config", 0, 0) == 0);
    } else {
        /* /etc/shadow is judged without opening it; sshd_config has to be read. */
        fs_mode("hardened/etc/shadow", 0);
        fs_mode("hardened/etc/ssh/sshd_config", 0);
        audit_tree("hardened", &report);
        check_letters(&report, "PPFFEEEPPPPP", __LINE__);
        check_result(&report, HG_SSH_ROOT, "!/etc/ssh/sshd_config: Permission denied", __LINE__);
        CHECK_NUMBER(report.results[HG_SHADOW].errors.len, 0);
        CHECK(!hg_complete(&report));
        hg_report_free(&report);
        fs_mode("hardened/etc/ssh/sshd_config", 0644);
        fs_mode("hardened/etc/shadow", 0640);
    }

    fs_mode("hardened/usr/bin/tool", 0757);
    TREE("hardened", "PPPPPPPPPPPF", HG_WORLD_WRITABLE, "/usr/bin/tool (mode 0757)");
    fs_mode("hardened/usr/bin/tool", 0755);
    fs_mode("hardened/usr/bin", 01777); /* the sticky bit does not stop new files */
    TREE("hardened", "PPPPPPPPPPPF", HG_WORLD_WRITABLE, "/usr/bin (mode 1777)");
    fs_mode("hardened/usr/bin", 0755);
    fs_mode("hardened", 0777);
    TREE("hardened", "PPPPPPPPPPPF", HG_WORLD_WRITABLE, "/ (mode 0777)");
    fs_mode("hardened", 0755);

    /* A link has mode 0777 and means nothing; /bin is /usr/bin, and is not listed twice. */
    fs_link("usr/bin", "hardened/bin");
    fs_link("tool", "hardened/usr/bin/link");
    TREE("hardened", "PPPPPPPPPPPP", HG_WORLD_WRITABLE, "");
    fs_mode("hardened/usr/bin/tool", 0757);
    TREE("hardened", "PPPPPPPPPPPF", HG_WORLD_WRITABLE, "/usr/bin/tool (mode 0757)");
    fs_mode("hardened/usr/bin/tool", 0755);
    fs_remove("hardened/usr/bin/link");
    fs_remove("hardened/bin");

    /* Any byte but `/` and NUL can be in a name. */
    fs_file(STRANGE, "");
    fs_mode(STRANGE, 0666);
    TREE("hardened", "PPPPPPPPPPPF", HG_WORLD_WRITABLE, "/etc/a\x1b[2J\"\\\n\xff (mode 0666)");
    fs_remove(STRANGE);
}

static void test_whole_trees(void)
{
    TREE("hardened", "PPPPPPPPPPPP", HG_RULES, "");
    TREE("weak", "FFFFFFFFFFFF", HG_RP_FILTER,
         "net.ipv4.conf.eth0.rp_filter = 0|net.ipv4.conf.wlan0.rp_filter = 0");
    TREE("weak", "FFFFFFFFFFFF", HG_TCP_LISTEN,
         "tcp 0.0.0.0:22|tcp 0.0.0.0:8080|tcp [::]:22|tcp [::]:3000");
    TREE("hostile", "FFFEFEEEEEEP", HG_SSH_PASSWORDS,
         "!/etc/ssh/self.conf: too many nested Include levels|"
         "/etc/ssh/self.conf:1: too many included files|"
         "/etc/ssh/sshd_config:2: Include of a path that is not supported|"
         "/etc/ssh/sshd_config:2: Include with a wildcard in a directory is not supported|"
         "/etc/ssh/sshd_config:3: unbalanced quotes|"
         "/etc/ssh/sshd_config:4: sshd does not accept this value|"
         "/etc/ssh/sshd_config:6: sshd does not accept UsePAM inside a Match block");

    /* Nothing there: on a tree the rules do not apply, on the running system it is an error. */
    fs_dir("void");
    TREE("void", "SSSSSSSSSSSS", HG_RULES, "");
    options.live = true;
    TREE("void", "EESSSSSEEEES", HG_TCP_LISTEN, "!/proc/net/tcp: not found; is /proc mounted?");
    options.live = false;

    options.ignored[HG_TCP_LISTEN] = true;
    options.ignored[HG_WORLD_WRITABLE] = true;
    TREE("weak", "IFFFFFFFFFFI", HG_TCP_LISTEN, "");
    options.ignored[HG_TCP_LISTEN] = false;
    options.ignored[HG_WORLD_WRITABLE] = false;
}

/* What Git does not keep of the fixtures. */
static void prepare(void)
{
    fs_mode("hardened/etc/shadow", 0640);
    fs_mode("hostile/etc/shadow", 0644);
    fs_mode("weak/etc/shadow", 0666);
    fs_mode("weak/etc/ssh/sshd_config", 0666);
    fs_mode("weak/etc/cron.d", 0777);
    fs_mode("weak/etc/cron.d/job", 0666);
    fs_mode("weak/usr/bin/tool", 0777);
    if (geteuid() == 0) {
        CHECK(chown("hardened/etc/shadow", 0, 42) == 0);
        CHECK(chown("weak/etc/shadow", 1000, 1000) == 0);
    }
}

void test_audit(void)
{
    int before = fs_open_descriptors();

    CHECK(chdir("fixtures") == 0);
    prepare();
    test_whole_trees();
    test_network_rules();
    test_kernel_rules();
    test_ssh_rules();
    test_permission_rules();
    TREE("hardened", "PPPPPPPPPPPP", HG_RULES, ""); /* every change was undone */
    CHECK(chdir("..") == 0);
    CHECK_NUMBER(fs_open_descriptors(), before);
}
