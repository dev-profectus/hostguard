#include <stdlib.h>
#include <string.h>

#include "logindefs.h"
#include "mounts.h"
#include "netlisten.h"
#include "passwd.h"
#include "perms.h"
#include "report.h"
#include "rules.h"
#include "sshconf.h"
#include "test.h"
#include "units.h"

/* --- /proc/net --- */

#define HEADING "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n"
#define TAIL " 00000000:00000000 00:00000000 00000000     0        0 20561 1 0000000000000000\n"
#define V6_ANY "00000000000000000000000000000000"
#define V6_MAPPED_LITTLE "0000000000000000FFFF000000000000"
#define V6_MAPPED_BIG "00000000000000000000FFFF00000000"
#define V6_LOOPBACK "00000000000000000000000001000000"

/* "4:22|6:22", or "line N" if that line was refused. */
static void check_table(const char *text, enum hg_proto proto, bool v6, const char *expected,
                        int line)
{
    struct hg_sockets sockets = {0};
    struct hg_buf got = {0};
    size_t bad = hg_net_parse(text, strlen(text), proto, v6, &sockets);

    hg_buf_str(&got, "");
    if (bad != 0) {
        hg_buf_str(&got, "line ");
        hg_buf_uint(&got, bad);
    } else {
        for (size_t i = 0; i < sockets.len; i++) {
            hg_buf_str(&got, i == 0 ? "" : "|");
            hg_buf_str(&got, sockets.items[i].v6 ? "6:" : "4:");
            hg_buf_uint(&got, sockets.items[i].port);
        }
    }
    test_text(got.data, expected, __FILE__, line);
    hg_buf_free(&got);
    free(sockets.items);
}

#define TCP4(text, expected) check_table(HEADING text, HG_TCP, false, expected, __LINE__)
#define TCP6(text, expected) check_table(HEADING text, HG_TCP, true, expected, __LINE__)
#define UDP4(text, expected) check_table(HEADING text, HG_UDP, false, expected, __LINE__)
#define UDP6(text, expected) check_table(HEADING text, HG_UDP, true, expected, __LINE__)

static void test_sockets(void)
{
    TCP4("", "");
    TCP4("   0: 00000000:0016 00000000:0000 0A" TAIL, "4:22");
    TCP4("12345: 00000000:FFFF 00000000:0000 0A" TAIL, "4:65535");
    TCP4("   0: 0100007F:0016 00000000:0000 0A" TAIL, "");  /* 127.0.0.1 */
    TCP4("   0: 0500A8C0:0016 00000000:0000 0A" TAIL, "");  /* one address */
    TCP4("   0: 00000000:0016 0100007F:C350 01" TAIL, "");  /* established */
    TCP4("   0: 00000000:0016 00000000:0000 07" TAIL, "");  /* closed */
    TCP4("   1: 00000000:1F90 00000000:0000 0A" TAIL "   0: 00000000:0016 00000000:0000 0A" TAIL
         "   2: 00000000:1F90 00000000:0000 0A" TAIL,
         "4:8080|4:22|4:8080");

    TCP6("   0: " V6_ANY ":0016 " V6_ANY ":0000 0A" TAIL, "6:22");
    TCP6("   0: " V6_MAPPED_LITTLE ":0016 " V6_ANY ":0000 0A" TAIL, "6:22");
    TCP6("   0: " V6_MAPPED_BIG ":0016 " V6_ANY ":0000 0A" TAIL, "6:22");
    TCP6("   0: " V6_LOOPBACK ":0016 " V6_ANY ":0000 0A" TAIL, "");

    TCP6("   0: 01000000000000000000000000000000:0016 " V6_ANY ":0000 0A" TAIL, "");
    TCP6("   0: 00000000010000000000000000000000:0016 " V6_ANY ":0000 0A" TAIL, "");
    TCP6("   0: 00000000000000000100000000000000:0016 " V6_ANY ":0000 0A" TAIL, "");

    UDP4("  10: 00000000:0035 00000000:0000 07" TAIL, "4:53");
    UDP4("  10: 00000000:0035 00000000:0000 0A" TAIL, "");
    UDP4("  10: 00000000:C350 08080808:0035 01" TAIL, "");  /* connected */
    UDP4("  10: 00000000:C350 08080808:0035 07" TAIL, "");
    UDP4("  10: 00000000:C350 08080808:0000 07" TAIL, "");
    UDP4("  10: 00000000:C350 00000000:0035 07" TAIL, "");
    UDP6("  10: " V6_ANY ":14E9 " V6_ANY ":0000 07" TAIL, "6:5353");

    /* Anything else is an error, with its line. */
    check_table("", HG_TCP, false, "line 1", __LINE__);
    check_table("\n", HG_TCP, false, "line 1", __LINE__);
    check_table("garbage\n", HG_TCP, false, "line 1", __LINE__);
    check_table("  sl", HG_TCP, false, "line 1", __LINE__);
    check_table("  slot\n", HG_TCP, false, "line 1", __LINE__);
    TCP4("\n", "line 2");
    TCP4("   0: 00000000:0016 00000000:0000 0A", "line 2"); /* cut */
    TCP4("   0: 00000000:0016 00000000:0000\n", "line 2");
    TCP4("   0: 00000000:0016 00000000:0000 0A0" TAIL, "line 2");
    TCP4("   0: 00000000:0016 00000000:0000 0G" TAIL, "line 2");
    TCP4("   0: 00000000:00016 00000000:0000 0A" TAIL, "line 2");
    TCP4("   0: 00000000-0016 00000000:0000 0A" TAIL, "line 2");
    TCP4("   0: 0000000:00016 00000000:0000 0A" TAIL, "line 2");
    TCP4("   0  00000000:0016 00000000:0000 0A" TAIL, "line 2");
    TCP4("   :  00000000:0016 00000000:0000 0A" TAIL, "line 2");
    TCP4("  -1: 00000000:0016 00000000:0000 0A" TAIL, "line 2");
    TCP4("   0: " V6_ANY ":0016 " V6_ANY ":0000 0A" TAIL, "line 2");
    TCP6("   0: 00000000:0016 00000000:0000 0A" TAIL, "line 2");
    TCP4("   0: 00000000:0016 00000000:0000 0A" TAIL "x\n", "line 3");
}

/* --- sshd_config --- */

struct memory_file {
    const char *pattern;
    const char *text;
};

static const struct memory_file FILES[] = {
    {"root", "PermitRootLogin yes\n"},
    {"match", "Match User a\nPermitRootLogin yes\n"},
    {"all", "Match all\nPermitRootLogin yes\n"},
    {"both", "Match User a\nMatch all\nPermitRootLogin yes\n"},
    {"loop", "Include loop\n"},
    {"deep", "Include deep\nMatch User a\nPermitRootLogin yes\n"},
};

static void include_memory(void *ctx, struct hg_ssh *ssh, const char *pattern, struct hg_place at,
                           unsigned depth, enum hg_ssh_scope scope)
{
    (void)ctx;
    (void)at;
    for (size_t i = 0; i < sizeof(FILES) / sizeof(FILES[0]); i++) {
        if (strcmp(pattern, FILES[i].pattern) == 0) {
            hg_ssh_parse(ssh, pattern, FILES[i].text, strlen(FILES[i].text), depth, scope);
            return;
        }
    }
    hg_config_error(&ssh->errors, (struct hg_place){"include", 0}, pattern);
}

/*
 * "root+c:1" is `PermitRootLogin yes` in line 1, and `-` any other value. After it, `@` is for
 * `Match all` and `*` for the other Match blocks.
 */
static void check_ssh(const char *text, size_t len, const char *expected, int line)
{
    static const char *const NAMES[] = {"root", "password", "kbd",     "empty", "pam",
                                        "x11",  "tcp",      "disable", "tries",
                                        "grace", "alive", "env", "log"};
    static const char *const SCOPES[] = {"", "@", "*"};
    struct hg_ssh ssh = {.include = include_memory};
    struct hg_buf got = {0};
    char *errors;

    hg_ssh_parse(&ssh, "c", text, len, 0, HG_SSH_GLOBAL);
    for (size_t i = 0; i < ssh.len; i++) {
        hg_buf_str(&got, i == 0 ? "" : " ");
        hg_buf_str(&got, NAMES[ssh.items[i].key]);
        hg_buf_str(&got, ssh.items[i].value != 0 ? "+" : "-");
        hg_buf_str(&got, SCOPES[ssh.items[i].scope]);
        CHECK((ssh.items[i].match != NULL) == (ssh.items[i].scope == HG_SSH_MATCH));
        hg_place_text(&got, (struct hg_place){ssh.items[i].file, ssh.items[i].line});
    }
    errors = test_texts(&ssh.errors);
    hg_buf_str(&got, ssh.errors.len > 0 ? "!" : "");
    hg_buf_str(&got, errors);
    test_text(got.data, expected, __FILE__, line);
    free(errors);
    hg_buf_free(&got);
    hg_ssh_free(&ssh);
}

#define SSH(text, expected) check_ssh(text, sizeof(text) - 1, expected, __LINE__)
#define REFUSED "sshd does not accept this value"

static void test_ssh(void)
{
    /* Keywords, separators, quotes and comments, as sshd reads them. */
    SSH("", "");
    SSH("# PermitRootLogin yes\n\n   \t\n", "");
    SSH("# don't\n", "");
    SSH("PermitRootLogin yes", "root+c:1");
    SSH("permitrootlogin YES\n", "root+c:1");
    SSH(" \t PermitRootLogin \t yes \t\r\n", "root+c:1");
    SSH("PermitRootLogin=yes\n", "root+c:1");
    SSH("PermitRootLogin = yes\n", "root+c:1");
    SSH("PermitRootLogin == yes\n", "!c:1: " REFUSED);
    SSH("PermitRootLogin \"yes\"\n", "root+c:1");
    SSH("PermitRootLogin 'yes'\n", "root+c:1");
    SSH("PermitRootLogin ye\"s\"\n", "root+c:1");
    SSH("\"PermitRootLogin\" yes\n", "root+c:1");
    SSH("\"PermitRootLogin\" =yes\n", "!c:1: " REFUSED);
    SSH("PermitRootLogin yes # comment\n", "root+c:1");
    SSH("PermitRootLogin yes#comment\n", "!c:1: " REFUSED);
    SSH("PermitRootLogin \"yes\n", "!c:1: unbalanced quotes");
    SSH("PermitRootLogin\"yes\n", "!c:1: unbalanced quotes");
    SSH("\"PermitRootLogin yes\n", "!c:1: unbalanced quotes");
    SSH("PermitRootLogin yes\f\n", "root+c:1");
    SSH("PermitRootLoginX yes\nXPermitRootLogin yes\n", "");
    SSH("Banner \"PermitRootLogin yes\"\n", "");

    /* Values. */
    SSH("PermitRootLogin no\n", "root-c:1");
    SSH("PermitRootLogin prohibit-password\n", "root-c:1");
    SSH("PermitRootLogin without-password\n", "root-c:1");
    SSH("PermitRootLogin forced-commands-only\n", "root-c:1");
    SSH("PasswordAuthentication prohibit-password\n", "!c:1: " REFUSED);
    SSH("PermitRootLogin\n", "!c:1: " REFUSED);
    SSH("PermitRootLogin yes no\n", "!c:1: " REFUSED);
    SSH("PermitRootLogin maybe\n", "!c:1: " REFUSED);
    SSH("ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n", "kbd-c:1");
    SSH("SkeyAuthentication yes\n", "kbd+c:1");
    SSH("X11Forwarding yes\nAllowTcpForwarding all\nDisableForwarding no\n",
        "x11+c:1 tcp+c:2 disable-c:3");
    SSH("AllowTcpForwarding Yes\n", "tcp+c:1");
    SSH("AllowTcpForwarding local\n", "tcp-c:1");
    SSH("AllowTcpForwarding REMOTE\n", "tcp-c:1");
    SSH("X11Forwarding all\n", "!c:1: " REFUSED);
    SSH("AllowTcpForwarding prohibit-password\n", "!c:1: " REFUSED);
    SSH("MaxAuthTries 2147483647\n", "tries+c:1");
    SSH("MaxAuthTries \"006\"\n", "tries+c:1");
    SSH("MaxAuthTries 0\n", "tries-c:1");
    SSH("MaxAuthTries 2147483648\n", "!c:1: " REFUSED);
    SSH("MaxAuthTries 99999999999999999999\n", "!c:1: " REFUSED);
    SSH("MaxAuthTries -1\n", "!c:1: " REFUSED);
    SSH("MaxAuthTries 4x\n", "!c:1: " REFUSED);
    SSH("MaxAuthTries \"\"\n", "!c:1: " REFUSED);
    SSH("MaxAuthTries yes\n", "!c:1: " REFUSED);
    SSH("PermitRootLogin 1\n", "!c:1: " REFUSED);
    SSH("PermitUserEnvironment yes\nLogLevel quiet\n", "env+c:1 log-c:2");
    SSH("PermitUserEnvironment no\nLogLevel FATAL\n", "env-c:1 log+c:2");
    SSH("PermitUserEnvironment NO\nLogLevel Debug3\n", "env+c:1 log+c:2"); /* a list */
    SSH("PermitUserEnvironment \"\"\nLogLevel \"\"\n", "!c:1: " REFUSED "|c:2: " REFUSED);
    SSH("PermitUserEnvironment\nLogLevel\n", "!c:1: " REFUSED "|c:2: " REFUSED);
    SSH("PermitUserEnvironment A B\nLogLevel INFO INFO\n", "!c:1: " REFUSED "|c:2: " REFUSED);
    SSH("LogLevel DEBUG4\nLogLevel 3\nLogLevel yes\nLogLevel SILENT2\n",
        "!c:1: " REFUSED "|c:2: " REFUSED "|c:3: " REFUSED "|c:4: " REFUSED);
    SSH("LogLevel Silent\n", "log-c:1");
    SSH("Match all\nPermitUserEnvironment yes\nLogLevel INFO\n", "env+c:2 log+@c:3");
    SSH("Match User a\nLogLevel INFO\nPermitUserEnvironment no\n",
        "log+*c:2!c:3: sshd does not accept PermitUserEnvironment inside a Match block");
    SSH("PermitEmptyPasswords yes\nUsePAM yes\nPasswordAuthentication no\n",
        "empty+c:1 pam+c:2 password-c:3");

    /* The first value wins, except that every Match block can bring its own. */
    SSH("PermitRootLogin no\nPermitRootLogin yes\n", "root-c:1");
    SSH("PermitRootLogin no\nMatch User a\n  PermitRootLogin yes\n", "root-c:1 root+*c:3");
    SSH("Match User a\nPermitRootLogin yes\nPermitRootLogin yes\n", "root+*c:2");
    SSH("Match User a\nPermitRootLogin no\nPermitRootLogin yes\nMatch User b\n"
        "PermitRootLogin yes\n", "root-*c:2 root+*c:5");
    SSH("Match User a\nX y\nMatch all\nPermitRootLogin yes\n", "root+@c:4");
    SSH("Match ALL\nPermitRootLogin yes\n", "root+@c:2");
    SSH("PermitRootLogin yes\nMatch all\nPermitRootLogin no\n", "root+c:1 root-@c:3");
    SSH("Match all\nPermitRootLogin no\nPermitRootLogin yes\n", "root-@c:2");
    SSH("Match all\nPermitRootLogin no\nMatch User a\nPermitRootLogin yes\n", "root-@c:2");
    SSH("Match User a\nPermitRootLogin yes\nMatch all\nPermitRootLogin no\n",
        "root+*c:2 root-@c:4");
    SSH("Match all\nUsePAM yes\n", "pam+c:2");
    SSH("UsePAM no\nMatch all\nUsePAM yes\n", "pam-c:1");
    SSH("Match all User a\nPermitRootLogin yes\n", "root+*c:2");
    SSH("Match User a\nUsePAM yes\n", "!c:2: sshd does not accept UsePAM inside a Match block");

    /* Include: in place, and a block does not leak out of the file that opens it. */
    SSH("Include root\nPermitRootLogin no\n", "root+root:1");
    SSH("PermitRootLogin no\nInclude root\n", "root-c:1");
    SSH("Include match\nPermitRootLogin no\n", "root+*match:2 root-c:2");
    SSH("Match User a\nInclude root\n", "root+*root:1");
    SSH("Match User a\nInclude root\nPermitRootLogin no\n", "root+*root:1");
    SSH("Match User a\nPermitRootLogin no\nInclude root\n", "root-*c:2");
    /* A block in the included file is another one, and after it the first goes on. */
    SSH("Match User a\nPermitRootLogin no\nInclude match\nPermitRootLogin yes\n",
        "root-*c:2 root+*match:2");
    SSH("Match User a\nInclude match\nPermitRootLogin yes\n", "root+*match:2 root+*c:3");
    SSH("Match User a\nInclude all\n", "root+*all:2");
    SSH("Match all\nInclude root\n", "root+@root:1");
    SSH("Include all\nPermitRootLogin no\n", "root+@all:2");
    SSH("Include root match\n", "root+root:1 root+*match:2");
    SSH("Include\n", "!c:1: Include without a file");
    SSH("Include nothing\n", "!include: nothing");
    SSH("Include a\\ b\n", "!include: a b");
    SSH("Include \"a\\ b\"\n", "!include: a\\ b");
    SSH("Include loop\n", "!loop: too many nested Include levels");

    /* Bytes that a text file should not have. */
    SSH("PermitRootLogin no\0\nPermitRootLogin yes\n", "!c: contains NUL bytes");
    SSH("\xEF\xBB\xBFPermitRootLogin yes\n", "");
    SSH("PermitRootLogin \xFF\n", "!c:1: " REFUSED);
}

/* The seconds that sshd takes `value` for, or -1 if it does not accept it. */
static void check_time(const char *value, long expected, int line)
{
    static const char *const KEYS[] = {"LoginGraceTime ", "ClientAliveInterval "};

    for (size_t i = 0; i < 2; i++) {
        struct hg_ssh ssh = {.include = include_memory};
        struct hg_buf text = {0};

        hg_buf_str(&text, KEYS[i]);
        hg_buf_str(&text, value);
        hg_ssh_parse(&ssh, "c", text.data, text.len, 0, HG_SSH_GLOBAL);
        test_number((long)(ssh.len + ssh.errors.len), 1, __FILE__, line);
        test_number(ssh.len == 1 ? ssh.items[0].value : -1, expected, __FILE__, line);
        hg_ssh_free(&ssh);
        hg_buf_free(&text);
    }
}

#define TIME(value, expected) check_time(value, expected, __LINE__)

static void test_ssh_levels(void)
{
    static const char *const NAMES[] = {"QUIET", "FATAL",  "ERROR",  "INFO",  "VERBOSE",
                                        "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"};

    for (size_t i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++) {
        struct hg_ssh ssh = {.include = include_memory};
        struct hg_buf text = {0};

        hg_buf_str(&text, "LogLevel ");
        hg_buf_str(&text, NAMES[i]);
        hg_ssh_parse(&ssh, "c", text.data, text.len, 0, HG_SSH_GLOBAL);
        CHECK_NUMBER(ssh.len, 1);
        CHECK_NUMBER(ssh.items[0].value, (long)i);
        CHECK_TEXT(hg_ssh_log_level(ssh.items[0].value), NAMES[i]);
        hg_ssh_free(&ssh);
        hg_buf_free(&text);
    }
    CHECK_TEXT(hg_ssh_log_level(HG_SSH_INFO), "INFO");
    CHECK_TEXT(hg_ssh_log_level(HG_SSH_VERBOSE), "VERBOSE");
}

static void test_ssh_times(void)
{
    TIME("0", 0);
    TIME("0m", 0);
    TIME("90", 90);
    TIME("090S", 90);
    TIME("1m30", 90);
    TIME("1M30s", 90);
    TIME("30s1m", 90);
    TIME("2h", 7200);
    TIME("2H", 7200);
    TIME("1d", 86400);
    TIME("1D", 86400);
    TIME("1w", 604800);
    TIME("1W1", 604801);
    TIME("2147483647", 2147483647);
    TIME("2147483648", -1);
    TIME("2147483646s1", 2147483647);
    TIME("2147483647s1", -1);
    TIME("3550w", 2147040000);
    TIME("3551w", -1); /* it does not fit in an int */
    TIME("99999999999999999999", -1);
    TIME("", -1);
    TIME("\"\"", -1);
    TIME("m", -1);
    TIME("1mm", -1);
    TIME("-1", -1);
    TIME("+1", 1);
    TIME("1m+30", 90);
    TIME("\" 1m \t30\"", 90);
    TIME("++1", -1);
    TIME("+ 1", -1);
    TIME("\"1 \"", -1);
    TIME("1.5m", -1);
    TIME("\"1 m\"", -1);
    TIME("none", -1);
    TIME("1m 30s", -1);

    SSH("Match all\nLoginGraceTime 30\n", "grace+c:2");
    SSH("Match User a\nClientAliveInterval 30\nLoginGraceTime 30\n",
        "alive+*c:2!c:3: sshd does not accept LoginGraceTime inside a Match block");
}

/* --- Owners and modes --- */

enum file { SECRET, SETTINGS, PRIVATE_KEY };

static void check_mode(uint32_t uid, uint32_t gid, uint32_t mode, enum file file,
                       const char *expected, int line)
{
    struct hg_meta meta = {.uid = uid, .gid = gid, .mode = mode};
    struct hg_findings problems = {0};
    char *got;

    if (file == SECRET) {
        hg_shadow_problems("f", &meta, 42, &problems);
    } else if (file == PRIVATE_KEY) {
        hg_host_key_problems("f", &meta, 42, &problems);
    } else {
        hg_config_problems("f", &meta, &problems);
    }
    got = test_texts(&problems);
    test_text(got, expected, __FILE__, line);
    free(got);
    hg_findings_free(&problems);
}

#define SHADOW(uid, gid, mode, expected) check_mode(uid, gid, mode, SECRET, expected, __LINE__)
#define CONFIG(uid, gid, mode, expected) check_mode(uid, gid, mode, SETTINGS, expected, __LINE__)
#define HOST_KEY(uid, gid, mode, expected)                                                        \
    check_mode(uid, gid, mode, PRIVATE_KEY, expected, __LINE__)

static void check_group(const char *text, long expected, int line)
{
    uint32_t gid = 0;
    bool found = hg_group_id(text, strlen(text), "shadow", &gid);

    test_number(found ? (long)gid : -1L, expected, __FILE__, line);
}

#define REPLACEABLE(owner, bits, user)                                                            \
    hg_replaceable(&(struct hg_meta){.uid = (owner), .mode = (bits)},                             \
                   &(struct hg_meta){.uid = (user)})

static void test_replaceable(void)
{
    CHECK(!REPLACEABLE(0, 0755, 0));
    CHECK(!REPLACEABLE(0, 0755, 1000)); /* its owner can change it, but that is not about `dir` */
    CHECK(REPLACEABLE(1000, 0755, 0));
    CHECK(REPLACEABLE(0, 0775, 0));
    CHECK(REPLACEABLE(0, 0757, 0));
    CHECK(!REPLACEABLE(0, 01777, 0)); /* /tmp, and /nix/store with 01775 */
    CHECK(REPLACEABLE(0, 01777, 1000));
    CHECK(REPLACEABLE(1000, 01755, 0));
}

static void test_permissions(void)
{
    const struct hg_meta meta = {.uid = 0, .gid = 42, .mode = 0640};
    struct hg_findings problems = {0};

    SHADOW(0, 0, 0000, "");
    SHADOW(0, 0, 0400, "");
    SHADOW(0, 0, 0640, "");
    SHADOW(0, 42, 0640, "");
    SHADOW(0, 7, 0600, "");
    SHADOW(0, 7, 0640,
           "f: readable by a group other than root or shadow (mode 0640, uid 0, gid 7)");
    SHADOW(0, 42, 0660, "f: writable by its group (mode 0660, uid 0, gid 42)");
    SHADOW(0, 0, 0644, "f: open to every user (mode 0644, uid 0, gid 0)");
    SHADOW(0, 0, 0602, "f: open to every user (mode 0602, uid 0, gid 0)");
    SHADOW(0, 0, 0601, "f: open to every user (mode 0601, uid 0, gid 0)");
    SHADOW(1000, 0, 0600, "f: not owned by root (mode 0600, uid 1000, gid 0)");
    SHADOW(4294967295U, 0, 0600, "f: not owned by root (mode 0600, uid 4294967295, gid 0)");
    HOST_KEY(0, 0, 0600, "");
    HOST_KEY(0, 0, 0400, "");
    HOST_KEY(0, 42, 0640, "");
    HOST_KEY(0, 42, 0600, "");
    HOST_KEY(0, 7, 0600, "");
    HOST_KEY(0, 0, 0640,
             "f: readable by a group other than ssh_keys (mode 0640, uid 0, gid 0)");
    HOST_KEY(0, 42, 0660, "f: writable by its group (mode 0660, uid 0, gid 42)");
    HOST_KEY(0, 42, 0620, "f: writable by its group (mode 0620, uid 0, gid 42)");
    HOST_KEY(0, 42, 0644, "f: open to every user (mode 0644, uid 0, gid 42)");
    HOST_KEY(0, 42, 0602, "f: open to every user (mode 0602, uid 0, gid 42)");
    HOST_KEY(0, 42, 0601, "f: open to every user (mode 0601, uid 0, gid 42)");
    HOST_KEY(0, 42, 0700, "f: executable (mode 0700, uid 0, gid 42)");
    HOST_KEY(0, 42, 0650, "f: executable (mode 0650, uid 0, gid 42)");
    HOST_KEY(42, 42, 0777, "f: not owned by root (mode 0777, uid 42, gid 42)|"
                           "f: open to every user (mode 0777, uid 42, gid 42)");
    /* A system without that group. */
    hg_host_key_problems("f", &(struct hg_meta){.mode = 0640}, 0, &problems);
    CHECK_NUMBER(problems.len, 1);
    hg_findings_free(&problems);

    hg_shadow_problems("f", &meta, 0, &problems); /* a system without that group */
    CHECK_NUMBER(problems.len, 1);
    hg_findings_free(&problems);

    CONFIG(0, 0, 0644, "");
    CONFIG(0, 0, 0600, "");
    CONFIG(0, 0, 0664, "f: writable by its group (mode 0664, uid 0, gid 0)");
    CONFIG(0, 0, 0646, "f: writable by every user (mode 0646, uid 0, gid 0)");
    CONFIG(1000, 0, 0644, "f: not owned by root (mode 0644, uid 1000, gid 0)");

    check_group("root:x:0:\nshadow:x:42:\n", 42, __LINE__);
    check_group("shadow:x:42:a,b", 42, __LINE__);
    check_group("shadow:x:42", 42, __LINE__);
    check_group("shadow:x:0:\n", 0, __LINE__);
    check_group("shadow:x:4294967295:\n", 4294967295L, __LINE__);
    check_group("shadow:x:4294967296:\n", -1, __LINE__);
    check_group("shadow:x::\n", -1, __LINE__);
    check_group("shadow:x:-1:\n", -1, __LINE__);
    check_group("shadow:x:4x:\n", -1, __LINE__);
    check_group("shadow:x\n1:42:\n", -1, __LINE__);
    check_group("shadows:x:42:\nxshadow:x:42:\nshadow", -1, __LINE__);
    check_group("shadow::1:x:7:\n", 1, __LINE__);
    check_group("shadows:x:7:\nshadow2::8:\nshadow:x:42:\n", 42, __LINE__);
    check_group("", -1, __LINE__);
}

/* --- Score and status --- */

typedef void passwd_parser(const char *file, const char *text, size_t len,
                           struct hg_findings *evidence, struct hg_findings *errors);

static void check_passwd(passwd_parser *parse, const char *text, size_t len, const char *expected,
                         int line)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_buf got = {0};
    char *list;

    parse("p", text, len, &evidence, &errors);
    list = test_texts(&evidence);
    hg_buf_str(&got, list);
    free(list);
    list = test_texts(&errors);
    hg_buf_str(&got, errors.len > 0 ? "!" : "");
    hg_buf_str(&got, list);
    free(list);
    test_text(got.data, expected, __FILE__, line);
    hg_buf_free(&got);
    hg_findings_free(&errors);
    hg_findings_free(&evidence);
}

#define PASSWD(text, expected)                                                                    \
    check_passwd(hg_passwd_parse, text, sizeof(text) - 1, expected, __LINE__)
#define SHELLS(text, expected)                                                                    \
    check_passwd(hg_passwd_shells, text, sizeof(text) - 1, expected, __LINE__)
#define MALFORMED "not in the format of passwd(5)"
#define NOT_X " has a password field that is not x"

static void test_passwd(void)
{
    PASSWD("", "");
    PASSWD("root:x:0:0:root:/root:/bin/bash\n", "");
    PASSWD("# a:x:0:0\n\n \t\n #b:x:0:0\n", "");
    PASSWD("root:x:0:0\na:x:0:0::/:/bin/sh\nb:x:1:0::/:/bin/sh\n", "p:2: a has UID 0");
    PASSWD(" \t a:x:0:0", "p:1: a has UID 0");
    PASSWD("a b:x:00:5::/:/bin/sh\r\n", "p:1: a b has UID 0");
    PASSWD("root:x:0:0\nroot:x:0:0\nRoot:x:0:0\n", "p:2: root has UID 0 again|p:3: Root has UID 0");
    PASSWD("root:x:5:0\nroot:x:0:0\n", "p:2: root has UID 0 again");
    PASSWD("a:x:10:0\na:x:4294967295:4294967295\n", "");

    /* The field is never shown, and `x` is the only one that points to /etc/shadow. */
    PASSWD("a::1:1\nb:secret:1:1\nc:*:1:1\nd:!:1:1\ne:!!:1:1\nf:X:1:1\ng:xx:1:1\n",
           "p:1: a has no password|p:2: b" NOT_X "|p:3: c" NOT_X "|p:4: d" NOT_X "|p:5: e" NOT_X
           "|p:6: f" NOT_X "|p:7: g" NOT_X);
    PASSWD("a::0:0\n", "p:1: a has UID 0|p:1: a has no password");
    PASSWD("root:secret:0:0\n", "p:1: root" NOT_X);

    PASSWD("a:x:4294967296:0\nb:x:99999999999999999999:0\nc:x:0:4294967296\n",
           "!p:1: " MALFORMED "|p:2: " MALFORMED "|p:3: " MALFORMED);
    PASSWD("a\na:x\na:x:0\na:x::0\na:x:0:\n:x:0:0\n",
           "!p:1: " MALFORMED "|p:2: " MALFORMED "|p:3: " MALFORMED "|p:4: " MALFORMED
           "|p:5: " MALFORMED "|p:6: " MALFORMED);
    /* The C library reads all of these as 0. */
    PASSWD("a:x:-0:0\na:x:+0:0\na:x: 0:0\n",
           "!p:1: " MALFORMED "|p:2: " MALFORMED "|p:3: " MALFORMED);
    PASSWD("a:x:1:1\nroot:x:0:0\n", "");
    PASSWD("a:x:18446744073709551616:0\n", "!p:1: " MALFORMED);
    PASSWD("a:x:0x0:0\na:x:0 :0\n", "!p:1: " MALFORMED "|p:2: " MALFORMED);
    PASSWD("+\n-a::::::\n",
           "!p:1: NIS entries are not supported|p:2: NIS entries are not supported");
    PASSWD("a:x:0:0\0\n", "!p: contains NUL bytes");
}

#define SHELL " has the login shell "
#define NO_SHELL " has no shell, so it gets /bin/sh"

static void test_shells(void)
{
    SHELLS("", "");
    SHELLS("root:x:0:0:root:/root:/bin/bash\na:x:1000:1000::/home/a:/bin/bash\n", "");
    SHELLS("a:x:999:999::/:/bin/sh\nb:x:1:1::/:/usr/bin/zsh\n",
           "p:1: a" SHELL "/bin/sh|p:2: b" SHELL "/usr/bin/zsh");
    SHELLS("toor:x:0:0::/root:/bin/sh\nRoot:x:0:0::/root:/bin/sh\n",
           "p:1: toor" SHELL "/bin/sh|p:2: Root" SHELL "/bin/sh");
    SHELLS("root:x:0:0::/root:/bin/sh\nroot:x:5:5::/root:/bin/sh\n", "p:2: root" SHELL "/bin/sh");
    SHELLS("nobody:x:65534:65534::/:/bin/sh\na:x:65533:1::/:/bin/sh\nb:x:65535:1::/:/bin/sh\n",
           "p:1: nobody" SHELL "/bin/sh");

    SHELLS("a:x:1:1::/:/usr/sbin/nologin\nb:x:2:2::/:/sbin/nologin\nc:x:3:3::/:/bin/false\n"
           "d:x:4:4::/:/usr/bin/false\ne:x:5:5::/:/usr/bin/nologin\n"
           "f:x:6:6::/:/run/current-system/sw/bin/nologin\n", "");
    /* Only the ones of the system: another one can be any program with that name. */
    SHELLS("a:x:1:1::/:/tmp/nologin\nb:x:1:1::/:nologin\nc:x:1:1::/:/bin/nologin2\n"
           "d:x:1:1::/:/bin/../tmp/false\ne:x:1:1::/:/bin/\nf:x:1:1::/:/bin//false\n",
           "p:1: a" SHELL "/tmp/nologin|p:2: b" SHELL "nologin|p:3: c" SHELL "/bin/nologin2|"
           "p:4: d" SHELL "/bin/../tmp/false|p:5: e" SHELL "/bin/|p:6: f" SHELL "/bin//false");
    /* The shell is all that is left of the line, as for the C library. */
    SHELLS("a:x:1:1::/:/sbin/nologin:\nb:x:1:1::/:/sbin/nologin\r\nc:x:1:1::/:/sbin/nologin \n"
           "d:x:1:1:/sbin/nologin:/:/bin/sh\n",
           "p:1: a" SHELL "/sbin/nologin:|p:2: b" SHELL "/sbin/nologin\r|"
           "p:3: c" SHELL "/sbin/nologin |p:4: d" SHELL "/bin/sh");
    SHELLS("a:x:1:1::/:\nb:x:1:1::/\nc:x:1:1:\nd:x:1:1",
           "p:1: a" NO_SHELL "|p:2: b" NO_SHELL "|p:3: c" NO_SHELL "|p:4: d" NO_SHELL);

    /* These three only run their own command: with a shell, they are an account like the rest. */
    SHELLS("sync:x:4:65534::/bin:/bin/sync\nshutdown:x:6:0::/sbin:/sbin/shutdown\n"
           "halt:x:7:0::/sbin:/usr/sbin/halt\n", "");
    SHELLS("sync:x:4:65534::/bin:/bin/sh\nhalt:x:7:0::/sbin:/bin/sync\na:x:8:0::/:/bin/sync\n"
           "sync:x:4:65534::/bin:/tmp/sync\n",
           "p:1: sync" SHELL "/bin/sh|p:2: halt" SHELL "/bin/sync|p:3: a" SHELL "/bin/sync|"
           "p:4: sync" SHELL "/tmp/sync");

    SHELLS("a:x:1\n+b::::::/bin/sh\n#c:x:1:1::/:/bin/sh\n\n d:x:1:1::/:/bin/sh\n",
           "p:5: d" SHELL "/bin/sh!p:1: " MALFORMED "|p:2: NIS entries are not supported");
    SHELLS("a:x:1:1::/:/bin/sh\0\n", "!p: contains NUL bytes");
}

/* What does not fit is never lost in silence. */
static void test_full_lists(void)
{
    struct hg_report report = {.root = "/"};
    struct hg_result *result = &report.results[0];
    struct hg_buf text = {0};
    struct hg_buf half = {0};

    for (size_t i = 0; i < HG_MAX_FINDINGS / 2 / 1024; i++) {
        char block[1024];

        memset(block, 'a', sizeof(block));
        hg_buf_add(&half, block, sizeof(block));
    }
    hg_buf_add(&text, half.data, half.len - 1);
    hg_find(&result->evidence, (struct hg_place){"/", 0}, &text);
    half.data[0] = 'b';
    hg_buf_add(&text, half.data, half.len - 1);
    hg_find(&result->evidence, (struct hg_place){"/", 0}, &text);
    CHECK_NUMBER(result->evidence.len, 2);
    hg_settle(result, true);
    CHECK_NUMBER(result->errors.len, 0);

    hg_buf_str(&text, "");
    hg_find(&result->evidence, (struct hg_place){"/", 0}, &text);
    CHECK_NUMBER(result->evidence.len, 2);
    hg_settle(result, true);
    CHECK_NUMBER(result->status, HG_FAIL);
    CHECK_NUMBER(result->errors.len, 1);
    CHECK_TEXT(result->errors.items[0].text, "too many findings: some are not in this report");
    CHECK(!hg_complete(&report));
    hg_buf_free(&half);
    hg_report_free(&report);
}

/* A list of a parser that is full has to say so in the one of the rule too. */
static void test_full_units(void)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_buf file = {0};
    struct hg_buf text = {0};

    for (size_t i = 0; i < 4096; i++) {
        hg_buf_str(&file, "a");
    }
    hg_buf_str(&text, "[Service]\nExecStart=");
    for (size_t i = 0; i < HG_MAX_FINDINGS / 4096 / 2; i++) {
        hg_buf_str(&text, "/tmp/a ; ");
    }
    hg_unit_parse(file.data, text.data, text.len, &evidence, &errors);
    CHECK(evidence.len > 4000 && evidence.cut);
    CHECK_NUMBER(errors.len, 0);
    hg_findings_free(&evidence);

    hg_buf_str(&text, "\nExecStart=\n"); /* the ones that did not fit do not run either */
    hg_unit_parse(file.data, text.data, text.len, &evidence, &errors);
    CHECK(evidence.len == 0 && !evidence.cut);
    hg_findings_free(&evidence);
    hg_findings_free(&errors);
    hg_buf_free(&file);
    hg_buf_free(&text);
}

static void test_score(void)
{
    struct hg_report report = {.root = "/"};
    struct hg_result *results = report.results;
    enum hg_severity severity = HG_LOW;

    for (size_t i = 0; i < HG_RULES; i++) {
        char id[] = "HG001";

        id[3] = (char)('0' + (int)((i + 1) / 10));
        id[4] = (char)('0' + (int)((i + 1) % 10));
        CHECK_TEXT(hg_rules[i].id, id);
    }
    CHECK_NUMBER(hg_score(&report), 100);
    CHECK(hg_complete(&report));
    CHECK(!hg_failed_at(&report, HG_LOW));

    results[HG_TCP_LISTEN].status = HG_FAIL; /* medium */
    CHECK_NUMBER(hg_score(&report), 92);
    CHECK(hg_failed_at(&report, HG_LOW));
    CHECK(hg_failed_at(&report, HG_MEDIUM));
    CHECK(!hg_failed_at(&report, HG_HIGH));
    results[HG_UDP_LISTEN].status = HG_FAIL; /* low */
    CHECK_NUMBER(hg_score(&report), 89);
    results[HG_SSH_ROOT].status = HG_FAIL; /* high */
    CHECK_NUMBER(hg_score(&report), 74);
    results[HG_SHADOW].status = HG_FAIL; /* critical */
    CHECK_NUMBER(hg_score(&report), 49);
    CHECK(hg_failed_at(&report, HG_CRITICAL));
    results[HG_SHADOW].status = HG_IGNORED;
    CHECK_NUMBER(hg_score(&report), 74);
    CHECK(!hg_failed_at(&report, HG_CRITICAL));
    for (size_t i = 0; i < HG_RULES; i++) {
        results[i].status = HG_FAIL;
    }
    CHECK_NUMBER(hg_score(&report), 0);

    /* A failure does not hide that something could not be read. */
    hg_find_at(&results[0].evidence, (struct hg_place){"b", 0}, "x");
    hg_find_at(&results[0].evidence, (struct hg_place){"a", 2}, "x");
    hg_find_at(&results[0].evidence, (struct hg_place){"b", 0}, "x");
    hg_find_at(&results[0].errors, (struct hg_place){"e", 0}, "x");
    hg_settle(&results[0], true);
    CHECK_NUMBER(results[0].status, HG_FAIL);
    CHECK_NUMBER(results[0].evidence.len, 2);
    CHECK_TEXT(results[0].evidence.items[0].text, "a:2: x");
    CHECK_TEXT(results[0].evidence.items[0].path, "a");
    CHECK_NUMBER(results[0].evidence.items[0].line, 2);
    CHECK_TEXT(results[0].evidence.items[1].text, "b: x");
    CHECK(!hg_complete(&report));
    hg_findings_free(&results[0].evidence);

    /* Of a text that is repeated, the first line stays. */
    for (size_t at = 3; at > 0; at--) {
        struct hg_buf text = {0};

        hg_buf_str(&text, "x");
        hg_find(&results[0].evidence, (struct hg_place){"a", at}, &text);
    }
    hg_settle(&results[0], true);
    CHECK_NUMBER(results[0].evidence.len, 1);
    CHECK_NUMBER(results[0].evidence.items[0].line, 1);
    hg_findings_free(&results[0].evidence);
    hg_settle(&results[0], true);
    CHECK_NUMBER(results[0].status, HG_ERROR);
    hg_drop(&results[0], HG_IGNORED);
    CHECK_NUMBER(results[0].status, HG_IGNORED);
    CHECK(hg_complete(&report));
    hg_settle(&results[0], false);
    CHECK_NUMBER(results[0].status, HG_SKIPPED);

    /* Nothing audited is not a perfect score. */
    for (size_t i = 0; i < HG_RULES; i++) {
        results[i].status = i % 2 == 0 ? HG_SKIPPED : HG_IGNORED;
    }
    CHECK(!hg_complete(&report));
    hg_report_free(&report);

    CHECK(hg_severity_parse("critical", &severity) && severity == HG_CRITICAL);
    CHECK(!hg_severity_parse("CRITICAL", &severity));
    CHECK(!hg_severity_parse("", &severity));
}

/* --- Escaping --- */

static void check_json(const char *text, const char *expected, int line)
{
    struct hg_buf got = {0};

    hg_json_string(&got, text);
    test_text(got.data, expected, __FILE__, line);
    hg_buf_free(&got);
}

#define JSON(text, expected) check_json(text, "\"" expected "\"", __LINE__)

static void test_escaping(void)
{
    struct hg_report report = {.root = "/a\x1b[2J\n\\b\xC3\xA9"};
    struct hg_buf text = {0};

    JSON("", "");
    JSON("/etc/passwd", "/etc/passwd");
    JSON("a\"b\\c", "a\\\"b\\\\c");
    JSON("\n\r\t\x01\x1b\x7f", "\\u000a\\u000d\\u0009\\u0001\\u001b\\u007f");
    JSON("\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x94\x92", "\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x94\x92");
    JSON("\xC2\x9B[31m", "\\u009b[31m");           /* C1 control */
    JSON("\xC2\x9F\xE2\x80\x8B", "\\u009f\\u200b");
    JSON("\xC2\xA0", "\xC2\xA0");                  /* the first that is not */
    JSON("a\xE2\x80\xAEhs.b", "a\\u202ehs.b");    /* it would look like "ab.sh" */
    JSON("\xD8\x9C\xE2\x80\xA8\xE2\x81\xA9\xEF\xBB\xBF", "\\u061c\\u2028\\u2069\\ufeff");
    JSON("\xE2\x80\x8A\xE2\x80\x90", "\xE2\x80\x8A\xE2\x80\x90"); /* the ones next to them */
    JSON("\xE2\x80\xAF\xE2\x81\xB0", "\xE2\x80\xAF\xE2\x81\xB0");
    JSON("\xF0\x90\x80\x8B", "\xF0\x90\x80\x8B");
    JSON("\xFF", "\\ufffd");
    JSON("\x80", "\\ufffd");                       /* continuation alone */
    JSON("a\xC3", "a\\ufffd");                     /* cut */
    JSON("\xE2\x82", "\\ufffd\\ufffd");
    JSON("\xC0\xAF", "\\ufffd\\ufffd");            /* overlong `/` */
    JSON("\xE0\x80\xAF", "\\ufffd\\ufffd\\ufffd");
    JSON("\xF0\x80\x80\xAF", "\\ufffd\\ufffd\\ufffd\\ufffd");
    JSON("\xED\xA0\x80", "\\ufffd\\ufffd\\ufffd"); /* surrogate */
    JSON("\xF4\x90\x80\x80", "\\ufffd\\ufffd\\ufffd\\ufffd");
    JSON("\xC3\"", "\\ufffd\\\"");                 /* the quote is not swallowed */

    hg_report_text(&report, &text);
    CHECK(strstr(text.data, "/a\\x1b[2J\\x0a\\\\b\\xc3\\xa9\n") != NULL);
    hg_buf_free(&text);

    /* In a code span, a backtick would end it, and `|` starts another cell. */
    report.root = "a`|<b>\n[c](d) @e";
    hg_report_markdown(&report, &text);
    CHECK(strstr(text.data, ": `a\\x60\\x7c<b>\\x0a[c](d) @e`\n\n") != NULL);
    hg_buf_free(&text);
    /* What is written outside of one, and has to mean nothing there. */
    for (size_t i = 0; i < HG_RULES; i++) {
        CHECK(strpbrk(hg_rules[i].title, "`*[]<>|\\@#{}") == NULL);
        CHECK(strpbrk(hg_rules[i].fix, "`*[]<>|\\@#{}") == NULL);
    }

    /* Long lists are cut, and say so. */
    for (unsigned i = 0; i < 21; i++) {
        struct hg_buf item = {0};

        hg_buf_uint(&item, 100 + i);
        hg_find(&report.results[0].evidence, (struct hg_place){"/f", 0}, &item);
    }
    hg_settle(&report.results[0], true);
    hg_report_text(&report, &text);
    CHECK(strstr(text.data, "- 119\n           - and 1 more\n") != NULL);
    CHECK(strstr(text.data, "- 120") == NULL);
    hg_buf_free(&text);
    hg_report_markdown(&report, &text);
    CHECK(strstr(text.data, "- `119`\n- and 1 more\n") != NULL);
    CHECK(strstr(text.data, "`120`") == NULL);
    hg_buf_free(&text);
    hg_report_json(&report, &text);
    CHECK(strstr(text.data, "\"120\"\n      ],\n      \"evidence_total\": 21") != NULL);
    hg_buf_free(&text);
    for (unsigned i = 0; i < HG_LISTED - 20; i++) {
        struct hg_buf item = {0};

        hg_buf_uint(&item, 2000 + i);
        hg_find(&report.results[0].evidence, (struct hg_place){"/f", 0}, &item);
    }
    hg_settle(&report.results[0], true);
    hg_report_json(&report, &text);
    CHECK(strstr(text.data, "\"2978\"\n      ],\n      \"evidence_total\": 1001") != NULL);
    hg_buf_free(&text);
    hg_report_free(&report);
}

/* `payload` everywhere that a name of the system can be. */
static void render(struct hg_report *report, const char *payload, struct hg_buf *out)
{
    static const enum hg_status STATUS[] = {HG_FAIL, HG_BASELINE, HG_ERROR};

    *report = (struct hg_report){.root = payload, .has_baseline = true};
    for (size_t i = 0; i < 3; i++) {
        struct hg_result *result = &report->results[i];

        hg_find_at(i == 0 ? &result->evidence : (i == 1 ? &result->known : &result->errors),
                   (struct hg_place){payload, 1}, payload);
        result->status = STATUS[i];
    }
    hg_report_html(report, out);
    hg_report_free(report);
}

static size_t count(const char *text, const char *piece)
{
    size_t found = 0;

    while ((text = strstr(text, piece)) != NULL) {
        found++;
        text++;
    }
    return found;
}

/* Whatever the payload is, the page has the tags, quotes and entities of this program only. */
static void check_payload(const char *payload, int line)
{
    static const char *const MARKS[] = {"<", ">", "\"", "'"};
    static const char *const ENTITIES[] = {"&amp;", "&lt;", "&gt;", "&quot;", "&#39;"};
    struct hg_report report;
    struct hg_buf plain = {0};
    struct hg_buf text = {0};
    size_t entities = 0;
    size_t bad = 0;

    render(&report, "x", &plain);
    render(&report, payload, &text);
    for (size_t i = 0; i < sizeof(MARKS) / sizeof(MARKS[0]); i++) {
        bad += count(text.data, MARKS[i]) == count(plain.data, MARKS[i]) ? 0U : 1U;
    }
    for (size_t i = 0; i < sizeof(ENTITIES) / sizeof(ENTITIES[0]); i++) {
        entities += count(text.data, ENTITIES[i]);
    }
    bad += count(text.data, "&") == entities ? 0U : 1U;
    for (const char *c = text.data; *c != '\0'; c++) {
        bad += (*c >= ' ' && *c <= '~') || *c == '\n' ? 0U : 1U;
    }
    bad += count(text.data, "\n") == count(plain.data, "\n") ? 0U : 1U;
    test_number((long)bad, 0, __FILE__, line);
    hg_buf_free(&plain);
    hg_buf_free(&text);
}

static void test_html(void)
{
    static const char *const PAYLOADS[] = {
        "<script>alert(1)</script>", "</title><script>alert(1)</script>", "</style><svg onload=a>",
        "\" autofocus onfocus=\"alert(1)", "' onmouseover='alert(1)", "--><img src=x onerror=a>",
        "]]><script>", "<!--", "&lt;script&gt;", "&#60;script&#62;", "&amp", "&", "javascript:a",
        "</code></li></ul><iframe src=//a>", "<\n/title>", "<\x01script>", "\\x3cscript>",
        "\xC0\xBCscript\xC0\xBE", "\xE0\x80\xBC", "\xF0\x80\x80\xBC", "\xC3<b>", "\xE2\x80<b>",
        "\xEF\xBC\x9Cscript\xEF\xBC\x9E", "+ADw-script+AD4-", "\x1B$B<b>\x1B(B", "\x0E<b>\x0F",
        "\xE2\x80\xAEgnp.exe", "\xE2\x80\xA8<b>", "\xFF\xFE<\xFE\xFF", "\r\n\r\n<b>",
        "\x7F\xC2\x80",
        "{{a}} ${a} <%= a %> <?a ?>", "",
    };
    static const char *const ABSENT[] = {"<script", "<link", "<img", "<iframe", "<base", "<form",
                                         "src=", "url(", "@import", "http:", "https:", "//",
                                         " style=", "onload", "javascript"};
    struct hg_report report;
    struct hg_buf text = {0};

    for (size_t i = 0; i < sizeof(PAYLOADS) / sizeof(PAYLOADS[0]); i++) {
        check_payload(PAYLOADS[i], __LINE__);
    }
    for (unsigned byte = 1; byte < 256; byte++) {
        const char payload[] = {'a', (char)byte, 'b', (char)byte, '\0'};

        check_payload(payload, __LINE__);
    }

    render(&report, "<a b=\"c\" d='e'>&\\\x1b\xC3\xA9\n", &text);
    CHECK_NUMBER((long)count(text.data, "&lt;a b=&quot;c&quot; d=&#39;e&#39;&gt;&amp;"
                                        "\\\\\\x1b\\xc3\\xa9\\x0a"), 2 + 3 * 2);
    hg_buf_free(&text);

    /* The policy comes before anything that it has to rule, and nothing needs more than it. */
    render(&report, "x", &text);
    CHECK(strncmp(text.data, "<!DOCTYPE html>\n", 16) == 0);
    CHECK(strstr(text.data, "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src "
                            "'none'; style-src 'unsafe-inline'\">") != NULL);
    CHECK(strstr(text.data, "Content-Security") < strstr(text.data, "<style>"));
    CHECK_NUMBER((long)count(text.data, "<style>"), 1);
    CHECK_NUMBER((long)count(text.data, "href="), (long)count(text.data, "href=\"#HG0"));
    CHECK_NUMBER((long)count(text.data, "href="), (long)count(text.data, "<section id=\"HG0"));
    for (size_t i = 0; i < sizeof(ABSENT) / sizeof(ABSENT[0]); i++) {
        CHECK_NUMBER((long)count(text.data, ABSENT[i]), 0);
    }
    CHECK(strstr(text.data, "<dt>Complete</dt><dd>no</dd>") != NULL);
    CHECK(strstr(text.data, "<li><code>x:1: x</code></li>") != NULL);
    CHECK(strstr(text.data, "<li>In the baseline: <code>x:1: x</code></li>") != NULL);
    CHECK(strstr(text.data, "<li>Error: <code>x:1: x</code></li>") != NULL);
    CHECK(strstr(text.data, "Changed by the profile") == NULL);
    hg_buf_free(&text);

    /* Nothing found, and then a list that is cut. */
    report = (struct hg_report){.root = "/", .profile = HG_WORKSTATION, .has_only = true};
    report.results[HG_UDP_LISTEN].status = HG_NOT_RUN;
    hg_report_html(&report, &text);
    CHECK(strstr(text.data, "<dd>100/100</dd>") != NULL);
    CHECK(strstr(text.data, "<dt>Complete</dt><dd>yes</dd>") != NULL);
    CHECK(strstr(text.data, "<h2>Findings</h2>") == NULL && strstr(text.data, "HG002") == NULL);
    CHECK(strstr(text.data, "<th scope=\"col\">not_run</th></tr>") != NULL);
    CHECK(strstr(text.data, "<li>HG008, workstation: ") != NULL);
    CHECK(strstr(text.data, "</li>\n</ul>\n</body>\n</html>\n") != NULL);
    hg_buf_free(&text);
    for (unsigned i = 0; i < 20; i++) {
        hg_find_at(&report.results[0].evidence, (struct hg_place){"/f", 100 + i}, "a");
    }
    hg_report_html(&report, &text);
    CHECK(strstr(text.data, "/f:119: a</code></li>\n</ul>\n") != NULL);
    hg_buf_free(&text);
    hg_find_at(&report.results[0].evidence, (struct hg_place){"/f", 120}, "a");
    hg_settle(&report.results[0], true);
    hg_report_html(&report, &text);
    CHECK(strstr(text.data, "/f:119: a</code></li>\n<li>and 1 more</li>\n</ul>\n") != NULL);
    CHECK(strstr(text.data, "/f:120: a") == NULL);
    CHECK(strstr(text.data, "<dd>92/100</dd>") != NULL);
    hg_buf_free(&text);
    hg_report_free(&report);
}

static bool is_plain(const char *text)
{
    for (; *text != '\0'; text++) {
        if (*text < ' ' || *text > '~' || (text[0] == ' ' && text[1] == ' ')) {
            return false;
        }
    }
    return true;
}

static void test_profile(void)
{
    enum hg_profile profile = HG_WORKSTATION;
    size_t skipped[HG_PROFILES] = {0};
    size_t changed[HG_PROFILES] = {0};

    CHECK(hg_profile_parse("server", &profile) && profile == HG_SERVER);
    CHECK(hg_profile_parse("container", &profile) && profile == HG_CONTAINER);
    CHECK(!hg_profile_parse("", &profile) && !hg_profile_parse("containers", &profile));
    CHECK(!hg_profile_parse("CONTAINER", &profile) && profile == HG_CONTAINER);
    CHECK(hg_profile_parse("workstation", &profile) && profile == HG_WORKSTATION);

    for (size_t i = 0; i < HG_PROFILES; i++) {
        CHECK(hg_profile_parse(hg_profile_name((enum hg_profile)i), &profile) && profile == i);
        for (size_t j = 0; j < HG_RULES; j++) {
            const char *note = hg_profile_note(profile, j);

            skipped[i] += hg_profile_skips(profile, j) ? 1U : 0U;
            changed[i] += note != NULL ? 1U : 0U;
            /* Nothing is skipped without saying it, and the reports show the note as it is. */
            CHECK(note != NULL || !hg_profile_skips(profile, j));
            CHECK(note == NULL || (is_plain(note) && strpbrk(note, "`*[]<>|\\@#{}") == NULL));
        }
    }
    /* A rule that the user left out has no note: the profile changed nothing in it. */
    for (size_t i = 0; i < 3; i++) {
        static const enum hg_status STATUS[] = {HG_SKIPPED, HG_IGNORED, HG_NOT_RUN};
        struct hg_report report = {.root = "/", .profile = HG_CONTAINER};
        struct hg_buf text = {0};

        for (size_t j = 0; j < HG_RULES; j++) {
            report.results[j].status = STATUS[i];
        }
        hg_report_json(&report, &text);
        CHECK((strstr(text.data, "profile_note") != NULL) == (STATUS[i] == HG_SKIPPED));
        hg_buf_free(&text);
    }
    CHECK(skipped[HG_SERVER] == 0 && changed[HG_SERVER] == 0);
    CHECK(skipped[HG_CONTAINER] == 12 && changed[HG_CONTAINER] == 12);
    CHECK(skipped[HG_WORKSTATION] == 0 && changed[HG_WORKSTATION] == 2);
}

static void test_explain(void)
{
    static const struct hg_rule RULE = {
        .id = "ID", .severity = HG_HIGH, .title = "A title", .fix = "Fix.", .cwe = "CWE-1: a",
        .why = "1234567890 1234567890 1234567890 1234567890 1234567890 1234567890 12345678901 "
               "34567890 x",
    };
    struct hg_buf text = {0};

    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_rule *rule = &hg_rules[i];

        CHECK(rule->why != NULL && strlen(rule->why) > 40 && is_plain(rule->why));
        CHECK(rule->why != NULL && rule->why[strlen(rule->why) - 1] == '.');
        CHECK(rule->cwe != NULL && strncmp(rule->cwe, "CWE-", 4) == 0 && is_plain(rule->cwe));
        CHECK(rule->cis == NULL || strspn(rule->cis, "0123456789., to") == strlen(rule->cis));
        hg_explain(rule, &text);
        CHECK(strncmp(text.data, rule->id, 5) == 0 && strstr(text.data, "(null)") == NULL);
        for (const char *line = text.data; *line != '\0'; line += strcspn(line, "\n") + 1) {
            CHECK(strncmp(line, "  C", 3) == 0 || strcspn(line, "\n") <= 80);
        }
        hg_buf_free(&text);
    }
    hg_explain(&RULE, &text);
    CHECK_TEXT(text.data, "ID: A title\n\nSeverity: high\n\nWhy it matters:\n"
                          "  1234567890 1234567890 1234567890 1234567890 1234567890 1234567890 "
                          "12345678901\n  34567890 x\n\nHow to fix it:\n  Fix.\n\nReferences:\n"
                          "  " HG_CIS_BENCHMARK ": no recommendation\n  CWE-1: a\n");
    hg_buf_free(&text);
}

static bool has(const struct hg_report *report, const char *piece)
{
    struct hg_buf text = {0};
    bool found;

    hg_report_sarif(report, &text);
    found = strstr(text.data, piece) != NULL;
    hg_buf_free(&text);
    return found;
}

/* The fingerprint of the first result, to be freed by the caller. */
static char *fingerprint(size_t rule, const char *path, size_t line, const char *problem)
{
    static const char KEY[] = "LineHash\": \"";
    struct hg_report report = {.root = "/"};
    struct hg_buf text = {0};
    const char *start;
    char *copy;

    hg_find_at(&report.results[rule].evidence, (struct hg_place){path, line}, problem);
    hg_report_sarif(&report, &text);
    start = strstr(text.data, KEY);
    copy = start == NULL ? hg_copy("", 0) : hg_copy(start + strlen(KEY), 18);
    hg_buf_free(&text);
    hg_report_free(&report);
    return copy;
}

static void test_sarif(void)
{
    struct hg_report report = {.root = "/"};
    char *one = fingerprint(0, "/a", 1, "b");
    char *moved = fingerprint(0, "/a", 20, "b");
    char *others[] = {fingerprint(1, "/a", 1, "b"), fingerprint(0, "/c", 1, "b"),
                      fingerprint(0, "/a", 1, "c")};

    for (size_t i = 0; i < HG_RULES; i++) {
        hg_settle(&report.results[i], false);
    }
    CHECK(has(&report, "\"toolExecutionNotifications\": [\n            {\"level\": \"error\", "
                       "\"message\": {\"text\": \"no rule applied; "));

    /* A finding is the same when only its line changes. */
    CHECK_TEXT(moved, one);
    CHECK(strcmp(one + 16, ":1") == 0);
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
        CHECK(strcmp(others[i], one) != 0);
        free(others[i]);
    }
    hg_find_at(&report.results[0].evidence, (struct hg_place){"/a", 1}, "b");
    hg_find_at(&report.results[0].evidence, (struct hg_place){"/a", 2}, "c");
    hg_find_at(&report.results[0].evidence, (struct hg_place){"/a", 3}, "b");
    hg_settle(&report.results[0], true);
    one[17] = '2';
    CHECK(has(&report, one));
    one[17] = '3';
    CHECK(!has(&report, one));
    free(moved);
    free(one);

    /* Nothing in a message is a link or an argument, and the paths are URIs. */
    hg_find_at(&report.results[1].evidence, (struct hg_place){"/", 0}, "[a](b) (c) {0} \\ \x1b\"");
    hg_find_at(&report.results[1].evidence, (struct hg_place){"/etc/\xC3\xA9 #:%?/", 7}, "d");
    hg_settle(&report.results[1], true);
    CHECK(has(&report, "\"/: [a]\\\\x28b) (c) \\\\x7b0\\\\x7d \\\\\\\\ \\\\x1b\\\"\"}"));
    CHECK(has(&report, "{\"uri\": \".\", \"uriBaseId\": \"ROOT\"}}}]"));
    CHECK(has(&report, "{\"uri\": \"etc/%C3%A9%20%23%3A%25%3F\", \"uriBaseId\": \"ROOT\"}, "
                       "\"region\": {\"startLine\": 7}}}]"));
    CHECK(has(&report, "\"toolExecutionNotifications\": []"));
    CHECK(has(&report, "\"executionSuccessful\": true"));

    for (unsigned i = 0; i <= HG_LISTED; i++) {
        hg_find_at(&report.results[2].evidence, (struct hg_place){"/e", 1000 + i}, "f");
        hg_find_at(&report.results[3].errors, (struct hg_place){"/g", 1000 + i}, "h");
    }
    hg_settle(&report.results[2], true);
    hg_settle(&report.results[3], true);
    CHECK(has(&report, "\"/e:1999: f\"") && !has(&report, "\"/e:2000: f\""));
    CHECK(has(&report, "\"/g:1999: h\"") && !has(&report, "\"/g:2000: h\""));
    CHECK(has(&report, "only the first 1000 of 1001 findings are in this report"));
    CHECK(has(&report, "only the first 1000 of 1001 errors are in this report"));
    CHECK(has(&report, "\"executionSuccessful\": false"));
    hg_report_free(&report);
}

/* Which block each setting is in, also after another file with its own. */
static void test_ssh_match(void)
{
    static const char TEXT[] = "Match User x\nInclude match\nPermitRootLogin yes\nInclude all\n"
                               "Include both\nMatch all\nPermitRootLogin yes\n";
    static const char *const BLOCKS[] = {"User a", "User x", "User x", "User x", NULL};
    struct hg_ssh ssh = {.include = include_memory};

    hg_ssh_parse(&ssh, "c", TEXT, sizeof(TEXT) - 1, 0, HG_SSH_GLOBAL);
    CHECK_NUMBER(ssh.len, 5);
    for (size_t i = 0; i < ssh.len && i < 5; i++) {
        CHECK((ssh.items[i].match == NULL) == (BLOCKS[i] == NULL));
        if (ssh.items[i].match != NULL && BLOCKS[i] != NULL) {
            CHECK_TEXT(ssh.items[i].match, BLOCKS[i]);
        }
    }
    hg_ssh_free(&ssh);
}

static void test_ssh_limits(void)
{
    struct hg_ssh ssh = {.include = include_memory};
    struct hg_buf text = {0};

    /* The files at the levels 1 to 16 are read, and the next one is an error. */
    hg_ssh_parse(&ssh, "c", "Include deep\n", 13, 0, HG_SSH_GLOBAL);
    CHECK_NUMBER(ssh.len, 16);
    CHECK_NUMBER(ssh.errors.len, 1);
    hg_ssh_free(&ssh);

    hg_ssh_parse(&ssh, "c", "Match User a\nUseDNS no\nX11Forwarding no\nMaxAuthTries 22\n", 56,
                 0, HG_SSH_GLOBAL);
    CHECK_NUMBER(ssh.len, 2);
    CHECK(ssh.items[0].file == ssh.items[1].file); /* a copy in each could be gigabytes */
    CHECK(ssh.items[0].match == ssh.items[1].match);
    hg_ssh_free(&ssh);

    for (size_t i = 0; i <= HG_MAX_CONFIG_ERRORS; i++) {
        hg_buf_str(&text, "\"\n");
    }
    hg_ssh_parse(&ssh, "c", text.data, text.len, 0, HG_SSH_GLOBAL);
    CHECK_NUMBER(ssh.errors.len, HG_MAX_CONFIG_ERRORS);
    hg_ssh_free(&ssh);
    hg_buf_free(&text);
}

/* --- Mounts --- */

/* The options of /tmp that it has, or "-" if it is not there, and then the line of an error. */
static void check_mount(const char *text, size_t len, const char *expected, int line)
{
    struct hg_mount mount;
    struct hg_buf got = {0};
    char *exact = hg_resize(NULL, len == 0 ? 1 : len, 1); /* nothing after the last byte */
    size_t bad;

    memcpy(exact, text, len);
    bad = hg_mount_find(exact, len, "/tmp", &mount);
    hg_buf_str(&got, mount.found ? "" : "-");
    hg_buf_str(&got, mount.noexec ? "x" : "");
    hg_buf_str(&got, mount.nosuid ? "s" : "");
    hg_buf_str(&got, mount.nodev ? "d" : "");
    if (bad != 0) {
        hg_buf_str(&got, "!");
        hg_buf_uint(&got, bad);
    }
    test_text(got.data, expected, __FILE__, line);
    hg_buf_free(&got);
    free(exact);
}

#define MOUNT(text, expected) check_mount(text, sizeof(text) - 1, expected, __LINE__)
#define TMP(options) "tmpfs /tmp tmpfs " options " 0 0\n"

static void test_mounts(void)
{
    MOUNT("", "-");
    MOUNT(TMP("rw"), "");
    MOUNT(TMP("ro,nosuid,nodev,noexec,relatime,size=4k"), "xsd");
    MOUNT(TMP("noexec"), "x");
    MOUNT(TMP("rw,nosuid"), "s");
    MOUNT(TMP("nodev,rw"), "d");
    MOUNT(TMP("rw,Noexec,noexecs,xnosuid,no,,nodev=1,dev"), "");
    MOUNT(TMP("rw,noexec") TMP("rw,nosuid"), "s");
    /* Other mount points, and a name with a blank. */
    MOUNT("a /tmp/x tmpfs noexec 0 0\na /tm tmpfs noexec 0 0\na /a/tmp tmpfs noexec 0 0\n"
          "/tmp /a\\040/tmp tmpfs noexec 0 0\n", "-");
    MOUNT(" /tmp tmpfs noexec 0 0\n", "x"); /* without a source */

    MOUNT("tmpfs /tmp tmpfs noexec\n", "-!1");
    MOUNT("tmpfs /tmp tmpfs noexec 0 0 0\n", "-!1");
    MOUNT("tmpfs /tmp  noexec 0 0\n", "-!1");
    MOUNT("tmpfs  tmpfs noexec 0 0\n", "-!1");
    MOUNT("tmpfs tmp tmpfs noexec 0 0\n", "-!1");
    MOUNT("tmpfs /tmp\0 tmpfs noexec 0 0\n", "-");
    MOUNT(TMP("noexec") "\n" TMP("nodev") "x\n", "d!2");
    MOUNT(TMP("noexec") "tmpfs /tmp tmpfs rw 0 0", "x!2"); /* cut */
}

/* --- login.defs --- */

/* The evidence and then, after `!`, the errors. */
static void check_umask(const char *text, size_t len, const char *expected, int line)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_buf got = {0};
    char *exact = hg_resize(NULL, len == 0 ? 1 : len, 1); /* nothing after the last byte */
    char *parts[2];

    memcpy(exact, text, len);
    hg_login_defs_parse("f", exact, len, &evidence, &errors);
    parts[0] = test_texts(&evidence);
    parts[1] = test_texts(&errors);
    hg_buf_str(&got, parts[0]);
    hg_buf_str(&got, errors.len > 0 ? "!" : "");
    hg_buf_str(&got, parts[1]);
    test_text(got.data, expected, __FILE__, line);
    free(parts[0]);
    free(parts[1]);
    hg_buf_free(&got);
    hg_findings_free(&evidence);
    hg_findings_free(&errors);
    free(exact);
}

#define UMASK(text, expected) check_umask(text, sizeof(text) - 1, expected, __LINE__)
#define NOT_SET "UMASK is not set (default: 022)"
#define NOT_OCTAL "!f:1: UMASK is not an octal number up to 0777"

static void test_umask(void)
{
    struct hg_buf text = {0};

    UMASK("UMASK 027", "");
    UMASK(" \t UMASK\t \t077 \t\r\n", "");
    UMASK("UMASK \"027\"\n", NOT_OCTAL); /* only useradd takes out the quotes */
    UMASK("UMASK 0027\nUMASK2 0\nXUMASK 0\n", "");
    UMASK("UMASK 037\nUMASK 127\n", ""); /* 127 is strict also in decimal, as 0177 */
    UMASK("UMASK 777\n", "f:1: UMASK 777 is decimal for useradd, without a 0 before it");

    /* Each bit of 027 that is missing. */
    UMASK("UMASK 007\n", "f:1: UMASK 007");
    UMASK("UMASK 026\n", "f:1: UMASK 026");
    UMASK("UMASK 025\n", "f:1: UMASK 025");
    UMASK("UMASK 023\n", "f:1: UMASK 023");
    UMASK("UMASK 022\n", "f:1: UMASK 022");
    UMASK("UMASK 0\n", "f:1: UMASK 0");
    UMASK("UMASK 22\n", "f:1: UMASK 22");
    UMASK("UMASK 27\n", "f:1: UMASK 27 is decimal for useradd, without a 0 before it");
    UMASK("UMASK 77\n", "f:1: UMASK 77 is decimal for useradd, without a 0 before it");

    /* The last one counts for useradd, and the first one for PAM. */
    UMASK("UMASK 022\nUMASK 027\n", "f:1: UMASK 022");
    UMASK("UMASK 027\n\nUMASK 022", "f:3: UMASK 022");
    UMASK("UMASK 022\nUMASK 027\nUMASK 0\n", "f:1: UMASK 022|f:3: UMASK 0");
    UMASK("UMASK\nUMASK 027\n", NOT_OCTAL);
    UMASK("UMASK 027\nUMASK \t\n", "!f:2: UMASK is not an octal number up to 0777");
    UMASK("UMASK x\nUMASK 027\n", NOT_OCTAL);

    /* These are only for PAM, and do not set the one of useradd. */
    UMASK("umask 022\nUMASK 027\n", "f:1: UMASK 022");
    UMASK("Umask=022\nUMASK 027\n", "f:1: UMASK 022");
    UMASK("UMASK = 022 \t# comment\nUMASK 027\n", "!f:1: UMASK is not an octal number up to 0777");
    UMASK("UMASK =027\n", NOT_OCTAL);
    UMASK("UMASK=022 \t# comment\nUMASK 027\n", "f:1: UMASK 022");
    UMASK("\vUMASK 022\nUMASK 027\n", "f:1: UMASK 022");
    UMASK("umask 27\nUMASK 027\n", "");
    UMASK("UMASK#\nUMASK 027\n", NOT_OCTAL);
    UMASK("\fUMASK 027\n", NOT_SET);
    UMASK("", NOT_SET);
    UMASK("\n\n", NOT_SET);
    UMASK("UMASK\n", NOT_OCTAL);
    UMASK("umask 027\n", NOT_SET);
    UMASK("UMASK=027\n", NOT_SET);
    UMASK("# UMASK 027\n#UMASK 027\n", NOT_SET);

    UMASK("UMASK 028\n", NOT_OCTAL);
    UMASK("UMASK 0x17\n", NOT_OCTAL);
    UMASK("UMASK -027\n", NOT_OCTAL);
    UMASK("UMASK 01027\n", NOT_OCTAL);
    UMASK("UMASK 0777777777777777777777777777\n", NOT_OCTAL);
    UMASK("UMASK 0100000000000000000000027\n", NOT_OCTAL); /* 027 in 64 bits */
    UMASK("UMASK 027 # octal\n", NOT_OCTAL);
    UMASK("UMASK \"\"\n", NOT_OCTAL);
    UMASK("UMASK 027\n\0", "!f: contains NUL bytes");

    /* In the piece after the limit, shadow-utils would read another setting. */
    for (size_t i = 0; i < 1022; i++) {
        hg_buf_str(&text, "#");
    }
    hg_buf_str(&text, "\nUMASK 027\n");
    check_umask(text.data, text.len, "", __LINE__);
    text.data[1022] = '#'; /* now one line, that could have the UMASK */
    check_umask(text.data, text.len, "!f:1: line too long", __LINE__);
    hg_buf_free(&text);
    for (size_t i = 0; i < 1023; i++) {
        hg_buf_str(&text, "#");
    }
    hg_buf_str(&text, "\nUMASK 027\n");
    check_umask(text.data, text.len, "!f:1: line too long", __LINE__);
    hg_buf_free(&text);
}

/* --- Service units --- */

static void check_unit(const char *text, size_t len, const char *expected, int line)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_buf got = {0};
    char *exact = hg_resize(NULL, len == 0 ? 1 : len, 1); /* nothing after the last byte */
    char *texts;

    memcpy(exact, text, len);
    hg_unit_parse("f", exact, len, &evidence, &errors);
    texts = test_texts(&evidence);
    hg_buf_str(&got, texts);
    free(texts);
    texts = test_texts(&errors);
    hg_buf_str(&got, errors.len > 0 ? "!" : "");
    hg_buf_str(&got, texts);
    free(texts);
    test_text(got.data, expected, __FILE__, line);
    for (size_t i = 0; i < evidence.len; i++) {
        CHECK_TEXT(evidence.items[i].path, "f");
        CHECK(evidence.items[i].line > 0);
    }
    hg_buf_free(&got);
    hg_findings_free(&evidence);
    hg_findings_free(&errors);
    free(exact);
}

#define TEXT(text, expected) check_unit(text, sizeof(text) - 1, expected, __LINE__)
#define START(value, expected) TEXT("[Service]\nExecStart=" value, expected)
#define RUNS "f:2: ExecStart runs "
#define ESCAPE "!f:2: an escape in the path of a program is not supported"
#define UP "!f:2: `..` in the path of a program is not supported"
#define QUOTES "!f:2: unbalanced quotes in a command"

static void test_units(void)
{
    /* Where the program is. */
    START("/tmp/a", RUNS "/tmp/a");
    START("/dev/shm/a\n", RUNS "/dev/shm/a");
    START("/tmp/a b /tmp/c\n", RUNS "/tmp/a");
    START("/usr/bin/a /tmp/b\n", "");
    START("/tmpa/b\n", "");
    START("/usr/tmp/a\n", "");
    START("/dev/shmem/a\n", "");
    START("/var/tmp/a\n", "");
    START("/tmp\n", "");
    START("tmp/a\n", "");
    START("//tmp///a/\n", RUNS "/tmp/a");
    START("/./tmp/./a\n", RUNS "/tmp/a");
    START("/usr/../tmp/a\n", RUNS "/tmp/a");
    START("/../../dev/x/../shm/a\n", RUNS "/dev/shm/a");
    START("/tmp/.../..a/a..\n", RUNS "/tmp/.../..a/a..");
    START("%T/a\n", RUNS "/tmp/a");
    START("/%T/%i%%\n", RUNS "/tmp/%i%");
    START("%t/a\n", "");
    START("/tmp/a%\n", RUNS "/tmp/a%");
    START("/tmp/.a/b\n", RUNS "/tmp/.a/b");

    /* With a link or a specifier before it, `..` can lead anywhere. */
    START("/var/run/../tmp/a\n", UP);
    START("/tmp/../usr/bin/a\n", UP);
    START("/usr/bin/..\n", UP);
    START("%t/../tmp/a\n", UP);
    START("%S/../../tmp/a\n", UP);
    START("%T/../usr/a\n", UP);
    START("/usr/%i/..\n", UP);
    START("/usr/%i/..a\n", "");
    START("/usr/..a/a..\n", "");
    START("a/../b\n", ""); /* not a program for systemd */
    START("/a /../b\n", "");

    /* What can be around it. */
    START("-/tmp/a\n", RUNS "/tmp/a");
    START("@/tmp/a b\n", RUNS "/tmp/a");
    START("-@:+/tmp/a\n", RUNS "/tmp/a");
    START("!!/tmp/a\n", RUNS "/tmp/a");
    START("|/tmp/a\n", RUNS "/tmp/a");
    START("-\n", "");
    START("\"/tmp/a b\" c\n", RUNS "/tmp/a b");
    START("'-/tmp/a' c\n", RUNS "/tmp/a");
    START("/t\"mp\"/'a'\n", RUNS "/tmp/a");
    START("\"/tmp/a\n", QUOTES);
    START("/tmp/a 'b\n", RUNS "/tmp/a" QUOTES);
    START("/t\\x6dp/a\n", ESCAPE);
    START("/usr/bin/a \\x6d \\\" /tmp/b\n", "");
    START(" \t /tmp/a \t\n", RUNS "/tmp/a");

    /* More than one command. */
    START("/a ; /tmp/b ; /tmp/c\n", RUNS "/tmp/b|" RUNS "/tmp/c");
    START("/a ;\n", "");
    START("/a /b; /tmp/c\n", "");
    START("/a \\; /tmp/c\n", "");
    START("/a ';' /tmp/c\n", "");
    START("/a ;/tmp/c\n", "");
    START("; /tmp/a\n", RUNS "/tmp/a");
    START("/a ; ; ';' /tmp/b\n", RUNS "/tmp/b");
    START("/a 'b ; /tmp/c\n", QUOTES);
    START("/tmp/a\nExecStart=/tmp/b\n", RUNS "/tmp/a|f:3: ExecStart runs /tmp/b");
    START("/tmp/a\nExecStart=\nExecStart=/b\n", ""); /* the first one never runs */
    START("/tmp/a\nExecStart= \t\nExecStart=/tmp/b\n", "f:4: ExecStart runs /tmp/b");

    /* Sections, names and comments. */
    TEXT("ExecStart=/tmp/a\n", "");
    TEXT("[Unit]\nExecStart=/tmp/a\n", "");
    TEXT("[Service]\n[Unit]\nExecStart=/tmp/a\n", "");
    TEXT("[service]\nExecStart=/tmp/a\n", "");
    TEXT(" [Service] \n \tExecStart \t= /tmp/a\n", RUNS "/tmp/a");
    TEXT("[Service]\n[Unit]\n[Service]\nExecStart=/tmp/a\n", "f:4: ExecStart runs /tmp/a");
    TEXT("[Service\nExecStart=/tmp/a\n", "!f:1: not the name of a section");
    TEXT("[Service]\nexecstart=/tmp/a\nXExecStart=/tmp/a\nExecStartX=/tmp/a\n", "");
    TEXT("[Service]\n#ExecStart=/tmp/a\n ; ExecStart=/tmp/b\nExecStart\n=/tmp/c\n", "");
    TEXT("\xEF\xBB\xBF[Service]\nExecStart=/tmp/a\n", RUNS "/tmp/a");
    TEXT("[Service]\r\nExecStart=/tmp/a\r\n", RUNS "/tmp/a");
    TEXT("[Service]\rExecStart=/tmp/a", RUNS "/tmp/a");
    TEXT("[Service]\nExecStart=/tmp/a\0\n", "!f: contains NUL bytes");
    TEXT("", "");

    /* All the lists of commands, and each one has its own end. */
    TEXT("[Service]\nExecCondition=/tmp/a\nExecStartPre=-/tmp/b\nExecStartPost=/tmp/c\n"
         "ExecReload=/tmp/d\nExecStop=/tmp/e\nExecStopPost=/tmp/f\n",
         "f:2: ExecCondition runs /tmp/a|f:3: ExecStartPre runs /tmp/b|"
         "f:4: ExecStartPost runs /tmp/c|f:5: ExecReload runs /tmp/d|"
         "f:6: ExecStop runs /tmp/e|f:7: ExecStopPost runs /tmp/f");
    TEXT("[Service]\nExecStartPre=/tmp/a\nExecStart=/tmp/b\nExecStart=\n",
         "f:2: ExecStartPre runs /tmp/a");
    TEXT("[Service]\nExecStop='/a\n", QUOTES);

    /* systemd takes away one byte order mark, the first at the start of a line. */
    TEXT("[Unit]\n\xEF\xBB\xBF[Service]\nExecStart=/tmp/a\n", "f:3: ExecStart runs /tmp/a");
    TEXT("#\n\xEF\xBB\xBF \t[Service]\nExecStart=/tmp/a\n", "f:3: ExecStart runs /tmp/a");
    START("\\\n\xEF\xBB\xBF/tmp/a\n", RUNS "/tmp/a");
    START("/a\n\xEF\xBB\xBF#\\\n[Unit]\nExecStart=/tmp/a\n", "f:5: ExecStart runs /tmp/a");
    TEXT("\xEF\xBB\xBF[Unit]\n\xEF\xBB\xBF[Service]\nExecStart=/tmp/a\n", "");
    TEXT(" \xEF\xBB\xBF[Service]\nExecStart=/tmp/a\n", "");

    /* Lines that go on. */
    START("\\\n /tmp/a", RUNS "/tmp/a");
    START("\\\r\n/tmp/a\r\n", RUNS "/tmp/a");
    START("/a ; \\\n\r/tmp/a\n", RUNS "/tmp/a");
    START("/a ; \\\n\n/tmp/a\n", "");
    START("/a\r\n\n\rExecStart=/tmp/a\n", "f:4: ExecStart runs /tmp/a");
    START("-\\\n/tmp/a\n", ""); /* there is a space between the two */
    START("/a \\\n# one \\\n  ; /tmp/b\n ; /tmp/c\n", "");
    START("/a \\\n /b ; \\\n/tmp/c\nExecStart=/tmp/d\n",
          RUNS "/tmp/c|f:5: ExecStart runs /tmp/d");
    START("/a \\\n\nExecStart=/tmp/b\n", "f:4: ExecStart runs /tmp/b");
    START("/a \\\\\nExecStart=/tmp/b\n", "f:3: ExecStart runs /tmp/b");
    START("/tmp/a \\", RUNS "/tmp/a");
    TEXT("[Service]\nDescription=a \\\nExecStart=/tmp/a\n", "");
}

/* An empty file is a buffer that was never allocated. */
static void test_empty_files(void)
{
    struct hg_sockets sockets = {0};
    struct hg_ssh ssh = {.include = include_memory};
    struct hg_mount mount;
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    uint32_t gid = 0;

    hg_login_defs_parse("f", NULL, 0, &evidence, &errors);
    CHECK_NUMBER(evidence.len, 1);
    CHECK_NUMBER(errors.len, 0);
    hg_findings_free(&evidence);
    CHECK_NUMBER(hg_mount_find(NULL, 0, "/tmp", &mount), 0);
    CHECK(!mount.found);
    CHECK_NUMBER(hg_net_parse(NULL, 0, HG_TCP, false, &sockets), 1);
    CHECK_NUMBER(sockets.len, 0);
    hg_ssh_parse(&ssh, "c", NULL, 0, 0, HG_SSH_GLOBAL);
    CHECK_NUMBER(ssh.len + ssh.errors.len, 0);
    CHECK(!hg_group_id(NULL, 0, "shadow", &gid));
}

static void test_buffers(void)
{
    struct hg_buf buf = {0};
    struct hg_list list = {0};

    hg_buf_uint(&buf, UINT64_MAX);
    hg_buf_str(&buf, " ");
    hg_buf_uint(&buf, 0);
    hg_buf_str(&buf, " ");
    hg_buf_mode(&buf, 04755);
    hg_buf_str(&buf, " ");
    hg_buf_mode(&buf, 7);
    CHECK_TEXT(buf.data, "18446744073709551615 0 4755 0007");
    hg_buf_free(&buf);
    for (size_t i = 0; i < 1000; i++) {
        hg_buf_add(&buf, "0123456789", 10);
    }
    CHECK_NUMBER(buf.len, 10000);
    CHECK_NUMBER(strlen(buf.data), 10000);
    hg_buf_free(&buf);
    hg_list_sort(&list);
    hg_list_take(&list, &buf); /* empty */
    CHECK_TEXT(list.items[0], "");
    hg_list_add(&list, "b", 1);
    hg_list_add(&list, "ab", 1);
    hg_list_add(&list, "b", 1);
    hg_list_sort(&list);
    CHECK_NUMBER(list.len, 3);
    CHECK_TEXT(list.items[1], "a");
    CHECK_TEXT(list.items[2], "b");
    hg_list_free(&list);
}

void test_unit(void)
{
    test_buffers();
    test_empty_files();
    test_ssh_match();
    test_ssh_limits();
    test_sockets();
    test_ssh();
    test_ssh_times();
    test_ssh_levels();
    test_permissions();
    test_replaceable();
    test_passwd();
    test_shells();
    test_mounts();
    test_umask();
    test_units();
    test_score();
    test_full_lists();
    test_full_units();
    test_escaping();
    test_html();
    test_profile();
    test_explain();
    test_sarif();
}
