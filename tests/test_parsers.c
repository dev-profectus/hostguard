#include <stdlib.h>
#include <string.h>

#include "inetd.h"
#include "modprobe.h"
#include "pam.h"
#include "test.h"

/* `evidence` and then, after `!`, the errors. Frees both. */
static void check_found(struct hg_findings *evidence, struct hg_findings *errors,
                        const char *expected, int line)
{
    struct hg_buf got = {0};
    char *found;
    char *wrong;

    hg_findings_sort(evidence);
    hg_findings_sort(errors);
    found = test_texts(evidence);
    wrong = test_texts(errors);
    hg_buf_str(&got, found);
    hg_buf_str(&got, wrong[0] == '\0' ? "" : "!");
    hg_buf_str(&got, wrong);
    test_text(got.data, expected, __FILE__, line);
    hg_buf_free(&got);
    free(found);
    free(wrong);
    hg_findings_free(evidence);
    hg_findings_free(errors);
}

/* Two services and a part, that can be NULL. `limits` has the files with the missing `deny`. */
static void check_pam(const char *sshd, const char *su, const char *part, const char *limits,
                      const char *expected, int line)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_pam pam = {.evidence = &evidence, .errors = &errors};
    char *got;

    hg_pam_parse(&pam, "sshd", "sshd", sshd, strlen(sshd));
    if (su != NULL) {
        hg_pam_parse(&pam, "su", "su", su, strlen(su));
    }
    if (part != NULL) {
        hg_pam_parse(&pam, "part", "part", part, strlen(part));
    }
    hg_pam_finish(&pam);
    got = test_join(&pam.limits);
    test_text(got, limits, __FILE__, line);
    free(got);
    hg_pam_free(&pam);
    check_found(&evidence, &errors, expected, line);
}

#define PAM(sshd, su, part, limits, expected)                                                     \
    check_pam(sshd, su, part, limits, expected, __LINE__)
#define ONE(text, expected) check_pam(text, NULL, NULL, "", expected, __LINE__)

#define UNIX "auth required pam_unix.so\n"
#define PRE "auth required pam_faillock.so preauth deny=3\n"
#define FAILED "auth [default=die] pam_faillock.so authfail deny=3\n"
#define NO_LOCK(where) where ": pam_unix without a lock after too many failed passwords"
#define NOT_PAM(where) where ": not a line of PAM"

static void test_pam_locks(void)
{
    ONE(UNIX, NO_LOCK("sshd:1"));
    ONE(PRE UNIX FAILED, "");
    /* Both parts are needed: one that counts and one that refuses. */
    ONE(PRE UNIX, NO_LOCK("sshd:2"));
    ONE(UNIX FAILED, NO_LOCK("sshd:1"));
    ONE(UNIX FAILED "auth required pam_faillock.so authsucc deny=3\n", "");
    ONE(UNIX FAILED "auth required pam_faillock.so deny=3\n", ""); /* preauth is the default */
    ONE(UNIX FAILED "auth required pam_faillock.so authfail preauth deny=3\n", "");
    /* Out of the auth lines it does not lock. */
    ONE(UNIX FAILED "account required pam_faillock.so preauth deny=3\n", NO_LOCK("sshd:1"));
    /* Without a password there is nothing to guess. */
    ONE("auth sufficient pam_rootok.so\nauth required pam_deny.so\n", "");
    ONE("", "");
    ONE("password required pam_unix.so\naccount required pam_unix.so\n", "");

    /* What the service does when the lock refuses. */
    ONE("auth optional pam_faillock.so preauth deny=3\n" UNIX FAILED, NO_LOCK("sshd:2"));
    ONE("auth sufficient pam_faillock.so preauth deny=3\n" UNIX FAILED, NO_LOCK("sshd:2"));
    ONE("auth requisite pam_faillock.so preauth deny=3\n" UNIX FAILED, "");
    ONE("auth [success=ok default=bad] pam_faillock.so preauth deny=3\n" UNIX FAILED, "");
    ONE("auth [success=ok] pam_faillock.so preauth deny=3\n" UNIX FAILED, "");
    ONE("auth [ success = ok default = ignore ] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        NO_LOCK("sshd:2"));
    ONE("auth [default=ignore auth_err=die] pam_faillock.so preauth deny=3\n" UNIX FAILED, "");
    ONE("auth [auth_err=ignore default=die] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        NO_LOCK("sshd:2"));
    /* Another value with as many letters, and actions as long as the ones that count. */
    ONE("auth [cred_err=ignore default=die] pam_faillock.so preauth deny=3\n" UNIX FAILED, "");
    ONE("auth [default=100] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        "!sshd:1: the control of this lock is not supported");
    ONE("auth [default=100000] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        "!sshd:1: the control of this lock is not supported");
    ONE("auth [auth_err=die auth_err=ignore] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        NO_LOCK("sshd:2"));
    ONE("auth [default=ignore default=die] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        NO_LOCK("sshd:2"));
    ONE("auth [default=1] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        "!sshd:1: the control of this lock is not supported");
    ONE("auth [default] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        "!sshd:1: the control of this lock is not supported");
    ONE("auth [default ignore=] pam_faillock.so preauth deny=3\n" UNIX FAILED,
        "!sshd:1: the control of this lock is not supported");
    ONE("auth must pam_faillock.so preauth deny=3\n" UNIX FAILED,
        "!sshd:1: the control of this lock is not supported");

    ONE("auth required pam_tally2.so deny=5\n" UNIX, "");
    ONE("auth optional pam_tally2.so deny=5\n" UNIX, NO_LOCK("sshd:2"));
    ONE("auth required pam_tally2.so\n" UNIX, "sshd:1: pam_tally2 without deny, that never locks");
    ONE("auth required pam_tally2.so deny=0\n" UNIX, "sshd:1: pam_tally2 with deny=0");
    ONE("auth required pam_tally2.so deny=3 deny=6\n" UNIX, "sshd:1: pam_tally2 with deny=6");
    ONE("auth required pam_tally2.so deny=x\n" UNIX,
        "!sshd:1: deny is not a number up to 65535");
}

static void test_pam_lines(void)
{
    static const char *const MODULES[] = {
        "pam_unix", "pam_sss.so", "/lib/security/pam_ldap.so", "$ISA/pam_krb5.so",
        "pam_winbind.so", "pam_unix2.so", "pam_tcb.so", "pam_pwdfile.so", "pam_userdb.so",
        "pam_systemd_home.so"};
    struct hg_buf text = {0};

    for (size_t i = 0; i < sizeof(MODULES) / sizeof(MODULES[0]); i++) {
        struct hg_findings evidence = {0};
        struct hg_findings errors = {0};
        struct hg_pam pam = {.evidence = &evidence, .errors = &errors};

        hg_buf_str(&text, "-AUTH\tSufficient\t");
        hg_buf_str(&text, MODULES[i]);
        hg_pam_parse(&pam, "a", "a", text.data, text.len);
        hg_pam_finish(&pam);
        CHECK_NUMBER(evidence.len, 1);
        CHECK_NUMBER(errors.len, 0);
        hg_pam_free(&pam);
        hg_findings_free(&evidence);
        hg_buf_free(&text);
    }
    ONE("auth required pam_unix.so.bak\nauth required pam_unixx.so\nauth required a/\n", "");

    ONE("# " UNIX "\n \t\n  # a\n" UNIX, NO_LOCK("sshd:5"));
    ONE("auth required pam_unix.so # " PRE, NO_LOCK("sshd:1"));
    /* Joined lines, also over a comment and an empty one. */
    ONE("auth \\\n  required\\ \t\n# a\n\n pam_unix.so\n" UNIX,
        NO_LOCK("sshd:1") "|" NO_LOCK("sshd:6"));
    ONE("auth required pam_unix.so # a \\\nx y z\n", "!" NOT_PAM("sshd:2"));
    ONE(UNIX "auth required \\", "!sshd:2: the file ends in the middle of a line");
    /* Brackets hold any word together. */
    ONE("[auth] [required] [pam_unix.so]\n", NO_LOCK("sshd:1"));
    ONE("auth [success=1 a=\\]]pam_unix.so\n", NO_LOCK("sshd:1"));
    ONE("auth [success=1 default=bad pam_unix.so\n", "!" NOT_PAM("sshd:1"));
    ONE(UNIX FAILED "auth required pam_faillock.so [deny=0] [preauth]\n",
        "sshd:3: pam_faillock with deny=0");

    /* What breaks the service, and never a pass. */
    ONE("auth\n" UNIX, "!" NOT_PAM("sshd:1"));
    ONE("auth required\n" UNIX, "!" NOT_PAM("sshd:1"));
    ONE("auth required pam_unix.so\r\nx\r\n", "!" NOT_PAM("sshd:2"));
    ONE("authx required pam_permit.so\n" UNIX, "!" NOT_PAM("sshd:1"));
    ONE("aut required pam_permit.so\n" UNIX, "!" NOT_PAM("sshd:1"));
    ONE("@include\n", "!sshd:1: an include without a name");
    ONE("auth include []\n", "!sshd:1: an include without a name");

    hg_buf_str(&text, UNIX "auth required pam_permit.so ");
    while (text.len < sizeof(UNIX) - 1 + 1021) {
        hg_buf_str(&text, "a");
    }
    ONE(text.data, NO_LOCK("sshd:1"));
    hg_buf_str(&text, "a");
    ONE(text.data, "!sshd:2: line too long");
    hg_buf_str(&text, "\\\n\n" UNIX);
    ONE(text.data, "!sshd:2: line too long"); /* the next one is a line of its own */
    hg_buf_free(&text);
}

static void test_pam_deny(void)
{
    ONE(PRE UNIX "auth [default=die] pam_faillock.so authfail deny=0\n",
        "sshd:3: pam_faillock with deny=0");
    ONE(PRE UNIX "auth [default=die] pam_faillock.so authfail deny=5\n", "");
    ONE(PRE UNIX "auth [default=die] pam_faillock.so authfail deny=6\n",
        "sshd:3: pam_faillock with deny=6");
    ONE(PRE UNIX "auth [default=die] pam_faillock.so authfail deny=0 deny=1\n", "");
    ONE(PRE UNIX "auth [default=die] pam_faillock.so authfail deny=65535\n",
        "sshd:3: pam_faillock with deny=65535");
    ONE(PRE UNIX "auth [default=die] pam_faillock.so authfail deny=65536\n",
        "!sshd:3: deny is not a number up to 65535");
    ONE(PRE UNIX "auth [default=die] pam_faillock.so authfail deny=\n",
        "!sshd:3: deny is not a number up to 65535");
    ONE(PRE UNIX "auth [default=die] pam_faillock.so authfail deny=-1\n",
        "!sshd:3: deny is not a number up to 65535");

    /* Where the others have it. The last `conf` counts. */
    PAM("auth required pam_faillock.so preauth\n" UNIX
        "auth required pam_faillock.so authfail conf=/b conf=/a\n"
        "auth required pam_faillock.so authfail conf=/a\n", NULL, NULL, "|/a", "");
    PAM("auth required pam_faillock.so conf=/b deny=4\n" UNIX FAILED, NULL, NULL, "", "");
}

static void test_pam_includes(void)
{
    /* A part with the lock, and a lock around the part. */
    PAM("@include part\n", NULL, PRE UNIX FAILED, "", "");
    PAM(PRE "auth include part\n" FAILED, NULL, UNIX, "", "");
    PAM(PRE "auth substack part\n" FAILED, NULL, UNIX, "", "");
    /* Each service by itself, and the line of the password once. */
    PAM("@include part\n", "auth include part\n", UNIX, "", NO_LOCK("part:1"));
    PAM(PRE "@include part\n" FAILED, "@include part\n", UNIX, "", NO_LOCK("part:1"));
    PAM("@include part\n" FAILED, "@include part\n" PRE, UNIX, "", NO_LOCK("part:1"));
    /* Only the include of these lines counts. */
    PAM("session include part\n" UNIX, NULL, PRE FAILED, "", NO_LOCK("sshd:2"));
    /* A service stays one when another includes it. */
    PAM(UNIX, PRE "@include sshd\n" FAILED, NULL, "", NO_LOCK("sshd:1"));
    /* A part that nobody uses, and two that go around. */
    PAM("", NULL, UNIX, "", NO_LOCK("part:1"));
    PAM("", "", "@include part\n" UNIX, "", NO_LOCK("part:2"));
    /* One that is not there, or is broken, may have the lock. */
    PAM("@include none\n" UNIX, NULL, NULL, "", "");
    PAM("@include part\n" UNIX, UNIX, "x\n", "", NO_LOCK("su:1") "!" NOT_PAM("part:1"));
}

static void test_pam_services(void)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_pam pam = {.evidence = &evidence, .errors = &errors};

    hg_pam_finish(&pam); /* without any file */
    /* These never ask for a password, and what only they include is judged by itself. */
    hg_pam_parse(&pam, "cron", "cron", UNIX "@include part\n", strlen(UNIX "@include part\n"));
    hg_pam_parse(&pam, "runuser", "runuser", UNIX, strlen(UNIX));
    hg_pam_parse(&pam, "part", "part", UNIX, strlen(UNIX));
    hg_pam_parse(&pam, "nul", "nul", "a\0b", 3);
    hg_pam_parse(&pam, "empty", "empty", NULL, 0);
    hg_pam_unreadable(&pam, "lost", "lost");
    CHECK(hg_pam_has(&pam, "lost") && !hg_pam_has(&pam, "los"));
    hg_pam_finish(&pam);
    hg_pam_free(&pam);
    check_found(&evidence, &errors, NO_LOCK("part:1") "!nul: contains NUL bytes", __LINE__);
}

static void check_faillock(const char *text, const char *expected, int line)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};

    hg_faillock_parse("f", text, strlen(text), &evidence, &errors);
    check_found(&evidence, &errors, expected, line);
}

#define FAILLOCK(text, expected) check_faillock(text, expected, __LINE__)

static void test_faillock(void)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_buf text = {0};

    FAILLOCK("", "");
    FAILLOCK("# deny = 0\nsilent\n", "");
    FAILLOCK("deny = 5\n", "");
    FAILLOCK("deny = 6\n", "f:1: deny = 6");
    FAILLOCK("\n deny=0 # a\n", "f:2: deny = 0");
    FAILLOCK("deny 0", "f:1: deny = 0");
    FAILLOCK("deny\t=\t7\r\n", "f:1: deny = 7");
    /* The last one counts. */
    FAILLOCK("deny = 0\ndeny = 3\n", "");
    FAILLOCK("deny = 3\ndeny = 0\nunlock_time = 1\n", "f:2: deny = 0");
    FAILLOCK("denyy = 0\nden = 0\n#deny = 0\nDENY = 0\ndeny# = 0\n",
             "!f:5: deny is not a number up to 65535");
    FAILLOCK("deny == 3\n", "!f:1: deny is not a number up to 65535");
    FAILLOCK("deny = 3x\n", "!f:1: deny is not a number up to 65535");
    FAILLOCK("deny = 65536\n", "!f:1: deny is not a number up to 65535");
    FAILLOCK("deny\n", "!f:1: deny is not a number up to 65535");

    hg_faillock_parse("f", "deny=0\0", 7, &evidence, &errors);
    check_found(&evidence, &errors, "!f: contains NUL bytes", __LINE__);
    hg_faillock_parse("f", NULL, 0, &evidence, &errors);
    check_found(&evidence, &errors, "", __LINE__);
    while (text.len < 1022) {
        hg_buf_str(&text, "#");
    }
    FAILLOCK(text.data, "");
    hg_buf_str(&text, "#");
    FAILLOCK(text.data, "!f:1: line too long");
    hg_buf_free(&text);
}

/* `expected` has an x for each file system that is disabled, in the order of hg_old_fs. */
static void check_modprobe(const char *text, const char *expected, const char *wrong, int line)
{
    struct hg_modprobe state = {0};
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    char got[HG_OLD_FS + 1] = {0};

    hg_modprobe_parse(&state, "m", text, strlen(text), &errors);
    for (size_t i = 0; i < HG_OLD_FS; i++) {
        got[i] = hg_modprobe_disables(&state, i) ? 'x' : '-';
    }
    test_text(got, expected, __FILE__, line);
    check_found(&evidence, &errors, wrong, line);
}

#define MODPROBE(text, expected) check_modprobe(text, expected, "", __LINE__)

static void test_modprobe(void)
{
    struct hg_modprobe state = {0};
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_buf text = {0};

    MODPROBE("", "------");
    MODPROBE("blacklist cramfs\n", "x-----");
    MODPROBE("\tblacklist\t hfs  # a\nblacklist hfsplus", "--xx--");
    MODPROBE("#blacklist cramfs\n# blacklist cramfs\nblacklist\nBlacklist cramfs\n", "------");
    MODPROBE("blacklist cramfs2\nblacklist cram\nblacklist cram*\nblacklist /cramfs\n",
             "------");
    MODPROBE("alias cramfs off\noptions udf a=1\nremove udf /bin/false\n", "------");

    MODPROBE("install cramfs /bin/false\ninstall freevxfs /bin/true\n"
             "install hfs /usr/bin/false\ninstall hfsplus  /usr/bin/true \t\n"
             "install jffs2 /bin/false # a\ninstall udf /bin/false #a\n", "xxxxxx");
    MODPROBE("install cramfs /bin/false; insmod cramfs\ninstall freevxfs /bin/false || insmod a\n"
             "install hfs /bin/falsey\ninstall hfsplus bin/false\ninstall jffs2\n"
             "install udf /bin/false#a\n", "------");
    /* A command that loads it, in any place, can be the one that runs. */
    MODPROBE("install udf /bin/false\ninstall u* /sbin/modprobe -i udf\n", "------");
    MODPROBE("install udf /bin/false\ninstall udf \n", "-----x");
    MODPROBE("install u* /sbin/modprobe -i udf\nblacklist udf\n", "-----x");
    MODPROBE("install hfs* /bin/false\ninstall ?df /bin/false\ninstall [a-c]* /bin/false\n",
             "x-xx-x");
    /* A backslash joins two lines, and is nothing in the middle of one. */
    MODPROBE("install \\\ncramfs\\\n /bin/false\nblack\\list u\\\ndf\nblacklist hfs\\", "x-x--x");
    MODPROBE("# a \\\nblacklist udf\n", "------");

    hg_modprobe_parse(&state, "m", "blacklist udf\n\0", 15, &errors);
    check_found(&evidence, &errors, "!m: contains NUL bytes", __LINE__);
    CHECK(!hg_modprobe_disables(&state, 5));
    hg_modprobe_parse(&state, "m", NULL, 0, &errors);
    hg_buf_str(&text, "\\\n\ninstall ");
    for (size_t i = 0; i < 255; i++) {
        hg_buf_str(&text, "*");
    }
    hg_buf_str(&text, " /bin/false\n");
    check_modprobe(text.data, "xxxxxx", "", __LINE__);
    hg_buf_free(&text);
    hg_buf_str(&text, "\\\n\ninstall *");
    for (size_t i = 0; i < 255; i++) {
        hg_buf_str(&text, "*");
    }
    hg_buf_str(&text, " /bin/false\n");
    check_modprobe(text.data, "------", "!m:3: install with a name that is too long", __LINE__);
    hg_buf_free(&text);
}

typedef void service_parser(const char *file, const char *text, size_t len,
                            struct hg_findings *evidence, struct hg_findings *errors);

static void check_services(service_parser *parse, const char *text, const char *expected, int line)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};

    parse("i", text, strlen(text), &evidence, &errors);
    check_found(&evidence, &errors, expected, line);
}

#define INETD(text, expected) check_services(hg_inetd_parse, text, expected, __LINE__)
#define XINETD(text, expected) check_services(hg_xinetd_parse, text, expected, __LINE__)
#define REST " stream tcp nowait root /a a\n"

static void test_inetd(void)
{
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};

    INETD("", "");
    INETD("\n \t\n#telnet" REST " # telnet" REST "#<off># telnet" REST, "");
    INETD("telnet" REST "shell" REST "login" REST "exec" REST "tftp" REST,
          "i:1: telnet is enabled|i:2: rsh is enabled|i:3: rlogin is enabled|"
          "i:4: rexec is enabled|i:5: tftp is enabled");
    INETD("23" REST "rsh" REST "rlogin" REST "512" REST "69",
          "i:1: telnet is enabled|i:2: rsh is enabled|i:3: rlogin is enabled|"
          "i:4: rexec is enabled|i:5: tftp is enabled");
    INETD("\t*:telnet" REST "[::1]:login" REST "\"exec\"" REST "telnet:echo" REST,
          "i:1: telnet is enabled|i:2: rlogin is enabled|i:3: rexec is enabled");
    INETD("telnets" REST "telne" REST "TELNET" REST "2" REST "/telnet" REST ":" REST, "");
    /* By the program, that can also be an argument or in the next line. */
    INETD("a stream tcp nowait root /usr/sbin/tcpd in.telnetd\r\n"
          "b stream tcp nowait root.adm /usr/sbin/in.rshd -L\n"
          "c dgram udp wait nobody /usr/sbin/tcpd '/usr/sbin/in.tftpd' /srv\n"
          "d stream tcp nowait\n root /bin/busybox telnetd",
          "i:1: telnet is enabled|i:2: rsh is enabled|i:3: tftp is enabled|"
          "i:5: telnet is enabled");
    INETD("a stream tcp nowait root /in.telnetd/ /in.telnetd/a xin.telnetd telnetd.old\n", "");

    hg_inetd_parse("i", "telnet a\n\0", 10, &evidence, &errors);
    check_found(&evidence, &errors, "!i: contains NUL bytes", __LINE__);
    hg_inetd_parse("i", NULL, 0, &evidence, &errors);
    hg_xinetd_parse("i", NULL, 0, &evidence, &errors);
    hg_xinetd_parse("i", "service a\n\0", 11, &evidence, &errors);
    check_found(&evidence, &errors, "!i: contains NUL bytes", __LINE__);
}

#define ATTRIBUTE ": not an attribute of xinetd"

static void test_xinetd(void)
{
    XINETD("", "");
    XINETD("# a\nservice telnet\n{\n}\n", "i:2: telnet is enabled");
    XINETD(" service  tftp \n\n # a\n\t{ \n disable = no\n } \n", "i:1: tftp is enabled");
    XINETD("service telnet\n{\n\tdisable = yes\n}\nservice login\n{\n#disable = yes\n}",
           "i:5: rlogin is enabled");
    XINETD("service a\n{\nserver = /usr/sbin/in.telnetd\n}\n"
           "service b\n{\nserver = /usr/sbin/tcpd\nserver_args = /usr/sbin/in.rshd -L\n}\n"
           "service c\n{\nport = 69\n}\nservice d\n{\nport =23\nid = d\n}\n",
           "i:10: tftp is enabled|i:14: telnet is enabled|i:1: telnet is enabled|"
           "i:5: rsh is enabled");
    XINETD("service a\n{\nport = 2\nid = telnet\nserver = /bin/telnet\n}\n"
           "defaults\n{\nserver = in.telnetd\n}\n", "");

    /* The first value that xinetd takes is the one that counts. */
    XINETD("service telnet\n{\ndisable = yes\ndisable = no\n}\n", "");
    XINETD("service telnet\n{\ndisable = no\ndisable = yes\n}\n", "i:1: telnet is enabled");
    XINETD("service telnet\n{\ndisable += yes\n}\n", "i:1: telnet is enabled");
    XINETD("service telnet\n{\ndisable = yes yes\n}\n", "i:1: telnet is enabled");
    XINETD("service telnet\n{\ndisable =\ndisable =yes\n}\n", "");

    /* With a line that xinetd does not take, it does not start the service: no pass, no finding. */
    XINETD("service telnet\n{\ndisable=yes\n}\nservice shell\n{\n}\n",
           "i:5: rsh is enabled!i:3" ATTRIBUTE);
    XINETD("service telnet\n{\ndisable = YES\ndisable = no\n}\n", "!i:3" ATTRIBUTE);
    XINETD("service a\n{\ndisable = YES\nb\nc ? d\ne *= f\n+ +\n}\n",
           "!i:3" ATTRIBUTE "|i:4" ATTRIBUTE "|i:5" ATTRIBUTE "|i:6" ATTRIBUTE "|i:7" ATTRIBUTE);
    XINETD("service telnet\ndisable = yes\n}\n",
           "!i:2: a section without its {");
    XINETD("service telnet {\n}\n", "!i:1: a section that does not end|"
                                      "i:2: a section without its {");
    XINETD("service telnet\n{\n} a\n", "!i:1: a section that does not end|i:3" ATTRIBUTE);
    XINETD("service telnet\n", "!i:1: a section that does not end");
    XINETD("includedir /etc/xinetd.d\nincludedir /etc/xinetd.d/\n", "");
    XINETD("includedir /etc/other\ninclude /etc/xinetd.d\n}\n",
           "!i:1: not a section of xinetd, or an include of another path|"
           "i:2: not a section of xinetd, or an include of another path|"
           "i:3: not a section of xinetd, or an include of another path");
}

void test_parsers(void)
{
    test_inetd();
    test_xinetd();
    test_modprobe();
    test_pam_locks();
    test_pam_lines();
    test_pam_deny();
    test_pam_includes();
    test_pam_services();
    test_faillock();
}
