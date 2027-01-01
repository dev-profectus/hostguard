#include <stdlib.h>
#include <string.h>

#include "sudoers.h"
#include "test.h"

#define REFUSED "syntax that is not supported"

static const struct {
    const char *path;
    const char *text;
} FILES[] = {
    {"all", "a ALL=NOPASSWD: ALL\n"},
    {"alias", "Cmnd_Alias FROM_FILE = ALL\n"},
    {"loop", "@include loop\n"},
};

/* Lists what was included, and where. */
static void include_memory(void *ctx, struct hg_sudo *sudo, const char *path, bool directory,
                           struct hg_place at, unsigned depth)
{
    struct hg_buf *log = ctx;

    for (size_t i = 0; i < sizeof(FILES) / sizeof(FILES[0]); i++) {
        if (strcmp(path, FILES[i].path) == 0) {
            hg_sudo_parse(sudo, path, FILES[i].text, strlen(FILES[i].text), depth);
            return;
        }
    }
    hg_buf_str(log, "<");
    hg_buf_str(log, path);
    hg_buf_str(log, directory ? "/ " : " ");
    hg_place_text(log, at);
    hg_buf_str(log, ">");
}

/* Takes out of each finding of a rule what it says before its tag, for the tests about others. */
static void forget_who(struct hg_findings *list)
{
    for (size_t i = 0; i < list->len; i++) {
        char *text = list->items[i].text;
        char *tag = strstr(text, "NOPASSWD: ALL");
        char *who = strstr(text, ": ");

        if (tag != NULL && who != NULL) {
            memmove(who + 2, tag, strlen(tag) + 1);
        }
    }
}

/* The included files, the evidence and, after `!`, the errors. */
static void check_sudoers(const char *text, size_t len, bool who, const char *expected, int line)
{
    struct hg_buf got = {0};
    struct hg_findings evidence = {0};
    struct hg_findings errors = {0};
    struct hg_sudo sudo = {.errors = &errors, .include = include_memory, .ctx = &got};
    char *list;

    hg_buf_str(&got, "");
    hg_sudo_parse(&sudo, "c", text, len, 0);
    hg_sudo_finish(&sudo, &evidence);
    if (!who) {
        forget_who(&evidence);
    }
    hg_findings_sort(&evidence);
    list = test_texts(&evidence);
    hg_buf_str(&got, list);
    free(list);
    list = test_texts(&errors);
    hg_buf_str(&got, errors.len > 0 ? "!" : "");
    hg_buf_str(&got, list);
    free(list);
    test_text(got.data, expected, __FILE__, line);
    hg_findings_free(&evidence);
    hg_findings_free(&errors);
    hg_buf_free(&got);
}

#define SUDO(text, expected) check_sudoers(text, sizeof(text) - 1, false, expected, __LINE__)
#define WHO(text, expected) check_sudoers(text, sizeof(text) - 1, true, expected, __LINE__)

static void test_includes(void)
{
    SUDO("", "");
    SUDO("# comment\n\n \t\n", "");
    SUDO("@include a\n", "<a c:1>");
    SUDO("@include a", "<a c:1>");
    SUDO(" \t@include\t a \t\r\n", "<a c:1>");
    SUDO("@includedir d\n", "<d/ c:1>");
    SUDO("#include a\n#includedir d\n", "<a c:1><d/ c:2>");
    SUDO("@include /b/c # comment\n", "</b/c c:1>");
    SUDO("@include a#b\n", "<a#b c:1>");
    SUDO("@include \"a b\"\n@include a\\ b\n", "<a b c:1><a b c:2>");
    SUDO("@include \"a\\\"b\"\n@include a\\\"b\n", "<a\"b c:1><a\"b c:2>");
    SUDO("@include:a\n", "<:a c:1>");

    /* With the `#`, only at the start of the line and before a blank. */
    SUDO(" #include a\n#includes a\n#include\n#include\"a\"\n#includedir\n", "");

    /* Lines are joined by a backslash, but comments never are. */
    SUDO("# a \\\n@include a\n", "<a c:2>");
    SUDO("@include \\\n  a\n@include b\n", "<a c:1><b c:3>");
    SUDO("@include \\ \t\r\n a\n@include b\n", "<a c:1><b c:3>");
    SUDO("@include \"a\\\n  b\"\n", "<ab c:1>");
    SUDO("User_Alias A = b, \\\n@include a\nUser_Alias B = \"\\\"\n@include b\n", "<b c:4>");
    SUDO("\\\n\n@include a\n", "<a c:3>");
    SUDO("\\\n@include a\n", "!c:2: " REFUSED);

    SUDO("@include\n", "!c:1: " REFUSED);
    SUDO("@include \"\"\n", "!c:1: " REFUSED);
    SUDO("@include \"a\n@include b\n", "<b c:2>!c:1: " REFUSED);
    SUDO("@include a\\x41\n", "!c:1: " REFUSED);
    SUDO("@include a b\n", "<a c:1>!c:1: " REFUSED); /* sudo also reads that file */
    SUDO("@include a\0\n", "!c: contains NUL bytes");
    SUDO("@include loop\n", "!loop: too many nested include levels");
}

#define ALL "NOPASSWD: ALL"

static void test_rules(void)
{
    SUDO("root ALL=(ALL:ALL) ALL\n%g ALL=(ALL) ALL\n", "");
    SUDO("a ALL=NOPASSWD: ALL\n", "c:1: " ALL);
    SUDO("a ALL=(ALL) NOPASSWD:ALL", "c:1: " ALL);
    SUDO(" a ALL = ( ALL : ALL ) NOPASSWD \t: ALL # comment\r\n", "c:1: " ALL);
    SUDO("a, !b, %g, %:h, +n, #1000, %#-1, \"d, =\" ALL, !10.0.0.0/8=NOPASSWD: ALL\n",
         "c:1: " ALL);
    SUDO("#1000 ALL=NOPASSWD: ALL\n#a ALL=NOPASSWD: ALL\n", "c:1: " ALL);
    SUDO("a\\=b ALL=(c\\)) NOPASSWD: ALL\n", "c:1: " ALL);
    SUDO("@include all\n", "all:1: " ALL);

    /* Only some commands, or with a password. */
    SUDO("a ALL=NOPASSWD: /bin/ls, /usr/bin/, sudoedit /etc/motd, list\n", "");
    SUDO("a ALL=ALL # NOPASSWD: ALL\n", "");
    SUDO("a ALL=NOPASSWD: PASSWD: ALL\n", "");
    SUDO("a ALL=PASSWD: SETENV: NOPASSWD: ALL\n", "c:1: " ALL);
    SUDO("a ALL=NOPASSWD: !ALL\n", "");
    SUDO("a ALL=NOPASSWD: !!ALL\n", "c:1: " ALL);
    SUDO("a ALL=NOPASSWD: ! !ALL\n", "!c:1: " REFUSED);

    /* The tag goes on to the rest of the list, but not to the next one. */
    SUDO("a ALL=NOPASSWD: /bin/ls, \\\n  (b) ALL\n", "c:2: " ALL);
    SUDO("a ALL=NOPASSWD: /bin/ls, PASSWD: ALL\n", "");
    SUDO("a b=NOPASSWD: /bin/ls : c=ALL\n", "");
    SUDO("a b=/bin/ls : c=NOPASSWD: ALL\n", "c:1: " ALL);

    /* What may come before a command. */
    SUDO("a ALL=(b) CWD=/c TIMEOUT=2h ROLE=\"d e\" NOPASSWD: ALL\n", "c:1: " ALL);
    SUDO("a ALL=CWD=* CHROOT = /c\\ d NOPASSWD: ALL\n", "c:1: " ALL);
    SUDO("a ALL=NOPASSWD: sha256:YQ== ALL\n", "c:1: " ALL);
    SUDO("a ALL=NOPASSWD: sha224 : 61, sha512: 62 ALL\n", "c:1: " ALL);
    SUDO("a ALL=sha256: ALL\n", "!c:1: " REFUSED);
    SUDO("a ALL=sha256:61, ALL\n", "!c:1: " REFUSED);
    SUDO("a ALL=sha256 61 ALL\n", "!c:1: " REFUSED);

    /* Where the arguments end. */
    SUDO("a ALL=NOPASSWD: /bin/b\\, ALL\n", "");
    SUDO("a ALL=NOPASSWD: /bin/b c=d \\*\\, ALL\n", "");
    SUDO("a ALL=NOPASSWD: /bin/b \"c, ALL\n", "c:1: " ALL);
    SUDO("a ALL=NOPASSWD: /bin/b/, ALL\n", "c:1: " ALL);
    SUDO("a ALL=/bin/b NOPASSWD\\: ALL\n", "");
    SUDO("a ALL=NOPASSWD: /bin/b ^c, \\$ ALL$\n", "");
    SUDO("a ALL=NOPASSWD: ^/bin/(b|c), ALL$, /bin/d\n", "");
    SUDO("a ALL=NOPASSWD: ^/bin/b\\$$ c, ALL\n", "c:1: " ALL);
    SUDO("a ALL=NOPASSWD: /bin/b c ^d, ALL\n", "c:1: " ALL);
    SUDO("a ALL=NOPASSWD: /bin/b =c, ALL\n", "c:1: " ALL);
    SUDO("a ALL=ROLE=b\\ c NOPASSWD: ALL\n", "c:1: " ALL);

    /* Whatever comes before an error still counts. */
    SUDO("a ALL=NOPASSWD: ALL b\n", "c:1: " ALL "!c:1: " REFUSED);
    SUDO("a\na ALL\na ALL=\na ALL=NOPASSWD:\n",
         "!c:1: " REFUSED "|c:2: " REFUSED "|c:3: " REFUSED "|c:4: " REFUSED);
    SUDO("a ALL=NOPASSWD ALL\n", "!c:1: " REFUSED);
    SUDO("a ALL=nopasswd: ALL\n", "!c:1: " REFUSED);
    SUDO("a ALL=NOPASSWD: ALLx\n", "!c:1: " REFUSED);
    SUDO("a ALL=NOPASSWD: ls\n", "!c:1: " REFUSED);
    SUDO("a ALL=NOPASSWD: \"ALL\"\n", "!c:1: " REFUSED);
    SUDO("a ALL=NOPASSWD: /, ALL\n", "!c:1: " REFUSED);
    SUDO("a ALL=(b NOPASSWD: ALL\n", "!c:1: " REFUSED);
    SUDO("a ALL=/bin/b/ c\n", "!c:1: " REFUSED);
    SUDO("a ALL=/bin/b\\c\n", "!c:1: " REFUSED);
    SUDO("a ALL=/bin/b \\c\n", "!c:1: " REFUSED);
    SUDO("a ALL=/bin/b ^c\n", "!c:1: " REFUSED);
    SUDO("a ALL=/bin/b c = d\n", "!c:1: " REFUSED);
    SUDO("a ALL=/bin/b\\*\n", "!c:1: " REFUSED);
    SUDO("a ALL=b \\\nc ALL=NOPASSWD: ALL\n", "!c:1: " REFUSED);
    SUDO("a ALL=^/bin/b\n", "!c:1: " REFUSED);
    SUDO("a ALL=/bin/b\\", "!c:1: " REFUSED);
    SUDO("a ALL=/bin/b ^\\", "!c:1: " REFUSED);
    SUDO("a \"ALL=ALL\nb ALL=NOPASSWD: ALL\n", "c:2: " ALL "!c:1: " REFUSED);
    SUDO("@includes a\n", "!c:1: " REFUSED);
    SUDO("Defaults_a ALL=NOPASSWD: ALL\n", "c:1: " ALL);
    SUDO("Defaults:a b=\"\\\" NOPASSWD: ALL\"\nHost_Alias A = b\nRunas_Alias A = b\n", "");
}

#define OPEN "Defaults !authenticate"
#define NESTED ", through an alias"

static void test_aliases(void)
{
    SUDO("Cmnd_Alias A = ALL\na ALL=NOPASSWD: A\n", "c:2: " ALL NESTED);
    SUDO("a ALL=NOPASSWD: A\nCmd_Alias A = /bin/ls, ALL\n", "c:1: " ALL NESTED);
    SUDO("a ALL=NOPASSWD: FROM_FILE\n@include alias\n", "c:1: " ALL NESTED);
    SUDO("Cmnd_Alias A = /bin/ls : B1_ = \\\n ALL:C=D, B1_\na ALL=NOPASSWD: C\n",
         "c:3: " ALL NESTED);
    SUDO("Cmnd_Alias A = B : B = C : C = A, B, ALL\na ALL=NOPASSWD: A\n", "c:2: " ALL NESTED);

    SUDO("Cmnd_Alias A = ALL\na ALL=A, NOPASSWD: !A, B\n", "");
    SUDO("Cmnd_Alias A = /bin/ls, B\na ALL=NOPASSWD: A\n", "");
    SUDO("User_Alias A = ALL\na ALL=NOPASSWD: A\n", "");
    /* `!` makes an alias deny what it allowed, and allow what it denied. */
    SUDO("Cmnd_Alias A = !ALL\na ALL=NOPASSWD: A\nb ALL=NOPASSWD: !A\n", "c:3: " ALL NESTED);
    SUDO("Cmnd_Alias A = !B : B = !ALL\na ALL=NOPASSWD: A\n", "c:2: " ALL NESTED);

    SUDO("Cmnd_Alias\nCmnd_Alias a = ALL\nCmnd_Alias A\nCmnd_Alias ALL = ALL\nCmnd_Alias A = b\n",
         "!c:1: " REFUSED "|c:2: " REFUSED "|c:3: " REFUSED "|c:4: " REFUSED "|c:5: " REFUSED);
}

static void test_defaults(void)
{
    SUDO("Defaults !authenticate\n", "c:1: " OPEN);
    SUDO("Defaults\tenv_reset, secure_path = \"/a:/b\", c += d\\ e ,\\\n ! authenticate\n",
         "c:2: " OPEN);
    SUDO("Defaults:a !authenticate\nDefaults@b !authenticate\nDefaults> c !authenticate\n",
         "c:1: Defaults:a !authenticate|c:2: Defaults@b !authenticate|"
         "c:3: Defaults> c !authenticate");
    SUDO("Defaults:\"a b\" ,\t %:c, !d !authenticate\n",
         "c:1: Defaults:\"a b\" , %:c, !d !authenticate");
    SUDO("Defaults:a\\\n !authenticate\nDefaults:a\\\r\n,b !authenticate\n",
         "c:2: Defaults:a !authenticate|c:4: Defaults:a ,b !authenticate");
    SUDO("Defaults a=\"!authenticate\", b=!authenticate\n", "!c:1: " REFUSED);
    SUDO("Defaults a=\", !authenticate\", !b, !!authenticate, c -= d\n", "");
    SUDO("Defaults !authenticated\n", "");

    /* The last line wins, unless it is only for some users or hosts. */
    SUDO("Defaults:a !authenticate\nDefaults !authenticate\nDefaults authenticate\n", "");
    SUDO("Defaults !authenticate\nDefaults:a authenticate\n", "c:1: " OPEN);

    /* Those with commands are read after all the others. */
    SUDO("Defaults!ALL !authenticate\nDefaults authenticate\n", "c:1: " OPEN);
    SUDO("Defaults!/bin/ls, /bin/a\\ b !authenticate\n", "");
    SUDO("Defaults!ALL authenticate\nDefaults!!ALL !authenticate\n", "");
    SUDO("Defaults! A !authenticate\nCmnd_Alias A = ALL\n", "c:1: " OPEN NESTED);

    SUDO("Defaults\nDefaults A\nDefaults a=\nDefaults a b\nDefaults: a\nDefaults!a b\n",
         "!c:1: " REFUSED "|c:2: " REFUSED "|c:3: " REFUSED "|c:4: " REFUSED "|c:5: " REFUSED
         "|c:6: " REFUSED);
}

/* With another user, host or runas it is another finding, and not one that a baseline has. */
static void test_who(void)
{
    WHO("a ALL=NOPASSWD: ALL\n", "c:1: a ALL = NOPASSWD: ALL");
    WHO("  a,\t%b  ALL \t= ( ALL :\tALL ) NOPASSWD: ALL\n",
        "c:1: a, %b ALL = (ALL : ALL) NOPASSWD: ALL");
    WHO("\"a  \\\"=\" ALL=NOPASSWD: ALL\n", "c:1: \"a \\\"=\" ALL = NOPASSWD: ALL");
    WHO("a, \\ \t\r\n b \\\n ALL=NOPASSWD: ALL\n", "c:3: a, b ALL = NOPASSWD: ALL");
    WHO("a\\ b A\\,B=NOPASSWD: ALL\n", "c:1: a\\ b A\\,B = NOPASSWD: ALL");
    WHO("a b=ALL : c =NOPASSWD: ALL : d=(e) NOPASSWD: ALL\n",
        "c:1: a b : c = NOPASSWD: ALL|c:1: a b : d = (e) NOPASSWD: ALL");
    WHO("a b=NOPASSWD: (c) /bin/d\n", "!c:1: " REFUSED);
    WHO("a b=(c) NOPASSWD: /bin/d, ALL, (e) ALL\n",
        "c:1: a b = (c) NOPASSWD: ALL|c:1: a b = (e) NOPASSWD: ALL");
    WHO("a b=(c) ALL : d=NOPASSWD: ALL\n", "c:1: a b : d = NOPASSWD: ALL");
    WHO("a b=() NOPASSWD: X\nCmnd_Alias X = ALL\n", "c:1: a b = () NOPASSWD: ALL" NESTED);
}

static void test_too_many_commands(void)
{
    struct hg_findings errors = {0};
    struct hg_findings evidence = {0};
    struct hg_sudo sudo = {.errors = &errors};
    struct hg_buf text = {0};

    hg_buf_str(&text, "a ALL=NOPASSWD: ALL");
    for (size_t i = 0; i < HG_SUDO_MAX_COMMANDS; i++) {
        hg_buf_str(&text, ",ALL");
    }
    hg_sudo_parse(&sudo, "c", text.data, text.len, 0);
    CHECK_NUMBER(sudo.len, HG_SUDO_MAX_COMMANDS);
    CHECK_NUMBER(errors.len, 1);
    hg_sudo_finish(&sudo, &evidence);
    hg_findings_sort(&evidence);
    CHECK_NUMBER(evidence.len, 1);
    hg_findings_free(&evidence);
    hg_findings_free(&errors);
    hg_buf_free(&text);
}

/* A long name that many commands share is kept once. */
static void test_long_names(void)
{
    struct hg_findings errors = {0};
    struct hg_findings evidence = {0};
    struct hg_sudo sudo = {.errors = &errors};
    struct hg_buf text = {0};
    size_t start;

    hg_buf_str(&text, "Cmnd_Alias ");
    start = text.len;
    for (size_t i = 0; i < 100000; i++) {
        hg_buf_str(&text, "A");
    }
    hg_buf_str(&text, " = /bin/a");
    for (size_t i = 0; i < 50000; i++) { /* a copy in each of them would be 5 GB */
        hg_buf_str(&text, ",ALL");
    }
    hg_sudo_parse(&sudo, "c", text.data, text.len, 0);
    CHECK_NUMBER(sudo.len, 50000);
    CHECK(sudo.commands[0].alias == sudo.commands[49999].alias);
    CHECK(sudo.commands[0].file == sudo.commands[49999].file);
    CHECK(strncmp(sudo.commands[0].alias, text.data + start, 100000) == 0);
    hg_sudo_finish(&sudo, &evidence);
    CHECK_NUMBER(evidence.len + errors.len, 0);
    hg_buf_free(&text);

    /* The users too, and the list of findings has a limit for them. */
    sudo = (struct hg_sudo){.errors = &errors};
    for (size_t i = 0; i < 400000; i++) {
        hg_buf_str(&text, "a");
    }
    hg_buf_str(&text, " ALL=NOPASSWD: ALL");
    for (size_t i = 1; i < 50000; i++) {
        hg_buf_str(&text, ",ALL");
    }
    hg_sudo_parse(&sudo, "c", text.data, text.len, 0);
    CHECK_NUMBER(sudo.len, 50000);
    CHECK(sudo.commands[0].who == sudo.commands[49999].who);
    hg_sudo_finish(&sudo, &evidence);
    CHECK(evidence.cut && evidence.len < 100);
    hg_findings_free(&evidence);
    CHECK_NUMBER(errors.len, 0);
    hg_buf_free(&text);
}

static void test_too_many_defaults(void)
{
    struct hg_findings errors = {0};
    struct hg_findings evidence = {0};
    struct hg_sudo sudo = {.errors = &errors, .defaults = {.cut = true}};

    hg_sudo_finish(&sudo, &evidence);
    CHECK(evidence.cut);
    hg_findings_free(&evidence);
}

void test_sudoers(void)
{
    test_includes();
    test_rules();
    test_aliases();
    test_defaults();
    test_who();
    test_too_many_commands();
    test_long_names();
    test_too_many_defaults();
}
