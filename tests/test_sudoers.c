#include <stdlib.h>
#include <string.h>

#include "sudoers.h"
#include "test.h"

#define REFUSED "syntax that is not supported"

static const struct {
    const char *path;
    const char *text;
} FILES[] = {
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

/* The included files, the evidence and, after `!`, the errors. */
static void check_sudoers(const char *text, size_t len, const char *expected, int line)
{
    struct hg_buf got = {0};
    struct hg_findings errors = {0};
    struct hg_sudo sudo = {.errors = &errors, .include = include_memory, .ctx = &got};
    char *list;

    hg_buf_str(&got, "");
    hg_sudo_parse(&sudo, "c", text, len, 0);
    list = test_texts(&errors);
    hg_buf_str(&got, errors.len > 0 ? "!" : "");
    hg_buf_str(&got, list);
    free(list);
    test_text(got.data, expected, __FILE__, line);
    hg_findings_free(&errors);
    hg_buf_free(&got);
}

#define SUDO(text, expected) check_sudoers(text, sizeof(text) - 1, expected, __LINE__)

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

void test_sudoers(void)
{
    test_includes();
}
