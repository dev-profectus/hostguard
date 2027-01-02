#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test.h"

static unsigned long checks;
static unsigned long failures;

void test_check(bool ok, const char *file, int line, const char *what)
{
    checks++;
    if (!ok) {
        failures++;
        printf("FAIL %s:%d: %s\n", file, line, what);
    }
}

void test_text(const char *got, const char *expected, const char *file, int line)
{
    checks++;
    if (strcmp(got, expected) != 0) {
        failures++;
        printf("FAIL %s:%d\n--- expected\n%s\n--- got\n%s\n---\n", file, line, expected, got);
    }
}

void test_number(long got, long expected, const char *file, int line)
{
    checks++;
    if (got != expected) {
        failures++;
        printf("FAIL %s:%d: expected %ld, got %ld\n", file, line, expected, got);
    }
}

char *test_join(const struct hg_list *list)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, "");
    for (size_t i = 0; i < list->len; i++) {
        hg_buf_str(&text, i == 0 ? "" : "|");
        hg_buf_str(&text, list->items[i]);
    }
    return text.data;
}

char *test_texts(const struct hg_findings *list)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, "");
    for (size_t i = 0; i < list->len; i++) {
        hg_buf_str(&text, i == 0 ? "" : "|");
        hg_buf_str(&text, list->items[i].text);
    }
    return text.data;
}

char *test_places(const struct hg_findings *list)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, "");
    for (size_t i = 0; i < list->len; i++) {
        hg_buf_str(&text, i == 0 ? "" : "|");
        hg_place_text(&text, (struct hg_place){list->items[i].path, list->items[i].line});
    }
    return text.data;
}

int main(int argc, char **argv)
{
    test_unit();
    test_sudoers();
    test_parsers();
    test_baseline();
    test_mutations();
#ifndef HG_PURE_TESTS /* the modules that need no operating system, for a quick local run */
    if (argc != 2) {
        fprintf(stderr, "usage: %s <path to hostguard>\n", argv[0]);
        return EXIT_FAILURE;
    }
    test_rootfs();
    test_audit();
    test_cli(argv[1]);
#else
    (void)argc;
    (void)argv;
#endif
    printf("%lu checks, %lu failed\n", checks, failures);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
