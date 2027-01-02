#ifndef HG_TEST_H
#define HG_TEST_H

#include <stdbool.h>
#include <stddef.h>

#include "findings.h"

/* A failed check is counted and printed, and the test goes on. */
void test_check(bool ok, const char *file, int line, const char *what);
void test_text(const char *got, const char *expected, const char *file, int line);
void test_number(long got, long expected, const char *file, int line);

#define CHECK(condition) test_check((condition), __FILE__, __LINE__, #condition)
#define CHECK_TEXT(got, expected) test_text((got), (expected), __FILE__, __LINE__)
#define CHECK_NUMBER(got, expected) test_number((long)(got), (long)(expected), __FILE__, __LINE__)

/* The items separated by `|`, to be freed by the caller. */
char *test_join(const struct hg_list *list);
char *test_texts(const struct hg_findings *list);
char *test_places(const struct hg_findings *list);

void test_unit(void);
void test_sudoers(void);
void test_parsers(void);
void test_baseline(void);
void test_mutations(void);
void test_rootfs(void);
void test_audit(void);
void test_cli(const char *binary);

#endif
