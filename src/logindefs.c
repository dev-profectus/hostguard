#include "logindefs.h"

#include <stdbool.h>
#include <string.h>

#define WANTED 027UL
#define MAX_LINE 1022U /* of fgets() in shadow-utils: the rest would be another line */

/* False if it is not a number in that base, or over 0777. */
static bool parse(const char *text, size_t len, unsigned base, unsigned long *value)
{
    *value = 0;
    for (size_t i = 0; i < len; i++) {
        if (text[i] < '0' || text[i] >= (char)('0' + (int)base) || *value > 0777) {
            return false;
        }
        *value = *value * base + (unsigned long)(text[i] - '0');
    }
    return len > 0 && *value <= 0777;
}

static bool is_strict(unsigned long mask)
{
    return (mask & WANTED) == WANTED;
}

static void judge(struct hg_place at, const char *value, size_t len, struct hg_findings *evidence,
                  struct hg_findings *errors)
{
    struct hg_buf text = {0};
    unsigned long octal;
    unsigned long decimal;

    if (!parse(value, len, 8, &octal)) {
        hg_config_error(errors, at, "UMASK is not an octal number up to 0777");
        return;
    }
    hg_buf_str(&text, "UMASK ");
    hg_buf_add(&text, value, len);
    /* pam_umask always reads it as octal, and useradd only with the 0. */
    if (!is_strict(octal)) {
        hg_find_at(evidence, at, text.data);
    } else if (value[0] != '0' && (!parse(value, len, 10, &decimal) || !is_strict(decimal))) {
        hg_buf_str(&text, " is decimal for useradd, without a 0 before it");
        hg_find_at(evidence, at, text.data);
    }
    hg_buf_free(&text);
}

static bool is_blank(char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

/* Length of what there is before any of `stops`. */
static size_t until(const char *text, size_t len, const char *stops)
{
    size_t i = 0;

    while (i < len && strchr(stops, text[i]) == NULL) {
        i++;
    }
    return i;
}

static size_t skip(const char *text, size_t len, const char *over)
{
    size_t i = 0;

    while (i < len && strchr(over, text[i]) != NULL) {
        i++;
    }
    return i;
}

void hg_login_defs_parse(const char *file, const char *text, size_t len,
                         struct hg_findings *evidence, struct hg_findings *errors)
{
    struct hg_place at = {file, 0};
    struct hg_place found = {file, 0};
    const char *value = NULL;
    size_t value_len = 0;

    if (len > 0 && memchr(text, '\0', len) != NULL) {
        hg_config_error(errors, at, "contains NUL bytes");
        return;
    }
    while (len > 0) {
        size_t line = until(text, len, "\n");
        const char *cursor = text;
        size_t left = line;
        size_t used;

        at.line++;
        text += line;
        len -= line;
        if (len > 0) { /* the end of the line */
            text++;
            len--;
        }
        if (line > MAX_LINE) {
            hg_config_error(errors, at, "line too long");
            continue;
        }
        while (left > 0 && is_blank(cursor[left - 1])) {
            left--;
        }
        used = skip(cursor, left, " \t");
        cursor += used;
        left -= used;
        used = until(cursor, left, " \t");
        if (used != strlen("UMASK") || memcmp(cursor, "UMASK", used) != 0 || used == left) {
            continue; /* a name without a value is as if it was not there */
        }
        cursor += used;
        left -= used;
        used = skip(cursor, left, " \t\"");
        value = cursor + used;
        value_len = until(value, left - used, "\"");
        found = at;
    }
    if (value != NULL) {
        judge(found, value, value_len, evidence, errors);
    } else if (errors->len == 0) {
        struct hg_buf missing = {0};

        hg_buf_str(&missing, "UMASK is not set (default: 022)");
        hg_find(evidence, (struct hg_place){file, 0}, &missing);
    }
}
