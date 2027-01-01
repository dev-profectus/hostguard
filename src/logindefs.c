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

/* `octal_only`: useradd does not read this line. */
static void judge(struct hg_place at, const char *value, size_t len, bool octal_only,
                  struct hg_findings *evidence, struct hg_findings *errors)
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
    } else if (!octal_only && value[0] != '0' &&
               (!parse(value, len, 10, &decimal) || !is_strict(decimal))) {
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

/* In any case, as strcasecmp(). */
static bool is_umask(const char *name, size_t len)
{
    static const char NAME[] = "UMASK";

    for (size_t i = 0; i < len && i < sizeof(NAME) - 1; i++) {
        if (name[i] != NAME[i] && name[i] != NAME[i] - 'A' + 'a') {
            return false;
        }
    }
    return len == sizeof(NAME) - 1;
}

/* True if the line sets UMASK for shadow-utils. */
static bool read_line(struct hg_place at, const char *line, size_t len,
                      struct hg_findings *evidence, struct hg_findings *errors)
{
    size_t used;
    bool only_pam;

    while (len > 0 && is_blank(line[len - 1])) {
        len--;
    }
    used = skip(line, len, " \t\v\f\r");
    only_pam = used != skip(line, len, " \t");
    line += used;
    len -= used;
    used = until(line, len, " \t=#");
    if (!is_umask(line, used)) {
        return false;
    }
    only_pam = only_pam || memcmp(line, "UMASK", used) != 0 || used == len ||
               strchr("=#", line[used]) != NULL;
    line += used;
    len -= used;
    used = skip(line, len, only_pam ? " \t=" : " \t");
    line += used;
    len -= used;
    if (only_pam) {
        len = until(line, len, "#");
        while (len > 0 && is_blank(line[len - 1])) {
            len--;
        }
    }
    judge(at, line, len, only_pam, evidence, errors);
    return !only_pam;
}

/*
 * Two programs read this file, and not in the same way. For useradd the last UMASK counts. For
 * pam_umask, that sets the one of each session, it is the first, in any case and also with a `=`
 * or without a value. So every line that one of them could use has to be strict.
 */
void hg_login_defs_parse(const char *file, const char *text, size_t len,
                         struct hg_findings *evidence, struct hg_findings *errors)
{
    struct hg_place at = {file, 0};
    bool set = false;

    if (len > 0 && memchr(text, '\0', len) != NULL) {
        hg_config_error(errors, at, "contains NUL bytes");
        return;
    }
    while (len > 0) {
        size_t line = until(text, len, "\n");

        at.line++;
        if (line > MAX_LINE) {
            hg_config_error(errors, at, "line too long");
        } else if (read_line(at, text, line, evidence, errors)) {
            set = true;
        }
        line += line < len ? 1U : 0U; /* the end of the line */
        text += line;
        len -= line;
    }
    if (!set && errors->len == 0) {
        struct hg_buf missing = {0};

        hg_buf_str(&missing, "UMASK is not set (default: 022)");
        hg_find(evidence, (struct hg_place){file, 0}, &missing);
    }
}
