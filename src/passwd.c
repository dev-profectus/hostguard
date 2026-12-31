#include "passwd.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

struct field {
    const char *start;
    size_t len;
};

/* Cuts `rest` at the next `c`, that goes away, or takes all of it. */
static struct field cut(struct field *rest, char c)
{
    const char *stop = memchr(rest->start, c, rest->len);
    struct field field = {rest->start, stop == NULL ? rest->len : (size_t)(stop - rest->start)};
    size_t used = field.len + (stop == NULL ? 0U : 1U);

    rest->start += used;
    rest->len -= used;
    return field;
}

static bool is_text(struct field field, const char *text)
{
    return field.len == strlen(text) && memcmp(field.start, text, field.len) == 0;
}

/* Only digits; the C library also takes a sign, blanks before it and what is over 32 bits. */
static bool read_id(struct field field, uint32_t *id)
{
    uint64_t value = 0;

    for (size_t i = 0; i < field.len; i++) {
        char c = field.start[i];

        if (c < '0' || c > '9' || value > UINT32_MAX) {
            return false;
        }
        value = value * 10 + (uint64_t)(c - '0');
    }
    *id = (uint32_t)value;
    return field.len > 0 && value <= UINT32_MAX;
}

static void add_account(struct hg_findings *evidence, struct hg_place at, struct field name,
                        const char *problem)
{
    struct hg_buf text = {0};

    hg_buf_add(&text, name.start, name.len);
    hg_buf_str(&text, problem);
    hg_find_at(evidence, at, text.data);
    hg_buf_free(&text);
}

void hg_passwd_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                     struct hg_findings *errors)
{
    struct field rest = {text, len};
    struct hg_place at = {file, 0};
    bool root = false;

    if (len > 0 && memchr(text, '\0', len) != NULL) {
        hg_config_error(errors, at, "contains NUL bytes");
        return;
    }
    while (rest.len > 0) {
        struct field line = cut(&rest, '\n');
        struct field name;
        struct field password;
        uint32_t uid;
        uint32_t gid;

        at.line++;
        while (line.len > 0 && strchr(" \t\r\v\f", line.start[0]) != NULL) {
            line.start++;
            line.len--;
        }
        if (line.len == 0 || line.start[0] == '#') {
            continue;
        }
        if (line.start[0] == '+' || line.start[0] == '-') {
            hg_config_error(errors, at, "NIS entries are not supported");
            continue;
        }
        /* name:password:uid:gid, and more that does not matter here */
        name = cut(&line, ':');
        password = cut(&line, ':');
        if (!read_id(cut(&line, ':'), &uid) || !read_id(cut(&line, ':'), &gid) || name.len == 0) {
            hg_config_error(errors, at, "not in the format of passwd(5)");
            continue;
        }
        if (uid == 0 && (root || !is_text(name, "root"))) {
            add_account(evidence, at, name, root && is_text(name, "root") ? " has UID 0 again"
                                                                         : " has UID 0");
        }
        root = root || is_text(name, "root");
        if (password.len == 0) {
            add_account(evidence, at, name, " has no password");
        } else if (!is_text(password, "x")) {
            add_account(evidence, at, name, " has a password field that is not x");
        }
    }
}
