#include "inetd.h"

#include <stdbool.h>
#include <string.h>

/* With the names of /etc/services, the port, and the programs, each list between spaces. */
static const struct {
    const char *name;
    const char *services;
    const char *programs;
} LEGACY[] = {
    {"telnet", "telnet 23", "telnetd in.telnetd utelnetd"},
    {"rsh", "shell rsh 514", "rshd in.rshd"},
    {"rlogin", "login rlogin 513", "rlogind in.rlogind"},
    {"rexec", "exec rexec 512", "rexecd in.rexecd"},
    {"tftp", "tftp 69", "tftpd in.tftpd atftpd"},
};

#define LEGACY_LEN (sizeof(LEGACY) / sizeof(LEGACY[0]))

struct span {
    const char *cursor;
    const char *end;
};

static bool is_space(char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

static bool is_text(struct span span, const char *text)
{
    size_t len = strlen(text);

    return (size_t)(span.end - span.cursor) == len && memcmp(span.cursor, text, len) == 0;
}

/* The next word of `rest`, that is empty if there are no more. */
static struct span next_word(struct span *rest)
{
    struct span word;

    while (rest->cursor < rest->end && is_space(*rest->cursor)) {
        rest->cursor++;
    }
    word = (struct span){rest->cursor, rest->cursor};
    while (word.end < rest->end && !is_space(*word.end)) {
        word.end++;
    }
    rest->cursor = word.end;
    return word;
}

/* If `word` is one of `list`. */
static bool is_in(struct span word, const char *list)
{
    struct span rest = {list, list + strlen(list)};

    for (struct span item = next_word(&rest); item.cursor < item.end; item = next_word(&rest)) {
        size_t len = (size_t)(item.end - item.cursor);

        if ((size_t)(word.end - word.cursor) == len &&
            memcmp(word.cursor, item.cursor, len) == 0) {
            return true;
        }
    }
    return false;
}

/* GNU inetd takes the quotes away. */
static struct span unquoted(struct span word)
{
    while (word.cursor < word.end && (*word.cursor == '"' || *word.cursor == '\'')) {
        word.cursor++;
    }
    while (word.end > word.cursor && (word.end[-1] == '"' || word.end[-1] == '\'')) {
        word.end--;
    }
    return word;
}

/* The part after the last `c`. */
static struct span after_last(struct span word, char c)
{
    for (const char *cursor = word.end; cursor > word.cursor; cursor--) {
        if (cursor[-1] == c) {
            return (struct span){cursor, word.end};
        }
    }
    return word;
}

/* These give the position in LEGACY, or LEGACY_LEN. */

static size_t find_service(struct span name)
{
    for (size_t i = 0; i < LEGACY_LEN; i++) {
        if (is_in(name, LEGACY[i].services)) {
            return i;
        }
    }
    return LEGACY_LEN;
}

/* Any word can be the program, as tcpd takes the real one as an argument. */
static size_t find_program(struct span words)
{
    for (struct span word = next_word(&words); word.cursor < word.end; word = next_word(&words)) {
        struct span base = after_last(unquoted(word), '/');

        for (size_t i = 0; i < LEGACY_LEN; i++) {
            if (is_in(base, LEGACY[i].programs)) {
                return i;
            }
        }
    }
    return LEGACY_LEN;
}

static void add_enabled(struct hg_findings *evidence, struct hg_place at, size_t service)
{
    struct hg_buf text = {0};

    if (service < LEGACY_LEN) {
        hg_buf_str(&text, LEGACY[service].name);
        hg_buf_str(&text, " is enabled");
        hg_find_at(evidence, at, text.data);
        hg_buf_free(&text);
    }
}

/* Cuts the next line of `rest`. */
static struct span next_line(struct span *rest)
{
    const char *end = memchr(rest->cursor, '\n', (size_t)(rest->end - rest->cursor));
    struct span line = {rest->cursor, end == NULL ? rest->end : end};

    rest->cursor = end == NULL ? rest->end : end + 1;
    return line;
}

static bool has_nul(struct hg_place at, const char *text, size_t len, struct hg_findings *errors)
{
    if (len > 0 && memchr(text, '\0', len) != NULL) {
        hg_config_error(errors, at, "contains NUL bytes");
        return true;
    }
    return false;
}

void hg_inetd_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                    struct hg_findings *errors)
{
    struct hg_place at = {file, 0};
    struct span rest = {text, text};

    if (len == 0 || has_nul(at, text, len, errors)) { /* `text` may be NULL */
        return;
    }
    rest.end += len;
    while (rest.cursor < rest.end) {
        struct span line = next_line(&rest);
        struct span name = next_word(&line);
        size_t service;

        at.line++;
        if (name.cursor == name.end || *name.cursor == '#') {
            continue;
        }
        service = find_service(after_last(unquoted(name), ':')); /* after the address */
        add_enabled(evidence, at, service < LEGACY_LEN ? service : find_program(line));
    }
}

/* One section of xinetd. */
struct section {
    struct hg_place at;
    bool service;   /* and not the defaults */
    size_t legacy;  /* in LEGACY */
    bool has_state; /* there was a `disable` */
    bool disabled;
    bool unclear; /* one of its lines is an error, and xinetd does not start it */
};

/* A line as `name = value value`. False if xinetd would not take the section. */
static bool read_attribute(struct section *section, struct span line)
{
    struct span name = next_word(&line);
    struct span sign = next_word(&line); /* `=`, `+=` or `-=`, and a value can be next to it */
    struct span values = {sign.cursor, line.end};
    struct span value;
    bool changes = sign.cursor < sign.end && (*sign.cursor == '+' || *sign.cursor == '-');

    values.cursor += changes ? 1 : 0;
    if (values.cursor >= sign.end || *values.cursor != '=') {
        return false;
    }
    values.cursor++;
    line = values;
    value = next_word(&line);
    if (is_text(name, "disable") && !changes && !section->has_state) {
        /* With another number of values, xinetd skips it. The first one that is valid counts. */
        if (value.cursor == value.end || next_word(&line).cursor < line.end) {
            return true;
        }
        section->has_state = true;
        section->disabled = is_text(value, "yes");
        return section->disabled || is_text(value, "no");
    }
    if (section->legacy == LEGACY_LEN) {
        if (is_text(name, "server") || is_text(name, "server_args")) {
            section->legacy = find_program(values);
        } else if (is_text(name, "port")) {
            section->legacy = find_service(value);
        }
    }
    return true;
}

/* A line with this and nothing else. */
static bool is_only(struct span line, const char *text)
{
    struct span word = next_word(&line);

    return is_text(word, text) && next_word(&line).cursor == line.end;
}

/* `include` and `includedir`. What is in the usual directory is always read. */
static bool is_known_include(struct span name, struct span line)
{
    struct span path = next_word(&line);

    return is_text(name, "includedir") &&
           (is_text(path, "/etc/xinetd.d") || is_text(path, "/etc/xinetd.d/"));
}

void hg_xinetd_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                     struct hg_findings *errors)
{
    struct hg_place at = {file, 0};
    struct span rest = {text, text};
    struct section section = {.service = false};
    enum { OUTSIDE, BEFORE, INSIDE } state = OUTSIDE;

    if (len == 0 || has_nul(at, text, len, errors)) {
        return;
    }
    rest.end += len;
    while (rest.cursor < rest.end) {
        struct span line = next_line(&rest);
        struct span whole = line;
        struct span name = next_word(&line);

        at.line++;
        if (name.cursor == name.end || *name.cursor == '#') {
            continue;
        }
        if (state == INSIDE) {
            if (is_only(whole, "}")) {
                if (section.service && !section.disabled && !section.unclear) {
                    add_enabled(evidence, section.at, section.legacy);
                }
                state = OUTSIDE;
            } else if (!read_attribute(&section, whole)) {
                hg_config_error(errors, at, "not an attribute of xinetd");
                section.unclear = true;
            }
        } else if (state == BEFORE) {
            if (!is_only(whole, "{")) {
                hg_config_error(errors, at, "a section without its {");
                section.unclear = true;
            }
            state = INSIDE;
        } else if (is_text(name, "service") || is_text(name, "defaults")) {
            section = (struct section){.at = at, .service = is_text(name, "service")};
            section.legacy = find_service(next_word(&line));
            state = BEFORE;
        } else if (!is_known_include(name, line)) {
            hg_config_error(errors, at, "not a section of xinetd, or an include of another path");
        }
    }
    if (state != OUTSIDE) {
        hg_config_error(errors, section.at, "a section that does not end");
    }
}
