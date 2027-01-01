#include "units.h"

#include <stdbool.h>
#include <string.h>

struct unit {
    const char *file;
    bool service; /* inside the section [Service] */
    struct hg_findings found;
    struct hg_findings *errors;
};

struct span {
    const char *cursor;
    const char *end;
};

static bool is_blank(char c) /* in a line, that has no other ones */
{
    return c == ' ' || c == '\t';
}

static struct span strip(const char *cursor, const char *end)
{
    while (cursor < end && is_blank(*cursor)) {
        cursor++;
    }
    while (end > cursor && is_blank(end[-1])) {
        end--;
    }
    return (struct span){cursor, end};
}

static bool is_text(struct span span, const char *text)
{
    size_t len = strlen(text);

    return (size_t)(span.end - span.cursor) == len && memcmp(span.cursor, text, len) == 0;
}

/*
 * Reads a word without its quotes, that can be in any part of it. `out` can be NULL. `escaped` is
 * true if the word has a backslash, and then it is not complete. False if a quote does not end.
 */
static bool read_word(struct span *in, struct hg_buf *out, bool *escaped)
{
    char quote = '\0';

    *escaped = false;
    for (; in->cursor < in->end; in->cursor++) {
        char c = *in->cursor;

        if (c == '\\') {
            *escaped = true;
            in->cursor += in->cursor + 1 < in->end ? 1 : 0;
        } else if (quote != '\0' && c == quote) {
            quote = '\0';
        } else if (quote == '\0' && (c == '"' || c == '\'')) {
            quote = c;
        } else if (quote == '\0' && is_blank(c)) {
            break;
        } else if (out != NULL) {
            hg_buf_add(out, in->cursor, 1);
        }
    }
    return quote == '\0';
}

/* %T is the directory for temporary files. False if there are others, that stay as they are. */
static bool expand(const char *word, struct hg_buf *out)
{
    bool known = true;

    hg_buf_str(out, "");
    for (; *word != '\0'; word++) {
        if (word[0] == '%' && word[1] == 'T') {
            hg_buf_str(out, "/tmp");
            word++;
        } else if (word[0] == '%' && word[1] == '%') {
            hg_buf_str(out, "%");
            word++;
        } else {
            known = known && *word != '%';
            hg_buf_add(out, word, 1);
        }
    }
    return known;
}

static bool goes_up(const char *path)
{
    size_t len = strlen(path);

    return strstr(path, "/../") != NULL || (len >= 3 && strcmp(path + len - 3, "/..") == 0);
}

/* An absolute path without repeated slashes, `.` or `..`, by its text: no link is looked at. */
static void normalize(const char *path, struct hg_buf *out)
{
    hg_buf_str(out, "");
    while (*path != '\0') {
        size_t len;

        path += strspn(path, "/");
        len = strcspn(path, "/");
        if (len == 2 && path[0] == '.' && path[1] == '.') {
            while (out->len > 0 && out->data[--out->len] != '/') {
            }
            out->data[out->len] = '\0';
        } else if (len > 0 && !(len == 1 && path[0] == '.')) {
            hg_buf_str(out, "/");
            hg_buf_add(out, path, len);
        }
        path += len;
    }
}

static void judge(struct unit *unit, size_t line, const char *word)
{
    struct hg_buf expanded = {0};
    struct hg_buf path = {0};
    bool known;

    /* What can be before the path: it changes how the program runs, and not which one. */
    known = expand(word + strspn(word, "-@:+!|"), &expanded);
    if (!known && goes_up(expanded.data)) { /* %t/../tmp/a is /tmp/a */
        hg_config_error(unit->errors, (struct hg_place){unit->file, line},
                        "a specifier and `..` in the program of ExecStart are not supported");
    } else if (expanded.data[0] == '/') {
        normalize(expanded.data, &path);
        if (strncmp(path.data, "/tmp/", 5) == 0 || strncmp(path.data, "/dev/shm/", 9) == 0) {
            struct hg_buf problem = {0};

            hg_buf_str(&problem, "ExecStart runs ");
            hg_buf_str(&problem, path.data);
            hg_find_at(&unit->found, (struct hg_place){unit->file, line}, problem.data);
            hg_buf_free(&problem);
        }
    }
    hg_buf_free(&path);
    hg_buf_free(&expanded);
}

/* One or more commands, with a `;` of its own between them. As a program, `;` is skipped. */
static void read_commands(struct unit *unit, size_t line, struct span in)
{
    const struct hg_place at = {unit->file, line};

    for (;;) {
        struct hg_buf word = {0};
        bool escaped;
        bool closed;

        in = strip(in.cursor, in.end);
        if (in.cursor == in.end) {
            return;
        }
        hg_buf_str(&word, "");
        closed = read_word(&in, &word, &escaped);
        if (escaped) { /* it could be any path */
            hg_config_error(unit->errors, at,
                            "an escape in the program of ExecStart is not supported");
        } else if (closed && strcmp(word.data, ";") == 0) {
            hg_buf_free(&word);
            continue;
        } else if (closed) {
            judge(unit, line, word.data);
        }
        hg_buf_free(&word);
        for (;;) { /* the arguments */
            in = strip(in.cursor, in.end);
            if (in.cursor < in.end && *in.cursor == ';' &&
                (in.cursor + 1 == in.end || is_blank(in.cursor[1]))) {
                in.cursor++;
                break;
            }
            if (!closed) {
                hg_config_error(unit->errors, at, "unbalanced quotes in ExecStart");
                return;
            }
            if (in.cursor == in.end) {
                return;
            }
            closed = read_word(&in, NULL, &escaped);
        }
    }
}

static void read_line(struct unit *unit, size_t line, const char *text, size_t len)
{
    struct span all = strip(text, text + len);
    struct span name;
    struct span value;
    const char *equals;

    if (all.cursor == all.end) {
        return;
    }
    if (*all.cursor == '[') {
        if (all.end[-1] != ']') {
            hg_config_error(unit->errors, (struct hg_place){unit->file, line},
                            "not the name of a section");
        }
        unit->service = is_text(all, "[Service]");
        return;
    }
    equals = memchr(all.cursor, '=', (size_t)(all.end - all.cursor));
    if (!unit->service || equals == NULL) {
        return;
    }
    name = strip(all.cursor, equals);
    value = strip(equals + 1, all.end);
    if (!is_text(name, "ExecStart")) {
        return;
    }
    if (value.cursor == value.end) { /* it takes away the ones before it */
        hg_findings_free(&unit->found);
    } else {
        read_commands(unit, line, value);
    }
}

/* If the line ends in a backslash that is not escaped by another one. */
static bool goes_on(const char *text, size_t len)
{
    bool escaped = false;

    for (size_t i = 0; i < len; i++) {
        escaped = !escaped && text[i] == '\\';
    }
    return escaped;
}

/* In the order of config_parse() of systemd: comments go away also in the middle of a value. */
static void read_lines(struct unit *unit, const char *text, size_t len)
{
    struct hg_buf joined = {0};
    size_t number = 0;
    size_t first = 0; /* line where `joined` starts */
    bool pending = false;

    while (len > 0) {
        size_t size = 0;
        size_t skipped = 0;
        size_t next;

        while (size < len && text[size] != '\n' && text[size] != '\r') {
            size++;
        }
        next = size + (size < len ? 1U : 0U);
        if (next < len && text[next] != text[size] && strchr("\r\n", text[next]) != NULL) {
            next++; /* both are one end, in any order */
        }
        number++;
        while (skipped < size && is_blank(text[skipped])) {
            skipped++;
        }
        if (skipped == size || strchr("#;", text[skipped]) == NULL) {
            first = pending ? first : number;
            hg_buf_add(&joined, text + skipped, size - skipped);
            pending = goes_on(text + skipped, size - skipped);
            if (pending) {
                joined.data[joined.len - 1] = ' ';
            } else {
                read_line(unit, first, joined.data, joined.len);
                hg_buf_free(&joined);
            }
        }
        text += next;
        len -= next;
    }
    if (pending) {
        read_line(unit, first, joined.data, joined.len);
    }
    hg_buf_free(&joined);
}

void hg_unit_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                   struct hg_findings *errors)
{
    struct unit unit = {.file = file, .errors = errors};

    if (len == 0) { /* `text` may be NULL */
        return;
    }
    if (memchr(text, '\0', len) != NULL) {
        hg_config_error(errors, (struct hg_place){file, 0}, "contains NUL bytes");
        return;
    }
    if (len >= 3 && memcmp(text, "\xEF\xBB\xBF", 3) == 0) { /* systemd does not mind it */
        text += 3;
        len -= 3;
    }
    read_lines(&unit, text, len);
    for (size_t i = 0; i < unit.found.len; i++) {
        struct hg_buf copy = {0};

        hg_buf_str(&copy, unit.found.items[i].text);
        hg_find(evidence, (struct hg_place){file, unit.found.items[i].line}, &copy);
    }
    evidence->cut = evidence->cut || unit.found.cut;
    hg_findings_free(&unit.found);
}
