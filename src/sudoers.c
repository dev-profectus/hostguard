#include "sudoers.h"

#include <string.h>

/*
 * The part of toke.l, in the source of sudo, that finds where an entry ends.
 */
struct lexer {
    const char *cursor;
    const char *end;
    struct hg_place at; /* the line of `cursor` */
};

/* In the text itself: what ends a word can never be inside it. */
struct word {
    const char *start;
    size_t len;
};

static bool is_one_of(char c, const char *set)
{
    return c != '\0' && strchr(set, c) != NULL;
}

static bool is_blank(char c)
{
    return c == ' ' || c == '\t';
}

static bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

/* The character `offset` places ahead, or NUL after the end: the text itself has none. */
static char peek(const struct lexer *lexer, size_t offset)
{
    return offset < (size_t)(lexer->end - lexer->cursor) ? lexer->cursor[offset] : '\0';
}

static bool is_newline(const struct lexer *lexer, size_t offset)
{
    return peek(lexer, offset) == '\n' ||
           (peek(lexer, offset) == '\r' && peek(lexer, offset + 1) == '\n');
}

static void next_line(struct lexer *lexer)
{
    const char *stop = memchr(lexer->cursor, '\n', (size_t)(lexer->end - lexer->cursor));

    lexer->cursor = stop == NULL ? lexer->end : stop + 1;
    lexer->at.line++;
}

/* A backslash at the end of a line, before any blanks, joins it to the next one. */
static bool join_lines(struct lexer *lexer)
{
    size_t next = 1;

    while (is_blank(peek(lexer, next))) {
        next++;
    }
    if (peek(lexer, 0) != '\\' || !is_newline(lexer, next)) {
        return false;
    }
    next_line(lexer);
    return true;
}

static void skip_blanks(struct lexer *lexer)
{
    while (is_blank(peek(lexer, 0)) || peek(lexer, 0) == '\\') {
        if (peek(lexer, 0) != '\\') {
            lexer->cursor++;
        } else if (!join_lines(lexer)) {
            return;
        }
    }
}

/* The end of an entry: a line break, or a comment, but `#` with a number is a user. */
static bool at_end(struct lexer *lexer)
{
    skip_blanks(lexer);
    return lexer->cursor == lexer->end || is_newline(lexer, 0) ||
           (peek(lexer, 0) == '#' && !is_digit(peek(lexer, 1)) &&
            !(peek(lexer, 1) == '-' && is_digit(peek(lexer, 2))));
}

/* A text in double quotes, added to `out` if there is one. It has to end in the same line. */
static bool read_string(struct lexer *lexer, struct hg_buf *out)
{
    lexer->cursor++;
    while (lexer->cursor < lexer->end && !is_newline(lexer, 0)) {
        if (peek(lexer, 0) == '"') {
            lexer->cursor++;
            return true;
        }
        if (join_lines(lexer)) {
            while (is_blank(peek(lexer, 0))) {
                lexer->cursor++;
            }
            continue;
        }
        if (peek(lexer, 0) == '\\' && peek(lexer, 1) == '"') {
            lexer->cursor++;
        }
        if (out != NULL) {
            hg_buf_add(out, lexer->cursor, 1);
        }
        lexer->cursor++;
    }
    return false;
}

/* One character, or a text in quotes. */
static bool skip_piece(struct lexer *lexer)
{
    if (peek(lexer, 0) == '"') {
        return read_string(lexer, NULL);
    }
    lexer->cursor += peek(lexer, 0) == '\\' && peek(lexer, 1) != '\0' ? 2 : 1;
    return true;
}

static void skip_entry(struct lexer *lexer)
{
    while (!at_end(lexer)) {
        skip_piece(lexer);
    }
}

static struct word next_word(const struct lexer *lexer)
{
    struct word word = {lexer->cursor, 0};

    for (;;) {
        char c = peek(lexer, word.len);

        if (c == '\\' && !is_one_of(peek(lexer, word.len + 1), "\t\n") &&
            peek(lexer, word.len + 1) != '\0') {
            word.len += 2;
        } else if (c == '\0' || is_one_of(c, "#>!=:,() \t\r\n\\\"")) {
            return word;
        } else {
            word.len++;
        }
    }
}

static bool is_word(struct word word, const char *text)
{
    return word.len == strlen(text) && memcmp(word.start, text, word.len) == 0;
}

static bool take_word(struct lexer *lexer, const char *text)
{
    struct word word = next_word(lexer);

    if (!is_word(word, text)) {
        return false;
    }
    lexer->cursor += word.len;
    return true;
}

/* A path with spaces has them after a backslash, or is in quotes. */
static bool read_path(struct lexer *lexer, struct hg_buf *out)
{
    if (peek(lexer, 0) == '"') {
        return read_string(lexer, out);
    }
    while (peek(lexer, 0) != '\0' && !is_one_of(peek(lexer, 0), " \t\r\n\v\f")) {
        if (peek(lexer, 0) == '\\' && peek(lexer, 1) != '\0' &&
            !is_one_of(peek(lexer, 1), "\r\n\v\f")) {
            lexer->cursor++;
            if (peek(lexer, 0) == 'x') { /* a byte in hexadecimal */
                return false;
            }
        }
        hg_buf_add(out, lexer->cursor, 1);
        lexer->cursor++;
    }
    return true;
}

static bool parse_include(struct hg_sudo *sudo, struct lexer *lexer, bool directory,
                          unsigned depth)
{
    const struct hg_place at = lexer->at;
    struct hg_buf path = {0};
    bool ok;

    skip_blanks(lexer);
    ok = read_path(lexer, &path) && path.len > 0;
    if (ok) {
        /* Something else in the line is an error for sudo, that includes the file anyway. */
        sudo->include(sudo->ctx, sudo, path.data, directory, at, depth + 1);
    }
    hg_buf_free(&path);
    return ok && at_end(lexer);
}

/* The old names of @include, that only work at the start of a line. */
static bool take_old_name(struct lexer *lexer, const char *name)
{
    size_t len = strlen(name);

    if ((size_t)(lexer->end - lexer->cursor) <= len || memcmp(lexer->cursor, name, len) != 0 ||
        !is_blank(peek(lexer, len))) {
        return false;
    }
    lexer->cursor += len;
    return true;
}

static bool parse_entry(struct hg_sudo *sudo, struct lexer *lexer, unsigned depth)
{
    const size_t line = lexer->at.line;

    if (take_old_name(lexer, "#include")) {
        return parse_include(sudo, lexer, false, depth);
    }
    if (take_old_name(lexer, "#includedir")) {
        return parse_include(sudo, lexer, true, depth);
    }
    if (at_end(lexer)) {
        return true;
    }
    if (lexer->at.line != line) {
        return false; /* nothing before the backslash that joins the lines */
    }
    if (take_word(lexer, "@include")) {
        return parse_include(sudo, lexer, false, depth);
    }
    if (take_word(lexer, "@includedir")) {
        return parse_include(sudo, lexer, true, depth);
    }
    skip_entry(lexer);
    return true;
}

void hg_sudo_parse(struct hg_sudo *sudo, const char *file, const char *text, size_t len,
                   unsigned depth)
{
    struct lexer lexer = {.at = {file, 0}};

    if (depth > HG_SUDO_MAX_DEPTH) {
        hg_config_error(sudo->errors, lexer.at, "too many nested include levels");
        return;
    }
    if (len == 0) { /* `text` may be NULL */
        return;
    }
    if (memchr(text, '\0', len) != NULL) {
        hg_config_error(sudo->errors, lexer.at, "contains NUL bytes");
        return;
    }
    lexer = (struct lexer){text, text + len, {file, 1}};
    while (lexer.cursor < lexer.end) {
        if (!parse_entry(sudo, &lexer, depth)) {
            hg_config_error(sudo->errors, lexer.at, "syntax that is not supported");
            skip_entry(&lexer);
        }
        next_line(&lexer);
    }
}
