#include "sudoers.h"

#include <string.h>

/*
 * What sudo reads with toke.l and gram.y of its source, as far as it decides which commands need
 * no password. The users and the hosts are skipped. A line that is not understood is an error,
 * even if sudo would only skip it.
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

static bool is_listed(struct word word, const char *const *names, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (is_word(word, names[i])) {
            return true;
        }
    }
    return false;
}

#define IS_LISTED(word, names) is_listed((word), (names), sizeof(names) / sizeof((names)[0]))

/* The pattern of the aliases; "ALL" has it too. */
static bool is_alias(struct word word)
{
    for (size_t i = 0; i < word.len; i++) {
        char c = word.start[i];

        if (!(c >= 'A' && c <= 'Z') && (i == 0 || (c != '_' && !is_digit(c)))) {
            return false;
        }
    }
    return word.len > 0;
}

static bool take(struct lexer *lexer, char c)
{
    skip_blanks(lexer);
    if (peek(lexer, 0) != c) {
        return false;
    }
    lexer->cursor++;
    return true;
}

/* Moves past the next `stop` of this entry. */
static bool skip_past(struct lexer *lexer, char stop)
{
    while (!at_end(lexer)) {
        if (take(lexer, stop)) {
            return true;
        }
        if (!skip_piece(lexer)) {
            return false;
        }
    }
    return false;
}

/* 0 if there is none. */
static size_t path_len(const struct lexer *lexer)
{
    size_t len = 1;

    if (peek(lexer, 0) != '/') {
        return 0;
    }
    for (;;) {
        char c = peek(lexer, len);

        if (c == '\\' && is_one_of(peek(lexer, len + 1), ",:= \t#")) {
            len += 2;
        } else if (c == '\0' || is_one_of(c, ",:=\\ \t\r\n#")) {
            return len > 1 ? len : 0;
        } else {
            len++;
        }
    }
}

/* From `^` to `$`, or 0 if there is none. */
static size_t regex_len(const struct lexer *lexer)
{
    if (peek(lexer, 0) != '^') {
        return 0;
    }
    for (size_t len = 1;; len++) {
        char c = peek(lexer, len);

        if (c == '\\' && is_one_of(peek(lexer, len + 1), "#$")) {
            len++;
        } else if (c == '$') {
            return len + 1;
        } else if (c == '\0' || is_one_of(c, "#\r\n")) {
            return 0;
        }
    }
}

/* The arguments may be one regular expression, with characters that would end them. */
static bool skip_regex(struct lexer *lexer)
{
    for (;;) {
        char c;

        skip_blanks(lexer);
        c = peek(lexer, 0);
        if (c == '\0' || is_one_of(c, "#\r\n") || (c == '\\' && peek(lexer, 1) == '\0')) {
            return false;
        }
        lexer->cursor += c == '\\' ? 2 : 1;
        if (c == '$') {
            return true;
        }
    }
}

static bool skip_arguments(struct lexer *lexer)
{
    static const char STOP[] = "#\\:, \t\r\n";

    for (bool first = true;; first = false) {
        char c;

        skip_blanks(lexer);
        c = peek(lexer, 0);
        if (c == '\0' || is_one_of(c, "#:,\r\n") ||
            (c == '=' && (peek(lexer, 1) == '\0' || is_one_of(peek(lexer, 1), STOP)))) {
            return true;
        }
        if (c == '^' && first) {
            return skip_regex(lexer);
        }
        if (c == '\\') {
            if (!is_one_of(peek(lexer, 1), "*?[]!^:\\,= \t#")) {
                return false;
            }
            lexer->cursor += 2;
        }
        while (peek(lexer, 0) != '\0' && !is_one_of(peek(lexer, 0), STOP)) {
            lexer->cursor++;
        }
    }
}

/* `sha256:digest, sha256:digest` may come before a command. */
static bool skip_digests(struct lexer *lexer)
{
    static const char *const NAMES[] = {"sha224", "sha256", "sha384", "sha512"};

    for (bool first = true;; first = false) {
        struct word word;

        skip_blanks(lexer);
        word = next_word(lexer);
        if (!IS_LISTED(word, NAMES)) {
            return first;
        }
        lexer->cursor += word.len;
        if (!take(lexer, ':')) {
            return false;
        }
        skip_blanks(lexer);
        /* The digest: `=` may be a part of it, and is not one of a word. */
        if (is_one_of(peek(lexer, 0), "#,") || at_end(lexer)) {
            return false;
        }
        while (peek(lexer, 0) != '\0' && !is_one_of(peek(lexer, 0), "#\\, \t\r\n")) {
            lexer->cursor++;
        }
        if (!take(lexer, ',')) {
            return true;
        }
    }
}

struct command {
    struct word name; /* "ALL" or an alias, and empty for any other command */
    bool negated;
    size_t line;
};

static bool read_command(struct lexer *lexer, bool arguments, struct command *command)
{
    size_t len;

    *command = (struct command){0};
    if (!skip_digests(lexer)) {
        return false;
    }
    while (take(lexer, '!')) {
        size_t marks = 1;

        for (; peek(lexer, 0) == '!'; marks++) {
            lexer->cursor++;
        }
        if (marks % 2 != 0) { /* "!!" is nothing, but "! !" is an error */
            if (command->negated) {
                return false;
            }
            command->negated = true;
        }
    }
    command->line = lexer->at.line;
    command->name = next_word(lexer);
    len = path_len(lexer) + regex_len(lexer);
    if (len > 0 && len >= command->name.len) {
        bool directory = lexer->cursor[len - 1] == '/';

        lexer->cursor += len;
        command->name.len = 0;
        return directory || !arguments || skip_arguments(lexer);
    }
    lexer->cursor += command->name.len;
    if (is_word(command->name, "sudoedit")) {
        command->name.len = 0;
        return !arguments || skip_arguments(lexer);
    }
    if (is_word(command->name, "list")) {
        command->name.len = 0;
        return true;
    }
    return is_alias(command->name);
}

/* CWD=/path and the like, before the tags. */
static bool skip_options(struct lexer *lexer)
{
    static const char *const NAMES[] = {
        "CWD",  "CHROOT", "TIMEOUT",          "NOTBEFORE", "NOTAFTER",
        "ROLE", "TYPE",   "APPARMOR_PROFILE", "PRIVS",     "LIMITPRIVS",
    };

    for (;;) {
        struct lexer ahead;
        size_t len;

        skip_blanks(lexer);
        ahead = *lexer;
        if (!IS_LISTED(next_word(lexer), NAMES)) {
            return true;
        }
        ahead.cursor += next_word(lexer).len;
        if (!take(&ahead, '=')) {
            return true; /* an alias with that name */
        }
        skip_blanks(&ahead);
        *lexer = ahead;
        if (peek(lexer, 0) == '"') {
            if (!read_string(lexer, NULL)) {
                return false;
            }
            continue;
        }
        len = path_len(lexer) > next_word(lexer).len ? path_len(lexer) : next_word(lexer).len;
        if (len == 0) {
            return false;
        }
        lexer->cursor += len;
    }
}

static void read_tags(struct lexer *lexer, bool *nopasswd)
{
    static const char *const NAMES[] = {
        "NOPASSWD",  "PASSWD",       "NOEXEC",     "EXEC",         "INTERCEPT", "NOINTERCEPT",
        "SETENV",    "NOSETENV",     "LOG_OUTPUT", "NOLOG_OUTPUT", "LOG_INPUT", "NOLOG_INPUT",
        "MAIL",      "NOMAIL",       "FOLLOW",     "NOFOLLOW",
    };

    for (;;) {
        struct word word;
        size_t next;

        skip_blanks(lexer);
        word = next_word(lexer);
        for (next = word.len; is_blank(peek(lexer, next)); next++) {
        }
        if (peek(lexer, next) != ':' || !IS_LISTED(word, NAMES)) {
            return;
        }
        if (is_word(word, "NOPASSWD") || is_word(word, "PASSWD")) {
            *nopasswd = word.start[0] == 'N';
        }
        lexer->cursor += next + 1;
    }
}

/* users hosts = (runas) options tags command, command : hosts = command */
static bool parse_rule(struct hg_sudo *sudo, struct lexer *lexer)
{
    do {
        bool nopasswd = false; /* also for the commands after it in the list */

        if (!skip_past(lexer, '=')) {
            return false;
        }
        do {
            struct command command;

            if (take(lexer, '(') && !skip_past(lexer, ')')) {
                return false;
            }
            if (!skip_options(lexer)) {
                return false;
            }
            read_tags(lexer, &nopasswd);
            if (!read_command(lexer, true, &command)) {
                return false;
            }
            if (nopasswd && !command.negated && is_word(command.name, "ALL")) {
                hg_find_at(sudo->evidence, (struct hg_place){lexer->at.path, command.line},
                           "NOPASSWD: ALL");
            }
        } while (take(lexer, ','));
    } while (take(lexer, ':'));
    return at_end(lexer);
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

static bool take_defaults(struct lexer *lexer)
{
    static const char NAME[] = "Defaults";
    struct word word = next_word(lexer);

    if (word.len >= sizeof(NAME) && memcmp(word.start, "Defaults@", sizeof(NAME)) == 0) {
        word.len = strlen(NAME); /* `@` can be a part of a word, but not here */
    }
    if (!is_word(word, NAME)) {
        return false;
    }
    lexer->cursor += strlen(NAME);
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
    if (take_defaults(lexer) || take_word(lexer, "User_Alias") ||
        take_word(lexer, "Runas_Alias") || take_word(lexer, "Host_Alias") ||
        take_word(lexer, "Cmnd_Alias") || take_word(lexer, "Cmd_Alias")) {
        skip_entry(lexer);
        return true;
    }
    return parse_rule(sudo, lexer);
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
