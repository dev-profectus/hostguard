#include "sshconf.h"

#include <stdlib.h>
#include <string.h>

/* Every keyword this program reads; sshd knows the last two as other names of the third. */
static const struct {
    const char *name;
    enum hg_ssh_key key;
} KEYWORDS[] = {
    {"permitrootlogin", HG_SSH_ROOT_LOGIN},
    {"passwordauthentication", HG_SSH_PASSWORD},
    {"kbdinteractiveauthentication", HG_SSH_KBD_INTERACTIVE},
    {"permitemptypasswords", HG_SSH_EMPTY_PASSWORDS},
    {"usepam", HG_SSH_USE_PAM},
    {"challengeresponseauthentication", HG_SSH_KBD_INTERACTIVE},
    {"skeyauthentication", HG_SSH_KBD_INTERACTIVE},
};

struct place {
    const char *where;
    unsigned depth;
    enum hg_ssh_scope outer; /* where the file itself was included */
    enum hg_ssh_scope *scope;
};

static bool same_word(const char *text, const char *lower)
{
    size_t i = 0;

    for (; text[i] != '\0' && lower[i] != '\0'; i++) {
        char c = text[i];

        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
        if (c != lower[i]) {
            return false;
        }
    }
    return text[i] == lower[i];
}

static bool is_blank(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

void hg_ssh_error(struct hg_ssh *ssh, const char *where, const char *problem)
{
    struct hg_buf text = {0};

    if (ssh->errors.len == HG_SSH_MAX_ERRORS) {
        return;
    }
    hg_buf_str(&text, where);
    hg_buf_str(&text, ": ");
    hg_buf_str(&text, problem);
    hg_list_take(&ssh->errors, &text);
}

const struct hg_ssh_setting *hg_ssh_find(const struct hg_ssh *ssh, enum hg_ssh_key key)
{
    return ssh->rest[key] == 0 ? NULL : &ssh->items[ssh->rest[key] - 1];
}

void hg_ssh_free(struct hg_ssh *ssh)
{
    for (size_t i = 0; i < ssh->len; i++) {
        free(ssh->items[i].where);
    }
    free(ssh->items);
    hg_list_free(&ssh->errors);
    *ssh = (struct hg_ssh){0};
}

/* Splits like argv_split() of OpenSSH: both quotes, a few escapes and `#` comments. */
static bool split_arguments(const char *cursor, const char *end, struct hg_list *out)
{
    while (cursor < end) {
        struct hg_buf word = {0};
        char quote = '\0';

        if (*cursor == ' ' || *cursor == '\t') {
            cursor++;
            continue;
        }
        if (*cursor == '#') {
            break;
        }
        hg_buf_str(&word, "");
        for (; cursor < end; cursor++) {
            char c = *cursor;

            if (c == '\\' && cursor + 1 < end &&
                (cursor[1] == '\'' || cursor[1] == '"' || cursor[1] == '\\' ||
                 (quote == '\0' && cursor[1] == ' '))) {
                cursor++;
                hg_buf_add(&word, cursor, 1);
            } else if (quote == '\0' && (c == ' ' || c == '\t')) {
                break;
            } else if (quote == '\0' && (c == '"' || c == '\'')) {
                quote = c;
            } else if (quote != '\0' && c == quote) {
                quote = '\0';
            } else {
                hg_buf_add(&word, cursor, 1);
            }
        }
        hg_list_take(out, &word);
        if (quote != '\0') {
            return false;
        }
    }
    return true;
}

/* The keyword ends at a space, or at a single `=` with or without spaces around it. */
static bool split_keyword(const char **cursor, const char *end, struct hg_buf *out)
{
    const char *start = *cursor;
    const char *stop = start;
    bool equals = false;

    if (*start == '"') {
        stop = memchr(start + 1, '"', (size_t)(end - start) - 1);
        if (stop == NULL) {
            return false;
        }
        hg_buf_add(out, start + 1, (size_t)(stop - start) - 1);
        stop++;
        equals = true; /* sshd does not look for a `=` after a quoted keyword */
    } else {
        while (stop < end && !is_blank(*stop) && *stop != '=' && *stop != '"') {
            stop++;
        }
        if (stop < end && *stop == '"') {
            return false;
        }
        hg_buf_add(out, start, (size_t)(stop - start));
    }
    while (stop < end && (is_blank(*stop) || (*stop == '=' && !equals))) {
        equals = equals || *stop == '=';
        stop++;
    }
    *cursor = stop;
    return true;
}

static void set_option(struct hg_ssh *ssh, enum hg_ssh_key key, const struct hg_list *arguments,
                       const struct place *at)
{
    const char *value = arguments->len == 1 ? arguments->items[0] : "";
    bool on = same_word(value, "yes");
    bool known = on || same_word(value, "no");
    enum hg_ssh_scope scope = *at->scope;
    const struct hg_ssh_setting *before = hg_ssh_find(ssh, key);

    if (key == HG_SSH_ROOT_LOGIN) {
        known = known || same_word(value, "prohibit-password") ||
                same_word(value, "without-password") || same_word(value, "forced-commands-only");
    }
    if (!known) {
        hg_ssh_error(ssh, at->where, "sshd does not accept this value");
        return;
    }
    if (key == HG_SSH_USE_PAM) {
        if (scope == HG_SSH_MATCH) {
            hg_ssh_error(ssh, at->where, "sshd does not accept UsePAM inside a Match block");
            return;
        }
        scope = HG_SSH_GLOBAL; /* it is not set again for each connection */
    }
    /* The first value wins, and the one of a `Match all` ends the search. */
    if (before != NULL && (before->scope == scope || before->scope == HG_SSH_MATCH_ALL)) {
        return;
    }
    ssh->items = hg_grow(ssh->items, ssh->len, &ssh->cap, sizeof(*ssh->items));
    ssh->items[ssh->len++] = (struct hg_ssh_setting){
        .key = key,
        .scope = scope,
        .on = on,
        .where = hg_copy(at->where, strlen(at->where)),
    };
    if (scope != HG_SSH_MATCH) {
        ssh->rest[key] = ssh->len;
    }
}

static void apply(struct hg_ssh *ssh, const char *keyword, const struct hg_list *arguments,
                  const struct place *at)
{
    if (same_word(keyword, "match")) {
        bool all = arguments->len == 1 && same_word(arguments->items[0], "all");

        *at->scope = all && at->outer != HG_SSH_MATCH ? HG_SSH_MATCH_ALL : HG_SSH_MATCH;
        return;
    }
    if (same_word(keyword, "include")) {
        if (arguments->len == 0) {
            hg_ssh_error(ssh, at->where, "Include without a file");
        }
        for (size_t i = 0; i < arguments->len; i++) {
            ssh->include(ssh->ctx, ssh, arguments->items[i], at->where, at->depth + 1, *at->scope);
        }
        return;
    }
    for (size_t i = 0; i < sizeof(KEYWORDS) / sizeof(KEYWORDS[0]); i++) {
        if (same_word(keyword, KEYWORDS[i].name)) {
            set_option(ssh, KEYWORDS[i].key, arguments, at);
            return;
        }
    }
}

static void parse_line(struct hg_ssh *ssh, const char *cursor, const char *end,
                       const struct place *at)
{
    struct hg_buf keyword = {0};
    struct hg_list arguments = {0};

    while (cursor < end && is_blank(*cursor)) {
        cursor++;
    }
    while (end > cursor && (is_blank(end[-1]) || end[-1] == '\f')) {
        end--;
    }
    if (cursor == end || *cursor == '#') {
        return;
    }
    if (split_keyword(&cursor, end, &keyword) && split_arguments(cursor, end, &arguments)) {
        apply(ssh, keyword.data, &arguments, at);
    } else {
        hg_ssh_error(ssh, at->where, "unbalanced quotes");
    }
    hg_buf_free(&keyword);
    hg_list_free(&arguments);
}

void hg_ssh_parse(struct hg_ssh *ssh, const char *file, const char *text, size_t len,
                  unsigned depth, enum hg_ssh_scope scope)
{
    const char *cursor = text;
    const char *end;
    enum hg_ssh_scope current = scope;
    size_t number = 1;

    if (depth > HG_SSH_MAX_DEPTH) {
        hg_ssh_error(ssh, file, "too many nested Include levels");
        return;
    }
    if (len == 0) { /* `text` may be NULL */
        return;
    }
    end = text + len;
    if (memchr(text, '\0', len) != NULL) {
        hg_ssh_error(ssh, file, "contains NUL bytes");
        return;
    }
    while (cursor < end) {
        const char *stop = memchr(cursor, '\n', (size_t)(end - cursor));
        struct hg_buf where = {0};
        struct place at = {.depth = depth, .outer = scope, .scope = &current};

        if (stop == NULL) {
            stop = end;
        }
        hg_buf_str(&where, file);
        hg_buf_str(&where, ":");
        hg_buf_uint(&where, number);
        at.where = where.data;
        parse_line(ssh, cursor, stop, &at);
        hg_buf_free(&where);
        cursor = stop < end ? stop + 1 : end;
        number++;
    }
}
