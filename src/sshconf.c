#include "sshconf.h"

#include <limits.h>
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
    {"x11forwarding", HG_SSH_X11},
    {"allowtcpforwarding", HG_SSH_TCP},
    {"disableforwarding", HG_SSH_DISABLE},
    {"maxauthtries", HG_SSH_MAX_TRIES},
    {"logingracetime", HG_SSH_GRACE},
    {"clientaliveinterval", HG_SSH_ALIVE},
    {"permituserenvironment", HG_SSH_ENVIRONMENT},
    {"loglevel", HG_SSH_LOG_LEVEL},
    {"challengeresponseauthentication", HG_SSH_KBD_INTERACTIVE},
    {"skeyauthentication", HG_SSH_KBD_INTERACTIVE},
};

struct context {
    struct hg_place at;
    unsigned depth;
    enum hg_ssh_scope outer; /* where the file itself was included */
    enum hg_ssh_scope *scope;
    bool *has_match;
    const char *outer_match;
    bool *set; /* before the first Match of the file: what hg_ssh.set goes back to after it */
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

const struct hg_ssh_setting *hg_ssh_find(const struct hg_ssh *ssh, enum hg_ssh_key key)
{
    return ssh->rest[key] == 0 ? NULL : &ssh->items[ssh->rest[key] - 1];
}

void hg_ssh_free(struct hg_ssh *ssh)
{
    free(ssh->items);
    hg_list_free(&ssh->names);
    hg_findings_free(&ssh->errors);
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

/* sshd takes any number from 0 to INT_MAX. */
static bool parse_count(const char *text, long *value)
{
    *value = 0;
    if (*text == '\0') {
        return false;
    }
    for (; *text != '\0'; text++) {
        int digit = *text - '0';

        if (digit < 0 || digit > 9 || *value > (INT_MAX - digit) / 10) {
            return false;
        }
        *value = *value * 10 + digit;
    }
    return true;
}

/*
 * As convtime() of OpenSSH: "90", "90s", "1m30s" or "1m30" are all 90 seconds. It uses strtol(),
 * that also takes blanks and a `+` before each number.
 */
static bool parse_time(const char *text, long *value)
{
    *value = 0;
    if (*text == '\0') {
        return false;
    }
    while (*text != '\0') {
        const char *start;
        long number = 0;
        long unit = 1;

        text += strspn(text, " \t\v\f");
        text += *text == '+' ? 1U : 0U;
        start = text;

        for (; *text >= '0' && *text <= '9'; text++) {
            if (number > (INT_MAX - (*text - '0')) / 10) {
                return false;
            }
            number = number * 10 + (*text - '0');
        }
        if (text == start) {
            return false;
        }
        switch (*text) {
        case '\0':
        case 's':
        case 'S':
            break;
        case 'm':
        case 'M':
            unit = 60;
            break;
        case 'h':
        case 'H':
            unit = 60L * 60;
            break;
        case 'd':
        case 'D':
            unit = 24L * 60 * 60;
            break;
        case 'w':
        case 'W':
            unit = 7L * 24 * 60 * 60;
            break;
        default:
            return false;
        }
        if (number > (INT_MAX - *value) / unit) {
            return false;
        }
        *value += number * unit;
        text += *text != '\0' ? 1U : 0U;
    }
    return true;
}

static const char *const LOG_LEVELS[] = {"QUIET", "FATAL", "ERROR", [HG_SSH_INFO] = "INFO",
                                         [HG_SSH_VERBOSE] = "VERBOSE", "DEBUG", "DEBUG1",
                                         "DEBUG2", "DEBUG3"};

const char *hg_ssh_log_level(long value)
{
    return LOG_LEVELS[value];
}

static bool parse_log_level(const char *text, long *value)
{
    static const char *const LOWER[] = {"quiet", "fatal",  "error",  "info",  "verbose",
                                        "debug", "debug1", "debug2", "debug3"};

    for (size_t i = 0; i < sizeof(LOWER) / sizeof(LOWER[0]); i++) {
        if (same_word(text, LOWER[i])) {
            *value = (long)i;
            return true;
        }
    }
    *value = 0;
    return same_word(text, "silent"); /* Debian and Ubuntu keep this old name of QUIET */
}

/* False if sshd does not accept `text` for `key`. */
static bool parse_value(enum hg_ssh_key key, const char *text, long *value)
{
    if (key == HG_SSH_MAX_TRIES) {
        return parse_count(text, value);
    }
    if (key == HG_SSH_GRACE || key == HG_SSH_ALIVE) {
        return parse_time(text, value);
    }
    if (key == HG_SSH_LOG_LEVEL) {
        return parse_log_level(text, value);
    }
    if (key == HG_SSH_ENVIRONMENT) { /* only here, "YES" is not "yes" but the name of a variable */
        *value = strcmp(text, "yes") == 0 ? 1 : (strcmp(text, "no") == 0 ? 0 : HG_SSH_LIST);
        return *text != '\0';
    }
    *value = same_word(text, "yes") ? 1 : 0;
    if (*value == 1 || same_word(text, "no")) {
        return true;
    }
    if (key == HG_SSH_TCP) {
        *value = same_word(text, "all") ? 1 : 0;
        return *value == 1 || same_word(text, "local") || same_word(text, "remote");
    }
    return key == HG_SSH_ROOT_LOGIN &&
           (same_word(text, "prohibit-password") || same_word(text, "without-password") ||
            same_word(text, "forced-commands-only"));
}

/* What is wrong with `key` inside a Match block, or NULL if sshd accepts it there. */
static const char *match_problem(enum hg_ssh_key key)
{
    switch (key) {
    case HG_SSH_USE_PAM:
        return "sshd does not accept UsePAM inside a Match block";
    case HG_SSH_GRACE:
        return "sshd does not accept LoginGraceTime inside a Match block";
    case HG_SSH_ENVIRONMENT:
        return "sshd does not accept PermitUserEnvironment inside a Match block";
    default:
        return NULL;
    }
}

static void set_option(struct hg_ssh *ssh, enum hg_ssh_key key, const struct hg_list *arguments,
                       const struct context *in)
{
    long value = 0;
    enum hg_ssh_scope scope = *in->scope;
    const struct hg_ssh_setting *before = hg_ssh_find(ssh, key);

    if (arguments->len != 1 || !parse_value(key, arguments->items[0], &value)) {
        hg_config_error(&ssh->errors, in->at, "sshd does not accept this value");
        return;
    }
    if (match_problem(key) != NULL) {
        if (scope == HG_SSH_MATCH) {
            hg_config_error(&ssh->errors, in->at, match_problem(key));
            return;
        }
        scope = HG_SSH_GLOBAL; /* it is not set again for each connection */
    }
    /* The first value wins, and the one of a `Match all` ends the search. */
    if (before != NULL && (before->scope == scope || before->scope == HG_SSH_MATCH_ALL)) {
        return;
    }
    if (scope == HG_SSH_MATCH) {
        if (ssh->set[key]) {
            return;
        }
        ssh->set[key] = true;
    }
    ssh->items = hg_grow(ssh->items, ssh->len, &ssh->cap, sizeof(*ssh->items));
    ssh->items[ssh->len++] = (struct hg_ssh_setting){
        .key = key,
        .scope = scope,
        .value = value,
        .match = scope == HG_SSH_MATCH ? ssh->match : NULL,
        .file = in->at.path,
        .line = in->at.line,
    };
    if (scope != HG_SSH_MATCH) {
        ssh->rest[key] = ssh->len;
    }
}

/* One copy for all that point to it: one in each setting could take up gigabytes. */
static const char *keep_name(struct hg_ssh *ssh, const char *name, size_t len)
{
    hg_list_add(&ssh->names, name, len);
    return ssh->names.items[ssh->names.len - 1];
}

/* `arguments` are also in `text`, as they are written. */
static void apply(struct hg_ssh *ssh, const char *keyword, const struct hg_list *arguments,
                  const char *text, size_t len, const struct context *in)
{
    if (same_word(keyword, "match")) {
        bool all = arguments->len == 1 && same_word(arguments->items[0], "all");

        *in->scope = all && in->outer != HG_SSH_MATCH ? HG_SSH_MATCH_ALL : HG_SSH_MATCH;
        ssh->match = all ? in->outer_match : keep_name(ssh, text, len);
        if (!*in->has_match) {
            memcpy(in->set, ssh->set, sizeof(ssh->set));
            *in->has_match = true;
        }
        memset(ssh->set, 0, sizeof(ssh->set));
        return;
    }
    if (same_word(keyword, "include")) {
        if (arguments->len == 0) {
            hg_config_error(&ssh->errors, in->at, "Include without a file");
        }
        for (size_t i = 0; i < arguments->len; i++) {
            ssh->include(ssh->ctx, ssh, arguments->items[i], in->at, in->depth + 1, *in->scope);
        }
        return;
    }
    for (size_t i = 0; i < sizeof(KEYWORDS) / sizeof(KEYWORDS[0]); i++) {
        if (same_word(keyword, KEYWORDS[i].name)) {
            set_option(ssh, KEYWORDS[i].key, arguments, in);
            return;
        }
    }
}

static void parse_line(struct hg_ssh *ssh, const char *cursor, const char *end,
                       const struct context *in)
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
        apply(ssh, keyword.data, &arguments, cursor, (size_t)(end - cursor), in);
    } else {
        hg_config_error(&ssh->errors, in->at, "unbalanced quotes");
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
    bool has_match = false;
    const char *match;
    bool set[HG_SSH_KEYS];
    size_t number = 1;

    if (depth > HG_SSH_MAX_DEPTH) {
        hg_config_error(&ssh->errors, (struct hg_place){file, 0},
                        "too many nested Include levels");
        return;
    }
    if (len == 0) { /* `text` may be NULL */
        return;
    }
    end = text + len;
    if (memchr(text, '\0', len) != NULL) {
        hg_config_error(&ssh->errors, (struct hg_place){file, 0}, "contains NUL bytes");
        return;
    }
    match = ssh->match;
    file = keep_name(ssh, file, strlen(file));
    while (cursor < end) {
        const char *stop = memchr(cursor, '\n', (size_t)(end - cursor));
        const struct context in = {
            .at = {file, number},
            .depth = depth,
            .outer = scope,
            .scope = &current,
            .has_match = &has_match,
            .outer_match = match,
            .set = set,
        };

        if (stop == NULL) {
            stop = end;
        }
        parse_line(ssh, cursor, stop, &in);
        cursor = stop < end ? stop + 1 : end;
        number++;
    }
    if (has_match) { /* its last block ends here, and the one that included it goes on */
        memcpy(ssh->set, set, sizeof(set));
        ssh->match = match;
    }
}
