#include "passwd.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* UID_MIN of every distribution, and the UID of nobody. */
#define FIRST_USER 1000U
#define NOBODY 65534U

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
                        const char *problem, struct field value)
{
    struct hg_buf text = {0};

    hg_buf_add(&text, name.start, name.len);
    hg_buf_str(&text, problem);
    hg_buf_add(&text, value.start, value.len);
    hg_find_at(evidence, at, text.data);
    hg_buf_free(&text);
}

static const struct field NONE = {"", 0};

struct account {
    struct field name;
    struct field password;
    uint32_t uid;
    struct field shell; /* empty if it is missing: for the C library it is the same */
};

struct reader {
    struct field rest;
    struct hg_place at; /* of the last account */
    struct hg_findings *errors;
};

static struct reader open_accounts(const char *file, const char *text, size_t len,
                                   struct hg_findings *errors)
{
    struct reader reader = {{text, len}, {file, 0}, errors};

    if (len > 0 && memchr(text, '\0', len) != NULL) {
        hg_config_error(errors, reader.at, "contains NUL bytes");
        reader.rest = NONE;
    }
    return reader;
}

/* False at the end. What is not an account is an error, and the next one is read. */
static bool next_account(struct reader *reader, struct account *account)
{
    while (reader->rest.len > 0) {
        struct field line = cut(&reader->rest, '\n');
        uint32_t gid;

        reader->at.line++;
        while (line.len > 0 && strchr(" \t\r\v\f", line.start[0]) != NULL) {
            line.start++;
            line.len--;
        }
        if (line.len == 0 || line.start[0] == '#') {
            continue;
        }
        if (line.start[0] == '+' || line.start[0] == '-') {
            hg_config_error(reader->errors, reader->at, "NIS entries are not supported");
            continue;
        }
        /* name:password:uid:gid:comment:home:shell */
        account->name = cut(&line, ':');
        account->password = cut(&line, ':');
        if (!read_id(cut(&line, ':'), &account->uid) || !read_id(cut(&line, ':'), &gid) ||
            account->name.len == 0) {
            hg_config_error(reader->errors, reader->at, "not in the format of passwd(5)");
            continue;
        }
        cut(&line, ':');
        cut(&line, ':');
        account->shell = line;
        return true;
    }
    return false;
}

void hg_passwd_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                     struct hg_findings *errors)
{
    struct reader reader = open_accounts(file, text, len, errors);
    struct account account;
    bool root = false;

    while (next_account(&reader, &account)) {
        bool is_root = is_text(account.name, "root");

        if (account.uid == 0 && (root || !is_root)) {
            add_account(evidence, reader.at, account.name,
                        root && is_root ? " has UID 0 again" : " has UID 0", NONE);
        }
        root = root || is_root;
        if (account.password.len == 0) {
            add_account(evidence, reader.at, account.name, " has no password", NONE);
        } else if (!is_text(account.password, "x")) {
            add_account(evidence, reader.at, account.name, " has a password field that is not x",
                        NONE);
        }
    }
}

/* Cuts the directory from `path`. False if it is not one where the system has its programs. */
static bool is_program(struct field *path)
{
    static const char *const DIRS[] = {"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/",
                                       "/run/current-system/sw/bin/"}; /* the last is of NixOS */

    for (size_t i = 0; i < sizeof(DIRS) / sizeof(DIRS[0]); i++) {
        size_t len = strlen(DIRS[i]);

        if (path->len > len && memcmp(path->start, DIRS[i], len) == 0) {
            path->start += len;
            path->len -= len;
            return true;
        }
    }
    return false;
}

static bool is_login_shell(const struct account *account)
{
    static const char *const COMMANDS[] = {"sync", "shutdown", "halt"};
    struct field program = account->shell;

    if (!is_program(&program)) {
        return true;
    }
    for (size_t i = 0; i < sizeof(COMMANDS) / sizeof(COMMANDS[0]); i++) {
        if (is_text(account->name, COMMANDS[i]) && is_text(program, COMMANDS[i])) {
            return false;
        }
    }
    return !is_text(program, "nologin") && !is_text(program, "false");
}

void hg_passwd_shells(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                      struct hg_findings *errors)
{
    struct reader reader = open_accounts(file, text, len, errors);
    struct account account;

    while (next_account(&reader, &account)) {
        if ((account.uid >= FIRST_USER && account.uid != NOBODY) ||
            (account.uid == 0 && is_text(account.name, "root")) || !is_login_shell(&account)) {
            continue;
        }
        if (account.shell.len == 0) {
            add_account(evidence, reader.at, account.name, " has no shell, so it gets /bin/sh",
                        NONE);
        } else {
            add_account(evidence, reader.at, account.name, " has the login shell ",
                        account.shell);
        }
    }
}
