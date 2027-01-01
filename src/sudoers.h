#ifndef HG_SUDOERS_H
#define HG_SUDOERS_H

#include <stdbool.h>
#include <stddef.h>

#include "findings.h"

/* The same limit as sudo. */
#define HG_SUDO_MAX_DEPTH 128U
#define HG_SUDO_MAX_COMMANDS 100000U

/* A command in a list: only ALL and the names of other lists matter. */
struct hg_sudo_command {
    const char *alias; /* the list it is in, or NULL if it is one that needs no password */
    char *name;        /* "ALL" or an alias */
    bool negated;
    /* Of the line: the users and the hosts, the hosts after a `:`, and who it runs as; or NULL. */
    const char *who;
    const char *hosts;
    const char *runas;
    const char *why; /* it needs no password, with the line that says so */
    const char *file;
    size_t line;
    bool seen[2];
};

struct hg_sudo;

/* Parses with hg_sudo_parse() the file at `path`, or every file in the directory. */
typedef void hg_sudo_include(void *ctx, struct hg_sudo *sudo, const char *path, bool directory,
                             struct hg_place at, unsigned depth);

struct hg_sudo {
    struct hg_findings *errors;
    hg_sudo_include *include;
    void *ctx;
    /* Filled in by the parser, and all freed by hg_sudo_finish(). */
    struct hg_sudo_command *commands;
    size_t len;
    size_t cap;
    struct hg_findings defaults; /* where "Defaults !authenticate" is */
    struct hg_list names;        /* of files, lists and users, that many commands share */
};

void hg_sudo_parse(struct hg_sudo *sudo, const char *file, const char *text, size_t len,
                   unsigned depth);
/* After the last file, because an alias may come after its use: adds to `evidence` every place
 * where all the commands may run without a password. */
void hg_sudo_finish(struct hg_sudo *sudo, struct hg_findings *evidence);

#endif
