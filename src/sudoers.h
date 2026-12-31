#ifndef HG_SUDOERS_H
#define HG_SUDOERS_H

#include <stdbool.h>
#include <stddef.h>

#include "findings.h"

/* The same limit as sudo. */
#define HG_SUDO_MAX_DEPTH 128U

struct hg_sudo;

/* Parses with hg_sudo_parse() the file at `path`, or every file in the directory. */
typedef void hg_sudo_include(void *ctx, struct hg_sudo *sudo, const char *path, bool directory,
                             struct hg_place at, unsigned depth);

struct hg_sudo {
    struct hg_findings *errors;
    hg_sudo_include *include;
    void *ctx;
    struct hg_findings *evidence; /* where every command may run without a password */
};

void hg_sudo_parse(struct hg_sudo *sudo, const char *file, const char *text, size_t len,
                   unsigned depth);

#endif
