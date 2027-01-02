#ifndef HG_SSHCONF_H
#define HG_SSHCONF_H

#include <stdbool.h>
#include <stddef.h>

#include "findings.h"

/* The same limit as sshd. */
#define HG_SSH_MAX_DEPTH 16U

enum hg_ssh_key {
    HG_SSH_ROOT_LOGIN,
    HG_SSH_PASSWORD,
    HG_SSH_KBD_INTERACTIVE,
    HG_SSH_EMPTY_PASSWORDS,
    HG_SSH_USE_PAM,
    HG_SSH_X11,
    HG_SSH_TCP,
    HG_SSH_DISABLE, /* over the two before it */
    HG_SSH_MAX_TRIES,
    HG_SSH_GRACE,
    HG_SSH_ALIVE,
    HG_SSH_ENVIRONMENT,
    HG_SSH_LOG_LEVEL,
    HG_SSH_KEYS
};

#define HG_SSH_LIST 2
/* LogLevel INFO and VERBOSE: the ones before log less, and the ones after private data. */
#define HG_SSH_INFO 3
#define HG_SSH_VERBOSE 4

enum hg_ssh_scope {
    HG_SSH_GLOBAL,
    HG_SSH_MATCH_ALL, /* in `Match all`: for every connection, over the global value */
    HG_SSH_MATCH      /* in any other Match block: for the connections that it selects */
};

struct hg_ssh_setting {
    enum hg_ssh_key key;
    enum hg_ssh_scope scope;
    long value; /* "yes" is 1, as is "all", and any other word 0. MaxAuthTries has a number,
                * LoginGraceTime and ClientAliveInterval have seconds, LogLevel has the position
                * of its name and a list in PermitUserEnvironment is HG_SSH_LIST */
    const char *match; /* what its Match block selects, as it is written, or NULL outside */
    const char *file;
    size_t line;
};

struct hg_ssh;

/* Parses with hg_ssh_parse() every file that the pattern of an Include names. */
typedef void hg_ssh_include(void *ctx, struct hg_ssh *ssh, const char *pattern,
                            struct hg_place at, unsigned depth, enum hg_ssh_scope scope);

/*
 * The values that some connection can get. sshd uses the first one of the Match blocks that select
 * the connection and, without any, the first global one. Each block is judged on its own: two of
 * them may select the same connection. With something in `errors`, a keyword that was not found
 * may still be set.
 */
struct hg_ssh {
    struct hg_ssh_setting *items;
    size_t len;
    size_t cap;
    size_t rest[HG_SSH_KEYS]; /* 1 + the position of what hg_ssh_find() returns, or 0 */
    bool set[HG_SSH_KEYS];    /* in the current Match block, where the first value wins too */
    const char *match;        /* of the current block */
    struct hg_list names;     /* of the files and blocks, that the settings point to */
    struct hg_findings errors;
    hg_ssh_include *include;
    void *ctx;
};

void hg_ssh_parse(struct hg_ssh *ssh, const char *file, const char *text, size_t len,
                  unsigned depth, enum hg_ssh_scope scope);
/* The value for the connections that no Match block selects, or NULL. */
const struct hg_ssh_setting *hg_ssh_find(const struct hg_ssh *ssh, enum hg_ssh_key key);
/* The name of a value of LogLevel. */
const char *hg_ssh_log_level(long value);
void hg_ssh_free(struct hg_ssh *ssh);

#endif
