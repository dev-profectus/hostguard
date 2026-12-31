#ifndef HG_SSHCONF_H
#define HG_SSHCONF_H

#include <stdbool.h>
#include <stddef.h>

#include "buf.h"

/* The same limit as sshd. */
#define HG_SSH_MAX_DEPTH 16U
/* More are not kept: with the first one, the result is already incomplete. */
#define HG_SSH_MAX_ERRORS 1000U

enum hg_ssh_key {
    HG_SSH_ROOT_LOGIN,
    HG_SSH_PASSWORD,
    HG_SSH_KBD_INTERACTIVE,
    HG_SSH_EMPTY_PASSWORDS,
    HG_SSH_USE_PAM,
    HG_SSH_KEYS
};

enum hg_ssh_scope {
    HG_SSH_GLOBAL,
    HG_SSH_MATCH_ALL, /* in `Match all`: for every connection, over the global value */
    HG_SSH_MATCH      /* in any other Match block: for the connections that it selects */
};

struct hg_ssh_setting {
    enum hg_ssh_key key;
    enum hg_ssh_scope scope;
    bool on;     /* the value is "yes" */
    char *where; /* file:line */
};

struct hg_ssh;

/* Parses with hg_ssh_parse() every file that the pattern of an Include names. */
typedef void hg_ssh_include(void *ctx, struct hg_ssh *ssh, const char *pattern, const char *where,
                            unsigned depth, enum hg_ssh_scope scope);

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
    struct hg_list errors;
    hg_ssh_include *include;
    void *ctx;
};

void hg_ssh_parse(struct hg_ssh *ssh, const char *file, const char *text, size_t len,
                  unsigned depth, enum hg_ssh_scope scope);
/* The value for the connections that no Match block selects, or NULL. */
const struct hg_ssh_setting *hg_ssh_find(const struct hg_ssh *ssh, enum hg_ssh_key key);
void hg_ssh_error(struct hg_ssh *ssh, const char *where, const char *problem);
void hg_ssh_free(struct hg_ssh *ssh);

#endif
