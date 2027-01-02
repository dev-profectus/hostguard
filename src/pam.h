#ifndef HG_PAM_H
#define HG_PAM_H

#include <stdbool.h>
#include <stddef.h>

#include "buf.h"
#include "findings.h"

/* A line with a module that checks passwords. */
struct hg_pam_password {
    size_t line;
    const char *module;
};

/* A file of /etc/pam.d: the one of a service, or a part that others include. */
struct hg_pam_file {
    char *name; /* as a service or an include calls it */
    char *path;
    struct hg_list includes; /* by name */
    struct hg_pam_password *passwords;
    size_t len;
    size_t cap;
    bool counts;  /* failed passwords */
    bool denies;  /* whoever has too many of them */
    bool unclear; /* it has an error, so there may be a lock that is not seen */
    bool included;
    size_t seen;
};

/* How every service of the system checks a password. */
struct hg_pam {
    struct hg_findings *evidence;
    struct hg_findings *errors;
    struct hg_pam_file *files;
    size_t len;
    size_t cap;
    struct hg_list limits; /* the files with the `deny` of each pam_faillock without its own */
    bool locks;            /* there is some pam_faillock or pam_tally2 */
};

/* Adds the text of `path`, and judges the limit of each lock in it. */
void hg_pam_parse(struct hg_pam *pam, const char *name, const char *path, const char *text,
                  size_t len);
/* Adds a file without its text, as it could not be read. */
void hg_pam_unreadable(struct hg_pam *pam, const char *name, const char *path);
bool hg_pam_has(const struct hg_pam *pam, const char *name);
/* With every include added: finds what checks a password for a service that never locks. */
void hg_pam_finish(struct hg_pam *pam);
void hg_pam_free(struct hg_pam *pam);

/* Judges the `deny` in the text of a faillock.conf. */
void hg_faillock_parse(const char *file, const char *text, size_t len,
                       struct hg_findings *evidence, struct hg_findings *errors);

#endif
