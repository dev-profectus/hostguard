#ifndef HG_PASSWD_H
#define HG_PASSWD_H

#include <stddef.h>

#include "findings.h"

/*
 * Adds to `evidence` every account with UID 0 that is not the first root, and every one without an
 * `x` in the password field, which is never part of the text.
 */
void hg_passwd_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                     struct hg_findings *errors);
/*
 * The accounts of the system, with a UID under 1000 or the one of nobody, whose shell is not
 * nologin or false. Nobody logs in with sync, shutdown and halt, that only run that command.
 */
void hg_passwd_shells(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                      struct hg_findings *errors);

#endif
