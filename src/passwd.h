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

#endif
