#ifndef HG_LOGINDEFS_H
#define HG_LOGINDEFS_H

#include <stddef.h>

#include "findings.h"

/*
 * Judges the UMASK in the text of /etc/login.defs as shadow-utils reads it: the last one counts.
 * It has to take away at least what 027 does.
 */
void hg_login_defs_parse(const char *file, const char *text, size_t len,
                         struct hg_findings *evidence, struct hg_findings *errors);

#endif
