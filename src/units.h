#ifndef HG_UNITS_H
#define HG_UNITS_H

#include <stddef.h>

#include "findings.h"

/*
 * Looks in the text of a .service file, or of one that adds to it, for a command whose program is
 * in /tmp or /dev/shm. Only the path of the program is in the finding, as the arguments can have a
 * password.
 */
void hg_unit_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                   struct hg_findings *errors);

#endif
