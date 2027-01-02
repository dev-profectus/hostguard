#ifndef HG_INETD_H
#define HG_INETD_H

#include <stddef.h>

#include "findings.h"

/*
 * They look for telnet, rsh, rlogin, rexec and tftp, by the name of the service, its port or the
 * program that answers. The evidence has nothing of the file but the line.
 */

/* /etc/inetd.conf, with one service in each line. */
void hg_inetd_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                    struct hg_findings *errors);
/* /etc/xinetd.conf and what it includes, with one section for each service. */
void hg_xinetd_parse(const char *file, const char *text, size_t len, struct hg_findings *evidence,
                     struct hg_findings *errors);

#endif
