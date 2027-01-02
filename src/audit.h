#ifndef HG_AUDIT_H
#define HG_AUDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "netlisten.h"
#include "rootfs.h"
#include "rules.h"

struct hg_port {
    enum hg_proto proto;
    uint16_t number;
};

struct hg_options {
    /* The running system, where a missing /proc is a problem. A tree on disk has none. */
    bool live;
    enum hg_profile profile;
    const struct hg_port *allowed;
    size_t allowed_len;
    bool has_only; /* run the rules in `only`, and not all of them */
    bool only[HG_RULES];
    bool ignored[HG_RULES];
};

/* Fills `report->results`, to be freed with hg_report_free(). */
void hg_audit(struct hg_root *root, const struct hg_options *options, struct hg_report *report);

#endif
