#ifndef HG_BASELINE_H
#define HG_BASELINE_H

#include <stddef.h>

#include "buf.h"
#include "rules.h"

/* The findings that a report in JSON has for each rule, sorted. */
struct hg_baseline {
    struct hg_list known[HG_RULES];
};

/*
 * Reads a report that `--format json` wrote, also if another program changed its blanks or the
 * order of its keys. Returns NULL, or what is wrong with it and, in `line`, where. The baseline is
 * to be freed in both cases.
 */
const char *hg_baseline_parse(struct hg_baseline *baseline, const char *text, size_t len,
                              size_t *line);

/*
 * Moves the evidence that the baseline has to `known`, and sets the status again. A finding in
 * another line of the same file is the same one, but each finding of the baseline only counts
 * once: a second line with the same problem is new. Errors always stay.
 */
void hg_baseline_apply(const struct hg_baseline *baseline, struct hg_report *report);

void hg_baseline_free(struct hg_baseline *baseline);

#endif
