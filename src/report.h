#ifndef HG_REPORT_H
#define HG_REPORT_H

#include "buf.h"
#include "rules.h"

#define HG_VERSION "0.5.0"
/* Items shown of each list; the reports also say how many there are. */
#define HG_SHOWN 20U
/* In JSON and SARIF, that are for programs. GitHub takes 25000 in total. */
#define HG_LISTED 1000U

/*
 * They have no dates or host names: the same system gives the same bytes. What comes from the
 * system (paths, mostly) is escaped, because any user may have chosen it.
 */
void hg_report_text(const struct hg_report *report, struct hg_buf *out);
void hg_report_json(const struct hg_report *report, struct hg_buf *out);
void hg_report_markdown(const struct hg_report *report, struct hg_buf *out);
void hg_report_sarif(const struct hg_report *report, struct hg_buf *out);
/* One file that loads nothing and runs nothing, also by its own Content-Security-Policy. */
void hg_report_html(const struct hg_report *report, struct hg_buf *out);

/* What `--explain` shows: why the rule exists, where it comes from and how to fix it. */
void hg_explain(const struct hg_rule *rule, struct hg_buf *out);

/* A JSON string with its quotes. Bytes that are not UTF-8 become U+FFFD. */
void hg_json_string(struct hg_buf *out, const char *text);

#endif
