#include "report.h"

#include <string.h>

#include "utf8.h"

static const char HEX[] = "0123456789abcdef";

/* --- Text --- */

/*
 * Printable ASCII only: a file name must not move the cursor, change colours or fake a line. What
 * is in `more` is escaped too.
 */
static void text_escaped(struct hg_buf *out, const char *text, const char *more)
{
    for (; *text != '\0'; text++) {
        unsigned char byte = (unsigned char)*text;

        if (byte == '\\') {
            hg_buf_str(out, "\\\\");
        } else if (byte >= 0x20 && byte < 0x7F && strchr(more, *text) == NULL) {
            hg_buf_add(out, text, 1);
        } else {
            char escape[4] = {'\\', 'x', HEX[byte >> 4], HEX[byte & 0x0F]};

            hg_buf_add(out, escape, sizeof(escape));
        }
    }
}

static void text_list(struct hg_buf *out, const char *mark, const struct hg_findings *list)
{
    for (size_t i = 0; i < list->len && i < HG_SHOWN; i++) {
        hg_buf_str(out, mark);
        text_escaped(out, list->items[i].text, "");
        hg_buf_str(out, "\n");
    }
    if (list->len > HG_SHOWN) {
        hg_buf_str(out, mark);
        hg_buf_str(out, "and ");
        hg_buf_uint(out, list->len - HG_SHOWN);
        hg_buf_str(out, " more\n");
    }
}

/* Without the option that brings a status, the reports say nothing about it. */
static bool has_status(const struct hg_report *report, size_t status)
{
    return (status != HG_BASELINE || report->has_baseline) &&
           (status != HG_NOT_RUN || report->has_only);
}

/* What the profile changes in a rule that it did judge, or skipped, or NULL. */
static const char *profile_note(const struct hg_report *report, size_t rule)
{
    enum hg_status status = report->results[rule].status;

    return status == HG_IGNORED || status == HG_NOT_RUN ? NULL
                                                        : hg_profile_note(report->profile, rule);
}

static void profile_line(struct hg_buf *out, const struct hg_report *report)
{
    hg_buf_str(out, "Profile: ");
    hg_buf_str(out, hg_profile_name(report->profile));
    hg_buf_str(out, "\n\n");
}

static void padded(struct hg_buf *out, const char *text, size_t width)
{
    hg_buf_str(out, text);
    for (size_t i = strlen(text); i < width; i++) {
        hg_buf_str(out, " ");
    }
}

static void text_score(struct hg_buf *out, const struct hg_report *report)
{
    static const char *const COUNTED[HG_STATUSES] = {" passed", " failed", " ignored", " skipped",
                                                     " with errors", " in the baseline",
                                                     " not run"};

    hg_buf_str(out, "Score: ");
    hg_buf_uint(out, hg_score(report));
    hg_buf_str(out, "/100");
    for (size_t i = 0; i < HG_STATUSES; i++) {
        if (!has_status(report, i)) {
            continue;
        }
        hg_buf_str(out, i == 0 ? " | " : ", ");
        hg_buf_uint(out, hg_count(report, (enum hg_status)i));
        hg_buf_str(out, COUNTED[i]);
    }
    hg_buf_str(out, "\n");
}

/* Why the audit is not complete. */
static const char *text_incomplete(const struct hg_report *report)
{
    return hg_count(report, HG_IGNORED) + hg_count(report, HG_SKIPPED) +
                       hg_count(report, HG_NOT_RUN) <
                   HG_RULES
               ? "Incomplete: something could not be read, so the score is not final. Was it run "
                 "as root?\n"
               : "Incomplete: no rule applied. Is this the root of a system?\n";
}

void hg_report_text(const struct hg_report *report, struct hg_buf *out)
{
    static const char *const LABELS[HG_STATUSES] = {"PASS", "FAIL", "IGNORED", "SKIPPED", "ERROR",
                                              "BASELINE", "NOT RUN"};

    hg_buf_str(out, "hostguard " HG_VERSION " - ");
    text_escaped(out, report->root, "");
    hg_buf_str(out, "\n");
    profile_line(out, report);
    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];
        const char *note = profile_note(report, i);

        if (result->status == HG_NOT_RUN) { /* the score says how many */
            continue;
        }
        padded(out, LABELS[result->status], 9);
        padded(out, hg_rules[i].id, 7);
        padded(out, hg_severity_name(hg_rules[i].severity), 10);
        hg_buf_str(out, hg_rules[i].title);
        hg_buf_str(out, "\n");
        if (note != NULL) {
            hg_buf_str(out, "           ~ ");
            hg_buf_str(out, note);
            hg_buf_str(out, "\n");
        }
        text_list(out, "           - ", &result->evidence);
        text_list(out, "           = ", &result->known);
        text_list(out, "           ! ", &result->errors);
        if (result->status == HG_FAIL) {
            hg_buf_str(out, "           > ");
            hg_buf_str(out, hg_rules[i].fix);
            hg_buf_str(out, "\n");
        }
    }
    hg_buf_str(out, "\n");
    text_score(out, report);
    if (!hg_complete(report)) {
        hg_buf_str(out, text_incomplete(report));
    }
}

#define WIDTH 80U

/* Breaks the lines at the spaces, and starts each one with two. */
static void wrapped(struct hg_buf *out, const char *text)
{
    size_t column = 0;

    while (*text != '\0') {
        size_t len = strcspn(text, " ");

        if (column == 0 || column + 1 + len > WIDTH) {
            hg_buf_str(out, column == 0 ? "  " : "\n  ");
            column = 2;
        } else {
            hg_buf_str(out, " ");
            column++;
        }
        hg_buf_add(out, text, len);
        column += len;
        text += len;
        text += *text == ' ' ? 1U : 0U;
    }
    hg_buf_str(out, "\n");
}

void hg_explain(const struct hg_rule *rule, struct hg_buf *out)
{
    hg_buf_str(out, rule->id);
    hg_buf_str(out, ": ");
    hg_buf_str(out, rule->title);
    hg_buf_str(out, "\n\nSeverity: ");
    hg_buf_str(out, hg_severity_name(rule->severity));
    hg_buf_str(out, "\n\nWhy it matters:\n");
    wrapped(out, rule->why);
    hg_buf_str(out, "\nHow to fix it:\n");
    wrapped(out, rule->fix);
    hg_buf_str(out, "\nReferences:\n  " HG_CIS_BENCHMARK ": ");
    hg_buf_str(out, rule->cis != NULL ? rule->cis : "no recommendation");
    hg_buf_str(out, "\n");
    for (const char *cwe = rule->cwe; *cwe != '\0';) { /* one or more, as "CWE-1: a; CWE-2: b" */
        size_t len = strcspn(cwe, ";");

        hg_buf_str(out, "  ");
        hg_buf_add(out, cwe, len);
        hg_buf_str(out, "\n");
        cwe += len;
        cwe += strspn(cwe, "; ");
    }
}

/* --- Markdown --- */

/* A code span, where only a backtick would mean something, or a `|` in a table. */
static void markdown_code(struct hg_buf *out, const char *text)
{
    hg_buf_str(out, "`");
    text_escaped(out, text, "`|");
    hg_buf_str(out, "`");
}

static void markdown_list(struct hg_buf *out, const char *mark, const struct hg_findings *list)
{
    for (size_t i = 0; i < list->len && i < HG_SHOWN; i++) {
        hg_buf_str(out, mark);
        markdown_code(out, list->items[i].text);
        hg_buf_str(out, "\n");
    }
    if (list->len > HG_SHOWN) {
        hg_buf_str(out, mark);
        hg_buf_str(out, "and ");
        hg_buf_uint(out, list->len - HG_SHOWN);
        hg_buf_str(out, " more\n");
    }
}

static bool has_details(const struct hg_result *result)
{
    return result->evidence.len + result->known.len + result->errors.len > 0;
}

/* What the profile changes, under the table. */
static void markdown_notes(struct hg_buf *out, const struct hg_report *report)
{
    const char *before = "\n- ";

    for (size_t i = 0; i < HG_RULES; i++) {
        const char *note = profile_note(report, i);

        if (note != NULL) {
            hg_buf_str(out, before);
            hg_buf_str(out, hg_rules[i].id);
            hg_buf_str(out, ", ");
            hg_buf_str(out, note);
            hg_buf_str(out, "\n");
            before = "- ";
        }
    }
}

void hg_report_markdown(const struct hg_report *report, struct hg_buf *out)
{
    hg_buf_str(out, "## hostguard " HG_VERSION ": ");
    markdown_code(out, report->root);
    hg_buf_str(out, "\n\n");
    profile_line(out, report);
    text_score(out, report);
    if (!hg_complete(report)) {
        hg_buf_str(out, "\n");
        hg_buf_str(out, text_incomplete(report));
    }
    hg_buf_str(out, "\n| Rule | Severity | Status | Check |\n| --- | --- | --- | --- |\n");
    for (size_t i = 0; i < HG_RULES; i++) {
        const char *const cells[] = {hg_rules[i].id, hg_severity_name(hg_rules[i].severity),
                                     hg_status_name(report->results[i].status), hg_rules[i].title};

        if (report->results[i].status == HG_NOT_RUN) {
            continue;
        }
        for (size_t j = 0; j < sizeof(cells) / sizeof(cells[0]); j++) {
            hg_buf_str(out, j == 0 ? "| " : " | ");
            hg_buf_str(out, cells[j]);
        }
        hg_buf_str(out, " |\n");
    }
    markdown_notes(out, report);
    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];

        if (!has_details(result)) {
            continue;
        }
        hg_buf_str(out, "\n### ");
        hg_buf_str(out, hg_rules[i].id);
        hg_buf_str(out, ": ");
        hg_buf_str(out, hg_rules[i].title);
        hg_buf_str(out, "\n\n");
        markdown_list(out, "- ", &result->evidence);
        markdown_list(out, "- In the baseline: ", &result->known);
        markdown_list(out, "- Error: ", &result->errors);
        if (result->status == HG_FAIL) {
            hg_buf_str(out, "\n");
            hg_buf_str(out, hg_rules[i].fix);
            hg_buf_str(out, "\n");
        }
    }
}

/* --- HTML --- */

static const char HTML_HEAD[] =
    "<!DOCTYPE html>\n"
    "<html lang=\"en\">\n"
    "<head>\n"
    "<meta charset=\"utf-8\">\n"
    "<meta http-equiv=\"Content-Security-Policy\" "
    "content=\"default-src 'none'; style-src 'unsafe-inline'\">\n"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    "<title>hostguard " HG_VERSION ": ";

static const char HTML_STYLE[] =
    "</title>\n"
    "<style>\n"
    ":root { color-scheme: light dark; --text: #1f2328; --soft: #59636e; --line: #d1d9e0; "
    "--back: #ffffff; --code: #f3f5f7; --bad: #b42318; --warn: #8a4b00; --good: #1a6b35; }\n"
    "@media (prefers-color-scheme: dark) { :root { --text: #e6e9ec; --soft: #a3adb8; "
    "--line: #3a424b; --back: #14181d; --code: #20262d; --bad: #ff8f85; --warn: #f0b35a; "
    "--good: #6fcf8e; } }\n"
    "body { margin: 2rem auto; max-width: 60rem; padding: 0 1rem; color: var(--text); "
    "background: var(--back); font: 1rem/1.5 system-ui, sans-serif; }\n"
    "h1, h2, h3 { line-height: 1.25; }\n"
    "h2 { margin-top: 2.5rem; }\n"
    "a { color: inherit; }\n"
    "table { border-collapse: collapse; width: 100%; font-variant-numeric: tabular-nums; }\n"
    "th, td { padding: 0.35rem 0.6rem; border-bottom: 1px solid var(--line); text-align: left; "
    "vertical-align: top; }\n"
    "th { color: var(--soft); font-weight: 600; }\n"
    "code { padding: 0.1rem 0.3rem; border-radius: 3px; background: var(--code); "
    "font: 0.9em ui-monospace, monospace; overflow-wrap: anywhere; }\n"
    "li { margin: 0.25rem 0; }\n"
    ".facts { display: flex; flex-wrap: wrap; gap: 0.5rem 2.5rem; }\n"
    ".facts dt { color: var(--soft); }\n"
    ".facts dd { margin: 0; font-size: 1.4rem; font-weight: 600; }\n"
    ".fail { color: var(--bad); font-weight: 600; }\n"
    ".error { color: var(--warn); font-weight: 600; }\n"
    ".pass { color: var(--good); }\n"
    "</style>\n"
    "</head>\n"
    "<body>\n";

/* ASCII without the five characters that mean something, for a text or a quoted attribute. */
static void html_text(struct hg_buf *out, const char *text)
{
    struct hg_buf escaped = {0};

    text_escaped(&escaped, text, "");
    for (size_t i = 0; i < escaped.len; i++) {
        switch (escaped.data[i]) {
        case '&':
            hg_buf_str(out, "&amp;");
            break;
        case '<':
            hg_buf_str(out, "&lt;");
            break;
        case '>':
            hg_buf_str(out, "&gt;");
            break;
        case '"':
            hg_buf_str(out, "&quot;");
            break;
        case '\'':
            hg_buf_str(out, "&#39;");
            break;
        default:
            hg_buf_add(out, escaped.data + i, 1);
            break;
        }
    }
    hg_buf_free(&escaped);
}

/* `text` between two pieces of HTML. */
static void html_between(struct hg_buf *out, const char *before, const char *text,
                         const char *after)
{
    hg_buf_str(out, before);
    html_text(out, text);
    hg_buf_str(out, after);
}

static void html_list(struct hg_buf *out, const char *mark, const struct hg_findings *list)
{
    for (size_t i = 0; i < list->len && i < HG_SHOWN; i++) {
        hg_buf_str(out, "<li>");
        html_between(out, mark, list->items[i].text, "</code></li>\n");
    }
    if (list->len > HG_SHOWN) {
        hg_buf_str(out, "<li>and ");
        hg_buf_uint(out, list->len - HG_SHOWN);
        hg_buf_str(out, " more</li>\n");
    }
}

static void html_facts(struct hg_buf *out, const struct hg_report *report)
{
    hg_buf_str(out, "<dl class=\"facts\">\n<div><dt>Score</dt><dd>");
    hg_buf_uint(out, hg_score(report));
    hg_buf_str(out, "/100</dd></div>\n");
    html_between(out, "<div><dt>Profile</dt><dd>", hg_profile_name(report->profile),
                 "</dd></div>\n<div><dt>Complete</dt><dd>");
    if (hg_complete(report)) {
        hg_buf_str(out, "yes</dd></div>\n</dl>\n");
    } else {
        hg_buf_str(out, "no</dd></div>\n</dl>\n<p class=\"error\">");
        hg_buf_str(out, text_incomplete(report));
        hg_buf_str(out, "</p>\n");
    }
}

/* One row of the summary: the rules of `severity`, or all of them for the last one. */
static void html_count(struct hg_buf *out, const struct hg_report *report, size_t severity)
{
    size_t counts[HG_STATUSES] = {0};

    for (size_t i = 0; i < HG_RULES; i++) {
        if (severity > HG_CRITICAL || hg_rules[i].severity == severity) {
            counts[report->results[i].status]++;
        }
    }
    html_between(out, "<tr><th scope=\"row\">",
                 severity > HG_CRITICAL ? "total" : hg_severity_name((enum hg_severity)severity),
                 "</th>");
    for (size_t i = 0; i < HG_STATUSES; i++) {
        if (has_status(report, i)) {
            hg_buf_str(out, "<td>");
            hg_buf_uint(out, counts[i]);
            hg_buf_str(out, "</td>");
        }
    }
    hg_buf_str(out, "</tr>\n");
}

static void html_summary(struct hg_buf *out, const struct hg_report *report)
{
    hg_buf_str(out, "<h2>Rules by severity</h2>\n<table>\n<thead><tr><th scope=\"col\">"
                    "Severity</th>");
    for (size_t i = 0; i < HG_STATUSES; i++) {
        if (has_status(report, i)) {
            html_between(out, "<th scope=\"col\">", hg_status_name((enum hg_status)i), "</th>");
        }
    }
    hg_buf_str(out, "</tr></thead>\n<tbody>\n");
    for (size_t i = HG_CRITICAL + 1; i > HG_LOW; i--) {
        html_count(out, report, i - 1);
    }
    html_count(out, report, HG_CRITICAL + 1);
    hg_buf_str(out, "</tbody>\n</table>\n");
}

static void html_rules(struct hg_buf *out, const struct hg_report *report)
{
    hg_buf_str(out, "<h2>Rules</h2>\n<table>\n<thead><tr><th scope=\"col\">Rule</th>"
                    "<th scope=\"col\">Severity</th><th scope=\"col\">Status</th>"
                    "<th scope=\"col\">Check</th></tr></thead>\n<tbody>\n");
    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];
        const char *status = hg_status_name(result->status);

        if (result->status == HG_NOT_RUN) { /* the summary says how many */
            continue;
        }
        hg_buf_str(out, "<tr><td>");
        if (has_details(result)) {
            html_between(out, "<a href=\"#", hg_rules[i].id, "\">");
            html_between(out, "", hg_rules[i].id, "</a>");
        } else {
            html_text(out, hg_rules[i].id);
        }
        html_between(out, "</td><td>", hg_severity_name(hg_rules[i].severity), "</td>");
        html_between(out, "<td class=\"", status, "\">");
        html_between(out, "", status, "</td>");
        html_between(out, "<td>", hg_rules[i].title, "</td></tr>\n");
    }
    hg_buf_str(out, "</tbody>\n</table>\n");
}

static void html_notes(struct hg_buf *out, const struct hg_report *report)
{
    const char *before = "<h2>Changed by the profile</h2>\n<ul>\n<li>";

    for (size_t i = 0; i < HG_RULES; i++) {
        const char *note = profile_note(report, i);

        if (note != NULL) {
            html_between(out, before, hg_rules[i].id, ", ");
            html_between(out, "", note, "</li>\n");
            before = "<li>";
        }
    }
    hg_buf_str(out, strcmp(before, "<li>") == 0 ? "</ul>\n" : "");
}

static void html_details(struct hg_buf *out, const struct hg_report *report)
{
    const char *before = "<h2>Findings</h2>\n<section id=\"";

    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];

        if (!has_details(result)) {
            continue;
        }
        html_between(out, before, hg_rules[i].id, "\">\n");
        html_between(out, "<h3>", hg_rules[i].id, ": ");
        html_between(out, "", hg_rules[i].title, "</h3>\n<ul>\n");
        html_list(out, "<code>", &result->evidence);
        html_list(out, "In the baseline: <code>", &result->known);
        html_list(out, "Error: <code>", &result->errors);
        hg_buf_str(out, "</ul>\n");
        if (result->status == HG_FAIL) {
            html_between(out, "<p>How to fix it: ", hg_rules[i].fix, "</p>\n");
        }
        hg_buf_str(out, "</section>\n");
        before = "<section id=\"";
    }
}

void hg_report_html(const struct hg_report *report, struct hg_buf *out)
{
    html_between(out, HTML_HEAD, report->root, HTML_STYLE);
    html_between(out, "<h1>hostguard " HG_VERSION "</h1>\n<p>Audit of <code>", report->root,
                 "</code></p>\n");
    html_facts(out, report);
    html_summary(out, report);
    html_rules(out, report);
    html_notes(out, report);
    html_details(out, report);
    hg_buf_str(out, "</body>\n</html>\n");
}

/* --- JSON --- */

/*
 * Controls, and what cannot be seen but changes the rest of the line: no width, another direction
 * or a line break that is not `\n`. On a terminal, a name with them could look like another one.
 */
static bool is_hidden(uint32_t code)
{
    return code < 0x20 || (code >= 0x7F && code <= 0x9F) || code == 0x061C ||
           (code >= 0x200B && code <= 0x200F) || (code >= 0x2028 && code <= 0x202E) ||
           (code >= 0x2060 && code <= 0x206F) || code == 0xFEFF;
}

void hg_json_string(struct hg_buf *out, const char *text)
{
    const unsigned char *cursor = (const unsigned char *)text;

    hg_buf_str(out, "\"");
    while (*cursor != '\0') {
        size_t len = hg_utf8_length(cursor, 4); /* the NUL ends any of them */

        if (len == 0) {
            hg_buf_str(out, "\\ufffd");
            len = 1;
        } else if (*cursor == '"' || *cursor == '\\') {
            hg_buf_str(out, "\\");
            hg_buf_add(out, (const char *)cursor, 1);
        } else if (is_hidden(hg_utf8_code(cursor, len))) {
            uint32_t code = hg_utf8_code(cursor, len);

            hg_buf_str(out, "\\u");
            for (unsigned shift = 16; shift > 0; shift -= 4) {
                hg_buf_add(out, &HEX[(code >> (shift - 4)) & 0x0FU], 1);
            }
        } else {
            hg_buf_add(out, (const char *)cursor, len);
        }
        cursor += len;
    }
    hg_buf_str(out, "\"");
}

static void json_list(struct hg_buf *out, const char *name, const struct hg_findings *list)
{
    hg_buf_str(out, ",\n      \"");
    hg_buf_str(out, name);
    hg_buf_str(out, "\": [");
    for (size_t i = 0; i < list->len && i < HG_LISTED; i++) {
        hg_buf_str(out, i == 0 ? "\n        " : ",\n        ");
        hg_json_string(out, list->items[i].text);
    }
    hg_buf_str(out, list->len > 0 ? "\n      ],\n      \"" : "],\n      \"");
    hg_buf_str(out, name);
    hg_buf_str(out, "_total\": ");
    hg_buf_uint(out, list->len);
}

static void json_field(struct hg_buf *out, const char *before, const char *value)
{
    hg_buf_str(out, before);
    hg_json_string(out, value);
}

static void json_summary(struct hg_buf *out, const struct hg_report *report)
{
    hg_buf_str(out, "\"summary\": {");
    for (size_t i = 0; i < HG_STATUSES; i++) {
        if (!has_status(report, i)) {
            continue;
        }
        json_field(out, i == 0 ? "" : ", ", hg_status_name((enum hg_status)i));
        hg_buf_str(out, ": ");
        hg_buf_uint(out, hg_count(report, (enum hg_status)i));
    }
    hg_buf_str(out, "}");
}

void hg_report_json(const struct hg_report *report, struct hg_buf *out)
{
    hg_buf_str(out, "{\n  \"schema_version\": 1,\n  \"tool\": \"hostguard\"");
    json_field(out, ",\n  \"tool_version\": ", HG_VERSION);
    json_field(out, ",\n  \"root\": ", report->root);
    json_field(out, ",\n  \"profile\": ", hg_profile_name(report->profile));
    hg_buf_str(out, ",\n  \"score\": ");
    hg_buf_uint(out, hg_score(report));
    hg_buf_str(out, hg_complete(report) ? ",\n  \"complete\": true" : ",\n  \"complete\": false");
    hg_buf_str(out, ",\n  ");
    json_summary(out, report);
    hg_buf_str(out, ",\n  \"rules\": [");
    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];
        const char *note = profile_note(report, i);

        json_field(out, i == 0 ? "\n    {\n      \"id\": " : ",\n    {\n      \"id\": ",
                   hg_rules[i].id);
        json_field(out, ",\n      \"severity\": ", hg_severity_name(hg_rules[i].severity));
        json_field(out, ",\n      \"status\": ", hg_status_name(result->status));
        json_field(out, ",\n      \"title\": ", hg_rules[i].title);
        json_field(out, ",\n      \"fix\": ", hg_rules[i].fix);
        if (note != NULL) {
            json_field(out, ",\n      \"profile_note\": ", note);
        }
        json_list(out, "evidence", &result->evidence);
        if (report->has_baseline) {
            json_list(out, "baseline", &result->known);
        }
        json_list(out, "errors", &result->errors);
        hg_buf_str(out, "\n    }");
    }
    hg_buf_str(out, "\n  ]\n}\n");
}

/* --- SARIF 2.1.0, with what GitHub code scanning asks for --- */

static const char SARIF_HEAD[] =
    "{\n"
    "  \"$schema\": \"https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json\",\n"
    "  \"version\": \"2.1.0\",\n"
    "  \"runs\": [\n"
    "    {\n"
    "      \"tool\": {\n"
    "        \"driver\": {\n"
    "          \"name\": \"hostguard\",\n"
    "          \"version\": \"" HG_VERSION "\",\n"
    "          \"informationUri\": \"https://github.com/dev-profectus/hostguard\",\n"
    "          \"rules\": [";

/* By severity. A number above 9 is critical for GitHub, from 7 on high and from 4 on medium. */
static const char *const SARIF_LEVELS[] = {"note", "warning", "error", "error"};
static const char *const SARIF_SEVERITIES[] = {"3.0", "5.5", "8.0", "9.5"};

/* A message: `{0}` would be an argument in it, and `[text](target)` a link. */
static void sarif_message(struct hg_buf *out, const char *text)
{
    struct hg_buf escaped = {0};
    struct hg_buf message = {0};

    text_escaped(&escaped, text, "{}");
    hg_buf_str(&message, "");
    for (size_t i = 0; i < escaped.len; i++) {
        if (i > 0 && escaped.data[i - 1] == ']' && escaped.data[i] == '(') {
            hg_buf_str(&message, "\\x28");
        } else {
            hg_buf_add(&message, escaped.data + i, 1);
        }
    }
    json_field(out, "\"message\": {\"text\": ", message.data);
    hg_buf_str(out, "}");
    hg_buf_free(&message);
    hg_buf_free(&escaped);
}

/* The path is a URI, from the root of the audited system. */
static void sarif_location(struct hg_buf *out, const struct hg_finding *finding)
{
    static const char PLAIN[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                "-._~/";
    const char *path = finding->path + strspn(finding->path, "/");
    size_t len = strlen(path);

    while (len > 0 && path[len - 1] == '/') {
        len--;
    }
    hg_buf_str(out, ", \"locations\": [{\"physicalLocation\": {\"artifactLocation\": "
                    "{\"uri\": \"");
    hg_buf_str(out, len == 0 ? "." : "");
    for (size_t i = 0; i < len; i++) {
        unsigned char byte = (unsigned char)path[i];

        if (strchr(PLAIN, path[i]) != NULL) {
            hg_buf_add(out, path + i, 1);
        } else {
            char escape[3] = {'%', PLAIN[byte >> 4], PLAIN[byte & 0x0F]};

            hg_buf_add(out, escape, sizeof(escape));
        }
    }
    hg_buf_str(out, "\", \"uriBaseId\": \"ROOT\"}");
    if (finding->line > 0) {
        hg_buf_str(out, ", \"region\": {\"startLine\": ");
        hg_buf_uint(out, finding->line);
        hg_buf_str(out, "}");
    }
    hg_buf_str(out, "}}]");
}

/* FNV-1a, without the number of the line: a finding that only moved is still the same one. */
static uint64_t sarif_hash(const char *rule, const struct hg_finding *finding)
{
    const char *parts[] = {rule, "\n", finding->path, "\n", finding->text};
    uint64_t hash = 0xCBF29CE484222325U;
    struct hg_buf place = {0};

    hg_place_text(&place, (struct hg_place){finding->path, finding->line});
    if (strncmp(finding->text, place.data, place.len) == 0) {
        parts[4] += place.len;
    }
    hg_buf_free(&place);
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        for (const char *c = parts[i]; *c != '\0'; c++) {
            hash = (hash ^ (unsigned char)*c) * 0x100000001B3U;
        }
    }
    return hash;
}

/* The new findings first, so that the ones in the baseline never leave them out of the report. */
static const struct hg_finding *sarif_finding(const struct hg_result *result, size_t i)
{
    return i < result->evidence.len ? &result->evidence.items[i]
                                    : &result->known.items[i - result->evidence.len];
}

static void sarif_rules(struct hg_buf *out)
{
    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_rule *rule = &hg_rules[i];

        json_field(out, i == 0 ? "\n            {\"id\": " : ",\n            {\"id\": ",
                   rule->id);
        json_field(out, ", \"shortDescription\": {\"text\": ", rule->title);
        json_field(out, "}, \"fullDescription\": {\"text\": ", rule->title);
        json_field(out, "}, \"help\": {\"text\": ", rule->fix);
        json_field(out, "}, \"defaultConfiguration\": {\"level\": ", SARIF_LEVELS[rule->severity]);
        json_field(out, "}, \"properties\": {\"tags\": [\"security\"], \"security-severity\": ",
                   SARIF_SEVERITIES[rule->severity]);
        hg_buf_str(out, "}}");
    }
}

/* What a list has beyond HG_LISTED is not lost in silence. */
static void sarif_cut(struct hg_buf *out, const char *before, size_t rule, const char *what,
                      size_t len)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, "only the first ");
    hg_buf_uint(&text, HG_LISTED);
    hg_buf_str(&text, " of ");
    hg_buf_uint(&text, len);
    hg_buf_str(&text, what);
    json_field(out, before, "warning");
    json_field(out, ", \"associatedRule\": {\"id\": ", hg_rules[rule].id);
    hg_buf_str(out, "}, ");
    sarif_message(out, text.data);
    hg_buf_str(out, "}");
    hg_buf_free(&text);
}

static void sarif_notifications(struct hg_buf *out, const struct hg_report *report)
{
    static const char FIRST[] = "\n            {\"level\": ";
    static const char NEXT[] = ",\n            {\"level\": ";
    const char *before = FIRST;

    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_findings *errors = &report->results[i].errors;
        size_t found = report->results[i].evidence.len + report->results[i].known.len;

        for (size_t j = 0; j < errors->len && j < HG_LISTED; j++) {
            json_field(out, before, "error");
            json_field(out, ", \"associatedRule\": {\"id\": ", hg_rules[i].id);
            hg_buf_str(out, "}, ");
            sarif_message(out, errors->items[j].text);
            sarif_location(out, &errors->items[j]);
            hg_buf_str(out, "}");
            before = NEXT;
        }
        if (errors->len > HG_LISTED) {
            sarif_cut(out, before, i, " errors are in this report", errors->len);
        }
        if (found > HG_LISTED) {
            sarif_cut(out, before, i, " findings are in this report", found);
            before = NEXT;
        }
    }
    if (before == FIRST && !hg_complete(report)) {
        json_field(out, before, "error");
        hg_buf_str(out, ", ");
        sarif_message(out, "no rule applied; is this the root of a system?");
        hg_buf_str(out, "}");
    }
}

static void sarif_results(struct hg_buf *out, const struct hg_report *report)
{
    const char *before = "\n        {\"ruleId\": ";

    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];
        uint64_t hashes[HG_LISTED];

        for (size_t j = 0; j < result->evidence.len + result->known.len && j < HG_LISTED; j++) {
            const struct hg_finding *finding = sarif_finding(result, j);
            size_t equal = 1; /* the same problem may be in many lines */

            json_field(out, before, hg_rules[i].id);
            hg_buf_str(out, ", \"ruleIndex\": ");
            hg_buf_uint(out, i);
            json_field(out, ", \"level\": ", SARIF_LEVELS[hg_rules[i].severity]);
            hg_buf_str(out, ", ");
            sarif_message(out, finding->text);
            sarif_location(out, finding);
            hashes[j] = sarif_hash(hg_rules[i].id, finding);
            for (size_t k = 0; k < j; k++) {
                equal += hashes[k] == hashes[j] ? 1U : 0U;
            }
            hg_buf_str(out, ", \"partialFingerprints\": {\"primaryLocationLineHash\": \"");
            for (unsigned shift = 64; shift > 0; shift -= 4) {
                hg_buf_add(out, &HEX[(hashes[j] >> (shift - 4)) & 0x0F], 1);
            }
            hg_buf_str(out, ":");
            hg_buf_uint(out, equal);
            hg_buf_str(out, "\"}");
            if (report->has_baseline) { /* if one result has the list, all of them have it */
                hg_buf_str(out, j < result->evidence.len
                                    ? ", \"suppressions\": []"
                                    : ", \"suppressions\": [{\"kind\": \"external\", "
                                      "\"justification\": \"In the baseline\"}]");
            }
            hg_buf_str(out, "}");
            before = ",\n        {\"ruleId\": ";
        }
    }
}

/* By rule, and only for the ones that the profile changes. */
static void sarif_notes(struct hg_buf *out, const struct hg_report *report)
{
    const char *before = "";

    hg_buf_str(out, ",\n        \"profileNotes\": {");
    for (size_t i = 0; i < HG_RULES; i++) {
        const char *note = profile_note(report, i);

        if (note != NULL) {
            json_field(out, before, hg_rules[i].id);
            json_field(out, ": ", note);
            before = ", ";
        }
    }
    hg_buf_str(out, "}");
}

void hg_report_sarif(const struct hg_report *report, struct hg_buf *out)
{
    const char *complete = hg_complete(report) ? "true" : "false";

    hg_buf_str(out, SARIF_HEAD);
    sarif_rules(out);
    hg_buf_str(out, "\n          ]\n        }\n      },\n"
                    "      \"originalUriBaseIds\": {\"ROOT\": {\"description\": "
                    "{\"text\": \"The root of the audited system\"}}},\n"
                    "      \"invocations\": [\n        {\n          \"executionSuccessful\": ");
    hg_buf_str(out, complete);
    hg_buf_str(out, ",\n          \"toolExecutionNotifications\": [");
    sarif_notifications(out, report);
    hg_buf_str(out, "]\n        }\n      ],\n      \"properties\": {\n        \"score\": ");
    hg_buf_uint(out, hg_score(report));
    hg_buf_str(out, ",\n        \"complete\": ");
    hg_buf_str(out, complete);
    json_field(out, ",\n        \"root\": ", report->root);
    json_field(out, ",\n        \"profile\": ", hg_profile_name(report->profile));
    sarif_notes(out, report);
    hg_buf_str(out, ",\n        ");
    json_summary(out, report);
    hg_buf_str(out, ",\n        \"rules\": {");
    for (size_t i = 0; i < HG_RULES; i++) {
        json_field(out, i == 0 ? "" : ", ", hg_rules[i].id);
        json_field(out, ": ", hg_status_name(report->results[i].status));
    }
    hg_buf_str(out, "}\n      },\n      \"results\": [");
    sarif_results(out, report);
    hg_buf_str(out, "]\n    }\n  ]\n}\n");
}
