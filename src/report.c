#include "report.h"

#include <string.h>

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
                                                     " with errors"};

    hg_buf_str(out, "Score: ");
    hg_buf_uint(out, hg_score(report));
    hg_buf_str(out, "/100");
    for (size_t i = 0; i < HG_STATUSES; i++) {
        hg_buf_str(out, i == 0 ? " | " : ", ");
        hg_buf_uint(out, hg_count(report, (enum hg_status)i));
        hg_buf_str(out, COUNTED[i]);
    }
    hg_buf_str(out, "\n");
}

/* Why the audit is not complete. */
static const char *text_incomplete(const struct hg_report *report)
{
    return hg_count(report, HG_PASS) + hg_count(report, HG_FAIL) + hg_count(report, HG_ERROR) > 0
               ? "Incomplete: something could not be read, so the score is not final. Was it run "
                 "as root?\n"
               : "Incomplete: no rule applied. Is this the root of a system?\n";
}

void hg_report_text(const struct hg_report *report, struct hg_buf *out)
{
    static const char *const LABELS[HG_STATUSES] = {"PASS", "FAIL", "IGNORED", "SKIPPED", "ERROR"};

    hg_buf_str(out, "hostguard " HG_VERSION " - ");
    text_escaped(out, report->root, "");
    hg_buf_str(out, "\n\n");
    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];

        padded(out, LABELS[result->status], 9);
        padded(out, hg_rules[i].id, 7);
        padded(out, hg_severity_name(hg_rules[i].severity), 10);
        hg_buf_str(out, hg_rules[i].title);
        hg_buf_str(out, "\n");
        text_list(out, "           - ", &result->evidence);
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

void hg_report_markdown(const struct hg_report *report, struct hg_buf *out)
{
    hg_buf_str(out, "## hostguard " HG_VERSION ": ");
    markdown_code(out, report->root);
    hg_buf_str(out, "\n\n");
    text_score(out, report);
    if (!hg_complete(report)) {
        hg_buf_str(out, "\n");
        hg_buf_str(out, text_incomplete(report));
    }
    hg_buf_str(out, "\n| Rule | Severity | Status | Check |\n| --- | --- | --- | --- |\n");
    for (size_t i = 0; i < HG_RULES; i++) {
        const char *const cells[] = {hg_rules[i].id, hg_severity_name(hg_rules[i].severity),
                                     hg_status_name(report->results[i].status), hg_rules[i].title};

        for (size_t j = 0; j < sizeof(cells) / sizeof(cells[0]); j++) {
            hg_buf_str(out, j == 0 ? "| " : " | ");
            hg_buf_str(out, cells[j]);
        }
        hg_buf_str(out, " |\n");
    }
    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];

        if (result->evidence.len + result->errors.len == 0) {
            continue;
        }
        hg_buf_str(out, "\n### ");
        hg_buf_str(out, hg_rules[i].id);
        hg_buf_str(out, ": ");
        hg_buf_str(out, hg_rules[i].title);
        hg_buf_str(out, "\n\n");
        markdown_list(out, "- ", &result->evidence);
        markdown_list(out, "- Error: ", &result->errors);
        if (result->status == HG_FAIL) {
            hg_buf_str(out, "\n");
            hg_buf_str(out, hg_rules[i].fix);
            hg_buf_str(out, "\n");
        }
    }
}

/* --- JSON --- */

/* Length of the UTF-8 sequence at `text`, or 0 if it is not valid (RFC 3629, table 3-7). */
static size_t utf8_length(const unsigned char *text)
{
    unsigned char low = 0x80;
    unsigned char high = 0xBF;
    size_t len;

    if (text[0] < 0x80) {
        return 1;
    }
    if (text[0] >= 0xC2 && text[0] <= 0xDF) {
        len = 2;
    } else if (text[0] >= 0xE0 && text[0] <= 0xEF) {
        len = 3;
        low = text[0] == 0xE0 ? 0xA0 : low;   /* overlong */
        high = text[0] == 0xED ? 0x9F : high; /* surrogates */
    } else if (text[0] >= 0xF0 && text[0] <= 0xF4) {
        len = 4;
        low = text[0] == 0xF0 ? 0x90 : low;   /* overlong */
        high = text[0] == 0xF4 ? 0x8F : high; /* above U+10FFFF */
    } else {
        return 0;
    }
    /* The NUL at the end is never a continuation byte, so this stops there. */
    for (size_t i = 1; i < len; i++) {
        if (text[i] < low || text[i] > high) {
            return 0;
        }
        low = 0x80;
        high = 0xBF;
    }
    return len;
}

void hg_json_string(struct hg_buf *out, const char *text)
{
    const unsigned char *cursor = (const unsigned char *)text;

    hg_buf_str(out, "\"");
    while (*cursor != '\0') {
        size_t len = utf8_length(cursor);

        if (len == 0) {
            hg_buf_str(out, "\\ufffd");
            len = 1;
        } else if (*cursor == '"' || *cursor == '\\') {
            hg_buf_str(out, "\\");
            hg_buf_add(out, (const char *)cursor, 1);
        } else if (*cursor < 0x20 || *cursor == 0x7F || (*cursor == 0xC2 && cursor[1] < 0xA0)) {
            /* C0 and C1 controls; those of C1 have two bytes, and the second is the code. */
            unsigned char code = cursor[len - 1];
            char escape[6] = {'\\', 'u', '0', '0', HEX[code >> 4], HEX[code & 0x0F]};

            hg_buf_add(out, escape, sizeof(escape));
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
    for (size_t i = 0; i < list->len && i < HG_SHOWN; i++) {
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

void hg_report_json(const struct hg_report *report, struct hg_buf *out)
{
    hg_buf_str(out, "{\n  \"schema_version\": 1,\n  \"tool\": \"hostguard\"");
    json_field(out, ",\n  \"tool_version\": ", HG_VERSION);
    json_field(out, ",\n  \"root\": ", report->root);
    hg_buf_str(out, ",\n  \"score\": ");
    hg_buf_uint(out, hg_score(report));
    hg_buf_str(out, hg_complete(report) ? ",\n  \"complete\": true" : ",\n  \"complete\": false");
    hg_buf_str(out, ",\n  \"summary\": {");
    for (size_t i = 0; i < HG_STATUSES; i++) {
        json_field(out, i == 0 ? "" : ", ", hg_status_name((enum hg_status)i));
        hg_buf_str(out, ": ");
        hg_buf_uint(out, hg_count(report, (enum hg_status)i));
    }
    hg_buf_str(out, "},\n  \"rules\": [");
    for (size_t i = 0; i < HG_RULES; i++) {
        const struct hg_result *result = &report->results[i];

        json_field(out, i == 0 ? "\n    {\n      \"id\": " : ",\n    {\n      \"id\": ",
                   hg_rules[i].id);
        json_field(out, ",\n      \"severity\": ", hg_severity_name(hg_rules[i].severity));
        json_field(out, ",\n      \"status\": ", hg_status_name(result->status));
        json_field(out, ",\n      \"title\": ", hg_rules[i].title);
        json_field(out, ",\n      \"fix\": ", hg_rules[i].fix);
        json_list(out, "evidence", &result->evidence);
        json_list(out, "errors", &result->errors);
        hg_buf_str(out, "\n    }");
    }
    hg_buf_str(out, "\n  ]\n}\n");
}
