#include "baseline.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "report.h"
#include "utf8.h"

#define MAX_NESTING 16U /* a report has 4 */
/* The new ones and the ones that were already in the baseline of that report. */
#define MAX_KNOWN ((size_t)2 * HG_LISTED)

static const char NOT_JSON[] = "not valid JSON";
static const char NOT_REPORT[] = "not a JSON report of hostguard";

/* --- JSON (RFC 8259) --- */

struct parser {
    const char *cursor;
    const char *end;
    unsigned nesting;
    const char *why;
};

/* Reads one value. `key` is its name in an object, or NULL in an array. */
typedef bool reader(struct parser *parser, void *ctx, const char *key);

static bool fail(struct parser *parser, const char *why)
{
    parser->why = why;
    return false;
}

static void skip_blanks(struct parser *parser)
{
    while (parser->cursor < parser->end &&
           (*parser->cursor == ' ' || *parser->cursor == '\t' || *parser->cursor == '\n' ||
            *parser->cursor == '\r')) {
        parser->cursor++;
    }
}

/* Goes over the blanks and then over `c`, if it is there. */
static bool take(struct parser *parser, char c)
{
    skip_blanks(parser);
    if (parser->cursor == parser->end || *parser->cursor != c) {
        return false;
    }
    parser->cursor++;
    return true;
}

static bool read_unit(struct parser *parser, uint32_t *unit)
{
    *unit = 0;
    for (int i = 0; i < 4; i++) {
        char c = parser->cursor < parser->end ? *parser->cursor : '\0';
        uint32_t digit;

        if (c >= '0' && c <= '9') {
            digit = (uint32_t)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = (uint32_t)(c - 'a') + 10;
        } else if (c >= 'A' && c <= 'F') {
            digit = (uint32_t)(c - 'A') + 10;
        } else {
            return fail(parser, NOT_JSON);
        }
        *unit = *unit * 16 + digit;
        parser->cursor++;
    }
    return true;
}

static void add_code(struct hg_buf *out, uint32_t code)
{
    unsigned char bytes[4];
    size_t len = code < 0x80 ? 1 : (code < 0x800 ? 2 : (code < 0x10000 ? 3 : 4));
    static const uint32_t LEADS[] = {0, 0, 0xC0, 0xE0, 0xF0};

    for (size_t i = len - 1; i > 0; i--) {
        bytes[i] = (unsigned char)(0x80U | (code & 0x3FU));
        code >>= 6;
    }
    bytes[0] = (unsigned char)(LEADS[len] | code);
    hg_buf_add(out, (const char *)bytes, len);
}

/* After `\u`. What is over U+FFFF has two of them. */
static bool read_code(struct parser *parser, struct hg_buf *out)
{
    uint32_t code;
    uint32_t low;

    if (!read_unit(parser, &code)) {
        return false;
    }
    if (code >= 0xD800 && code <= 0xDBFF) {
        if (parser->end - parser->cursor < 2 || memcmp(parser->cursor, "\\u", 2) != 0) {
            return fail(parser, NOT_JSON);
        }
        parser->cursor += 2;
        if (!read_unit(parser, &low)) {
            return false;
        }
        if (low < 0xDC00 || low > 0xDFFF) {
            return fail(parser, NOT_JSON);
        }
        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
    } else if (code == 0 || (code >= 0xDC00 && code <= 0xDFFF)) {
        return fail(parser, NOT_JSON); /* a NUL is valid, but it would hide what follows */
    }
    add_code(out, code);
    return true;
}

static bool read_escape(struct parser *parser, struct hg_buf *out)
{
    static const char NAMES[] = "\"\\/bfnrt";
    static const char VALUES[] = "\"\\/\b\f\n\r\t";
    char c = parser->cursor < parser->end ? *parser->cursor : '\0';
    const char *name = c == '\0' ? NULL : strchr(NAMES, c);

    if (c == 'u') {
        parser->cursor++;
        return read_code(parser, out);
    }
    if (name == NULL) {
        return fail(parser, NOT_JSON);
    }
    parser->cursor++;
    hg_buf_add(out, &VALUES[name - NAMES], 1);
    return true;
}

/* Adds the text to `out`, that is to be freed in any case. */
static bool read_string(struct parser *parser, struct hg_buf *out)
{
    if (!take(parser, '"')) {
        return fail(parser, NOT_JSON);
    }
    hg_buf_str(out, "");
    while (parser->cursor < parser->end) {
        const unsigned char *at = (const unsigned char *)parser->cursor;
        size_t len = hg_utf8_length(at, (size_t)(parser->end - parser->cursor));

        if (len == 0) {
            return fail(parser, "not valid UTF-8");
        }
        if (*at < 0x20) {
            return fail(parser, NOT_JSON);
        }
        parser->cursor += len;
        if (*at == '"') {
            return true;
        }
        if (*at != '\\') {
            hg_buf_add(out, (const char *)at, len);
        } else if (!read_escape(parser, out)) {
            return false;
        }
    }
    return fail(parser, NOT_JSON);
}

static bool enter(struct parser *parser)
{
    return ++parser->nesting <= MAX_NESTING || fail(parser, "nested too deep");
}

static bool read_array(struct parser *parser, reader *item, void *ctx)
{
    if (!take(parser, '[')) {
        return fail(parser, NOT_REPORT);
    }
    if (!enter(parser)) {
        return false;
    }
    if (!take(parser, ']')) {
        do {
            if (!item(parser, ctx, NULL)) {
                return false;
            }
        } while (take(parser, ','));
        if (!take(parser, ']')) {
            return fail(parser, NOT_JSON);
        }
    }
    parser->nesting--;
    return true;
}

static bool read_object(struct parser *parser, reader *member, void *ctx)
{
    if (!take(parser, '{')) {
        return fail(parser, NOT_REPORT);
    }
    if (!enter(parser)) {
        return false;
    }
    if (!take(parser, '}')) {
        do {
            struct hg_buf key = {0};
            bool ok = read_string(parser, &key);

            if (ok) {
                ok = take(parser, ':') ? member(parser, ctx, key.data) : fail(parser, NOT_JSON);
            }
            hg_buf_free(&key);
            if (!ok) {
                return false;
            }
        } while (take(parser, ','));
        if (!take(parser, '}')) {
            return fail(parser, NOT_JSON);
        }
    }
    parser->nesting--;
    return true;
}

static size_t digits(const char *text)
{
    return strspn(text, "0123456789");
}

static bool is_number(const char *text)
{
    text += *text == '-' ? 1 : 0;
    if (digits(text) == 0 || (*text == '0' && digits(text) > 1)) {
        return false;
    }
    text += digits(text);
    if (*text == '.') {
        text++;
        if (digits(text) == 0) {
            return false;
        }
        text += digits(text);
    }
    if (*text == 'e' || *text == 'E') {
        text++;
        text += *text == '-' || *text == '+' ? 1 : 0;
        if (digits(text) == 0) {
            return false;
        }
        text += digits(text);
    }
    return *text == '\0';
}

/* A number, true, false or null, as it is written. `out` is to be freed in any case. */
static bool read_plain(struct parser *parser, struct hg_buf *out)
{
    const char *start;

    skip_blanks(parser);
    start = parser->cursor;
    while (parser->cursor < parser->end &&
           ((*parser->cursor >= '0' && *parser->cursor <= '9') ||
            (*parser->cursor >= 'a' && *parser->cursor <= 'z') || *parser->cursor == 'E' ||
            *parser->cursor == '+' || *parser->cursor == '-' || *parser->cursor == '.')) {
        parser->cursor++;
    }
    hg_buf_add(out, start, (size_t)(parser->cursor - start));
    return strcmp(out->data, "true") == 0 || strcmp(out->data, "false") == 0 ||
           strcmp(out->data, "null") == 0 || is_number(out->data) || fail(parser, NOT_JSON);
}

/* Checks a value that does not matter here. The recursion is bounded by MAX_NESTING. */
static bool skip_value(struct parser *parser, void *ctx, const char *key)
{
    struct hg_buf text = {0};
    char c;
    bool ok;

    (void)key;
    skip_blanks(parser);
    c = parser->cursor < parser->end ? *parser->cursor : '\0';
    if (c == '{') {
        return read_object(parser, skip_value, ctx);
    }
    if (c == '[') {
        return read_array(parser, skip_value, ctx);
    }
    ok = c == '"' ? read_string(parser, &text) : read_plain(parser, &text);
    hg_buf_free(&text);
    return ok;
}

/* --- The report --- */

/* The keys that a report has to have. Another reader could take the other one of two equal keys. */
enum { VERSION = 1, TOOL = 2, RULES = 4, ID = 1, EVIDENCE = 2, BASELINE = 4 };

static bool once(struct parser *parser, unsigned *seen, unsigned key)
{
    if ((*seen & key) != 0) {
        return fail(parser, "the same key twice");
    }
    *seen |= key;
    return true;
}

struct rule {
    unsigned seen;
    size_t index;
    struct hg_list known;
};

static bool read_finding(struct parser *parser, void *ctx, const char *key)
{
    struct rule *rule = ctx;
    struct hg_buf text = {0};
    bool ok;

    (void)key;
    skip_blanks(parser);
    if (parser->cursor < parser->end && *parser->cursor != '"') {
        return fail(parser, NOT_REPORT);
    }
    ok = read_string(parser, &text);
    if (ok && rule->known.len == MAX_KNOWN) {
        ok = fail(parser, "too many findings in one rule");
    }
    /* U+FFFD stands for any byte that is not valid: it could be another file. */
    if (ok && strstr(text.data, "\xEF\xBF\xBD") == NULL) {
        hg_list_take(&rule->known, &text);
    }
    hg_buf_free(&text);
    return ok;
}

static bool read_member(struct parser *parser, void *ctx, const char *key)
{
    struct rule *rule = ctx;

    if (strcmp(key, "id") == 0) {
        struct hg_buf id = {0};
        bool ok = once(parser, &rule->seen, ID) && read_string(parser, &id);

        if (ok && !hg_rule_find(id.data, &rule->index)) {
            ok = fail(parser, "a rule that this version does not have");
        }
        hg_buf_free(&id);
        return ok;
    }
    if (strcmp(key, "evidence") == 0) {
        return once(parser, &rule->seen, EVIDENCE) && read_array(parser, read_finding, rule);
    }
    if (strcmp(key, "baseline") == 0) { /* from a report that had a baseline too */
        return once(parser, &rule->seen, BASELINE) && read_array(parser, read_finding, rule);
    }
    return skip_value(parser, NULL, key);
}

struct report {
    unsigned seen;
    bool rules[HG_RULES];
    struct hg_baseline *baseline;
};

static bool read_rule(struct parser *parser, void *ctx, const char *key)
{
    struct report *report = ctx;
    struct rule rule = {0};
    bool ok = read_object(parser, read_member, &rule);

    (void)key;
    if (ok && (rule.seen & (ID | EVIDENCE)) != (ID | EVIDENCE)) {
        ok = fail(parser, NOT_REPORT);
    } else if (ok && report->rules[rule.index]) {
        ok = fail(parser, "the same rule twice");
    }
    if (!ok) {
        hg_list_free(&rule.known);
        return false;
    }
    report->rules[rule.index] = true;
    hg_list_sort(&rule.known);
    report->baseline->known[rule.index] = rule.known;
    return true;
}

static bool read_top(struct parser *parser, void *ctx, const char *key)
{
    struct report *report = ctx;
    struct hg_buf text = {0};
    bool ok;

    if (strcmp(key, "rules") == 0) {
        return once(parser, &report->seen, RULES) && read_array(parser, read_rule, report);
    }
    if (strcmp(key, "schema_version") == 0) {
        ok = once(parser, &report->seen, VERSION) && read_plain(parser, &text);
        if (ok && strcmp(text.data, "1") != 0) {
            ok = fail(parser, "a schema_version that is not supported");
        }
    } else if (strcmp(key, "tool") == 0) {
        ok = once(parser, &report->seen, TOOL) && read_string(parser, &text);
        if (ok && strcmp(text.data, "hostguard") != 0) {
            ok = fail(parser, NOT_REPORT);
        }
    } else {
        return skip_value(parser, NULL, key);
    }
    hg_buf_free(&text);
    return ok;
}

const char *hg_baseline_parse(struct hg_baseline *baseline, const char *text, size_t len,
                              size_t *line)
{
    struct report report = {.baseline = baseline};
    struct parser parser = {.cursor = text};
    bool ok;

    *line = 1;
    if (len == 0) { /* `text` may be NULL */
        return "empty";
    }
    parser.end = text + len;
    ok = read_object(&parser, read_top, &report);
    if (ok) {
        skip_blanks(&parser);
        ok = parser.cursor == parser.end || fail(&parser, NOT_JSON);
    }
    if (ok && report.seen != (VERSION | TOOL | RULES)) {
        ok = fail(&parser, NOT_REPORT);
    }
    for (const char *c = text; c < parser.cursor; c++) {
        *line += *c == '\n' ? 1U : 0U;
    }
    return ok ? NULL : parser.why;
}

/* --- Comparing --- */

static int compare(const void *left, const void *right)
{
    return strcmp(*(char *const *)left, *(char *const *)right);
}

/* `len` flags that are false. */
static bool *new_flags(size_t len)
{
    bool *flags = hg_resize(NULL, len, sizeof(*flags));

    memset(flags, 0, len * sizeof(*flags));
    return flags;
}

/* Of the number of a line: more digits than SIZE_MAX has would only take time. */
static size_t line_digits(const char *text)
{
    size_t len = 0;

    while (len < 20 && text[len] >= '0' && text[len] <= '9') {
        len++;
    }
    return len;
}

/* Looks for "path:line: problem" with any other line. */
static void find_moved(const struct hg_list *known, const struct hg_finding *finding, bool *used,
                       bool *accepted)
{
    struct hg_buf place = {0};
    size_t path = strlen(finding->path);
    const char *problem = finding->text;

    hg_place_text(&place, (struct hg_place){finding->path, finding->line});
    if (finding->line > 0 && strncmp(finding->text, place.data, place.len) == 0) {
        problem += place.len;
        for (size_t i = 0; i < known->len && !*accepted; i++) {
            const char *text = known->items[i];
            size_t len;

            if (used[i] || strncmp(text, finding->path, path) != 0 || text[path] != ':') {
                continue;
            }
            len = line_digits(text + path + 1);
            if (len > 0 && strcmp(text + path + 1 + len, problem) == 0) {
                used[i] = true;
                *accepted = true;
            }
        }
    }
    hg_buf_free(&place);
}

static void apply(const struct hg_list *known, struct hg_result *result)
{
    struct hg_findings *evidence = &result->evidence;
    bool *used;
    bool *accepted;

    if (known->len == 0 || evidence->len == 0) {
        return;
    }
    used = new_flags(known->len);
    accepted = new_flags(evidence->len);
    /* First the ones that did not move, so that no other line takes their place. */
    for (size_t i = 0; i < evidence->len; i++) {
        char *const *same = bsearch(&evidence->items[i].text, known->items, known->len,
                                    sizeof(*known->items), compare);

        if (same != NULL) {
            used[same - known->items] = true;
            accepted[i] = true;
        }
    }
    for (size_t i = 0; i < evidence->len; i++) {
        if (!accepted[i]) {
            find_moved(known, &evidence->items[i], used, &accepted[i]);
        }
    }
    hg_findings_move(evidence, accepted, &result->known);
    free(accepted);
    free(used);
    if (evidence->len == 0) {
        result->status = result->errors.len > 0 ? HG_ERROR : HG_BASELINE;
    }
}

void hg_baseline_apply(const struct hg_baseline *baseline, struct hg_report *report)
{
    report->has_baseline = true;
    for (size_t i = 0; i < HG_RULES; i++) {
        apply(&baseline->known[i], &report->results[i]);
    }
}

void hg_baseline_free(struct hg_baseline *baseline)
{
    for (size_t i = 0; i < HG_RULES; i++) {
        hg_list_free(&baseline->known[i]);
    }
}
