#include <stdlib.h>
#include <string.h>

#include "baseline.h"
#include "report.h"
#include "test.h"

/* What it reads: "HG001 text|text" for each rule with findings, or "line: problem". */
static void check_parse(const char *text, size_t len, const char *expected, int line)
{
    struct hg_baseline baseline = {0};
    struct hg_buf got = {0};
    size_t at = 0;
    const char *why = hg_baseline_parse(&baseline, text, len, &at);

    hg_buf_str(&got, "");
    if (why != NULL) {
        hg_buf_uint(&got, at);
        hg_buf_str(&got, ": ");
        hg_buf_str(&got, why);
    }
    for (size_t i = 0; why == NULL && i < HG_RULES; i++) {
        if (baseline.known[i].len > 0) {
            char *known = test_join(&baseline.known[i]);

            hg_buf_str(&got, got.len == 0 ? "" : " ");
            hg_buf_str(&got, hg_rules[i].id);
            hg_buf_str(&got, " ");
            hg_buf_str(&got, known);
            free(known);
        }
    }
    test_text(got.data, expected, __FILE__, line);
    hg_buf_free(&got);
    hg_baseline_free(&baseline);
}

#define PARSE(text, expected) check_parse(text, sizeof(text) - 1, expected, __LINE__)
#define HEAD "{\"schema_version\": 1, \"tool\": \"hostguard\", "
#define RULES(rules) HEAD "\"rules\": [" rules "]}"
#define RULE(id, evidence) "{\"id\": \"" id "\", \"evidence\": [" evidence "]}"
#define TEXT(text) RULES(RULE("HG001", text))
#define NOT_JSON "1: not valid JSON"
#define NOT_REPORT "1: not a JSON report of hostguard"

static void test_reports(void)
{
    PARSE(RULES(""), "");
    PARSE(RULES(RULE("HG001", "")), "");
    PARSE(RULES(RULE("HG002", "\"b\", \"a\", \"b\"") "," RULE("HG001", "\"c\"")),
          "HG001 c HG002 a|b");
    PARSE(" {\"tool\":\"hostguard\",\t\"rules\":[\r\n{\"evidence\":[\"a\"],\"errors\":[\"x\"],"
          "\"baseline\":[\"b\"],\"id\":\"HG003\"}],\"schema_version\":1}\n", "HG003 a|b");
    /* What does not matter here only has to be JSON. */
    PARSE(HEAD "\"a\": {\"b\": [{}, [], -0.5e+3, 0, 1E9, true, false, null, \"\"]}, "
               "\"rules\": []}", "");

    PARSE("", "1: empty");
    PARSE("null", NOT_REPORT);
    PARSE("[]", NOT_REPORT);
    PARSE("{}", NOT_REPORT);
    PARSE(HEAD "\"a\": 1}", NOT_REPORT);
    PARSE("{\"tool\": \"hostguard\", \"rules\": []}", NOT_REPORT);
    PARSE("{\"schema_version\": 1, \"rules\": []}", NOT_REPORT);
    PARSE("{\"version\": \"2.1.0\", \"runs\": []}", NOT_REPORT);
    PARSE("{\"schema_version\": 1, \"tool\": \"compose-guard\", \"rules\": []}", NOT_REPORT);
    PARSE("{\"schema_version\": 2, \"tool\"", "1: a schema_version that is not supported");
    PARSE("{\"schema_version\": \"1\"}", NOT_JSON);
    PARSE(HEAD "\"rules\": {}}", NOT_REPORT);
    PARSE(RULES("1"), NOT_REPORT);
    PARSE(RULES("{}"), NOT_REPORT);
    PARSE(RULES("{\"id\": \"HG001\"}"), NOT_REPORT);
    PARSE(RULES("{\"evidence\": []}"), NOT_REPORT);
    PARSE(RULES("{\"id\": \"HG001\", \"evidence\": \"a\"}"), NOT_REPORT);
    PARSE(TEXT("1"), NOT_REPORT);
    PARSE(TEXT("[\"a\"]"), NOT_REPORT);
    PARSE(RULES("\n" RULE("HG099", "")), "2: a rule that this version does not have");
    PARSE(RULES(RULE("HG00", "")), "1: a rule that this version does not have");
    PARSE(RULES(RULE("HG001", "") "," RULE("HG001", "\"a\"")), "1: the same rule twice");
    PARSE(HEAD "\"rules\": [], \"rules\": []}", "1: the same key twice");
    PARSE(HEAD "\"tool\": \"hostguard\"}", "1: the same key twice");
    PARSE(HEAD "\"schema_version\": 1}", "1: the same key twice");
    PARSE(RULES("{\"id\": \"HG001\", \"\\u0069d\": \"HG002\", \"evidence\": []}"),
          "1: the same key twice");
    PARSE(RULES("{\"id\": \"HG001\", \"evidence\": [], \"evidence\": [\"a\"]}"),
          "1: the same key twice");
    PARSE(RULES("{\"id\": \"HG001\", \"baseline\": [], \"baseline\": [\"a\"]}"),
          "1: the same key twice");
}

static void test_json(void)
{
    PARSE(TEXT("\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u20AC\\ud83d\\udd12\""),
          "HG001 \"\\/\b\f\n\r\tA\xC3\xA9\xE2\x82\xAC\xF0\x9F\x94\x92");
    PARSE(TEXT("\"\xC3\xA9\xF0\x9F\x94\x92\""), "HG001 \xC3\xA9\xF0\x9F\x94\x92");
    /* It stands for a byte that is lost, so it is no finding in particular. */
    PARSE(TEXT("\"a\\ufffd\", \"b\", \"\xEF\xBF\xBD\""), "HG001 b");

    PARSE(TEXT("\"\\u0000\""), NOT_JSON);
    PARSE(TEXT("\"\\ud83d\""), NOT_JSON);
    PARSE(TEXT("\"\\ud83d\\u0041\""), NOT_JSON);
    PARSE(TEXT("\"\\ud83d\\ue000\""), NOT_JSON);
    PARSE(TEXT("\"\\ud83dxxdd12\""), NOT_JSON);
    PARSE(TEXT("\"\\udd12\""), NOT_JSON);
    PARSE(TEXT("\"\\u00g0\""), NOT_JSON);
    PARSE(TEXT("\"\\x41\""), NOT_JSON);
    PARSE(TEXT("\"a\nb\""), NOT_JSON);
    PARSE(TEXT("\"a\0b\""), NOT_JSON);
    PARSE(TEXT("\"\xFF\""), "1: not valid UTF-8");
    PARSE(TEXT("\"\xC0\xAF\""), "1: not valid UTF-8");
    PARSE(TEXT("\"\xED\xA0\x80\""), "1: not valid UTF-8");
    PARSE("\xEF\xBB\xBF" RULES(""), NOT_REPORT); /* a byte order mark */
    PARSE(TEXT("\"a\","), NOT_REPORT);
    PARSE(TEXT("\"a\" \"b\""), NOT_JSON);
    PARSE(HEAD "}", NOT_JSON);
    PARSE(RULES("") " x", NOT_JSON);
    PARSE(RULES("") RULES(""), NOT_JSON);
    PARSE(RULES("") "\0", NOT_JSON);
    PARSE(HEAD "\"a\" 1}", NOT_JSON);
    PARSE(HEAD "a: 1}", NOT_JSON);

    /* What stops at any byte is never a report. */
    {
        static const char WHOLE[] = TEXT("\"\\ud83d\\udd12\xC3\xA9\"");

        for (size_t len = 0; len < sizeof(WHOLE) - 1; len++) {
            struct hg_baseline baseline = {0};
            char *cut = hg_resize(NULL, len == 0 ? 1 : len, 1); /* nothing after the last one */
            size_t line;

            memcpy(cut, WHOLE, len);
            CHECK(hg_baseline_parse(&baseline, cut, len, &line) != NULL);
            hg_baseline_free(&baseline);
            free(cut);
        }
    }
    {
        static const char *const PLAIN[] = {"01", "-", "1.", ".5", "1e", "+1", "1e+", "--1", "0x1",
                                            "tru", "nulll", "NaN", "1.5.2", "True"};

        for (size_t i = 0; i < sizeof(PLAIN) / sizeof(PLAIN[0]); i++) {
            struct hg_buf text = {0};

            hg_buf_str(&text, HEAD "\"a\": ");
            hg_buf_str(&text, PLAIN[i]);
            hg_buf_str(&text, ", \"rules\": []}");
            check_parse(text.data, text.len, NOT_JSON, __LINE__);
            hg_buf_free(&text);
        }
    }
}

/* `before`, `count` times `piece` and then `after`. */
static void check_repeated(const char *before, const char *piece, size_t count, const char *after,
                           const char *expected, int line)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, before);
    for (size_t i = 0; i < count; i++) {
        hg_buf_str(&text, piece);
    }
    hg_buf_str(&text, after);
    check_parse(text.data, text.len, expected, line);
    hg_buf_free(&text);
}

static void test_limits(void)
{
    static const char START[] = HEAD "\"rules\": [{\"id\": \"HG001\", \"evidence\": [";

    check_repeated("", "[", 1000000, "", NOT_REPORT, __LINE__);
    check_repeated(HEAD "\"a\": ", "[", 1000000, "", "1: nested too deep", __LINE__);
    check_repeated(HEAD "\"a\": ", "{\"b\":", 1000000, "", "1: nested too deep", __LINE__);
    check_repeated(HEAD "\"a\": ", "[", 15, "", NOT_JSON, __LINE__);
    check_repeated(HEAD "\"a\": ", "[", 16, "", "1: nested too deep", __LINE__);
    check_repeated(START, "\"a\",", 2 * HG_LISTED - 1, "\"a\"]}]}", "HG001 a", __LINE__);
    check_repeated(START, "\"a\",", 2 * HG_LISTED, "\"a\"]}]}",
                   "1: too many findings in one rule", __LINE__);
}

/* The findings of a report with `evidence`, as "path:line problem;...", against `known`. */
static void check_apply(const struct hg_place *places, const char *const *problems, size_t len,
                        const char *known, enum hg_status status, const char *expected, int line)
{
    struct hg_report report = {.root = "/"};
    struct hg_baseline baseline = {0};
    struct hg_result *result = &report.results[HG_SUDOERS];
    struct hg_buf got = {0};
    char *parts[2];

    while (*known != '\0') {
        size_t part = strcspn(known, "|");

        hg_list_add(&baseline.known[HG_SUDOERS], known, part);
        known += part + (known[part] == '|' ? 1U : 0U);
    }
    hg_list_sort(&baseline.known[HG_SUDOERS]);
    for (size_t i = 0; i < len; i++) {
        hg_find_at(&result->evidence, places[i], problems[i]);
    }
    hg_settle(result, true);
    hg_baseline_apply(&baseline, &report);
    test_number(result->status, status, __FILE__, line);
    parts[0] = test_texts(&result->evidence);
    parts[1] = test_texts(&result->known);
    hg_buf_str(&got, parts[0]);
    hg_buf_str(&got, "=");
    hg_buf_str(&got, parts[1]);
    test_text(got.data, expected, __FILE__, line);
    free(parts[0]);
    free(parts[1]);
    hg_buf_free(&got);
    hg_baseline_free(&baseline);
    hg_report_free(&report);
}

#define COUNT(list) (sizeof(list) / sizeof((list)[0]))
#define APPLY(places, problems, known, status, expected)                                          \
    check_apply(places, problems, COUNT(places), known, status, expected, __LINE__)

static void test_apply(void)
{
    static const struct hg_place ONE[] = {{"/s", 5}};
    static const struct hg_place TWO[] = {{"/s", 5}, {"/s", 7}};
    static const struct hg_place FILES[] = {{"/s", 0}, {"/s:5", 0}};
    static const char *const SAME[] = {"p", "p"};
    static const char *const MIXED[] = {"p", "q"};
    struct hg_report report = {.root = "/"};
    struct hg_baseline baseline = {0};

    APPLY(ONE, SAME, "", HG_FAIL, "/s:5: p=");
    APPLY(ONE, SAME, "/s:5: p", HG_BASELINE, "=/s:5: p");
    APPLY(ONE, SAME, "/s:99: p", HG_BASELINE, "=/s:5: p"); /* it moved */
    APPLY(ONE, SAME, "/s:5: q|/s: p|/s:: p|/s:5x: p|/sx5: p|/t:5: p|/s:5: pp|/s:-5: p",
          HG_FAIL, "/s:5: p=");
    /* Each one is for one line, and the one that did not move comes first. */
    APPLY(TWO, SAME, "/s:5: p", HG_FAIL, "/s:7: p=/s:5: p");
    APPLY(TWO, SAME, "/s:7: p", HG_FAIL, "/s:5: p=/s:7: p");
    APPLY(TWO, SAME, "/s:1: p", HG_FAIL, "/s:7: p=/s:5: p");
    APPLY(TWO, SAME, "/s:7: p|/s:9: p", HG_BASELINE, "=/s:5: p|/s:7: p");
    APPLY(TWO, MIXED, "/s:7: p|/s:5: q", HG_BASELINE, "=/s:5: p|/s:7: q");
    APPLY(TWO, MIXED, "/s:7: q", HG_FAIL, "/s:5: p=/s:7: q");
    /* Without a line there is nothing that can move. */
    APPLY(FILES, SAME, "/s:5: p", HG_FAIL, "/s: p=/s:5: p");
    APPLY(FILES, SAME, "/s:6: p", HG_FAIL, "/s: p|/s:5: p=");

    /* An error is never in a baseline, and a finding only counts for its own rule. */
    hg_list_add(&baseline.known[0], "/a: b", 5);
    hg_list_add(&baseline.known[0], "/e: x", 5);
    hg_find_at(&report.results[0].evidence, (struct hg_place){"/a", 0}, "b");
    hg_find_at(&report.results[0].errors, (struct hg_place){"/e", 0}, "x");
    hg_find_at(&report.results[1].evidence, (struct hg_place){"/a", 0}, "b");
    for (size_t i = 0; i < HG_RULES; i++) {
        hg_settle(&report.results[i], i < 2);
    }
    hg_baseline_apply(&baseline, &report);
    CHECK_NUMBER(report.results[0].status, HG_ERROR);
    CHECK_NUMBER(report.results[0].errors.len, 1);
    CHECK_NUMBER(report.results[1].status, HG_FAIL);
    CHECK(!hg_complete(&report));
    hg_findings_free(&report.results[0].errors);
    report.results[0].status = HG_BASELINE;
    hg_drop(&report.results[1], HG_IGNORED);
    CHECK(hg_complete(&report)); /* it did audit something */
    CHECK(!hg_failed_at(&report, HG_LOW));
    CHECK_NUMBER(hg_score(&report), 100);
    hg_drop(&report.results[0], HG_IGNORED);
    CHECK_NUMBER(report.results[0].known.len, 0);
    hg_baseline_free(&baseline);
    hg_report_free(&report);
}

/* A line with 60,000 digits is none: to compare many of them with each finding took minutes. */
static void test_long_lines(void)
{
    struct hg_report report = {.root = "/"};
    struct hg_baseline baseline = {0};
    struct hg_result *result = &report.results[HG_SUDOERS];
    struct hg_buf text = {0};

    hg_buf_str(&text, "/s:");
    for (size_t i = 0; i < 6000; i++) {
        hg_buf_str(&text, "1234567890");
    }
    hg_buf_str(&text, ": p");
    for (size_t i = 0; i < 250; i++) {
        text.data[3 + i] = '9';
        hg_list_add(&baseline.known[HG_SUDOERS], text.data, text.len);
    }
    hg_list_add(&baseline.known[HG_SUDOERS], "/s:18446744073709551615: p", 26);
    hg_list_sort(&baseline.known[HG_SUDOERS]);
    for (size_t i = 1; i <= 4000; i++) {
        hg_find_at(&result->evidence, (struct hg_place){"/s", i}, "p");
    }
    hg_settle(result, true);
    hg_baseline_apply(&baseline, &report);
    CHECK_NUMBER(result->known.len, 1);
    CHECK_NUMBER(result->evidence.len, 3999);
    hg_buf_free(&text);
    hg_baseline_free(&baseline);
    hg_report_free(&report);
}

/* What the JSON report writes is what the parser reads, whatever bytes the names have. */
static void test_round_trip(void)
{
    static const char *const NAMES[] = {"a", "a\"b\\c\n\x1b\x7f", "\xC3\xA9\xF0\x9F\x94\x92",
                                        "\xE2\x80\xAE|", "a\xFF"};
    struct hg_report report = {.root = "/\xFF\""};
    struct hg_baseline baseline = {0};
    struct hg_buf json = {0};
    size_t line;

    for (size_t i = 0; i < COUNT(NAMES); i++) {
        hg_find_at(&report.results[HG_WORLD_WRITABLE].evidence, (struct hg_place){NAMES[i], 0},
                   "x");
    }
    for (size_t i = 0; i < HG_RULES; i++) {
        hg_settle(&report.results[i], true);
    }
    hg_report_json(&report, &json);
    CHECK(hg_baseline_parse(&baseline, json.data, json.len, &line) == NULL);
    hg_baseline_apply(&baseline, &report);
    /* The last one could be any other file with a bad byte there. */
    CHECK_NUMBER(report.results[HG_WORLD_WRITABLE].evidence.len, 1);
    CHECK_TEXT(report.results[HG_WORLD_WRITABLE].evidence.items[0].text, "a\xFF: x");
    CHECK_NUMBER(report.results[HG_WORLD_WRITABLE].known.len, COUNT(NAMES) - 1);
    hg_baseline_free(&baseline);
    hg_buf_free(&json);
    hg_report_free(&report);
}

void test_baseline(void)
{
    test_reports();
    test_json();
    test_limits();
    test_apply();
    test_long_lines();
    test_round_trip();
}
