#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "baseline.h"
#include "report.h"

#define EXIT_FINDINGS 1
#define EXIT_USAGE 2
#define MAX_BASELINE ((size_t)16 * 1024 * 1024)

static const char USAGE[] =
    "Usage: hostguard [options]\n"
    "\n"
    "Read-only hardening audit of a Linux system. Run it as root to read everything.\n"
    "\n"
    "  --root <dir>            Audit the system tree in <dir> instead of the running one\n"
    "  --format <format>       text, json, markdown, sarif or html (default: text)\n"
    "  --fail-on <severity>    none, low, medium, high or critical (default: high)\n"
    "  --allow-listen <port>   Port that may listen on every interface, as tcp/22 or udp/53;\n"
    "                          can be repeated\n"
    "  --profile <profile>     server, container or workstation (default: server)\n"
    "  --only <rule>[,<rule>]  Run only these rules, as HG005 or HG005,HG007; can be repeated\n"
    "  --ignore <rule>         Accept the risk of a rule, as HG008; can be repeated\n"
    "  --baseline <file>       Accept the findings of an earlier report in JSON: only new ones\n"
    "                          count for --fail-on and the score\n"
    "  --explain <rule>        Show why a rule matters and how to fix it, and exit\n"
    "  --list-rules            Show the rules and exit\n"
    "  --version               Show the version and exit\n"
    "  --help                  Show this help and exit\n"
    "\n"
    "Exit codes: 0 nothing at the --fail-on severity or above, 1 something is, 2 wrong usage\n"
    "or baseline, 3 the audit is incomplete.\n";

typedef void report_function(const struct hg_report *report, struct hg_buf *out);

static const struct {
    const char *name;
    report_function *report;
} FORMATS[] = {
    {"text", hg_report_text},
    {"json", hg_report_json},
    {"markdown", hg_report_markdown},
    {"sarif", hg_report_sarif},
    {"html", hg_report_html},
};

struct arguments {
    const char *root;
    const char *baseline; /* NULL without one */
    const struct hg_rule *explain;
    report_function *format;
    bool can_fail;
    enum hg_severity threshold;
    struct hg_port *allowed;
    size_t allowed_cap;
    struct hg_options options;
};

/* `argument` can come from a script, so nothing of it is printed as it is. */
static int usage_error(const char *problem, const char *argument)
{
    struct hg_buf text = {0};

    hg_json_string(&text, argument);
    fprintf(stderr, "hostguard: %s: %s\nTry 'hostguard --help'.\n", problem, text.data);
    hg_buf_free(&text);
    return EXIT_USAGE;
}

static bool parse_port(const char *text, struct hg_port *port)
{
    unsigned long number = 0;

    if (strncmp(text, "tcp/", 4) == 0) {
        port->proto = HG_TCP;
    } else if (strncmp(text, "udp/", 4) == 0) {
        port->proto = HG_UDP;
    } else {
        return false;
    }
    for (text += 4; *text != '\0'; text++) {
        if (*text < '0' || *text > '9') {
            return false;
        }
        number = number * 10 + (unsigned long)(*text - '0');
        if (number > UINT16_MAX) {
            return false;
        }
    }
    port->number = (uint16_t)number;
    return number > 0;
}

/* A list as "HG005,HG007". An empty name is not one, so an empty list never means every rule. */
static int set_only(struct hg_options *options, const char *list)
{
    for (;;) {
        size_t len = strcspn(list, ",");
        char *id = hg_copy(list, len);
        size_t index = 0;
        int code = hg_rule_find(id, &index) ? 0 : usage_error("unknown rule", id);

        free(id);
        if (code != 0) {
            return code;
        }
        options->has_only = true;
        options->only[index] = true;
        if (list[len] == '\0') {
            return 0;
        }
        list += len + 1;
    }
}

/* Returns 0 or an exit code. */
static int set_option(struct arguments *arguments, const char *name, const char *value)
{
    if (strcmp(name, "--root") == 0) {
        arguments->root = value;
        return *value == '\0' ? usage_error("empty directory", name) : 0;
    }
    if (strcmp(name, "--baseline") == 0) {
        arguments->baseline = value;
        return *value == '\0' ? usage_error("empty file name", name) : 0;
    }
    if (strcmp(name, "--format") == 0) {
        for (size_t i = 0; i < sizeof(FORMATS) / sizeof(FORMATS[0]); i++) {
            if (strcmp(value, FORMATS[i].name) == 0) {
                arguments->format = FORMATS[i].report;
                return 0;
            }
        }
        return usage_error("unknown format", value);
    }
    if (strcmp(name, "--fail-on") == 0) {
        arguments->can_fail = strcmp(value, "none") != 0;
        return !arguments->can_fail || hg_severity_parse(value, &arguments->threshold)
                   ? 0
                   : usage_error("unknown severity", value);
    }
    if (strcmp(name, "--profile") == 0) {
        return hg_profile_parse(value, &arguments->options.profile)
                   ? 0
                   : usage_error("unknown profile", value);
    }
    if (strcmp(name, "--allow-listen") == 0) {
        struct hg_port port;

        if (!parse_port(value, &port)) {
            return usage_error("not a port like tcp/22", value);
        }
        arguments->allowed = hg_grow(arguments->allowed, arguments->options.allowed_len,
                                     &arguments->allowed_cap, sizeof(*arguments->allowed));
        arguments->allowed[arguments->options.allowed_len++] = port;
        return 0;
    }
    if (strcmp(name, "--explain") == 0) {
        size_t index = 0;

        if (!hg_rule_find(value, &index)) {
            return usage_error("unknown rule", value);
        }
        arguments->explain = &hg_rules[index];
        return 0;
    }
    if (strcmp(name, "--only") == 0) {
        return set_only(&arguments->options, value);
    }
    if (strcmp(name, "--ignore") == 0) {
        size_t index = 0;

        if (!hg_rule_find(value, &index)) {
            return usage_error("unknown rule", value);
        }
        arguments->options.ignored[index] = true;
        return 0;
    }
    return usage_error("unknown option", name);
}

static bool takes_value(const char *name)
{
    static const char *const NAMES[] = {"--root", "--format", "--fail-on", "--allow-listen",
                                        "--only", "--ignore", "--baseline", "--profile",
                                        "--explain"};

    for (size_t i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++) {
        if (strcmp(name, NAMES[i]) == 0) {
            return true;
        }
    }
    return false;
}

/* Accepts `--name value` and `--name=value`. */
static int parse_arguments(int argc, char **argv, struct arguments *arguments)
{
    for (int i = 1; i < argc; i++) {
        size_t len = strncmp(argv[i], "--", 2) == 0 ? strcspn(argv[i], "=") : strlen(argv[i]);
        const char *value = argv[i][len] == '=' ? argv[i] + len + 1 : NULL;
        char *name = hg_copy(argv[i], len);
        int code;

        if (!takes_value(name)) {
            code = usage_error("unknown option", argv[i]);
        } else if (value == NULL && i + 1 == argc) {
            code = usage_error("missing value", name);
        } else {
            code = set_option(arguments, name, value != NULL ? value : argv[++i]);
        }
        free(name);
        if (code != 0) {
            return code;
        }
    }
    return 0;
}

static int print(const char *text, size_t len)
{
    if (fwrite(text, 1, len, stdout) != len || fflush(stdout) != 0) {
        fprintf(stderr, "hostguard: could not write the report: %s\n", strerror(errno));
        return HG_EXIT_INCOMPLETE;
    }
    return 0;
}

static int list_rules(void)
{
    struct hg_buf text = {0};
    int code;

    for (size_t i = 0; i < HG_RULES; i++) {
        hg_buf_str(&text, hg_rules[i].id);
        hg_buf_str(&text, "\t");
        hg_buf_str(&text, hg_severity_name(hg_rules[i].severity));
        hg_buf_str(&text, "\t");
        hg_buf_str(&text, hg_rules[i].title);
        hg_buf_str(&text, "\n");
    }
    code = print(text.data, text.len);
    hg_buf_free(&text);
    return code;
}

static int explain(const struct hg_rule *rule)
{
    struct hg_buf text = {0};
    int code;

    hg_explain(rule, &text);
    code = print(text.data, text.len);
    hg_buf_free(&text);
    return code;
}

/* Returns 0 or an exit code. Nothing of the file is printed, as it may be any file. */
static int read_baseline(const char *path, struct hg_baseline *baseline)
{
    struct hg_buf text = {0};
    size_t line = 0;
    const char *why = hg_file_read(path, MAX_BASELINE, &text);

    if (why == NULL) {
        why = hg_baseline_parse(baseline, text.data, text.len, &line);
    }
    hg_buf_free(&text);
    if (why == NULL) {
        return 0;
    }
    fputs("hostguard: could not use the --baseline file: ", stderr);
    if (line > 0) {
        fprintf(stderr, "line %zu: ", line);
    }
    fprintf(stderr, "%s\n", why);
    return EXIT_USAGE;
}

static int run(const struct arguments *arguments, const struct hg_baseline *baseline)
{
    struct hg_report report = {.root = arguments->root};
    struct hg_root root;
    struct hg_buf text = {0};
    int code;

    if (hg_root_open(&root, arguments->root) != HG_IO_OK) {
        fprintf(stderr, "hostguard: could not open the --root directory: %s\n", root.why);
        return EXIT_USAGE;
    }
    hg_audit(&root, &arguments->options, &report);
    hg_root_close(&root);
    if (arguments->baseline != NULL) {
        hg_baseline_apply(baseline, &report);
    }
    arguments->format(&report, &text);
    code = print(text.data, text.len);
    if (code == 0 && arguments->can_fail && hg_failed_at(&report, arguments->threshold)) {
        code = EXIT_FINDINGS;
    } else if (!hg_complete(&report)) {
        code = HG_EXIT_INCOMPLETE;
    }
    hg_buf_free(&text);
    hg_report_free(&report);
    return code;
}

int main(int argc, char **argv)
{
    struct arguments arguments = {
        .format = hg_report_text,
        .can_fail = true,
        .threshold = HG_HIGH,
    };
    struct hg_baseline baseline = {0};
    int code;

    /* These three win over anything else in the command line. */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0) {
            return print(USAGE, sizeof(USAGE) - 1);
        }
        if (strcmp(argv[i], "--version") == 0) {
            return print("hostguard " HG_VERSION "\n", sizeof("hostguard " HG_VERSION "\n") - 1);
        }
        if (strcmp(argv[i], "--list-rules") == 0) {
            return list_rules();
        }
    }
    code = parse_arguments(argc, argv, &arguments);
    if (code == 0 && arguments.explain != NULL) { /* in place of the audit */
        free(arguments.allowed);
        return explain(arguments.explain);
    }
    if (code == 0 && arguments.baseline != NULL) {
        code = read_baseline(arguments.baseline, &baseline);
    }
    if (code == 0) {
        arguments.options.live = arguments.root == NULL;
        arguments.root = arguments.options.live ? "/" : arguments.root;
        arguments.options.allowed = arguments.allowed;
        code = run(&arguments, &baseline);
    }
    hg_baseline_free(&baseline);
    free(arguments.allowed);
    return code;
}
