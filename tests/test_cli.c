#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fs.h"
#include "report.h"
#include "test.h"

static const char *program;

#define MAX_ARGUMENTS 48

struct run {
    int code; /* -1 if a signal ended it */
    char *out;
    char *err;
};

/* `arguments` is split at the spaces. The output goes to `out_path`, or to a file of its own. */
static struct run run_program(const char *arguments, const char *out_path)
{
    struct run result = {.code = -1};
    char *argv[MAX_ARGUMENTS + 2] = {hg_copy(program, strlen(program))};
    size_t count = 1;
    int status = 0;
    pid_t child;

    while (*arguments != '\0' && count <= MAX_ARGUMENTS) {
        size_t len = strcspn(arguments, " ");

        argv[count++] = hg_copy(arguments, len);
        arguments += len + (arguments[len] == ' ' ? 1U : 0U);
    }
    fs_file("out", "");
    child = fork();
    if (child == 0) {
        int out = open(out_path != NULL ? out_path : "out", O_WRONLY);
        int err = open("err", O_WRONLY | O_CREAT | O_TRUNC, 0644);

        if (out < 0 || err < 0 || dup2(out, STDOUT_FILENO) < 0 || dup2(err, STDERR_FILENO) < 0) {
            _exit(98);
        }
        close(out);
        close(err);
        execv(argv[0], argv);
        _exit(98);
    }
    CHECK(child > 0 && waitpid(child, &status, 0) == child);
    result.code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    result.out = fs_read("out");
    result.err = fs_read("err");
    for (size_t i = 0; i < count; i++) {
        free(argv[i]);
    }
    return result;
}

static void free_run(struct run *result)
{
    free(result->out);
    free(result->err);
}

/* `out` and `err` have to start like this; "" means that there is nothing. */
static void check_run(const char *arguments, int code, const char *out, const char *err, int line)
{
    struct run result = run_program(arguments, NULL);

    test_number(result.code, code, __FILE__, line);
    if (out[0] != '\0' && strlen(result.out) > strlen(out)) {
        result.out[strlen(out)] = '\0';
    }
    if (err[0] != '\0' && strlen(result.err) > strlen(err)) {
        result.err[strlen(err)] = '\0';
    }
    test_text(result.out, out, __FILE__, line);
    test_text(result.err, err, __FILE__, line);
    free_run(&result);
}

#define RUN(arguments, code, out, err) check_run(arguments, code, out, err, __LINE__)

/* A size that overflows ends the program: it never becomes a block that is too small. */
static void test_memory_limits(void)
{
    for (int i = 0; i < 2; i++) {
        volatile size_t huge = i == 0 ? SIZE_MAX / 2 + 2 : SIZE_MAX - 10;
        int status = 0;
        pid_t child = fork();

        if (child == 0) {
            struct hg_buf buf = {.len = 10};

            close(STDERR_FILENO);
            if (i == 0) {
                free(hg_resize(NULL, huge, 2));
            } else {
                hg_buf_add(&buf, "", huge);
            }
            _exit(98);
        }
        CHECK(child > 0 && waitpid(child, &status, 0) == child);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == HG_EXIT_INCOMPLETE);
    }
}

static void test_usage(void)
{
    RUN("--help", 0, "Usage: hostguard [options]\n", "");
    RUN("--version", 0, "hostguard " HG_VERSION "\n", "");
    RUN("--list-rules", 0, "HG001\tmedium\tTCP sockets on every interface\n", "");
    RUN("--format json --help", 0, "Usage: ", "");

    RUN("--nothing", 2, "", "hostguard: unknown option: \"--nothing\"\n");
    RUN("-h", 2, "", "hostguard: unknown option: \"-h\"\n");
    RUN("weak", 2, "", "hostguard: unknown option: \"weak\"\n");
    RUN("--root", 2, "", "hostguard: missing value: \"--root\"\n");
    RUN("--root=", 2, "", "hostguard: empty directory: \"--root\"\n");
    RUN("--root none", 2, "", "hostguard: could not open the --root directory: No such file");
    RUN("--root weak/etc/group", 2, "", "hostguard: could not open the --root directory: Not a");
    RUN("--format xml", 2, "", "hostguard: unknown format: \"xml\"\n");
    RUN("--format \x1b[2J\xff", 2, "", "hostguard: unknown format: \"\\u001b[2J\\ufffd\"\n");
    RUN("--fail-on HIGH", 2, "", "hostguard: unknown severity: \"HIGH\"\n");
    RUN("--profile laptop", 2, "", "hostguard: unknown profile: \"laptop\"\n");
    RUN("--profile Server", 2, "", "hostguard: unknown profile: \"Server\"\n");
    RUN("--profile server,container", 2, "", "hostguard: unknown profile: \"server,container\"\n");
    RUN("--profile=", 2, "", "hostguard: unknown profile: \"\"\n");
    RUN("--profile", 2, "", "hostguard: missing value: \"--profile\"\n");
    RUN("--ignore HG099", 2, "", "hostguard: unknown rule: \"HG099\"\n");
    RUN("--ignore HG00", 2, "", "hostguard: unknown rule: \"HG00\"\n");
    RUN("--explain HG016", 0,
        "HG016: SSH forwarding and login attempts\n\nSeverity: medium\n\nWhy it matters:\n  With "
        "TCP", "");
    RUN("--root none --baseline none --explain=HG005", 0, "HG005: SSH root login\n", "");
    RUN("--explain HG005 --explain HG007", 0, "HG007: ", "");
    RUN("--explain HG099", 2, "", "hostguard: unknown rule: \"HG099\"\n");
    RUN("--explain HG005,HG007", 2, "", "hostguard: unknown rule: \"HG005,HG007\"\n");
    RUN("--explain=", 2, "", "hostguard: unknown rule: \"\"\n");
    RUN("--explain", 2, "", "hostguard: missing value: \"--explain\"\n");
    RUN("--explain HG005 --nothing", 2, "", "hostguard: unknown option: \"--nothing\"\n");
    RUN("--only HG099", 2, "", "hostguard: unknown rule: \"HG099\"\n");
    RUN("--only hg005", 2, "", "hostguard: unknown rule: \"hg005\"\n");
    RUN("--only HG005,HG099", 2, "", "hostguard: unknown rule: \"HG099\"\n");
    RUN("--only", 2, "", "hostguard: missing value: \"--only\"\n");
    RUN("--only=", 2, "", "hostguard: unknown rule: \"\"\n");
    RUN("--only ,", 2, "", "hostguard: unknown rule: \"\"\n");
    RUN("--only HG005,", 2, "", "hostguard: unknown rule: \"\"\n");
    RUN("--only HG005,,HG007", 2, "", "hostguard: unknown rule: \"\"\n");
    RUN("--allow-listen 22", 2, "", "hostguard: not a port like tcp/22: \"22\"\n");
    RUN("--allow-listen tcp/", 2, "", "hostguard: not a port like tcp/22: \"tcp/\"\n");
    RUN("--allow-listen tcp/0", 2, "", "hostguard: not a port like tcp/22: \"tcp/0\"\n");
    RUN("--allow-listen tcp/65536", 2, "", "hostguard: not a port like tcp/22: ");
    RUN("--allow-listen tcp/4294967318", 2, "", "hostguard: not a port like tcp/22: ");
    RUN("--allow-listen tcp/+22", 2, "", "hostguard: not a port like tcp/22: ");
    RUN("--allow-listen sctp/22", 2, "", "hostguard: not a port like tcp/22: ");
}

/* Files of root. */
#define BY_OWNER                                                                                  \
    "--ignore HG003 --ignore HG004 --ignore HG017 --ignore HG019 --ignore HG023 --ignore HG026 "  \
    "--ignore HG033 "
#define TEXT "hostguard " HG_VERSION " - "

/* A tree with nothing but the sockets of "weak". */
static void copy_sockets(void)
{
    static const char *const TABLES[] = {"tcp", "tcp6", "udp", "udp6"};

    fs_dir("sockets");
    fs_dir("sockets/proc");
    fs_dir("sockets/proc/net");
    for (size_t i = 0; i < sizeof(TABLES) / sizeof(TABLES[0]); i++) {
        struct hg_buf from = {0};
        struct hg_buf to = {0};
        char *text;

        hg_buf_str(&from, "weak/proc/net/");
        hg_buf_str(&from, TABLES[i]);
        hg_buf_str(&to, "sockets/proc/net/");
        hg_buf_str(&to, TABLES[i]);
        text = fs_read(from.data);
        fs_file(to.data, text);
        free(text);
        hg_buf_free(&from);
        hg_buf_free(&to);
    }
}

#define SOCKETS                                                                                   \
    "--root sockets --fail-on low --allow-listen=tcp/22 --allow-listen=tcp/8080 "                 \
    "--allow-listen=tcp/3000 --allow-listen=udp/111"

static void test_exit_codes(void)
{
    RUN(BY_OWNER "--root hardened", 0, TEXT "hardened\n", "");
    RUN(BY_OWNER "--root hardened --fail-on low", 0, TEXT "hardened\n", "");
    RUN("--root weak", 1, TEXT "weak\n", "");
    RUN("--root=weak --format=json --fail-on=critical", 1, "{\n", "");
    RUN("--root weak --format markdown", 1, "## hostguard " HG_VERSION ": `weak`\n", "");
    RUN("--root weak --format sarif", 1, "{\n  \"$schema\": ", "");
    RUN("--root weak --format html", 1, "<!DOCTYPE html>\n<html lang=\"en\">\n", "");
    RUN("--root weak --fail-on none", 0, TEXT "weak\n", "");
    /* Without the critical ones, and then without the high ones. */
    RUN("--root weak --ignore HG003 --ignore HG007 --ignore HG017 --ignore HG018 "
        "--fail-on critical", 0, TEXT "weak\n", "");
    RUN(BY_OWNER "--root weak --ignore HG005 --ignore HG007", 1, TEXT "weak\n", "");
    RUN(BY_OWNER "--root weak --ignore HG007 --ignore HG018", 1, TEXT "weak\n", "");
    RUN(BY_OWNER "--root weak --ignore HG005 --ignore HG007 --ignore HG012 --ignore HG015 "
        "--ignore HG018 --ignore HG027 --ignore HG030 --ignore HG031", 0, TEXT "weak\n", "");
    /* An incomplete audit is never a success, and a finding weighs more. */
    RUN("--root hostile", 1, TEXT "hostile\n", "");
    RUN("--root hostile --fail-on none", 3, TEXT "hostile\n", "");
    RUN(BY_OWNER "--root hostile --ignore HG005 --ignore HG018 --ignore HG031", 3,
        TEXT "hostile\n", "");
    RUN("--root void", 3, TEXT "void\n", "");
    /* Only what was chosen counts, and for an incomplete audit too. */
    RUN("--root weak --only HG001", 0, TEXT "weak\n", "");
    RUN("--root weak --only=HG001,HG005", 1, TEXT "weak\n", "");
    RUN("--root weak --only HG005 --only HG001,HG001", 1, TEXT "weak\n", "");
    RUN("--root hostile --only HG012", 0, TEXT "hostile\n", "");
    RUN("--root hostile --only HG006,HG012", 3, TEXT "hostile\n", "");
    RUN("--root weak --only HG001,HG005 --ignore HG005", 0, TEXT "weak\n", "");
    RUN("--root weak --only HG005 --ignore HG005", 3, TEXT "weak\n", "");
    /* A profile only takes away, and what it skips is not a success by itself. */
    RUN(BY_OWNER "--root hardened --fail-on low --profile container", 0,
        TEXT "hardened\nProfile: container\n", "");
    RUN("--root weak --profile workstation --only HG008 --fail-on low", 1,
        TEXT "weak\nProfile: workstation\n", "");
    RUN("--root weak --profile container --only HG008 --fail-on low", 3, TEXT "weak\n", "");
    RUN("--root weak --profile container --only HG008,HG001 --fail-on low", 1, TEXT "weak\n", "");
    RUN("--root weak --only HG008 --fail-on low --profile container --profile server", 1,
        TEXT "weak\nProfile: server\n", "");
    /* Every port allowed but one, and then all of them. */
    copy_sockets();
    RUN(SOCKETS, 1, TEXT "sockets\n", "");
    RUN(SOCKETS " --allow-listen udp/5353", 0, TEXT "sockets\n", "");
}

/* The reason of an incomplete audit, where no rule applied and where one could not look. */
static void test_incomplete(void)
{
    static const char *const RUNS[][2] = {
        {"--root void", "Incomplete: no rule applied."},
        {"--root void --only HG005", "Incomplete: no rule applied."},
        {"--root hostile --only HG006,HG012", "Incomplete: something could not be read,"},
    };

    for (size_t i = 0; i < sizeof(RUNS) / sizeof(RUNS[0]); i++) {
        struct run result = run_program(RUNS[i][0], NULL);

        CHECK_NUMBER(result.code, 3);
        CHECK(strstr(result.out, RUNS[i][1]) != NULL);
        free_run(&result);
    }
}

/* `name` is the one of the reference, for the audit of `tree` with `more` arguments. */
static void check_golden(const char *name, const char *tree, const char *more, const char *format)
{
    struct hg_buf path = {0};
    struct hg_buf arguments = {0};
    struct hg_buf expected = {0};
    struct run first;
    struct run second;
    char *golden;
    char *mark;

    hg_buf_str(&arguments, "--fail-on none --root ");
    hg_buf_str(&arguments, tree);
    hg_buf_str(&arguments, more);
    hg_buf_str(&arguments, " --format ");
    hg_buf_str(&arguments, format);
    first = run_program(arguments.data, NULL);
    second = run_program(arguments.data, NULL);
    CHECK_TEXT(second.out, first.out);
    if (geteuid() == 0) {
        hg_buf_str(&path, "../golden/");
        hg_buf_str(&path, name);
        hg_buf_str(&path, ".");
        hg_buf_str(&path, format);
        golden = fs_read(path.data);
        mark = strstr(golden, "@VERSION@");
        CHECK(mark != NULL);
        if (mark != NULL) {
            hg_buf_add(&expected, golden, (size_t)(mark - golden));
            hg_buf_str(&expected, HG_VERSION);
            hg_buf_str(&expected, mark + strlen("@VERSION@"));
            CHECK_TEXT(first.out, expected.data);
        }
        free(golden);
    }
    free_run(&first);
    free_run(&second);
    hg_buf_free(&path);
    hg_buf_free(&arguments);
    hg_buf_free(&expected);
}

/* A report with these options is the baseline of the next one. */
static void save_baseline(const char *arguments)
{
    struct run result = run_program(arguments, NULL);

    CHECK_NUMBER(result.code, 0);
    fs_file("saved.json", result.out);
    free_run(&result);
}

#define REFUSED "hostguard: could not use the --baseline file: "

static void test_baseline_option(void)
{
    save_baseline("--root weak --format json --fail-on none");
    RUN("--root weak --fail-on low --baseline saved.json", 0, TEXT "weak\n", "");
    /* A report with a baseline has everything that the next one needs. */
    save_baseline("--root weak --format json --fail-on low --baseline saved.json");
    RUN("--root weak --fail-on low --baseline=saved.json", 0, TEXT "weak\n", "");
    /* What is new fails. */
    fs_file("weak/proc/sys/fs/suid_dumpable", "1\n");
    RUN("--root weak --baseline saved.json", 1, TEXT "weak\n", "");
    RUN("--root weak --baseline saved.json --fail-on critical", 0, TEXT "weak\n", "");
    RUN("--root weak --baseline saved.json --ignore HG015", 0, TEXT "weak\n", "");
    fs_file("weak/proc/sys/fs/suid_dumpable", "2\n");

    /* The report of some rules accepts nothing of the others. */
    save_baseline("--root weak --only HG005 --format json --fail-on none");
    RUN("--root weak --only HG005 --fail-on low --baseline saved.json", 0, TEXT "weak\n", "");
    RUN("--root weak --only HG005,HG009 --fail-on low --baseline saved.json", 1, TEXT "weak\n",
        "");
    save_baseline("--root weak --format json --fail-on none");

    /* An error is not in it, as what could not be read may be anything. */
    fs_file("weak/proc/sys/kernel/kptr_restrict", "x\n");
    RUN("--root weak --baseline saved.json", 3, TEXT "weak\n", "");
    fs_file("weak/proc/sys/kernel/kptr_restrict", "0\n");
    fs_remove("saved.json");

    RUN("--baseline", 2, "", "hostguard: missing value: \"--baseline\"\n");
    RUN("--baseline=", 2, "", "hostguard: empty file name: \"--baseline\"\n");
    RUN("--baseline baseline.json --nothing", 2, "", "hostguard: unknown option: \"--nothing\"\n");
    RUN("--root weak --baseline none", 2, "", REFUSED "No such file or directory\n");
    RUN("--root weak --baseline weak", 2, "", REFUSED "not a regular file\n");
    RUN("--root weak --baseline /dev/zero", 2, "", REFUSED "not a regular file\n");
    RUN("--root weak --fail-on none --baseline weak/etc/passwd", 2, "",
        REFUSED "line 1: not a JSON report of hostguard\n");
    RUN("--root weak --baseline ../golden/weak.sarif", 2, "", REFUSED "line ");
    fs_fifo("fifo");
    RUN("--root weak --baseline fifo", 2, "", REFUSED "not a regular file\n");
    fs_remove("fifo");
    fs_file("empty", "");
    RUN("--root weak --baseline empty", 2, "", REFUSED "line 1: empty\n");
    fs_remove("empty");
    fs_link("baseline.json", "link");
    RUN("--root weak --fail-on none --baseline link", 0, TEXT "weak\n", "");
    fs_remove("link");

    /* One byte over the limit, and not a byte of it is looked at. */
    fs_file("big", "{");
    CHECK(truncate("big", 16 * 1024 * 1024) == 0);
    RUN("--root weak --baseline big", 2, "", REFUSED "line 1: not valid JSON\n");
    CHECK(truncate("big", 16 * 1024 * 1024 + 1) == 0);
    RUN("--root weak --baseline big", 2, "", REFUSED "larger than the limit\n");
    fs_remove("big");
}

static void test_live_system(void)
{
    struct run result = run_program("--format json --fail-on none", NULL);

    CHECK(result.code == 0 || result.code == 3);
    CHECK(strncmp(result.out, "{\n  \"schema_version\": 1,\n", 25) == 0);
    /* /proc/net is a link to self/net, and self is another one. */
    CHECK(strstr(result.out, "/proc/net") == NULL);
    CHECK_TEXT(result.err, "");
    free_run(&result);

    result = run_program("--root hardened", "/dev/full");
    CHECK_NUMBER(result.code, 3);
    CHECK(strncmp(result.err, "hostguard: could not write the report: ", 39) == 0);
    free_run(&result);
}

void test_cli(const char *binary)
{
    static const char *const TREES[] = {"hardened", "weak", "ssh-include", "hostile"};
    static const char *const FORMATS[] = {"text", "json", "markdown", "sarif", "html"};

    program = binary;
    CHECK(chdir("fixtures") == 0);
    test_memory_limits();
    test_usage();
    test_exit_codes();
    test_incomplete();
    for (size_t i = 0; i < sizeof(TREES) / sizeof(TREES[0]); i++) {
        for (size_t j = 0; j < sizeof(FORMATS) / sizeof(FORMATS[0]); j++) {
            check_golden(TREES[i], TREES[i], "", FORMATS[j]);
        }
    }
    for (size_t i = 0; i < sizeof(FORMATS) / sizeof(FORMATS[0]); i++) {
        check_golden("baseline", "weak", " --baseline baseline.json", FORMATS[i]);
        check_golden("only", "weak", " --baseline baseline.json --only HG005,HG015 --only HG009",
                     FORMATS[i]);
        check_golden("profile-container", "weak", " --profile container", FORMATS[i]);
        check_golden("profile-workstation", "weak", " --profile workstation", FORMATS[i]);
    }
    test_baseline_option();
    test_live_system();
    CHECK(chdir("..") == 0);
}
