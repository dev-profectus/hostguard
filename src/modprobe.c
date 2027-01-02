#include "modprobe.h"

#include <fnmatch.h>
#include <string.h>

#define MAX_PATTERN 255U /* fnmatch() can be slow with a long one */

const char *const hg_old_fs[HG_OLD_FS] = {"cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf"};

/* Cuts the next word of `rest`, or gives NULL if there are no more. */
static char *next_word(char **rest)
{
    char *word = *rest + strspn(*rest, " \t");
    char *end = word + strcspn(word, " \t");

    *rest = *end == '\0' ? end : end + 1;
    *end = '\0';
    return *word == '\0' ? NULL : word;
}

/* The shell runs the command, so a comment can come after it. */
static bool does_nothing(char *command)
{
    static const char *const PROGRAMS[] = {"/bin/false", "/bin/true", "/usr/bin/false",
                                           "/usr/bin/true"};
    const char *program = next_word(&command);
    const char *more = next_word(&command);

    for (size_t i = 0; program != NULL && i < sizeof(PROGRAMS) / sizeof(PROGRAMS[0]); i++) {
        if (strcmp(program, PROGRAMS[i]) == 0) {
            return more == NULL || *more == '#';
        }
    }
    return false;
}

static void read_install(struct hg_modprobe *state, struct hg_place at, const char *pattern,
                         char *command, struct hg_findings *errors)
{
    bool nothing;

    if (strlen(pattern) > MAX_PATTERN) {
        hg_config_error(errors, at, "install with a name that is too long");
        return;
    }
    nothing = does_nothing(command);
    for (size_t i = 0; i < HG_OLD_FS; i++) {
        if (fnmatch(pattern, hg_old_fs[i], 0) == 0) {
            state->stopped[i] = state->stopped[i] || nothing;
            state->replaced[i] = state->replaced[i] || !nothing;
        }
    }
}

static void read_line(struct hg_modprobe *state, struct hg_place at, char *line,
                      struct hg_findings *errors)
{
    char *rest = line;
    const char *command = next_word(&rest);
    const char *name = command == NULL ? NULL : next_word(&rest);

    if (name == NULL) {
        return;
    }
    if (strcmp(command, "blacklist") == 0) {
        for (size_t i = 0; i < HG_OLD_FS; i++) {
            state->blacklisted[i] = state->blacklisted[i] || strcmp(name, hg_old_fs[i]) == 0;
        }
    } else if (strcmp(command, "install") == 0 && *rest != '\0') { /* as kmod, that needs both */
        read_install(state, at, name, rest, errors);
    }
}

/* freadline_wrapped() of kmod: a backslash goes away, and the end of a line after it too. */
void hg_modprobe_parse(struct hg_modprobe *state, const char *file, const char *text, size_t len,
                       struct hg_findings *errors)
{
    struct hg_buf line = {0};
    struct hg_place at = {file, 1};
    size_t number = 1;

    if (len > 0 && memchr(text, '\0', len) != NULL) {
        hg_config_error(errors, (struct hg_place){file, 0}, "contains NUL bytes");
        return;
    }
    for (size_t i = 0; i <= len; i++) {
        bool escaped = i < len && text[i] == '\\';

        i += escaped ? 1U : 0U;
        if (i < len && (text[i] != '\n' || escaped)) {
            if (text[i] != '\n') {
                hg_buf_add(&line, text + i, 1);
            } else {
                number++;
            }
            continue;
        }
        if (line.len > 0) {
            read_line(state, at, line.data, errors);
            hg_buf_free(&line);
        }
        at.line = ++number;
    }
}

bool hg_modprobe_disables(const struct hg_modprobe *state, size_t fs)
{
    return state->blacklisted[fs] || (state->stopped[fs] && !state->replaced[fs]);
}
