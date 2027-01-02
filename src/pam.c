#include "pam.h"

#include <stdlib.h>
#include <string.h>

#define MAX_DENY 5U
#define MAX_LINE 1022U /* of libpam and of pam_faillock, with the end of the line and the NUL */

/* The ones that compare a password, and that somebody can use to guess it. */
static const char *const PASSWORDS[] = {"pam_unix", "pam_sss", "pam_ldap", "pam_krb5",
                                        "pam_winbind", "pam_unix2", "pam_tcb", "pam_pwdfile",
                                        "pam_userdb", "pam_systemd_home"};
/* They start sessions for a program, and never ask for a password. */
static const char *const NO_PASSWORD[] = {"cron", "crond", "atd", "systemd-user", "runuser",
                                          "runuser-l"};
/* Services by themselves, also when another file includes them. */
static const char *const SERVICES[] = {"login", "remote", "sshd", "su", "sudo", "other"};

#define COUNT(names) (sizeof(names) / sizeof((names)[0]))

static bool is_one_of(const char *name, const char *const *names, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (strcmp(name, names[i]) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_blank(char c)
{
    return c == ' ' || c == '\t';
}

static bool is_space(char c) /* isspace() */
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

/* In any case. `word` is in lower case. */
static bool is_word(const char *text, const char *word)
{
    for (; *text != '\0' && *word != '\0'; text++, word++) {
        char c = *text;

        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
        if (c != *word) {
            return false;
        }
    }
    return *text == *word;
}

/*
 * _pam_StrTok() of libpam: cuts the next word of `rest`. Between brackets it can have spaces, and
 * `\]` is a bracket that does not end it. NULL if there are no more.
 */
static char *next_word(char **rest)
{
    char *word = *rest + strspn(*rest, " \t");
    char *end = word;

    if (*word == '[') {
        char *to = ++word;

        for (end = word; *end != '\0' && *end != ']'; end++) {
            end += end[0] == '\\' && end[1] == ']' ? 1 : 0;
            *to++ = *end;
        }
        *rest = *end == '\0' ? end : end + 1;
        *to = '\0';
        return word;
    }
    if (*word == '\0') {
        return NULL;
    }
    end += strcspn(word, " \t");
    *rest = *end == '\0' ? end : end + 1;
    *end = '\0';
    return word;
}

/* What the control of a line does with a module that refuses. */
enum control { REFUSES, IGNORES, UNCLEAR };

static enum control action_control(const char *action, size_t len)
{
    if (len == 3 && (memcmp(action, "bad", len) == 0 || memcmp(action, "die", len) == 0)) {
        return REFUSES;
    }
    return len == 6 && memcmp(action, "ignore", len) == 0 ? IGNORES : UNCLEAR;
}

/* A keyword, or `value=action` for each value that a module returns. */
static enum control read_control(const char *text)
{
    enum control own = REFUSES;  /* the action of auth_err */
    enum control rest = REFUSES; /* and of the values that the line does not have */
    bool has_own = false;
    bool has_rest = false;

    if (is_word(text, "required") || is_word(text, "requisite")) {
        return REFUSES;
    }
    if (is_word(text, "optional") || is_word(text, "sufficient")) {
        return IGNORES;
    }
    if (strchr(text, '=') == NULL) {
        return UNCLEAR;
    }
    for (text += strspn(text, " \t"); *text != '\0'; text += strspn(text, " \t")) {
        size_t name = strcspn(text, " \t=");
        const char *action = text + name + strspn(text + name, " \t");
        size_t len;

        if (*action != '=') {
            return UNCLEAR;
        }
        action++;
        action += strspn(action, " \t");
        len = strcspn(action, " \t");
        if (name == 8 && memcmp(text, "auth_err", name) == 0) {
            own = action_control(action, len); /* the last one counts */
            has_own = true;
        } else if (name == 7 && memcmp(text, "default", name) == 0 && !has_rest) {
            rest = action_control(action, len); /* and here the first one */
            has_rest = true;
        }
        text = action + len;
    }
    return has_own ? own : rest;
}

/* If `path` is the module `name`, with or without directories and the .so at the end. */
static bool is_module(const char *path, const char *name)
{
    const char *slash = strrchr(path, '/');
    size_t len = strlen(name);

    path = slash == NULL ? path : slash + 1;
    return strncmp(path, name, len) == 0 &&
           (path[len] == '\0' || strcmp(path + len, ".so") == 0);
}

/* False, without a change in `deny`, if it is not a number of the 16 bits of the modules. */
static bool read_deny(const char *text, size_t len, unsigned *deny)
{
    unsigned value = 0;

    for (size_t i = 0; i < len; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return false;
        }
        value = value * 10 + (unsigned)(text[i] - '0');
        if (value > 0xFFFFU) {
            return false;
        }
    }
    if (len > 0) {
        *deny = value;
    }
    return len > 0;
}

static bool is_weak(unsigned deny)
{
    return deny == 0 || deny > MAX_DENY;
}

static void add_deny(struct hg_findings *evidence, struct hg_place at, const char *before,
                     unsigned deny)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, before);
    hg_buf_uint(&text, deny);
    hg_find_at(evidence, at, text.data);
    hg_buf_free(&text);
}

static void add_error(struct hg_pam *pam, struct hg_pam_file *file, struct hg_place at,
                      const char *problem)
{
    file->unclear = true;
    hg_config_error(pam->errors, at, problem);
}

/* `rest` has the options. What the line does not say is in a file, or 3. */
static void read_faillock(struct hg_pam *pam, struct hg_pam_file *file, struct hg_place at,
                          enum control control, char *rest)
{
    const char *conf = "";
    const char *deny = NULL;
    bool counts = false;
    unsigned value = 0;

    for (char *word = next_word(&rest); word != NULL; word = next_word(&rest)) {
        if (strcmp(word, "authfail") == 0) {
            counts = true;
        } else if (strcmp(word, "preauth") == 0 || strcmp(word, "authsucc") == 0) {
            counts = false;
        } else if (strncmp(word, "deny=", 5) == 0) {
            deny = word + 5;
        } else if (strncmp(word, "conf=", 5) == 0) {
            conf = word + 5;
        }
    }
    pam->locks = true;
    if (counts) {
        file->counts = true;
    } else if (control == REFUSES) {
        file->denies = true;
    }
    if (deny == NULL) {
        hg_list_add(&pam->limits, conf, strlen(conf));
    } else if (!read_deny(deny, strlen(deny), &value)) {
        add_error(pam, file, at, "deny is not a number up to 65535");
    } else if (is_weak(value)) {
        add_deny(pam->evidence, at, "pam_faillock with deny=", value);
    }
}

static void read_tally(struct hg_pam *pam, struct hg_pam_file *file, struct hg_place at,
                       enum control control, char *rest)
{
    const char *deny = NULL;
    unsigned value = 0;

    for (char *word = next_word(&rest); word != NULL; word = next_word(&rest)) {
        deny = strncmp(word, "deny=", 5) == 0 ? word + 5 : deny;
    }
    pam->locks = true;
    file->counts = true;
    file->denies = file->denies || control == REFUSES;
    if (deny == NULL) {
        hg_find_at(pam->evidence, at, "pam_tally2 without deny, that never locks");
    } else if (!read_deny(deny, strlen(deny), &value)) {
        add_error(pam, file, at, "deny is not a number up to 65535");
    } else if (is_weak(value)) {
        add_deny(pam->evidence, at, "pam_tally2 with deny=", value);
    }
}

static void read_module(struct hg_pam *pam, struct hg_pam_file *file, struct hg_place at,
                        enum control control, const char *module, char *rest)
{
    bool faillock = is_module(module, "pam_faillock");

    if (faillock || is_module(module, "pam_tally2")) {
        if (control == UNCLEAR) {
            add_error(pam, file, at, "the control of this lock is not supported");
        }
        if (faillock) {
            read_faillock(pam, file, at, control, rest);
        } else {
            read_tally(pam, file, at, control, rest);
        }
        return;
    }
    for (size_t i = 0; i < COUNT(PASSWORDS); i++) {
        if (is_module(module, PASSWORDS[i])) {
            file->passwords = hg_grow(file->passwords, file->len, &file->cap,
                                      sizeof(*file->passwords));
            file->passwords[file->len++] = (struct hg_pam_password){at.line, PASSWORDS[i]};
        }
    }
}

static void read_include(struct hg_pam *pam, struct hg_pam_file *file, struct hg_place at,
                         const char *name)
{
    if (name == NULL || *name == '\0') {
        add_error(pam, file, at, "an include without a name");
    } else {
        hg_list_add(&file->includes, name, strlen(name));
    }
}

static void read_line(struct hg_pam *pam, struct hg_pam_file *file, struct hg_place at,
                      char *line)
{
    static const char *const OTHERS[] = {"session", "account", "password"};
    char *rest = line;
    const char *type = next_word(&rest);
    const char *control;
    const char *module;

    if (type == NULL) {
        return;
    }
    if (strcmp(type, "@include") == 0) { /* of Debian, for the lines of every type */
        read_include(pam, file, at, next_word(&rest));
        return;
    }
    type += *type == '-' ? 1 : 0;
    for (size_t i = 0; i < COUNT(OTHERS); i++) {
        if (is_word(type, OTHERS[i])) {
            return;
        }
    }
    if (!is_word(type, "auth")) {
        add_error(pam, file, at, "not a line of PAM");
        return;
    }
    control = next_word(&rest);
    module = next_word(&rest);
    if (control == NULL || module == NULL) {
        add_error(pam, file, at, "not a line of PAM");
    } else if (is_word(control, "include") || is_word(control, "substack")) {
        read_include(pam, file, at, module);
    } else {
        read_module(pam, file, at, read_control(control), module, rest);
    }
}

static size_t line_length(const char *text, size_t len)
{
    const char *end = memchr(text, '\n', len);

    return end == NULL ? len : (size_t)(end - text);
}

/*
 * _pam_assemble_line() of libpam: a backslash at the end joins the next line, also over the ones
 * that are empty or only have a comment.
 */
static void read_lines(struct hg_pam *pam, struct hg_pam_file *file, struct hg_place at,
                       const char *text, size_t len)
{
    struct hg_buf joined = {0};
    size_t number = 0;
    bool goes_on = false;

    while (len > 0) {
        size_t size = line_length(text, len);
        size_t next = size + (size < len ? 1U : 0U);
        size_t start = 0;
        const char *hash;

        number++;
        while (start < size && is_blank(text[start])) {
            start++;
        }
        if (start < size && text[start] != '#') {
            at.line = goes_on ? at.line : number;
            hash = memchr(text, '#', size);
            if (hash != NULL) {
                size = (size_t)(hash - text);
                goes_on = false;
            } else {
                while (is_blank(text[size - 1])) {
                    size--;
                }
                goes_on = text[size - 1] == '\\';
                size -= goes_on ? 1U : 0U;
            }
            hg_buf_add(&joined, text + start, size - start);
            hg_buf_str(&joined, " ");
            if (joined.len > MAX_LINE) {
                add_error(pam, file, at, "line too long");
                goes_on = false;
            } else if (!goes_on) {
                read_line(pam, file, at, joined.data);
            }
            if (!goes_on) {
                hg_buf_free(&joined);
            }
        }
        text += next;
        len -= next;
    }
    if (goes_on) {
        add_error(pam, file, at, "the file ends in the middle of a line");
    }
    hg_buf_free(&joined);
}

static struct hg_pam_file *add_file(struct hg_pam *pam, const char *name, const char *path)
{
    pam->files = hg_grow(pam->files, pam->len, &pam->cap, sizeof(*pam->files));
    pam->files[pam->len] = (struct hg_pam_file){
        .name = hg_copy(name, strlen(name)),
        .path = hg_copy(path, strlen(path)),
    };
    return &pam->files[pam->len++];
}

void hg_pam_parse(struct hg_pam *pam, const char *name, const char *path, const char *text,
                  size_t len)
{
    struct hg_pam_file *file = add_file(pam, name, path);

    if (len > 0 && memchr(text, '\0', len) != NULL) {
        add_error(pam, file, (struct hg_place){path, 0}, "contains NUL bytes");
    } else {
        read_lines(pam, file, (struct hg_place){path, 0}, text, len);
    }
    hg_list_sort(&file->includes);
    hg_list_sort(&pam->limits);
}

void hg_pam_unreadable(struct hg_pam *pam, const char *name, const char *path)
{
    add_file(pam, name, path)->unclear = true;
}

static struct hg_pam_file *find_file(const struct hg_pam *pam, const char *name)
{
    for (size_t i = 0; i < pam->len; i++) {
        if (strcmp(pam->files[i].name, name) == 0) {
            return &pam->files[i];
        }
    }
    return NULL;
}

bool hg_pam_has(const struct hg_pam *pam, const char *name)
{
    return find_file(pam, name) != NULL;
}

/*
 * What `service` and all that it includes have together. The order of the lines is not looked at,
 * and neither are the jumps over some of them.
 */
static void judge(struct hg_pam *pam, size_t service, struct hg_pam_file **queue)
{
    size_t mark = service + 1;
    size_t len = 1;
    bool counts = false;
    bool denies = false;
    bool unclear = false;

    queue[0] = &pam->files[service];
    queue[0]->seen = mark;
    for (size_t i = 0; i < len; i++) {
        counts = counts || queue[i]->counts;
        denies = denies || queue[i]->denies;
        unclear = unclear || queue[i]->unclear;
        for (size_t j = 0; j < queue[i]->includes.len; j++) {
            struct hg_pam_file *file = find_file(pam, queue[i]->includes.items[j]);

            if (file == NULL) {
                unclear = true;
            } else if (file->seen != mark) {
                file->seen = mark;
                queue[len++] = file;
            }
        }
    }
    for (size_t i = 0; i < len && !unclear && !(counts && denies); i++) {
        for (size_t j = 0; j < queue[i]->len; j++) {
            struct hg_buf text = {0};

            hg_buf_str(&text, queue[i]->passwords[j].module);
            hg_buf_str(&text, " without a lock after too many failed passwords");
            hg_find_at(pam->evidence,
                       (struct hg_place){queue[i]->path, queue[i]->passwords[j].line}, text.data);
            hg_buf_free(&text);
        }
        queue[i]->len = 0; /* once, for all the services with this file */
    }
}

static void mark_included(struct hg_pam *pam)
{
    for (size_t i = 0; i < pam->len; i++) {
        for (size_t j = 0; j < pam->files[i].includes.len; j++) {
            struct hg_pam_file *file = find_file(pam, pam->files[i].includes.items[j]);

            if (file != NULL && !is_one_of(file->name, SERVICES, COUNT(SERVICES))) {
                file->included = true;
            }
        }
    }
}

void hg_pam_finish(struct hg_pam *pam)
{
    struct hg_pam_file **queue;

    if (pam->len == 0) {
        return;
    }
    queue = hg_resize(NULL, pam->len, sizeof(struct hg_pam_file *));
    mark_included(pam);
    for (size_t i = 0; i < pam->len; i++) {
        if (is_one_of(pam->files[i].name, NO_PASSWORD, COUNT(NO_PASSWORD))) {
            pam->files[i].seen = pam->len + 1;
        } else if (!pam->files[i].included) {
            judge(pam, i, queue);
        }
    }
    for (size_t i = 0; i < pam->len; i++) { /* files that include each other, or nobody uses */
        if (pam->files[i].seen == 0) {
            judge(pam, i, queue);
        }
    }
    free(queue);
}

void hg_pam_free(struct hg_pam *pam)
{
    for (size_t i = 0; i < pam->len; i++) {
        free(pam->files[i].name);
        free(pam->files[i].path);
        free(pam->files[i].passwords);
        hg_list_free(&pam->files[i].includes);
    }
    free(pam->files);
    hg_list_free(&pam->limits);
    *pam = (struct hg_pam){0};
}

/* `name value`, `name = value` or `name=value`. False if the line does not have a `deny`. */
static bool is_deny(const char **text, size_t *len)
{
    static const char NAME[] = "deny";
    const char *cursor = *text;
    const char *end = cursor + *len;
    bool equals = false;

    while (cursor < end && is_space(*cursor)) {
        cursor++;
    }
    while (end > cursor && is_space(end[-1])) {
        end--;
    }
    if ((size_t)(end - cursor) < sizeof(NAME) - 1 ||
        memcmp(cursor, NAME, sizeof(NAME) - 1) != 0) {
        return false;
    }
    cursor += sizeof(NAME) - 1;
    if (cursor < end && !is_space(*cursor) && *cursor != '=') {
        return false;
    }
    while (cursor < end && (is_space(*cursor) || (*cursor == '=' && !equals))) {
        equals = equals || *cursor == '=';
        cursor++;
    }
    *text = cursor;
    *len = (size_t)(end - cursor);
    return true;
}

void hg_faillock_parse(const char *file, const char *text, size_t len,
                       struct hg_findings *evidence, struct hg_findings *errors)
{
    struct hg_place at = {file, 0};
    struct hg_place last = at;
    unsigned deny = 3;

    if (len > 0 && memchr(text, '\0', len) != NULL) {
        hg_config_error(errors, at, "contains NUL bytes");
        return;
    }
    while (len > 0) {
        size_t size = line_length(text, len);
        size_t next = size + (size < len ? 1U : 0U);
        const char *hash = memchr(text, '#', size);
        const char *value = text;
        size_t value_len = hash == NULL ? size : (size_t)(hash - text);

        at.line++;
        if (size > MAX_LINE) {
            hg_config_error(errors, at, "line too long");
        } else if (is_deny(&value, &value_len)) {
            last = at; /* the last one counts */
            if (!read_deny(value, value_len, &deny)) {
                hg_config_error(errors, at, "deny is not a number up to 65535");
            }
        }
        text += next;
        len -= next;
    }
    if (is_weak(deny)) {
        add_deny(evidence, last, "deny = ", deny);
    }
}
