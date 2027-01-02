#include "audit.h"

#include <fnmatch.h>
#include <stdlib.h>
#include <string.h>

#include "inetd.h"
#include "logindefs.h"
#include "modprobe.h"
#include "mounts.h"
#include "pam.h"
#include "passwd.h"
#include "sshconf.h"
#include "sudoers.h"
#include "units.h"

#define MAX_CONFIG ((size_t)1024 * 1024)
#define MAX_CONFIG_TOTAL ((size_t)4 * 1024 * 1024)
#define MAX_CONFIG_FILES 256U
#define MAX_TABLE ((size_t)16 * 1024 * 1024)
#define MAX_SYSCTL ((size_t)4096)
#define MAX_NAMES ((size_t)10000)
#define MAX_UNITS ((size_t)16 * 1024 * 1024) /* the text of all of them */
#define MAX_WEAK_DIRS 1000U
#define MAX_PATTERN ((size_t)255) /* as a file name: fnmatch() can be slow with a long one */
#define MAX_WALK ((size_t)200000)

#define SSH_DIR "/etc/ssh/"
#define SSHD_CONFIG SSH_DIR "sshd_config"
/* Where openSUSE keeps its own copy, used while the other one does not exist. */
#define SSHD_VENDOR_CONFIG "/usr/etc/ssh/sshd_config"
#define LOGIN_DEFS "/etc/login.defs"
#define LOGIN_DEFS_VENDOR "/usr/etc/login.defs"
#define PAM_DIR "/etc/pam.d/"
#define FAILLOCK_CONF "/etc/security/faillock.conf"
#define FAILLOCK_VENDOR_CONF "/usr/etc/security/faillock.conf"
#define IP_FORWARD "/proc/sys/net/ipv4/ip_forward"
#define SUID_DUMPABLE "/proc/sys/fs/suid_dumpable"
#define SUDOERS "/etc/sudoers"
#define SUDOERS_VENDOR "/usr/etc/sudoers"

struct audit {
    struct hg_root *root;
    const struct hg_options *options;
    struct hg_result *results;
};

/* Evidence that does not start with the path. */
static void add_text(struct hg_result *result, const char *path, const char *text)
{
    struct hg_buf copy = {0};

    hg_buf_str(&copy, text);
    hg_find(&result->evidence, (struct hg_place){path, 0}, &copy);
}

static void add_error(struct hg_result *result, const char *path, const char *why)
{
    hg_find_at(&result->errors, (struct hg_place){path, 0}, why);
}

/* For the rules that read /proc: on the running system it has to be there. */
static void settle_proc(const struct audit *audit, struct hg_result *result, bool applies,
                        const char *path)
{
    if (!applies && audit->options->live && result->errors.len == 0) {
        add_error(result, path, "not found; is /proc mounted?");
    }
    hg_settle(result, applies);
}

/* --- HG001, HG002 --- */

static bool is_allowed(const struct hg_options *options, enum hg_proto proto, uint16_t port)
{
    for (size_t i = 0; i < options->allowed_len; i++) {
        if (options->allowed[i].proto == proto && options->allowed[i].number == port) {
            return true;
        }
    }
    return false;
}

static bool read_table(const struct audit *audit, struct hg_result *result, const char *path,
                       enum hg_proto proto, bool v6, struct hg_sockets *sockets)
{
    struct hg_buf text = {0};
    struct hg_meta meta;
    enum hg_io io = hg_root_read(audit->root, path, MAX_TABLE, &text, &meta);

    if (io == HG_IO_ERROR) {
        add_error(result, path, audit->root->why);
    } else if (io == HG_IO_OK) {
        size_t line = hg_net_parse(text.data, text.len, proto, v6, sockets);

        if (line != 0) {
            hg_find_at(&result->errors, (struct hg_place){path, line},
                       "not in the format of the kernel");
        }
    }
    hg_buf_free(&text);
    return io != HG_IO_MISSING;
}

static void audit_sockets(const struct audit *audit, enum hg_proto proto)
{
    bool tcp = proto == HG_TCP;
    struct hg_result *result = &audit->results[tcp ? HG_TCP_LISTEN : HG_UDP_LISTEN];
    const char *v4_path = tcp ? "/proc/net/tcp" : "/proc/net/udp";
    const char *v6_path = tcp ? "/proc/net/tcp6" : "/proc/net/udp6";
    struct hg_sockets sockets = {0};
    bool v4 = read_table(audit, result, v4_path, proto, false, &sockets);
    bool v6 = read_table(audit, result, v6_path, proto, true, &sockets);

    for (size_t i = 0; i < sockets.len; i++) {
        struct hg_place at = {sockets.items[i].v6 ? v6_path : v4_path, 0};
        struct hg_buf text = {0};

        if (is_allowed(audit->options, proto, sockets.items[i].port)) {
            continue;
        }
        hg_buf_str(&text, tcp ? "tcp " : "udp ");
        hg_buf_str(&text, sockets.items[i].v6 ? "[::]:" : "0.0.0.0:");
        hg_buf_uint(&text, sockets.items[i].port);
        hg_find(&result->evidence, at, &text);
    }
    free(sockets.items);
    settle_proc(audit, result, v4 || v6, v4_path);
}

/* --- HG003 --- */

/* 0 if there is no group with this name. */
static uint32_t read_gid(const struct audit *audit, const char *name, struct hg_result *result)
{
    const char *path = "/etc/group";
    struct hg_buf text = {0};
    struct hg_meta meta;
    uint32_t gid = 0;

    if (hg_root_read(audit->root, path, MAX_CONFIG, &text, &meta) == HG_IO_ERROR) {
        add_error(result, path, audit->root->why);
    } else {
        hg_group_id(text.data, text.len, name, &gid);
    }
    hg_buf_free(&text);
    return gid;
}

static void audit_shadow(const struct audit *audit)
{
    const char *path = "/etc/shadow";
    struct hg_result *result = &audit->results[HG_SHADOW];
    struct hg_meta meta;
    enum hg_io io = hg_root_stat(audit->root, path, &meta);

    if (io == HG_IO_ERROR) {
        add_error(result, path, audit->root->why);
    } else if (io == HG_IO_OK && meta.type != HG_FILE) {
        add_error(result, path, "not a regular file");
    } else if (io == HG_IO_OK) {
        hg_shadow_problems(path, &meta, read_gid(audit, "shadow", result), &result->evidence);
    }
    hg_settle(result, io != HG_IO_MISSING);
}

/* --- HG004 to HG007, HG016, HG017, HG025 and HG034: files that include others --- */

struct config {
    const struct audit *audit;
    struct hg_findings *owners; /* the files that others can change */
    struct hg_findings *errors;
    size_t files;
    size_t includes;
    size_t names; /* in the directories included */
    size_t bytes;
    bool stopped;
    struct hg_metas weak; /* the directories that were already reported */
};

static bool config_limit(struct config *config, struct hg_place at)
{
    if (!config->stopped &&
        (config->files > MAX_CONFIG_FILES || config->includes > MAX_CONFIG_FILES ||
         config->names > MAX_NAMES || config->bytes > MAX_CONFIG_TOTAL)) {
        config->stopped = true;
        hg_config_error(config->errors, at, "too many included files");
    }
    return config->stopped;
}

/* The names of all the directories count together: one can be included many times. */
static enum hg_io read_config_names(struct config *config, const char *dir, struct hg_list *names)
{
    enum hg_io io = hg_root_names(config->audit->root, dir, MAX_NAMES, names);

    if (io == HG_IO_ERROR) {
        hg_config_error(config->errors, (struct hg_place){dir, 0}, config->audit->root->why);
    }
    config->names += names->len;
    return config_limit(config, (struct hg_place){dir, 0}) ? HG_IO_ERROR : io;
}

static bool same_file(const struct hg_meta *a, const struct hg_meta *b)
{
    return a->dev == b->dev && a->ino == b->ino;
}

/* False if it was already there. */
static bool add_weak(struct config *config, const struct hg_meta *dir)
{
    struct hg_metas *weak = &config->weak;

    for (size_t i = 0; i < weak->len; i++) {
        if (same_file(&weak->items[i], dir)) {
            return false;
        }
    }
    weak->items = hg_grow(weak->items, weak->len, &weak->cap, sizeof(*weak->items));
    weak->items[weak->len++] = *dir;
    return true;
}

/*
 * Once for each directory, as many files can go through the same one. All of them, and not only
 * the first: that one may be in a baseline.
 */
static void check_way(struct config *config, const char *path, const struct hg_metas *seen)
{
    for (size_t i = 0; i < seen->len; i++) {
        if (config->weak.len >= MAX_WEAK_DIRS) { /* each one is compared with all of them */
            hg_config_error(config->errors, (struct hg_place){path, 0},
                            "too many directories that others can change");
            return;
        }
        if (add_weak(config, &seen->items[i])) {
            hg_way_problem(path, &seen->items[i], config->owners);
        }
    }
}

/* Whoever can change the directory can replace what is inside. */
static void check_config_dir(struct config *config, const char *path)
{
    struct hg_root *root = config->audit->root;
    struct hg_meta meta;

    if (hg_root_stat(root, path, &meta) == HG_IO_OK) {
        hg_config_problems(path, &meta, config->owners);
        check_way(config, path, &root->weak);
        /* What is wrong with it was said by its name, and not again for each file inside. */
        if (hg_replaceable(&meta, &(struct hg_meta){0})) {
            add_weak(config, &meta);
        }
    }
}

/* The directory of `path`, with the last `/`. */
static char *directory_of(const char *path)
{
    return hg_copy(path, (size_t)(strrchr(path, '/') + 1 - path));
}

static enum hg_io read_config(struct config *config, const char *path, struct hg_buf *text)
{
    struct hg_root *root = config->audit->root;
    const struct hg_place at = {path, 0};
    struct hg_metas seen;
    const char *why;
    struct hg_meta meta = {0}; /* without any problem, if nothing is known */
    enum hg_io io;

    config->files++;
    if (config_limit(config, at)) {
        return HG_IO_ERROR;
    }
    /* All of it in one look: between two, someone could put another file there. */
    io = hg_root_read(root, path, MAX_CONFIG, text, &meta);
    why = root->why;
    seen = root->weak; /* the next path has its own */
    root->weak = (struct hg_metas){0};
    hg_config_problems(path, &meta, config->owners);
    if (io != HG_IO_MISSING) {
        char *dir = directory_of(path);

        check_config_dir(config, dir);
        free(dir);
        check_way(config, path, &seen);
    }
    free(seen.items);
    if (io == HG_IO_ERROR) {
        hg_config_error(config->errors, at, why);
    } else if (io == HG_IO_OK) {
        config->bytes += text->len;
        io = config_limit(config, at) ? HG_IO_ERROR : HG_IO_OK;
    }
    return io;
}

static enum hg_io read_ssh_file(struct config *config, struct hg_ssh *ssh, const char *path,
                                unsigned depth, enum hg_ssh_scope scope)
{
    struct hg_buf text = {0};
    enum hg_io io = read_config(config, path, &text);

    if (io == HG_IO_OK) {
        hg_ssh_parse(ssh, path, text.data, text.len, depth, scope);
    }
    hg_buf_free(&text);
    return io;
}

static void include_ssh_files(void *ctx, struct hg_ssh *ssh, const char *pattern,
                              struct hg_place at, unsigned depth, enum hg_ssh_scope scope)
{
    struct config *config = ctx;
    struct hg_buf path = {0};
    struct hg_list names = {0};
    const char *base;
    char *dir;

    config->includes++;
    if (config_limit(config, at)) {
        return;
    }
    if (pattern[0] == '\0' || pattern[0] == '~' || strlen(pattern) >= HG_MAX_PATH) {
        hg_config_error(&ssh->errors, at, "Include of a path that is not supported");
        return;
    }
    if (pattern[0] != '/') {
        hg_buf_str(&path, SSH_DIR);
    }
    hg_buf_str(&path, pattern);
    base = strrchr(path.data, '/') + 1;
    dir = hg_copy(path.data, (size_t)(base - path.data));
    if (strpbrk(dir, "*?[\\") != NULL) {
        hg_config_error(&ssh->errors, at,
                        "Include with a wildcard in a directory is not supported");
        goto done;
    }
    check_config_dir(config, dir);
    if (strpbrk(base, "*?[\\") == NULL) {
        read_ssh_file(config, ssh, path.data, depth, scope);
    } else if (strlen(base) > MAX_PATTERN) {
        hg_config_error(&ssh->errors, at, "Include with a wildcard in a name that is too long");
    } else if (read_config_names(config, dir, &names) == HG_IO_OK) {
        for (size_t i = 0; i < names.len; i++) {
            if (fnmatch(base, names.items[i], FNM_PERIOD) == 0) {
                struct hg_buf file = {0};

                hg_buf_str(&file, dir);
                hg_buf_str(&file, names.items[i]);
                read_ssh_file(config, ssh, file.data, depth, scope);
                hg_buf_free(&file);
            }
        }
    }
done:
    free(dir);
    hg_list_free(&names);
    hg_buf_free(&path);
}

/* A value above `limit` is a finding, and `value` is what sshd uses when nothing sets it. */
static const struct {
    const char *name;
    long value;
    long limit;
} SSH_DEFAULTS[HG_SSH_KEYS] = {
    [HG_SSH_ROOT_LOGIN] = {"PermitRootLogin", 0, 0},
    [HG_SSH_PASSWORD] = {"PasswordAuthentication", 1, 0},
    [HG_SSH_KBD_INTERACTIVE] = {"KbdInteractiveAuthentication", 1, 0},
    [HG_SSH_EMPTY_PASSWORDS] = {"PermitEmptyPasswords", 0, 0},
    [HG_SSH_USE_PAM] = {"UsePAM", 0, 0},
    [HG_SSH_X11] = {"X11Forwarding", 0, 0},
    [HG_SSH_TCP] = {"AllowTcpForwarding", 1, 0},
    [HG_SSH_DISABLE] = {"DisableForwarding", 0, 0},
    [HG_SSH_MAX_TRIES] = {"MaxAuthTries", 6, 4},
    [HG_SSH_GRACE] = {"LoginGraceTime", 120, 60},
    [HG_SSH_ALIVE] = {"ClientAliveInterval", 0, 300},
    [HG_SSH_ENVIRONMENT] = {"PermitUserEnvironment", 0, 0},
    [HG_SSH_LOG_LEVEL] = {"LogLevel", HG_SSH_INFO, HG_SSH_VERBOSE},
};

/* For these two, 0 is not a short time: it turns the limit off. */
static bool is_time(enum hg_ssh_key key)
{
    return key == HG_SSH_GRACE || key == HG_SSH_ALIVE;
}

static bool is_weak_value(enum hg_ssh_key key, long value)
{
    return value > SSH_DEFAULTS[key].limit || (value == 0 && is_time(key)) ||
           (value < HG_SSH_INFO && key == HG_SSH_LOG_LEVEL);
}

static void add_ssh_value(struct hg_buf *out, enum hg_ssh_key key, long value)
{
    if (key == HG_SSH_MAX_TRIES || is_time(key)) {
        hg_buf_uint(out, (uint64_t)value);
    } else if (key == HG_SSH_LOG_LEVEL) {
        hg_buf_str(out, hg_ssh_log_level(value));
    } else if (key == HG_SSH_ENVIRONMENT && value == HG_SSH_LIST) {
        hg_buf_str(out, "with a list of variables");
    } else {
        hg_buf_str(out, value != 0 ? "yes" : "no");
    }
}

/* Lists the weak values of `key`. If the default is one of them, `file` is what has to set it. */
static void ssh_evidence(const struct hg_ssh *ssh, const char *file, enum hg_ssh_key key,
                         const char *note, struct hg_result *result)
{
    const struct hg_ssh_setting *rest = hg_ssh_find(ssh, key);
    struct hg_buf text = {0};

    for (size_t i = 0; i < ssh->len; i++) {
        const struct hg_ssh_setting *setting = &ssh->items[i];

        if (setting->key == key && is_weak_value(key, setting->value) &&
            (setting->scope == HG_SSH_MATCH || setting == rest)) {
            hg_buf_str(&text, SSH_DEFAULTS[key].name);
            hg_buf_str(&text, " ");
            add_ssh_value(&text, key, setting->value);
            hg_buf_str(&text, note);
            if (setting->match != NULL) {
                hg_buf_str(&text, ", in Match ");
                hg_buf_str(&text, setting->match);
            }
            hg_find_at(&result->evidence, (struct hg_place){setting->file, setting->line},
                       text.data);
            hg_buf_free(&text);
        }
    }
    if (rest == NULL && is_weak_value(key, SSH_DEFAULTS[key].value) && ssh->errors.len == 0) {
        hg_buf_str(&text, SSH_DEFAULTS[key].name);
        hg_buf_str(&text, " is not set (default: ");
        add_ssh_value(&text, key, SSH_DEFAULTS[key].value);
        hg_buf_str(&text, ")");
        hg_buf_str(&text, note);
        hg_find(&result->evidence, (struct hg_place){file, 0}, &text);
    }
}

/* For every connection: a Match block can turn it off again for some of them. */
static bool forwarding_disabled(const struct hg_ssh *ssh)
{
    const struct hg_ssh_setting *rest = hg_ssh_find(ssh, HG_SSH_DISABLE);

    for (size_t i = 0; i < ssh->len; i++) {
        if (ssh->items[i].key == HG_SSH_DISABLE && ssh->items[i].scope == HG_SSH_MATCH &&
            ssh->items[i].value == 0) {
            return false;
        }
    }
    return rest != NULL && rest->value != 0;
}

static const enum hg_rule_index SSH_RULES[] = {HG_SSHD_FILE, HG_SSH_ROOT, HG_SSH_PASSWORDS,
                                               HG_SSH_EMPTY, HG_SSH_FORWARDING,
                                               HG_SSH_TIMES, HG_SSH_SESSIONS};

/* All of SSH_RULES at once, as they are about the same files. */
static void audit_ssh(const struct audit *audit)
{
    struct config config = {.audit = audit, .owners = &audit->results[HG_SSHD_FILE].evidence};
    struct hg_ssh ssh = {.include = include_ssh_files, .ctx = &config};
    const char *file = SSHD_CONFIG;
    enum hg_io io;

    config.errors = &ssh.errors;
    io = read_ssh_file(&config, &ssh, file, 0, HG_SSH_GLOBAL);

    if (io == HG_IO_MISSING) {
        file = SSHD_VENDOR_CONFIG;
        io = read_ssh_file(&config, &ssh, file, 0, HG_SSH_GLOBAL);
    }
    if (io != HG_IO_MISSING) {
        const struct hg_ssh_setting *pam = hg_ssh_find(&ssh, HG_SSH_USE_PAM);
        struct hg_result *passwords = &audit->results[HG_SSH_PASSWORDS];

        check_config_dir(&config, SSH_DIR);
        ssh_evidence(&ssh, file, HG_SSH_ROOT_LOGIN, "", &audit->results[HG_SSH_ROOT]);
        ssh_evidence(&ssh, file, HG_SSH_EMPTY_PASSWORDS, "", &audit->results[HG_SSH_EMPTY]);
        ssh_evidence(&ssh, file, HG_SSH_PASSWORD, "", passwords);
        if (pam != NULL && pam->value != 0) {
            /* PAM asks for the password through this other method. */
            ssh_evidence(&ssh, file, HG_SSH_KBD_INTERACTIVE, ", and UsePAM is yes", passwords);
        }
        if (!forwarding_disabled(&ssh)) {
            ssh_evidence(&ssh, file, HG_SSH_X11, "", &audit->results[HG_SSH_FORWARDING]);
            ssh_evidence(&ssh, file, HG_SSH_TCP, "", &audit->results[HG_SSH_FORWARDING]);
        }
        ssh_evidence(&ssh, file, HG_SSH_MAX_TRIES, "", &audit->results[HG_SSH_FORWARDING]);
        ssh_evidence(&ssh, file, HG_SSH_GRACE, "", &audit->results[HG_SSH_TIMES]);
        ssh_evidence(&ssh, file, HG_SSH_ALIVE, "", &audit->results[HG_SSH_TIMES]);
        ssh_evidence(&ssh, file, HG_SSH_ENVIRONMENT, "", &audit->results[HG_SSH_SESSIONS]);
        ssh_evidence(&ssh, file, HG_SSH_LOG_LEVEL, "", &audit->results[HG_SSH_SESSIONS]);
    }
    for (size_t i = 0; i < sizeof(SSH_RULES) / sizeof(SSH_RULES[0]); i++) {
        struct hg_result *result = &audit->results[SSH_RULES[i]];

        for (size_t j = 0; j < ssh.errors.len; j++) {
            const struct hg_finding *error = &ssh.errors.items[j];
            struct hg_buf text = {0};

            hg_buf_str(&text, error->text);
            hg_find(&result->errors, (struct hg_place){error->path, error->line}, &text);
        }
        hg_settle(result, io != HG_IO_MISSING);
    }
    free(config.weak.items);
    hg_ssh_free(&ssh);
}

/* --- HG017 --- */

static enum hg_io read_sudoers(struct config *config, struct hg_sudo *sudo, const char *path,
                               unsigned depth)
{
    struct hg_buf text = {0};
    enum hg_io io = read_config(config, path, &text);

    if (io == HG_IO_OK) {
        hg_sudo_parse(sudo, path, text.data, text.len, depth);
    }
    hg_buf_free(&text);
    return io;
}

/* As sudo, without the names that have a dot or end in `~`, and without what is not a file. */
static void read_sudoers_dir(struct config *config, struct hg_sudo *sudo, const char *dir,
                             unsigned depth)
{
    struct hg_root *root = config->audit->root;
    struct hg_list names = {0};

    check_config_dir(config, dir);
    read_config_names(config, dir, &names);
    for (size_t i = 0; i < names.len; i++) {
        const char *name = names.items[i];
        struct hg_buf path = {0};
        struct hg_meta meta;

        if (strchr(name, '.') != NULL || name[strlen(name) - 1] == '~') {
            continue;
        }
        hg_buf_str(&path, dir);
        hg_buf_str(&path, name);
        if (hg_root_stat(root, path.data, &meta) != HG_IO_OK || meta.type == HG_FILE) {
            read_sudoers(config, sudo, path.data, depth);
        }
        hg_buf_free(&path);
    }
    hg_list_free(&names);
}

static void include_sudoers(void *ctx, struct hg_sudo *sudo, const char *name, bool directory,
                            struct hg_place at, unsigned depth)
{
    struct config *config = ctx;
    struct hg_buf path = {0};

    config->includes++;
    if (config_limit(config, at)) {
        return;
    }
    if (strlen(name) >= HG_MAX_PATH) {
        hg_config_error(config->errors, at, "an include with a path that is too long");
        return;
    }
    if (strstr(name, "%h") != NULL) {
        hg_config_error(config->errors, at, "an include with the host name is not supported");
        return;
    }
    if (name[0] != '/') {
        char *dir = directory_of(at.path);

        hg_buf_str(&path, dir);
        free(dir);
    }
    hg_buf_str(&path, name);
    if (directory) {
        hg_buf_str(&path, path.data[path.len - 1] == '/' ? "" : "/");
        read_sudoers_dir(config, sudo, path.data, depth);
    } else {
        read_sudoers(config, sudo, path.data, depth);
    }
    hg_buf_free(&path);
}

static void audit_sudoers(const struct audit *audit)
{
    struct hg_result *result = &audit->results[HG_SUDOERS];
    struct config config = {
        .audit = audit,
        .owners = &result->evidence,
        .errors = &result->errors,
    };
    struct hg_sudo sudo = {.errors = &result->errors, .include = include_sudoers, .ctx = &config};
    enum hg_io io = read_sudoers(&config, &sudo, SUDOERS, 0);

    if (io == HG_IO_MISSING) {
        io = read_sudoers(&config, &sudo, SUDOERS_VENDOR, 0);
    }
    free(config.weak.items);
    hg_sudo_finish(&sudo, &result->evidence);
    hg_settle(result, io != HG_IO_MISSING);
}

/* --- HG019 --- */

/* False if there is nothing at `path`. What is not a file, cron does not run. */
static bool check_cron_file(struct config *config, const char *path)
{
    struct hg_root *root = config->audit->root;
    struct hg_meta meta;
    enum hg_io io = hg_root_stat(root, path, &meta);

    if (io == HG_IO_ERROR) {
        hg_config_error(config->errors, (struct hg_place){path, 0}, root->why);
    } else if (io == HG_IO_OK && meta.type == HG_FILE) {
        hg_config_problems(path, &meta, config->owners);
        check_way(config, path, &root->weak);
    }
    return io != HG_IO_MISSING;
}

/*
 * Every name counts, also the ones that cron would leave out: which ones depends on the cron, and
 * a file that others can change may be a link to one that runs.
 */
static bool check_cron_dir(struct config *config, const char *dir)
{
    struct hg_root *root = config->audit->root;
    struct hg_list names = {0};
    enum hg_io io = hg_root_names(root, dir, MAX_NAMES, &names);

    if (io == HG_IO_ERROR) {
        hg_config_error(config->errors, (struct hg_place){dir, 0}, root->why);
    }
    if (io != HG_IO_MISSING) {
        check_config_dir(config, dir);
    }
    for (size_t i = 0; i < names.len; i++) {
        struct hg_buf path = {0};

        hg_buf_str(&path, dir);
        hg_buf_str(&path, names.items[i]);
        check_cron_file(config, path.data);
        hg_buf_free(&path);
    }
    hg_list_free(&names);
    return io != HG_IO_MISSING;
}

static void audit_cron(const struct audit *audit)
{
    static const char *const DIRS[] = {"/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/",
                                       "/etc/cron.weekly/", "/etc/cron.monthly/",
                                       "/etc/cron.yearly/"};
    struct hg_result *result = &audit->results[HG_CRON];
    struct config config = {
        .audit = audit,
        .owners = &result->evidence,
        .errors = &result->errors,
    };
    bool applies = check_cron_file(&config, "/etc/crontab");

    applies = check_cron_file(&config, "/etc/anacrontab") || applies;
    for (size_t i = 0; i < sizeof(DIRS) / sizeof(DIRS[0]); i++) {
        applies = check_cron_dir(&config, DIRS[i]) || applies;
    }
    free(config.weak.items);
    hg_settle(result, applies);
}

/* --- HG023 --- */

static void audit_account_files(const struct audit *audit)
{
    static const struct {
        const char *path;
        bool secret;
    } FILES[] = {{"/etc/passwd", false}, {"/etc/group", false}, {"/etc/gshadow", true}};
    struct hg_root *root = audit->root;
    struct hg_result *result = &audit->results[HG_ACCOUNT_FILES];
    struct config config = {
        .audit = audit,
        .owners = &result->evidence,
        .errors = &result->errors,
    };
    bool applies = false;

    for (size_t i = 0; i < sizeof(FILES) / sizeof(FILES[0]); i++) {
        struct hg_meta meta;
        enum hg_io io = hg_root_stat(root, FILES[i].path, &meta);

        applies = applies || io != HG_IO_MISSING;
        if (io == HG_IO_ERROR) {
            add_error(result, FILES[i].path, root->why);
        } else if (io == HG_IO_OK && meta.type != HG_FILE) {
            add_error(result, FILES[i].path, "not a regular file");
        } else if (io == HG_IO_OK) {
            check_way(&config, FILES[i].path, &root->weak);
            if (FILES[i].secret) {
                hg_shadow_problems(FILES[i].path, &meta, read_gid(audit, "shadow", result),
                                   &result->evidence);
            } else {
                hg_config_problems(FILES[i].path, &meta, &result->evidence);
            }
        }
    }
    free(config.weak.items);
    hg_settle(result, applies);
}

/* --- HG033 --- */

/* Only where ssh-keygen -A puts them: a HostKey line can name any other file. */
static void audit_host_keys(const struct audit *audit)
{
    struct hg_root *root = audit->root;
    struct hg_result *result = &audit->results[HG_HOST_KEYS];
    struct config config = {
        .audit = audit,
        .owners = &result->evidence,
        .errors = &result->errors,
    };
    struct hg_list names = {0};
    uint32_t keys_gid = 0;
    bool applies = false;

    if (hg_root_names(root, SSH_DIR, MAX_NAMES, &names) == HG_IO_ERROR) {
        add_error(result, SSH_DIR, root->why);
    }
    for (size_t i = 0; i < names.len; i++) {
        struct hg_buf path = {0};
        struct hg_meta meta;
        enum hg_io io;

        if (fnmatch("ssh_host_*_key", names.items[i], 0) != 0) {
            continue;
        }
        if (!applies) {
            keys_gid = read_gid(audit, "ssh_keys", result);
            applies = true;
        }
        hg_buf_str(&path, SSH_DIR);
        hg_buf_str(&path, names.items[i]);
        io = hg_root_stat(root, path.data, &meta);
        if (io == HG_IO_ERROR) {
            add_error(result, path.data, root->why);
        } else if (io == HG_IO_OK && meta.type != HG_FILE) {
            add_error(result, path.data, "not a regular file");
        } else if (io == HG_IO_OK) {
            hg_host_key_problems(path.data, &meta, keys_gid, &result->evidence);
            check_way(&config, path.data, &root->weak);
        }
        hg_buf_free(&path);
    }
    hg_list_free(&names);
    free(config.weak.items);
    hg_settle(result, applies);
}

/* --- HG026 --- */

static void check_unit(struct config *config, const char *dir, const char *name,
                       struct hg_result *result)
{
    struct hg_root *root = config->audit->root;
    struct hg_buf path = {0};
    struct hg_buf text = {0};
    struct hg_meta meta = {0}; /* without any problem, if nothing is known */
    enum hg_io io;

    hg_buf_str(&path, dir);
    hg_buf_str(&path, name);
    io = hg_root_read(root, path.data, MAX_CONFIG, &text, &meta);
    if (io == HG_IO_ERROR) {
        hg_config_error(config->errors, (struct hg_place){path.data, 0}, root->why);
    }
    if (io != HG_IO_MISSING) {
        hg_config_problems(path.data, &meta, config->owners);
        check_way(config, path.data, &root->weak);
    }
    config->bytes += text.len;
    if (config->bytes > MAX_UNITS) {
        config->stopped = true;
        hg_config_error(config->errors, (struct hg_place){path.data, 0},
                        "too much text in all the units");
    } else if (io == HG_IO_OK) {
        hg_unit_parse(path.data, text.data, text.len, &result->evidence, &result->errors);
    }
    hg_buf_free(&text);
    hg_buf_free(&path);
}

static bool ends_with(const char *name, const char *suffix)
{
    size_t len = strlen(name);
    size_t suffix_len = strlen(suffix);

    return len > suffix_len && strcmp(name + len - suffix_len, suffix) == 0;
}

/*
 * The files of `dir` with this suffix. All the directories share one limit of names. False if
 * there is no such directory.
 */
static bool check_unit_dir(struct config *config, const char *dir, const char *suffix,
                           struct hg_list *names, struct hg_result *result)
{
    struct hg_root *root = config->audit->root;
    enum hg_io io = hg_root_names(root, dir, MAX_NAMES - config->names, names);

    if (io == HG_IO_MISSING) {
        return false;
    }
    if (io == HG_IO_ERROR) {
        hg_config_error(config->errors, (struct hg_place){dir, 0}, root->why);
    }
    config->names += names->len;
    check_config_dir(config, dir);
    for (size_t i = 0; i < names->len && !config->stopped; i++) {
        /* What is a link to /dev/null is masked: systemd does not use it. */
        if (ends_with(names->items[i], suffix) &&
            !hg_root_links_to(root, dir, names->items[i], "/dev/null")) {
            check_unit(config, dir, names->items[i], result);
        }
    }
    return true;
}

static void audit_units(const struct audit *audit)
{
    const char *dir = "/etc/systemd/system/";
    struct hg_result *result = &audit->results[HG_UNITS];
    struct config config = {
        .audit = audit,
        .owners = &result->evidence,
        .errors = &result->errors,
    };
    struct hg_list names = {0};
    bool applies = check_unit_dir(&config, dir, ".service", &names, result);

    /* What `systemctl edit` writes, for one unit, for a-.service and the like, or for all. */
    for (size_t i = 0; i < names.len && !config.stopped; i++) {
        struct hg_list added = {0};
        struct hg_buf path = {0};

        if (!ends_with(names.items[i], ".service.d") && strcmp(names.items[i], "service.d") != 0) {
            continue;
        }
        hg_buf_str(&path, dir);
        hg_buf_str(&path, names.items[i]);
        hg_buf_str(&path, "/");
        check_unit_dir(&config, path.data, ".conf", &added, result);
        hg_list_free(&added);
        hg_buf_free(&path);
    }
    hg_list_free(&names);
    free(config.weak.items);
    hg_settle(result, applies);
}

/* --- HG027 --- */

/* read_config() for a rule that does not judge who can change the file. */
static enum hg_io read_plain(struct config *config, const char *path, struct hg_buf *text)
{
    const struct hg_place at = {path, 0};
    struct hg_meta meta;
    enum hg_io io;

    config->files++;
    if (config_limit(config, at)) {
        return HG_IO_ERROR;
    }
    io = hg_root_read(config->audit->root, path, MAX_CONFIG, text, &meta);
    if (io == HG_IO_ERROR) {
        hg_config_error(config->errors, at, config->audit->root->why);
    } else if (io == HG_IO_OK) {
        config->bytes += text->len;
        io = config_limit(config, at) ? HG_IO_ERROR : HG_IO_OK;
    }
    return io;
}

/* False if there is nothing at `path`. */
static bool read_pam_file(struct config *config, struct hg_pam *pam, const char *name,
                          const char *path)
{
    struct hg_buf text = {0};
    enum hg_io io = read_plain(config, path, &text);

    if (io == HG_IO_OK) {
        hg_pam_parse(pam, name, path, text.data, text.len);
    } else if (io == HG_IO_ERROR) {
        hg_pam_unreadable(pam, name, path);
    }
    hg_buf_free(&text);
    return io != HG_IO_MISSING;
}

/* In the order of libpam. What distributions bring is used when /etc has no file with its name. */
static const char *const PAM_DIRS[] = {PAM_DIR, "/usr/lib/pam.d/", "/usr/etc/pam.d/"};

#define PAM_DIRS_LEN (sizeof(PAM_DIRS) / sizeof(PAM_DIRS[0]))

/* A name that `from` includes. One that does not exist breaks the service. */
static void read_pam_include(struct config *config, struct hg_pam *pam, const char *name,
                             const char *from)
{
    struct hg_buf text = {0};
    bool absolute = name[0] == '/';
    bool found = false;

    for (size_t i = 0; i < (absolute ? 1 : PAM_DIRS_LEN) && !found && !config->stopped; i++) {
        struct hg_buf path = {0};

        hg_buf_str(&path, absolute ? "" : PAM_DIRS[i]);
        hg_buf_str(&path, name);
        found = read_pam_file(config, pam, name, path.data);
        hg_buf_free(&path);
    }
    if (!found) {
        hg_buf_str(&text, "includes ");
        hg_buf_str(&text, name);
        hg_buf_str(&text, ", that does not exist");
        hg_config_error(config->errors, (struct hg_place){from, 0}, text.data);
        hg_pam_unreadable(pam, name, from);
        hg_buf_free(&text);
    }
}

/* Every file of the directories, and then what they include from other places. */
static bool read_pam(struct config *config, struct hg_pam *pam)
{
    bool exists = false;

    for (size_t i = 0; i < PAM_DIRS_LEN; i++) {
        struct hg_list names = {0};

        exists = read_config_names(config, PAM_DIRS[i], &names) != HG_IO_MISSING || exists;
        for (size_t j = 0; j < names.len && !config->stopped; j++) {
            struct hg_buf path = {0};
            struct hg_meta meta;

            hg_buf_str(&path, PAM_DIRS[i]);
            hg_buf_str(&path, names.items[j]);
            /* A name with a dot is a copy, as sshd.dpkg-old, unless something includes it. */
            if (strpbrk(names.items[j], ".~") == NULL && !hg_pam_has(pam, names.items[j]) &&
                (hg_root_stat(config->audit->root, path.data, &meta) != HG_IO_OK ||
                 meta.type != HG_DIR)) {
                read_pam_file(config, pam, names.items[j], path.data);
            }
            hg_buf_free(&path);
        }
        hg_list_free(&names);
    }
    for (size_t i = 0; i < pam->len; i++) { /* it grows here */
        for (size_t j = 0; j < pam->files[i].includes.len && !config->stopped; j++) {
            const char *name = pam->files[i].includes.items[j];

            if (!hg_pam_has(pam, name)) {
                read_pam_include(config, pam, name, pam->files[i].path);
            }
        }
    }
    return exists;
}

/* The `deny` of the locks that do not have it in their line. Without the file, it is 3. */
static bool read_pam_limits(struct config *config, struct hg_pam *pam, struct hg_result *result)
{
    bool found = false;

    if (!pam->locks) { /* what the file says would count for the first lock */
        hg_list_add(&pam->limits, "", 0);
    }
    for (size_t i = 0; i < pam->limits.len; i++) {
        const char *path = pam->limits.items[i];
        bool usual = path[0] == '\0';
        struct hg_buf text = {0};
        enum hg_io io;

        path = usual ? FAILLOCK_CONF : path;
        io = read_plain(config, path, &text);
        if (io == HG_IO_MISSING && usual) {
            path = FAILLOCK_VENDOR_CONF;
            io = read_plain(config, path, &text);
        }
        if (io == HG_IO_OK) {
            hg_faillock_parse(path, text.data, text.len, &result->evidence, &result->errors);
        } else if (io == HG_IO_MISSING && !usual) {
            add_error(result, path, "not found, and a pam_faillock uses it");
        }
        found = found || io != HG_IO_MISSING;
        hg_buf_free(&text);
    }
    return found;
}

static void audit_pam(const struct audit *audit)
{
    const char *old = "/etc/pam.conf";
    struct hg_result *result = &audit->results[HG_PAM_LOCK];
    struct config config = {.audit = audit, .errors = &result->errors};
    struct hg_pam pam = {.evidence = &result->evidence, .errors = &result->errors};
    struct hg_meta meta;
    bool applies = read_pam(&config, &pam);

    if (!applies && hg_root_stat(audit->root, old, &meta) != HG_IO_MISSING) {
        add_error(result, old, "without /etc/pam.d, this file is not supported");
    }
    if (!config.stopped) {
        hg_pam_finish(&pam);
    }
    applies = read_pam_limits(&config, &pam, result) || applies;
    hg_pam_free(&pam);
    hg_settle(result, applies);
}

/* --- HG020 --- */

static void judge_mount(struct hg_result *result, const char *path, const struct hg_mount *mount)
{
    const struct {
        bool on;
        const char *name;
    } OPTIONS[] = {
        {mount->noexec, "noexec"},
        {mount->nosuid, "nosuid"},
        {mount->nodev, "nodev"},
    };
    struct hg_buf missing = {0};

    for (size_t i = 0; i < sizeof(OPTIONS) / sizeof(OPTIONS[0]); i++) {
        if (!OPTIONS[i].on) {
            hg_buf_str(&missing, missing.len == 0 ? "mounted without " : ", ");
            hg_buf_str(&missing, OPTIONS[i].name);
        }
    }
    if (missing.len > 0) {
        hg_find_at(&result->evidence, (struct hg_place){path, 0}, missing.data);
    }
    hg_buf_free(&missing);
}

/* As part of another file system they cannot have options of their own: that is not judged. */
static void audit_mounts(const struct audit *audit)
{
    static const char *const POINTS[] = {"/tmp", "/dev/shm"};
    const char *path = "/proc/mounts";
    struct hg_result *result = &audit->results[HG_MOUNTS];
    struct hg_buf text = {0};
    struct hg_meta meta;
    bool applies = false;
    enum hg_io io = hg_root_read(audit->root, path, MAX_TABLE, &text, &meta);

    if (io == HG_IO_MISSING) {
        settle_proc(audit, result, false, path);
        return;
    }
    if (io == HG_IO_ERROR) {
        add_error(result, path, audit->root->why);
    }
    for (size_t i = 0; io == HG_IO_OK && i < sizeof(POINTS) / sizeof(POINTS[0]); i++) {
        struct hg_mount mount;
        size_t line = hg_mount_find(text.data, text.len, POINTS[i], &mount);

        if (line != 0) {
            hg_find_at(&result->errors, (struct hg_place){path, line},
                       "not in the format of the kernel");
        }
        if (mount.found) {
            applies = true;
            judge_mount(result, POINTS[i], &mount);
        }
    }
    hg_buf_free(&text);
    hg_settle(result, applies);
}

/* --- HG018, HG022 and HG031 --- */

typedef void config_parser(const char *file, const char *text, size_t len,
                           struct hg_findings *evidence, struct hg_findings *errors);

/* For the rules about the text of one file. `vendor` is used while `path` does not exist. */
static void audit_file(const struct audit *audit, enum hg_rule_index rule, const char *path,
                       const char *vendor, config_parser *parse)
{
    struct hg_result *result = &audit->results[rule];
    struct hg_buf text = {0};
    struct hg_meta meta;
    enum hg_io io = hg_root_read(audit->root, path, MAX_CONFIG, &text, &meta);

    if (io == HG_IO_MISSING && vendor != NULL) {
        path = vendor;
        io = hg_root_read(audit->root, path, MAX_CONFIG, &text, &meta);
    }
    if (io == HG_IO_ERROR) {
        add_error(result, path, audit->root->why);
    } else if (io == HG_IO_OK) {
        parse(path, text.data, text.len, &result->evidence, &result->errors);
    }
    hg_buf_free(&text);
    hg_settle(result, io != HG_IO_MISSING);
}

/* --- HG029 --- */

/* In the order of kmod: a file hides the ones with its name in the next directories. */
static const char *const MODPROBE_DIRS[] = {"/etc/modprobe.d/", "/run/modprobe.d/",
                                            "/usr/local/lib/modprobe.d/",
                                            "/usr/lib/modprobe.d/", "/lib/modprobe.d/"};

#define MODPROBE_DIRS_LEN (sizeof(MODPROBE_DIRS) / sizeof(MODPROBE_DIRS[0]))

static bool has_name(const struct hg_list *names, const char *name)
{
    for (size_t i = 0; i < names->len; i++) {
        if (strcmp(names->items[i], name) == 0) {
            return true;
        }
    }
    return false;
}

static bool read_modprobe(struct config *config, struct hg_modprobe *state)
{
    struct hg_list used = {0};
    bool exists = false;

    for (size_t i = 0; i < MODPROBE_DIRS_LEN; i++) {
        struct hg_list names = {0};

        exists = read_config_names(config, MODPROBE_DIRS[i], &names) != HG_IO_MISSING || exists;
        for (size_t j = 0; j < names.len && !config->stopped; j++) {
            const char *name = names.items[j];
            struct hg_buf path = {0};
            struct hg_buf text = {0};

            if (name[0] == '.' || has_name(&used, name) ||
                (!ends_with(name, ".conf") && !ends_with(name, ".alias"))) {
                continue;
            }
            hg_list_add(&used, name, strlen(name));
            if (hg_root_links_to(config->audit->root, MODPROBE_DIRS[i], name, "/dev/null")) {
                continue; /* it is only there to hide the others */
            }
            hg_buf_str(&path, MODPROBE_DIRS[i]);
            hg_buf_str(&path, name);
            if (read_plain(config, path.data, &text) == HG_IO_OK) {
                hg_modprobe_parse(state, path.data, text.data, text.len, config->errors);
            }
            hg_buf_free(&text);
            hg_buf_free(&path);
        }
        hg_list_free(&names);
    }
    hg_list_free(&used);
    return exists;
}

static void audit_old_fs(const struct audit *audit)
{
    static const char *const MODULES[] = {"/lib/modules", "/usr/lib/modules"};
    const struct hg_place at = {"/etc/modprobe.d", 0};
    struct hg_result *result = &audit->results[HG_OLD_FILE_SYSTEMS];
    struct config config = {.audit = audit, .errors = &result->errors};
    struct hg_modprobe state = {0};
    bool applies = read_modprobe(&config, &state);

    for (size_t i = 0; i < 2 && !applies; i++) { /* a system without modules has none to load */
        struct hg_meta meta;

        applies = hg_root_stat(audit->root, MODULES[i], &meta) != HG_IO_MISSING;
    }
    for (size_t i = 0; i < HG_OLD_FS && applies && result->errors.len == 0; i++) {
        if (!hg_modprobe_disables(&state, i)) {
            struct hg_buf text = {0};

            hg_buf_str(&text, hg_old_fs[i]);
            hg_buf_str(&text, " is not disabled");
            hg_find_at(&result->evidence, at, text.data);
            hg_buf_free(&text);
        }
    }
    hg_settle(result, applies);
}

/* --- HG030 --- */

static void check_services(struct config *config, const char *path, config_parser *parse,
                           struct hg_result *result)
{
    struct hg_buf text = {0};

    if (read_plain(config, path, &text) == HG_IO_OK) {
        parse(path, text.data, text.len, &result->evidence, &result->errors);
    }
    hg_buf_free(&text);
}

/* xinetd leaves out the names with a dot or with `~` at the end, and inetd takes every file. */
static void check_services_dir(struct config *config, const char *dir, bool copies,
                               config_parser *parse, struct hg_result *result)
{
    struct hg_root *root = config->audit->root;
    struct hg_list names = {0};

    read_config_names(config, dir, &names);
    for (size_t i = 0; i < names.len && !config->stopped; i++) {
        const char *name = names.items[i];
        struct hg_buf path = {0};
        struct hg_meta meta;

        if (!copies && (strchr(name, '.') != NULL || name[strlen(name) - 1] == '~')) {
            continue;
        }
        hg_buf_str(&path, dir);
        hg_buf_str(&path, name);
        if (hg_root_stat(root, path.data, &meta) != HG_IO_OK || meta.type == HG_FILE) {
            check_services(config, path.data, parse, result);
        }
        hg_buf_free(&path);
    }
    hg_list_free(&names);
}

static void audit_old_services(const struct audit *audit)
{
    const char *trust = "/etc/hosts.equiv";
    struct hg_result *result = &audit->results[HG_OLD_SERVICES];
    struct config config = {.audit = audit, .errors = &result->errors};
    struct hg_meta meta;
    enum hg_io io = hg_root_stat(audit->root, trust, &meta);

    if (io == HG_IO_ERROR && !hg_root_links_to(audit->root, "/etc/", "hosts.equiv", "/dev/null")) {
        add_error(result, trust, audit->root->why);
    } else if (io == HG_IO_OK && meta.type == HG_FILE) { /* a directory or a device trust nobody */
        hg_find_at(&result->evidence, (struct hg_place){trust, 0},
                   "lets users of other hosts in without a password");
    }
    check_services(&config, "/etc/inetd.conf", hg_inetd_parse, result);
    check_services_dir(&config, "/etc/inetd.d/", true, hg_inetd_parse, result);
    check_services(&config, "/etc/xinetd.conf", hg_xinetd_parse, result);
    check_services_dir(&config, "/etc/xinetd.d/", false, hg_xinetd_parse, result);
    hg_settle(result, hg_root_stat(audit->root, "/etc", &meta) != HG_IO_MISSING);
}

/* --- HG008 to HG011, HG013 to HG015, HG021, HG024, HG028 and HG032 --- */

static bool parse_number(const char *text, size_t len, long *value)
{
    size_t i = 0;
    bool negative = len > 0 && text[0] == '-';

    *value = 0;
    if (len > 0 && text[len - 1] == '\n') {
        len--;
    }
    for (i = negative ? 1 : 0; i < len; i++) {
        if (text[i] < '0' || text[i] > '9' || *value > 100000000L) {
            return false;
        }
        *value = *value * 10 + (text[i] - '0');
    }
    if (negative) {
        *value = -*value;
    }
    return len > (negative ? 1U : 0U);
}

/* HG_IO_ERROR was already added to the result. */
static enum hg_io read_sysctl(const struct audit *audit, struct hg_result *result,
                              const char *path, long *value)
{
    struct hg_buf text = {0};
    struct hg_meta meta;
    enum hg_io io = hg_root_read(audit->root, path, MAX_SYSCTL, &text, &meta);

    if (io == HG_IO_ERROR) {
        add_error(result, path, audit->root->why);
    } else if (io == HG_IO_OK && !parse_number(text.data, text.len, value)) {
        add_error(result, path, "not a number");
        io = HG_IO_ERROR;
    }
    hg_buf_free(&text);
    return io;
}

/* As in sysctl.conf: the path without /proc/sys/ and with dots, and a dot of eth0.100 as `/`. */
static void add_value(struct hg_result *result, const char *path, long value)
{
    struct hg_buf text = {0};

    for (const char *c = path + strlen("/proc/sys/"); *c != '\0'; c++) {
        hg_buf_add(&text, *c == '/' ? "." : (*c == '.' ? "/" : c), 1);
    }
    hg_buf_str(&text, value < 0 ? " = -" : " = ");
    hg_buf_uint(&text, (uint64_t)(value < 0 ? -value : value));
    hg_find(&result->evidence, (struct hg_place){path, 0}, &text);
}

static const struct {
    enum hg_rule_index rule;
    enum { ZERO, NOT_ZERO, UNDER_2 } bad;
    const char *path;
} SYSCTLS[] = {
    {HG_FORWARDING, NOT_ZERO, IP_FORWARD},
    {HG_FORWARDING, NOT_ZERO, "/proc/sys/net/ipv6/conf/all/forwarding"},
    {HG_KERNEL_LEAKS, ZERO, "/proc/sys/kernel/kptr_restrict"},
    {HG_KERNEL_LEAKS, ZERO, "/proc/sys/kernel/dmesg_restrict"},
    {HG_BPF_KEXEC, ZERO, "/proc/sys/kernel/unprivileged_bpf_disabled"},
    {HG_BPF_KEXEC, ZERO, "/proc/sys/kernel/kexec_load_disabled"},
    {HG_FILE_LINKS, ZERO, "/proc/sys/fs/protected_hardlinks"},
    {HG_FILE_LINKS, ZERO, "/proc/sys/fs/protected_symlinks"},
    {HG_FILE_LINKS, NOT_ZERO, SUID_DUMPABLE},
    {HG_ASLR_COOKIES, UNDER_2, "/proc/sys/kernel/randomize_va_space"},
    {HG_ASLR_COOKIES, ZERO, "/proc/sys/net/ipv4/tcp_syncookies"},
    {HG_BROADCASTS, ZERO, "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts"},
    {HG_BROADCASTS, ZERO, "/proc/sys/net/ipv4/tcp_rfc1337"},
    {HG_SEND_REDIRECTS, NOT_ZERO, "/proc/sys/net/ipv4/conf/all/send_redirects"},
    {HG_SEND_REDIRECTS, NOT_ZERO, "/proc/sys/net/ipv4/conf/default/send_redirects"},
};

static bool is_bad_value(size_t i, long value)
{
    switch (SYSCTLS[i].bad) {
    case ZERO:
        return value == 0;
    case NOT_ZERO:
        return value != 0;
    default:
        return value < 2;
    }
}

/* See hg_profile_note(). */
static bool is_accepted(const struct audit *audit, const char *path, long value)
{
    return audit->options->profile == HG_WORKSTATION &&
           (strcmp(path, IP_FORWARD) == 0 || (strcmp(path, SUID_DUMPABLE) == 0 && value == 2));
}

/* For the rules that judge each value on its own. */
static void audit_sysctls(const struct audit *audit, enum hg_rule_index rule)
{
    struct hg_result *result = &audit->results[rule];
    const char *first = NULL;
    bool applies = false;

    for (size_t i = 0; i < sizeof(SYSCTLS) / sizeof(SYSCTLS[0]); i++) {
        long value = 0;
        enum hg_io io;

        if (SYSCTLS[i].rule != rule) {
            continue;
        }
        first = first == NULL ? SYSCTLS[i].path : first;
        io = read_sysctl(audit, result, SYSCTLS[i].path, &value);
        applies = applies || io != HG_IO_MISSING;
        if (io == HG_IO_OK && is_bad_value(i, value) &&
            !is_accepted(audit, SYSCTLS[i].path, value)) {
            add_value(result, SYSCTLS[i].path, value);
        }
    }
    if (rule == HG_BPF_KEXEC && !applies) {
        struct hg_meta meta;

        /* A kernel built without BPF and kexec has neither value, and is safe from both. */
        applies = hg_root_stat(audit->root, "/proc/sys/kernel", &meta) == HG_IO_OK;
    }
    settle_proc(audit, result, applies, first);
}

/* The other two entries of a conf directory are values for the rest, and "lo" gets no traffic. */
static bool is_interface(const char *name)
{
    return strcmp(name, "all") != 0 && strcmp(name, "default") != 0 && strcmp(name, "lo") != 0;
}

static void audit_rp_filter(const struct audit *audit)
{
    const char *dir = "/proc/sys/net/ipv4/conf";
    const char *all_path = "/proc/sys/net/ipv4/conf/all/rp_filter";
    struct hg_result *result = &audit->results[HG_RP_FILTER];
    struct hg_list names = {0};
    long all = 0;
    bool judge = false;
    enum hg_io io = hg_root_names(audit->root, dir, MAX_NAMES, &names);

    if (io == HG_IO_ERROR) {
        add_error(result, dir, audit->root->why);
    } else if (io == HG_IO_OK) {
        enum hg_io all_io = read_sysctl(audit, result, all_path, &all);

        if (all_io == HG_IO_MISSING) {
            add_error(result, all_path, "not found");
        }
        judge = all_io == HG_IO_OK && all == 0;
    }
    /* The kernel uses the higher of the two values, "all" and the one of the interface. */
    for (size_t i = 0; judge && i < names.len; i++) {
        const char *name = names.items[i];
        struct hg_buf path = {0};
        long value = 0;

        if (!is_interface(name)) {
            continue;
        }
        hg_buf_str(&path, dir);
        hg_buf_str(&path, "/");
        hg_buf_str(&path, name);
        hg_buf_str(&path, "/rp_filter");
        /* An interface can go away while this runs. */
        if (read_sysctl(audit, result, path.data, &value) == HG_IO_OK && value == 0) {
            add_value(result, path.data, value);
        }
        hg_buf_free(&path);
    }
    hg_list_free(&names);
    settle_proc(audit, result, io != HG_IO_MISSING, dir);
}

/* The settings of the interfaces for one version of IP. */
struct conf {
    const struct audit *audit;
    struct hg_result *result;
    const char *dir;
};

static char *conf_path(const struct conf *conf, const char *name, const char *key)
{
    struct hg_buf path = {0};

    hg_buf_str(&path, conf->dir);
    hg_buf_str(&path, "/");
    hg_buf_str(&path, name);
    hg_buf_str(&path, "/");
    hg_buf_str(&path, key);
    return path.data;
}

/* What does not exist is 0, as an interface can go away while this runs. False on an error. */
static bool read_conf(const struct conf *conf, const char *name, const char *key, long *value)
{
    char *path = conf_path(conf, name, key);
    enum hg_io io = read_sysctl(conf->audit, conf->result, path, value);

    free(path);
    if (io != HG_IO_OK) {
        *value = 0;
    }
    return io != HG_IO_ERROR;
}

static void add_conf(const struct conf *conf, const char *name, const char *key, long value)
{
    if (value != 0) {
        char *path = conf_path(conf, name, key);

        add_value(conf->result, path, value);
        free(path);
    }
}

/* IN_DEV_RX_REDIRECTS() and IN_DEV_SOURCE_ROUTE() of the kernel. */
static void judge_ipv4(const struct conf *conf, const char *name)
{
    long all = 0;
    long own = 0;
    long router = 0;

    read_conf(conf, "all", "accept_redirects", &all);
    read_conf(conf, name, "accept_redirects", &own);
    /* One of the two values is enough, but a router needs both. */
    if ((all != 0 && own != 0) ||
        ((all != 0 || own != 0) && read_conf(conf, name, "forwarding", &router) && router == 0)) {
        add_conf(conf, "all", "accept_redirects", all);
        add_conf(conf, name, "accept_redirects", own);
    }
    read_conf(conf, "all", "accept_source_route", &all);
    read_conf(conf, name, "accept_source_route", &own);
    if (all != 0 && own != 0) {
        add_conf(conf, "all", "accept_source_route", all);
        add_conf(conf, name, "accept_source_route", own);
    }
}

/* rt6_do_redirect() and ipv6_rthdr_rcv() of the kernel. */
static void judge_ipv6(const struct conf *conf, const char *name)
{
    long off = 0;
    long all = 0;
    long own = 0;
    long router = 0;

    if (!read_conf(conf, name, "disable_ipv6", &off) || off != 0) {
        return;
    }
    /* "all" does not count, and a router never accepts them. */
    read_conf(conf, name, "accept_redirects", &own);
    if (own != 0 && read_conf(conf, name, "forwarding", &router) && router == 0) {
        add_conf(conf, name, "accept_redirects", own);
    }
    /* The lower of the two counts, and 0 only lets in the headers of Mobile IPv6. */
    read_conf(conf, "all", "accept_source_route", &all);
    read_conf(conf, name, "accept_source_route", &own);
    if (all > 0 && own > 0) {
        add_conf(conf, "all", "accept_source_route", all);
        add_conf(conf, name, "accept_source_route", own);
    }
}

/* False if the kernel does not have that version of IP. */
static bool each_interface(const struct conf *conf,
                           void (*judge)(const struct conf *conf, const char *name))
{
    struct hg_list names = {0};
    enum hg_io io = hg_root_names(conf->audit->root, conf->dir, MAX_NAMES, &names);

    if (io == HG_IO_ERROR) {
        add_error(conf->result, conf->dir, conf->audit->root->why);
    }
    for (size_t i = 0; i < names.len; i++) {
        if (is_interface(names.items[i])) {
            judge(conf, names.items[i]);
        }
    }
    hg_list_free(&names);
    return io != HG_IO_MISSING;
}

static void audit_redirects(const struct audit *audit)
{
    struct hg_result *result = &audit->results[HG_REDIRECTS];
    const struct conf ipv4 = {audit, result, "/proc/sys/net/ipv4/conf"};
    const struct conf ipv6 = {audit, result, "/proc/sys/net/ipv6/conf"};
    bool has_ipv4 = each_interface(&ipv4, judge_ipv4);
    bool has_ipv6 = each_interface(&ipv6, judge_ipv6);

    settle_proc(audit, result, has_ipv4 || has_ipv6, ipv4.dir);
}

static void judge_forwarding(const struct conf *conf, const char *name)
{
    long own = 0;

    read_conf(conf, name, "forwarding", &own);
    add_conf(conf, name, "forwarding", own);
}

/*
 * ip_forward only changes the value of every interface at once. The kernel then looks at the one
 * that a packet came from, which can be 1 with ip_forward at 0. For IPv6, it looks at "all".
 */
static void audit_forwarding(const struct audit *audit)
{
    struct hg_result *result = &audit->results[HG_FORWARDING];
    const struct conf ipv4 = {audit, result, "/proc/sys/net/ipv4/conf"};
    long all = 0;

    if (read_sysctl(audit, result, IP_FORWARD, &all) == HG_IO_OK && all == 0 &&
        !is_accepted(audit, IP_FORWARD, 1)) { /* for an interface it is the same thing */
        each_interface(&ipv4, judge_forwarding);
    }
    audit_sysctls(audit, HG_FORWARDING);
}

static void judge_send_redirects(const struct conf *conf, const char *name)
{
    long own = 0;

    read_conf(conf, name, "send_redirects", &own);
    add_conf(conf, name, "send_redirects", own);
}

/* IN_DEV_TX_REDIRECTS() of the kernel: one of the two values is enough, "all" or its own. */
static void audit_send_redirects(const struct audit *audit)
{
    struct hg_result *result = &audit->results[HG_SEND_REDIRECTS];
    const struct conf ipv4 = {audit, result, "/proc/sys/net/ipv4/conf"};
    long all = 0;

    if (read_sysctl(audit, result, "/proc/sys/net/ipv4/conf/all/send_redirects", &all) ==
            HG_IO_OK && all == 0) {
        each_interface(&ipv4, judge_send_redirects);
    }
    audit_sysctls(audit, HG_SEND_REDIRECTS);
}

/* ipv6_accept_ra() of the kernel: a router only accepts them with 2. */
static void judge_router_ads(const struct conf *conf, const char *name)
{
    long off = 0;
    long own = 0;
    long router = 0;

    if (!read_conf(conf, name, "disable_ipv6", &off) || off != 0) {
        return;
    }
    read_conf(conf, name, "accept_ra", &own);
    if (own != 0 && read_conf(conf, name, "forwarding", &router) && (router == 0 || own == 2)) {
        add_conf(conf, name, "accept_ra", own);
    }
}

/*
 * The kernel never looks at "all", and a new interface starts with "default". Both are judged as
 * if they were an interface: they say what the system is meant to do.
 */
static void audit_router_ads(const struct audit *audit)
{
    struct hg_result *result = &audit->results[HG_ROUTER_ADS];
    const char *path = "/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses";
    const struct conf ipv6 = {audit, result, "/proc/sys/net/ipv6/conf"};
    long ignored = 0;
    enum hg_io io = read_sysctl(audit, result, path, &ignored);
    bool has_ipv6 = each_interface(&ipv6, judge_router_ads);

    if (io == HG_IO_OK && ignored == 0) {
        add_value(result, path, ignored);
    }
    if (has_ipv6) {
        judge_router_ads(&ipv6, "all");
        judge_router_ads(&ipv6, "default");
    }
    settle_proc(audit, result, io != HG_IO_MISSING || has_ipv6, path);
}

static void audit_ptrace(const struct audit *audit)
{
    const char *path = "/proc/sys/kernel/yama/ptrace_scope";
    const char *kernel = "/proc/sys/kernel";
    struct hg_result *result = &audit->results[HG_PTRACE];
    struct hg_meta meta;
    long value = 0;
    bool applies = true;
    enum hg_io io = read_sysctl(audit, result, path, &value);

    if (io == HG_IO_OK && value == 0) {
        add_value(result, path, value);
    } else if (io == HG_IO_MISSING) {
        io = hg_root_stat(audit->root, kernel, &meta);
        applies = io != HG_IO_MISSING;
        if (io == HG_IO_OK) {
            add_text(result, kernel, "the Yama security module is not enabled");
        } else if (io == HG_IO_ERROR) {
            add_error(result, kernel, audit->root->why);
        }
    }
    settle_proc(audit, result, applies, path);
}

/* --- HG012 --- */

static void visit_path(void *ctx, const char *path, const struct hg_meta *meta)
{
    struct hg_result *result = ctx;

    if ((meta->mode & 0002U) != 0) {
        struct hg_buf text = {0};

        hg_buf_str(&text, path);
        hg_buf_str(&text, " (mode ");
        hg_buf_mode(&text, meta->mode);
        hg_buf_str(&text, ")");
        hg_find(&result->evidence, (struct hg_place){path, 0}, &text);
    }
}

static void walk_error(void *ctx, const char *path, const char *why)
{
    add_error(ctx, path, why);
}

static void audit_world_writable(const struct audit *audit)
{
    static const struct {
        const char *path;
        enum hg_depth depth;
    } CRITICAL[] = {
        {"/", HG_ITSELF},
        {"/etc", HG_TREE},
        {"/usr", HG_ITSELF},
        {"/usr/bin", HG_ENTRIES},
        {"/usr/sbin", HG_ENTRIES},
        {"/usr/local", HG_ITSELF},
        {"/usr/local/bin", HG_ENTRIES},
        {"/usr/local/sbin", HG_ENTRIES},
        {"/usr/lib/systemd/system", HG_TREE},
        {"/bin", HG_ENTRIES},
        {"/sbin", HG_ENTRIES},
        {"/lib/systemd/system", HG_TREE},
        {"/boot", HG_TREE},
    };
    struct hg_result *result = &audit->results[HG_WORLD_WRITABLE];
    struct hg_walk walk = {
        .visit = visit_path, .error = walk_error, .ctx = result, .budget = MAX_WALK};
    bool applies = false;

    for (size_t i = 0; i < sizeof(CRITICAL) / sizeof(CRITICAL[0]); i++) {
        const char *path = CRITICAL[i].path;
        enum hg_io io = hg_root_walk(audit->root, path, CRITICAL[i].depth, &walk);

        if (io == HG_IO_ERROR) {
            add_error(result, path, audit->root->why);
        }
        /* The root of the tree is always there and says nothing about the system. */
        applies = applies || (i > 0 && io != HG_IO_MISSING);
    }
    free(walk.seen);
    hg_settle(result, applies);
}

static bool is_ssh_rule(size_t rule)
{
    for (size_t i = 0; i < sizeof(SSH_RULES) / sizeof(SSH_RULES[0]); i++) {
        if (SSH_RULES[i] == rule) {
            return true;
        }
    }
    return false;
}

static void audit_rule(const struct audit *audit, enum hg_rule_index rule)
{
    switch (rule) {
    case HG_TCP_LISTEN:
        audit_sockets(audit, HG_TCP);
        break;
    case HG_UDP_LISTEN:
        audit_sockets(audit, HG_UDP);
        break;
    case HG_SHADOW:
        audit_shadow(audit);
        break;
    case HG_FORWARDING:
        audit_forwarding(audit);
        break;
    case HG_RP_FILTER:
        audit_rp_filter(audit);
        break;
    case HG_PTRACE:
        audit_ptrace(audit);
        break;
    case HG_WORLD_WRITABLE:
        audit_world_writable(audit);
        break;
    case HG_REDIRECTS:
        audit_redirects(audit);
        break;
    case HG_SEND_REDIRECTS:
        audit_send_redirects(audit);
        break;
    case HG_ROUTER_ADS:
        audit_router_ads(audit);
        break;
    case HG_KERNEL_LEAKS:
    case HG_BPF_KEXEC:
    case HG_FILE_LINKS:
    case HG_ASLR_COOKIES:
    case HG_BROADCASTS:
        audit_sysctls(audit, rule);
        break;
    case HG_SUDOERS:
        audit_sudoers(audit);
        break;
    case HG_ACCOUNTS:
        audit_file(audit, rule, "/etc/passwd", NULL, hg_passwd_parse);
        break;
    case HG_SYSTEM_SHELLS:
        audit_file(audit, rule, "/etc/passwd", NULL, hg_passwd_shells);
        break;
    case HG_CRON:
        audit_cron(audit);
        break;
    case HG_ACCOUNT_FILES:
        audit_account_files(audit);
        break;
    case HG_HOST_KEYS:
        audit_host_keys(audit);
        break;
    case HG_UNITS:
        audit_units(audit);
        break;
    case HG_PAM_LOCK:
        audit_pam(audit);
        break;
    case HG_OLD_FILE_SYSTEMS:
        audit_old_fs(audit);
        break;
    case HG_OLD_SERVICES:
        audit_old_services(audit);
        break;
    case HG_MOUNTS:
        audit_mounts(audit);
        break;
    case HG_UMASK:
        audit_file(audit, rule, LOGIN_DEFS, LOGIN_DEFS_VENDOR, hg_login_defs_parse);
        break;
    case HG_SSHD_FILE: /* in audit_ssh() */
    case HG_SSH_ROOT:
    case HG_SSH_PASSWORDS:
    case HG_SSH_EMPTY:
    case HG_SSH_FORWARDING:
    case HG_SSH_TIMES:
    case HG_SSH_SESSIONS:
    case HG_RULES:
        break;
    }
}

void hg_audit(struct hg_root *root, const struct hg_options *options, struct hg_report *report)
{
    struct audit audit = {.root = root, .options = options, .results = report->results};
    bool ssh = false;

    report->profile = options->profile;
    report->has_only = options->has_only;
    for (size_t i = 0; i < HG_RULES; i++) {
        if ((options->has_only && !options->only[i]) || hg_profile_skips(options->profile, i)) {
            continue;
        }
        if (!is_ssh_rule(i)) {
            audit_rule(&audit, (enum hg_rule_index)i);
        } else if (!ssh) {
            audit_ssh(&audit);
            ssh = true;
        }
    }
    for (size_t i = 0; i < HG_RULES; i++) {
        if (options->has_only && !options->only[i]) {
            hg_drop(&report->results[i], HG_NOT_RUN); /* audit_ssh() fills all of its own */
        } else if (options->ignored[i]) {
            hg_drop(&report->results[i], HG_IGNORED);
        } else if (hg_profile_skips(options->profile, i)) {
            hg_drop(&report->results[i], HG_SKIPPED);
        }
    }
}
