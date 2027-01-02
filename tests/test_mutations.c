#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "baseline.h"
#include "inetd.h"
#include "logindefs.h"
#include "modprobe.h"
#include "mounts.h"
#include "netlisten.h"
#include "pam.h"
#include "passwd.h"
#include "perms.h"
#include "report.h"
#include "sshconf.h"
#include "sudoers.h"
#include "test.h"
#include "units.h"

/*
 * Broken versions of valid inputs, always the same ones. Each is copied to a block of its exact
 * size, so that the sanitizers and Valgrind see any byte read outside it.
 */
#define ROUNDS 20000U

static uint32_t state = 0x9E3779B9U;

static size_t below(size_t limit)
{
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return limit == 0 ? 0 : state % limit;
}

static char *mutate(const char *seed, size_t *len)
{
    static const char NASTY[] = "\0\n\r\"'\\#=: \t*?[~/\xff\xc3\x1b" "0aAF";
    size_t seed_len = strlen(seed);
    char *text = hg_copy(seed, seed_len);
    char *exact;
    size_t changes = 1 + below(4);

    *len = seed_len;
    for (size_t i = 0; i < changes && *len > 0; i++) {
        size_t at = below(*len);
        size_t count = 1 + below(*len - at);

        switch (below(4)) {
        case 0: /* one byte becomes another */
            text[at] = NASTY[below(sizeof(NASTY) - 1)];
            break;
        case 1: /* a piece goes missing */
            memmove(text + at, text + at + count, *len - at - count);
            *len -= count;
            break;
        case 2: /* the end is cut */
            *len = at;
            break;
        default: /* a piece is written over another */
            memmove(text + below(*len - count + 1), text + at, count);
            break;
        }
    }
    exact = hg_resize(NULL, *len + 1, 1);
    exact = hg_resize(exact, *len == 0 ? 1 : *len, 1);
    memcpy(exact, text, *len);
    free(text);
    return exact;
}

static void include_nothing(void *ctx, struct hg_ssh *ssh, const char *pattern, struct hg_place at,
                            unsigned depth, enum hg_ssh_scope scope)
{
    size_t *calls = ctx;

    (void)ssh;
    (void)at;
    (void)depth;
    (void)scope;
    *calls += strlen(pattern) < 4096 ? 1U : 0U;
}

static void include_no_sudoers(void *ctx, struct hg_sudo *sudo, const char *path, bool directory,
                               struct hg_place at, unsigned depth)
{
    size_t *calls = ctx;

    (void)sudo;
    (void)directory;
    (void)at;
    (void)depth;
    *calls += strlen(path) < 4096 ? 1U : 0U;
}

/* How many are not about a line of `path`. */
static size_t misplaced(const struct hg_findings *list, const char *path)
{
    size_t bad = 0;

    for (size_t i = 0; i < list->len; i++) {
        bad += strcmp(list->items[i].path, path) == 0 ? 0U : 1U;
    }
    return bad;
}

/* Only the escapes of hg_json_string(), no control characters and no quote in the middle. */
static bool is_json_string(const char *text)
{
    size_t len = strlen(text);

    if (len < 2 || text[0] != '"' || text[len - 1] != '"') {
        return false;
    }
    for (size_t i = 1; i < len - 1; i++) {
        if ((unsigned char)text[i] < 0x20 || text[i] == '"') {
            return false;
        }
        if (text[i] == '\\') {
            i++;
            if (text[i] == 'u') {
                i += 4;
            } else if (text[i] != '"' && text[i] != '\\') {
                return false;
            }
            if (i >= len - 1) {
                return false;
            }
        }
    }
    return true;
}

void test_mutations(void)
{
    static const char TABLE[] =
        "  sl  local_address rem_address   st tx_queue rx_queue\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000\n"
        "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000\n";
    static const char TABLE6[] =
        "  sl  local_address                         remote_address                        st\n"
        "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 0\n";
    static const char SSHD[] =
        "Include /etc/ssh/sshd_config.d/*.conf\n"
        "PermitRootLogin \"prohibit-password\" # comment\n"
        "PasswordAuthentication = no\n"
        "AllowTcpForwarding all\n"
        "MaxAuthTries 6\nLoginGraceTime 1m30s\nClientAliveInterval 2h\n"
        "PermitUserEnvironment LANG,LC_*\nLogLevel Debug1\n"
        "Match User 'a b' Address 10.0.0.0/8\n\tPermitEmptyPasswords yes\n"
        "Match all\nUsePAM yes\n";
    static const char SUDOERS[] =
        "Defaults env_reset, secure_path=\"/bin:/usr\\\"\", !lecture # comment\n"
        "Defaults!/bin/ls, A !authenticate\n"
        "Cmnd_Alias A = /bin/a b\\, c, !B : B = ^/c$ ^d$, ALL\n"
        "%a, #1 b, !10.0.0.0/8 = (c : d) CWD=/e NOEXEC: \\\n NOPASSWD: sha224:61 A, ALL\n"
        "@include \"/f g\"\n#includedir h\\ i\n";
    static const char PASSWD[] = "root:x:0:0:root:/root:/bin/sh\n# a\n a::0:0\n+b::::::\nc:*:1:1\n"
                                 "sync:x:4:5::/:/bin/sync\nd:x:9:9:::/sbin/nologin\n";
    static const char REPORT[] =
        "{\"schema_version\": 1, \"tool\": \"hostguard\", \"score\": -1.5e3, \"rules\": [\n"
        "{\"id\": \"HG001\", \"evidence\": [\"a\\u00e9\\ud83d\\udd12\", \"\xC3\xA9\"], "
        "\"x\": null},\n"
        "{\"id\": \"HG002\", \"evidence\": [], \"baseline\": [\"b\\n\"]}]}\n";
    static const char MOUNTS[] =
        "a /tmp tmpfs rw,noexec,nosuid 0 0\n / b rw 0 0\na /tmp c nodev 0 0\n";
    static const char LOGIN[] = "# UMASK 0\n\tUMASK \"027\" \nMAIL_DIR /a\nUMASK 22\nUMASK\n";
    static const char GROUP[] = "root:x:0:\nadm:x:4:a,b\nshadow:x:42:\n";
    static const char UNIT[] =
        "[Unit]\n# a \\\n\xEF\xBB\xBF[Service]\nExecStop=\nExecStart=-@/tmp/a \"b c\" \\\n"
        "  ; comment\n  'd' ; \"/dev/../%T/e\" \\x41 ;\r\nExecStart=!/usr/bin/f\n";
    static const char PAM[] =
        "# a\n-auth [success=1 default=ignore] pam_faillock.so preauth deny=3 conf=/a\n"
        "auth\trequired \\\n pam_unix.so # b\nauth include b\n@include c\n"
        "auth [default=die] pam_tally2.so deny=5\nsession [a=\\]] b\n";
    static const char FAILLOCK[] = "# a\ndeny = 3\ndeny=10 # b\n deny 5\nunlock_time = 600\n";
    static const char MODPROBE[] =
        "# a\ninstall cramfs /bin/false\ninstall [a-h]* /bin/true # b\n"
        "blacklist \\\nudf\ninstall j?f\\s2 \\ /usr/bin/false\n";
    static const char INETD[] = "# a\n*:telnet stream tcp nowait root /a a\n"
                                "b stream tcp nowait root /usr/sbin/tcpd 'in.rshd' -L\n";
    static const char XINETD[] =
        "defaults\n{\n\tinstances = 60\n}\nincludedir /etc/xinetd.d\nservice telnet\n{\n"
        "\t# a\n\tflags += REUSE\n\tserver = /usr/sbin/in.tftpd\n\tdisable = no\n}\n";
    size_t bad = 0;

    for (unsigned round = 0; round < ROUNDS; round++) {
        size_t len;
        char *text = mutate(round % 2 == 0 ? TABLE : TABLE6, &len);
        struct hg_sockets sockets = {0};
        size_t calls = 0;
        struct hg_ssh ssh = {.include = include_nothing, .ctx = &calls};
        struct hg_findings errors = {0};
        struct hg_findings evidence = {0};
        struct hg_sudo sudo = {.errors = &errors, .include = include_no_sudoers, .ctx = &calls};
        struct hg_buf json = {0};
        struct hg_baseline baseline = {0};
        struct hg_mount mount;
        struct hg_modprobe modules = {0};
        struct hg_pam pam = {.evidence = &evidence, .errors = &errors};
        size_t line;
        uint32_t gid = 0;
        char *name;

        hg_net_parse(text, len, round % 4 < 2 ? HG_TCP : HG_UDP, round % 2 != 0, &sockets);
        bad += sockets.len > 2 ? 1U : 0U;
        free(sockets.items);
        free(text);

        text = mutate(SSHD, &len);
        hg_ssh_parse(&ssh, "sshd_config", text, len, 0, HG_SSH_GLOBAL);
        for (size_t i = 0; i < ssh.len; i++) {
            bad += strcmp(ssh.items[i].file, "sshd_config") == 0 && ssh.items[i].line > 0 ? 0U : 1U;
        }
        bad += misplaced(&ssh.errors, "sshd_config");
        hg_ssh_free(&ssh);
        name = hg_copy(text, len);
        hg_json_string(&json, name);
        bad += is_json_string(json.data) ? 0U : 1U;
        hg_buf_free(&json);
        free(name);
        free(text);

        text = mutate(SUDOERS, &len);
        hg_sudo_parse(&sudo, "sudoers", text, len, 0);
        hg_sudo_finish(&sudo, &evidence);
        bad += misplaced(&errors, "sudoers") + misplaced(&evidence, "sudoers");
        hg_findings_free(&errors);
        hg_findings_free(&evidence);
        free(text);

        text = mutate(PASSWD, &len);
        hg_passwd_parse("passwd", text, len, &evidence, &errors);
        bad += misplaced(&errors, "passwd") + misplaced(&evidence, "passwd");
        line = errors.len; /* the two rules read the same accounts */
        hg_findings_free(&errors);
        hg_findings_free(&evidence);
        hg_passwd_shells("passwd", text, len, &evidence, &errors);
        bad += misplaced(&errors, "passwd") + misplaced(&evidence, "passwd");
        bad += errors.len == line ? 0U : 1U;
        hg_findings_free(&errors);
        hg_findings_free(&evidence);
        free(text);

        text = mutate(REPORT, &len);
        if (hg_baseline_parse(&baseline, text, len, &line) == NULL) {
            bad += baseline.known[0].len + baseline.known[1].len > len / 2 ? 1U : 0U;
        } else {
            bad += line == 0 || line > len + 1 ? 1U : 0U;
        }
        hg_baseline_free(&baseline);
        free(text);

        text = mutate(MOUNTS, &len);
        line = hg_mount_find(text, len, "/tmp", &mount);
        bad += line > len ? 1U : 0U;
        bad += !mount.found && (mount.noexec || mount.nosuid || mount.nodev) ? 1U : 0U;
        free(text);

        text = mutate(LOGIN, &len);
        hg_login_defs_parse("login.defs", text, len, &evidence, &errors);
        bad += misplaced(&errors, "login.defs") + misplaced(&evidence, "login.defs");
        bad += evidence.len + errors.len > len + 1 ? 1U : 0U;
        hg_findings_free(&errors);
        hg_findings_free(&evidence);
        free(text);

        text = mutate(UNIT, &len);
        hg_unit_parse("unit", text, len, &evidence, &errors);
        bad += misplaced(&errors, "unit") + misplaced(&evidence, "unit");
        bad += evidence.len > len / 5 ? 1U : 0U;
        hg_findings_free(&errors);
        hg_findings_free(&evidence);
        free(text);

        text = mutate(PAM, &len);
        hg_pam_parse(&pam, "pam", "pam", text, len);
        bad += pam.files[0].includes.len + pam.files[0].len > len / 4 ? 1U : 0U;
        hg_pam_finish(&pam);
        hg_pam_free(&pam);
        bad += misplaced(&errors, "pam") + misplaced(&evidence, "pam");
        hg_findings_free(&errors);
        hg_findings_free(&evidence);
        free(text);

        text = mutate(FAILLOCK, &len);
        hg_faillock_parse("faillock", text, len, &evidence, &errors);
        bad += misplaced(&errors, "faillock") + misplaced(&evidence, "faillock");
        bad += evidence.len > 1 ? 1U : 0U;
        hg_findings_free(&errors);
        hg_findings_free(&evidence);
        free(text);

        text = mutate(MODPROBE, &len);
        hg_modprobe_parse(&modules, "modprobe", text, len, &errors);
        bad += misplaced(&errors, "modprobe");
        hg_findings_free(&errors);
        free(text);

        text = mutate(round % 2 == 0 ? INETD : XINETD, &len);
        (round % 2 == 0 ? hg_inetd_parse : hg_xinetd_parse)("inetd", text, len, &evidence,
                                                            &errors);
        bad += misplaced(&errors, "inetd") + misplaced(&evidence, "inetd");
        bad += evidence.len > len / 2 ? 1U : 0U;
        hg_findings_free(&errors);
        hg_findings_free(&evidence);
        free(text);

        text = mutate(GROUP, &len);
        hg_group_id(text, len, "shadow", &gid);
        free(text);
    }
    CHECK_NUMBER(bad, 0);
}
