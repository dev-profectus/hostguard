#ifndef HG_RULES_H
#define HG_RULES_H

#include <stdbool.h>
#include <stddef.h>

#include "findings.h"
#include "profile.h"

enum hg_severity { HG_LOW, HG_MEDIUM, HG_HIGH, HG_CRITICAL };

/* Positions in hg_rules[]: HG001 is the first. */
enum hg_rule_index {
    HG_TCP_LISTEN,
    HG_UDP_LISTEN,
    HG_SHADOW,
    HG_SSHD_FILE,
    HG_SSH_ROOT,
    HG_SSH_PASSWORDS,
    HG_SSH_EMPTY,
    HG_FORWARDING,
    HG_RP_FILTER,
    HG_KERNEL_LEAKS,
    HG_PTRACE,
    HG_WORLD_WRITABLE,
    HG_REDIRECTS,
    HG_BPF_KEXEC,
    HG_FILE_LINKS,
    HG_SSH_FORWARDING,
    HG_SUDOERS,
    HG_ACCOUNTS,
    HG_CRON,
    HG_MOUNTS,
    HG_ASLR_COOKIES,
    HG_UMASK,
    HG_ACCOUNT_FILES,
    HG_BROADCASTS,
    HG_SSH_TIMES,
    HG_UNITS,
    HG_PAM_LOCK,
    HG_SEND_REDIRECTS,
    HG_OLD_FILE_SYSTEMS,
    HG_OLD_SERVICES,
    HG_SYSTEM_SHELLS,
    HG_ROUTER_ADS,
    HG_HOST_KEYS,
    HG_SSH_SESSIONS,
    HG_RULES
};

struct hg_rule {
    const char *id;
    enum hg_severity severity;
    const char *title;
    const char *fix;
    const char *why; /* what an attacker gets from it */
    const char *cis; /* recommendations of HG_CIS_BENCHMARK, or NULL if none asks for this */
    const char *cwe;
};

/* The numbers change with each version. */
#define HG_CIS_BENCHMARK "CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0"

extern const struct hg_rule hg_rules[HG_RULES];

enum hg_status {
    HG_PASS,
    HG_FAIL,
    HG_IGNORED,  /* accepted by the user */
    HG_SKIPPED,  /* does not apply: what it audits is not on this system */
    HG_ERROR,    /* it applies, but something could not be read */
    HG_BASELINE, /* everything that it found is in the baseline */
    HG_NOT_RUN,  /* not one of the rules that the user chose */
    HG_STATUSES
};

struct hg_result {
    enum hg_status status;
    struct hg_findings evidence;
    struct hg_findings known;  /* what is in the baseline, and not in `evidence` */
    struct hg_findings errors; /* a rule that failed can also have them */
};

struct hg_report {
    const char *root;
    enum hg_profile profile;
    bool has_baseline;
    bool has_only; /* some rules were chosen, and the others are HG_NOT_RUN */
    struct hg_result results[HG_RULES];
};

const char *hg_severity_name(enum hg_severity severity);
bool hg_severity_parse(const char *name, enum hg_severity *severity);
/* The position of the rule `id` in hg_rules[]. */
bool hg_rule_find(const char *id, size_t *index);
const char *hg_status_name(enum hg_status status);

/* Sets the status from the evidence and the errors. `applies` is false if there was nothing. */
void hg_settle(struct hg_result *result, bool applies);
/* Forgets what was found: for HG_IGNORED, HG_NOT_RUN and what the profile skips. */
void hg_drop(struct hg_result *result, enum hg_status status);

size_t hg_count(const struct hg_report *report, enum hg_status status);
/* 100 minus the weight of each rule that failed, once per rule, and never below 0. */
unsigned hg_score(const struct hg_report *report);
/* Everything that applies was read, and at least one rule did apply. */
bool hg_complete(const struct hg_report *report);
bool hg_failed_at(const struct hg_report *report, enum hg_severity threshold);
void hg_report_free(struct hg_report *report);

#endif
