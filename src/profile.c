#include "profile.h"

#include <string.h>

#include "rules.h"

static const char *const NAMES[HG_PROFILES] = {"server", "container", "workstation"};

/* A container shares the kernel of its host, and cannot change most of this. */
static const enum hg_rule_index OF_THE_HOST[] = {
    HG_FORWARDING, HG_RP_FILTER, HG_KERNEL_LEAKS, HG_PTRACE, HG_REDIRECTS, HG_BPF_KEXEC,
    HG_FILE_LINKS, HG_ASLR_COOKIES, HG_BROADCASTS, HG_SEND_REDIRECTS, HG_OLD_FILE_SYSTEMS,
    HG_ROUTER_ADS};

const char *hg_profile_name(enum hg_profile profile)
{
    return NAMES[profile];
}

bool hg_profile_parse(const char *name, enum hg_profile *profile)
{
    for (size_t i = 0; i < HG_PROFILES; i++) {
        if (strcmp(name, NAMES[i]) == 0) {
            *profile = (enum hg_profile)i;
            return true;
        }
    }
    return false;
}

bool hg_profile_skips(enum hg_profile profile, size_t rule)
{
    for (size_t i = 0; i < sizeof(OF_THE_HOST) / sizeof(OF_THE_HOST[0]); i++) {
        if (OF_THE_HOST[i] == rule) {
            return profile == HG_CONTAINER;
        }
    }
    return false;
}

const char *hg_profile_note(enum hg_profile profile, size_t rule)
{
    if (hg_profile_skips(profile, rule)) {
        return "container: the kernel is the one of the host, so audit the host for this";
    }
    if (profile == HG_WORKSTATION && rule == HG_FORWARDING) {
        return "workstation: IPv4 forwarding is accepted, as containers and virtual machines "
               "need it";
    }
    if (profile == HG_WORKSTATION && rule == HG_FILE_LINKS) {
        return "workstation: fs.suid_dumpable = 2 is accepted, as systemd-coredump needs it";
    }
    return NULL;
}
