#ifndef HG_PROFILE_H
#define HG_PROFILE_H

#include <stdbool.h>
#include <stddef.h>

/* What kind of system this is. Only the user can say it: nothing of the system changes it. */
enum hg_profile { HG_SERVER, HG_CONTAINER, HG_WORKSTATION, HG_PROFILES };

const char *hg_profile_name(enum hg_profile profile);
bool hg_profile_parse(const char *name, enum hg_profile *profile);
/* The rule is not for this kind of system. `rule` is a position in hg_rules[]. */
bool hg_profile_skips(enum hg_profile profile, size_t rule);
/* What is different in the rule, for the reports, or NULL if nothing is. */
const char *hg_profile_note(enum hg_profile profile, size_t rule);

#endif
