#ifndef HG_PERMS_H
#define HG_PERMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "findings.h"

enum hg_type { HG_FILE, HG_DIR, HG_LINK, HG_OTHER };

struct hg_meta {
    uint64_t dev;
    uint64_t ino;
    uint32_t uid;
    uint32_t gid;
    uint32_t mode; /* permission bits, 07777 at most */
    enum hg_type type;
};

/* The gid of `name` in the text of an /etc/group. Without one, `gid` does not change. */
bool hg_group_id(const char *text, size_t len, const char *name, uint32_t *gid);

/* `shadow_gid` is 0, the group of root, when the system has no "shadow" group. */
void hg_shadow_problems(const char *path, const struct hg_meta *meta, uint32_t shadow_gid,
                        struct hg_findings *out);
/* For files that anybody may read but only root may change. */
void hg_config_problems(const char *path, const struct hg_meta *meta, struct hg_findings *out);

#endif
