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

struct hg_metas {
    struct hg_meta *items;
    size_t len;
    size_t cap;
};

/* Someone other than root can put something else in the place of `entry` in its directory. */
bool hg_replaceable(const struct hg_meta *dir, const struct hg_meta *entry);

/* The gid of `name` in the text of an /etc/group. Without one, `gid` does not change. */
bool hg_group_id(const char *text, size_t len, const char *name, uint32_t *gid);

/* `shadow_gid` is 0, the group of root, when the system has no "shadow" group. */
void hg_shadow_problems(const char *path, const struct hg_meta *meta, uint32_t shadow_gid,
                        struct hg_findings *out);
/*
 * For the private SSH host keys: 0600 or less, or 0640 if the group is `keys_gid`, that only
 * exists for them in Fedora and its family. It is 0 when the system has no such group.
 */
void hg_host_key_problems(const char *path, const struct hg_meta *meta, uint32_t keys_gid,
                          struct hg_findings *out);
/* For files that anybody may read but only root may change. */
void hg_config_problems(const char *path, const struct hg_meta *meta, struct hg_findings *out);
/* `dir` is a directory on the way to `path` where hg_replaceable() is true. */
void hg_way_problem(const char *path, const struct hg_meta *dir, struct hg_findings *out);

#endif
