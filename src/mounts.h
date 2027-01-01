#ifndef HG_MOUNTS_H
#define HG_MOUNTS_H

#include <stdbool.h>
#include <stddef.h>

struct hg_mount {
    bool found; /* there is a file system mounted there, and not only a directory */
    bool noexec;
    bool nosuid;
    bool nodev;
};

/*
 * Looks for the mount point `path` in the text of /proc/mounts. With more than one, the last line
 * is the one on top. Returns 0, or the first line that is not in the format of the kernel.
 */
size_t hg_mount_find(const char *text, size_t len, const char *path, struct hg_mount *mount);

#endif
