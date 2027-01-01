#ifndef HG_ROOTFS_H
#define HG_ROOTFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "buf.h"
#include "perms.h"

#define HG_MAX_PATH 4096U /* with the NUL at the end, as PATH_MAX of the kernel */

/*
 * The only module that touches the file system, and it only reads.
 *
 * Paths are resolved as if `dir` were the root of the system: one component at a time, from the
 * descriptor of the previous one and never through the kernel's own symbolic link handling. A
 * link is followed by hand, so an absolute target or any number of `..` stay inside.
 */
struct hg_root {
    int fd;
    const char *why; /* reason of the last HG_IO_ERROR */
    /* Each directory on the way of the last path where hg_replaceable() was true. */
    struct hg_metas weak;
    size_t steps; /* through links, over every path: see MAX_STEPS */
};

enum hg_io {
    HG_IO_OK,
    HG_IO_MISSING, /* there is nothing at that path */
    HG_IO_ERROR    /* there is something, or there may be, and it could not be read */
};

enum hg_io hg_root_open(struct hg_root *root, const char *dir);
void hg_root_close(struct hg_root *root);

/* Never opens the file, only its parent directories. */
enum hg_io hg_root_stat(struct hg_root *root, const char *path, struct hg_meta *meta);
/*
 * Regular files only. More than `max` bytes is an error, not a shorter result. `meta` is the one
 * of the file that was read and, on an error, of what is there; or it stays as it was.
 */
enum hg_io hg_root_read(struct hg_root *root, const char *path, size_t max, struct hg_buf *out,
                        struct hg_meta *meta);
/* The sorted names in a directory; more than `max` is an error. */
enum hg_io hg_root_names(struct hg_root *root, const char *path, size_t max, struct hg_list *out);

/*
 * A file that the user named in the command line, with the rules of hg_root_read() but outside of
 * any root, as a link there is their own choice. Returns NULL or what went wrong.
 */
const char *hg_file_read(const char *path, size_t max, struct hg_buf *out);

/* True if `name`, in the directory `dir`, is a symbolic link with exactly this target. */
bool hg_root_links_to(struct hg_root *root, const char *dir, const char *name,
                      const char *target);

enum hg_depth { HG_ITSELF, HG_ENTRIES, HG_TREE };

struct hg_walk {
    void (*visit)(void *ctx, const char *path, const struct hg_meta *meta);
    void (*error)(void *ctx, const char *path, const char *why);
    void *ctx;
    size_t budget; /* entries that may still be read, over every call */
    struct hg_meta *seen;
    size_t seen_len;
    size_t seen_cap;
};

/*
 * Visits `path` and, by `depth`, what is inside. Links found inside are not followed or visited,
 * and a starting point that was already walked under another name is skipped.
 */
enum hg_io hg_root_walk(struct hg_root *root, const char *path, enum hg_depth depth,
                        struct hg_walk *walk);

#endif
