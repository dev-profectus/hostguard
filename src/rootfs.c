#include "rootfs.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_DEPTH 64
#define MAX_LINKS 40U /* as the kernel */
#define MAX_PENDING 65536U
/* In all the links of an audit. Each of 10,000 names could have 40 links of 2000 steps. */
#define MAX_STEPS 1000000U
#define MAX_TREE_DEPTH 32U

#define OPEN_DIR (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
/* O_NONBLOCK: if the file is swapped for a FIFO after the check, do not wait for a writer. */
#define OPEN_FILE (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY)

/* Where a path ended: `name` inside the last open directory, or "." for that directory. */
struct place {
    int fds[MAX_DEPTH + 1]; /* from the root, which is borrowed, to the current directory */
    size_t depth;
    char *name;
    struct stat st;
};

static int current(const struct place *at)
{
    return at->fds[at->depth];
}

static void climb(struct place *at)
{
    if (at->depth > 0) {
        close(at->fds[at->depth]);
        at->depth--;
    }
}

static void leave(struct place *at)
{
    while (at->depth > 0) {
        climb(at);
    }
    free(at->name);
    at->name = NULL;
}

static enum hg_io fail(struct hg_root *root, const char *why)
{
    root->why = why;
    return HG_IO_ERROR;
}

static enum hg_io fail_errno(struct hg_root *root)
{
    return errno == ENOENT || errno == ENOTDIR ? HG_IO_MISSING : fail(root, strerror(errno));
}

static struct hg_meta describe(const struct stat *st)
{
    struct hg_meta meta = {
        .dev = (uint64_t)st->st_dev,
        .ino = (uint64_t)st->st_ino,
        .uid = (uint32_t)st->st_uid,
        .gid = (uint32_t)st->st_gid,
        .mode = (uint32_t)st->st_mode & 07777U,
        .type = HG_OTHER,
    };

    if (S_ISREG(st->st_mode)) {
        meta.type = HG_FILE;
    } else if (S_ISDIR(st->st_mode)) {
        meta.type = HG_DIR;
    } else if (S_ISLNK(st->st_mode)) {
        meta.type = HG_LINK;
    }
    return meta;
}

/* Looks up one name, of the path or of the target of a link, in the current directory. */
static bool look_up(struct hg_root *root, struct place *at, const char *name)
{
    struct stat st;

    if (fstatat(current(at), name, &at->st, AT_SYMLINK_NOFOLLOW) != 0) {
        return false;
    }
    if (fstat(current(at), &st) == 0) {
        const struct hg_meta dir = describe(&st);
        const struct hg_meta entry = describe(&at->st);
        struct hg_metas *weak = &root->weak;

        if (hg_replaceable(&dir, &entry)) {
            weak->items = hg_grow(weak->items, weak->len, &weak->cap, sizeof(*weak->items));
            weak->items[weak->len++] = dir;
        }
    }
    return true;
}

/* Puts the target of the link in front of what was left to resolve. */
static enum hg_io follow(struct hg_root *root, struct place *at, const char *name,
                         const char *rest, char **pending)
{
    struct hg_buf next = {0};
    char *target = hg_resize(NULL, HG_MAX_PATH, 1);
    ssize_t len = readlinkat(current(at), name, target, HG_MAX_PATH);

    if (len <= 0 || (size_t)len >= HG_MAX_PATH || (size_t)len + strlen(rest) >= MAX_PENDING) {
        free(target);
        return fail(root, "unreadable symbolic link");
    }
    if (target[0] == '/') {
        while (at->depth > 0) {
            climb(at);
        }
    }
    hg_buf_add(&next, target, (size_t)len);
    hg_buf_str(&next, "/");
    hg_buf_str(&next, rest);
    free(target);
    free(*pending);
    *pending = next.data;
    return HG_IO_OK;
}

/* On HG_IO_OK the caller has to leave() the place. */
static enum hg_io resolve(struct hg_root *root, const char *path, struct place *at)
{
    char *pending;
    char *cursor;
    size_t original = SIZE_MAX; /* length of what is left of `path` itself, after a link */
    unsigned links = 0;
    enum hg_io result = HG_IO_OK;

    *at = (struct place){0};
    root->weak.len = 0;
    if (strlen(path) >= HG_MAX_PATH) {
        return fail(root, "path too long");
    }
    at->fds[0] = root->fd;
    pending = hg_copy(path, strlen(path));
    cursor = pending;
    while (at->name == NULL && result == HG_IO_OK) {
        size_t left;
        size_t len;
        char *name;
        char *rest;

        root->steps += links > 0 ? 1U : 0U;
        if (root->steps > MAX_STEPS) {
            result = fail(root, "too many steps through symbolic links");
            break;
        }
        cursor += strspn(cursor, "/");
        left = strlen(cursor);
        len = strcspn(cursor, "/");
        rest = cursor + len;
        rest += strspn(rest, "/");
        if (len == 0) {
            if (fstat(current(at), &at->st) != 0) {
                result = fail(root, strerror(errno));
            } else {
                at->name = hg_copy(".", 1);
            }
            break;
        }
        if (len == 1 && cursor[0] == '.') {
            cursor = rest;
            continue;
        }
        if (len == 2 && cursor[0] == '.' && cursor[1] == '.') {
            climb(at);
            cursor = rest;
            continue;
        }
        name = hg_copy(cursor, len);
        if (!look_up(root, at, name)) {
            result = fail_errno(root);
        } else if (S_ISLNK(at->st.st_mode)) {
            original = strlen(rest) < original ? strlen(rest) : original;
            if (++links > MAX_LINKS) {
                result = fail(root, "too many symbolic links");
            } else {
                result = follow(root, at, name, rest, &pending);
                cursor = pending;
            }
        } else if (*rest == '\0') {
            at->name = name;
            name = NULL;
        } else if (!S_ISDIR(at->st.st_mode)) {
            left = strlen(rest); /* this one exists: what is missing comes next */
            result = HG_IO_MISSING;
        } else if (at->depth == MAX_DEPTH) {
            result = fail(root, "too many nested directories");
        } else {
            int fd = openat(current(at), name, OPEN_DIR);

            if (fd < 0) {
                /* It was a directory a moment ago: whatever happened, it is not "missing". */
                result = fail(root, strerror(errno));
            } else {
                at->fds[++at->depth] = fd;
                cursor = rest;
            }
        }
        /* Missing inside the target of a link, and not in what `path` adds after it. */
        if (result == HG_IO_MISSING && original != SIZE_MAX && left > original) {
            result = fail(root, "dangling symbolic link");
        }
        free(name);
    }
    free(pending);
    if (result != HG_IO_OK) {
        leave(at);
    }
    return result;
}

enum hg_io hg_root_open(struct hg_root *root, const char *dir)
{
    *root = (struct hg_root){0};
    root->fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return root->fd < 0 ? fail(root, strerror(errno)) : HG_IO_OK;
}

void hg_root_close(struct hg_root *root)
{
    if (root->fd >= 0) {
        close(root->fd);
        root->fd = -1;
    }
    free(root->weak.items);
    root->weak = (struct hg_metas){0};
}

enum hg_io hg_root_stat(struct hg_root *root, const char *path, struct hg_meta *meta)
{
    struct place at;
    enum hg_io result = resolve(root, path, &at);

    if (result == HG_IO_OK) {
        *meta = describe(&at.st);
        leave(&at);
    }
    return result;
}

static enum hg_io read_all(struct hg_root *root, int fd, size_t max, struct hg_buf *out)
{
    char chunk[4096];

    for (;;) {
        ssize_t got = read(fd, chunk, sizeof(chunk));

        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            return fail(root, strerror(errno));
        }
        if (got == 0) {
            return HG_IO_OK;
        }
        if ((size_t)got > max - out->len) {
            return fail(root, "larger than the limit");
        }
        hg_buf_add(out, chunk, (size_t)got);
    }
}

enum hg_io hg_root_read(struct hg_root *root, const char *path, size_t max, struct hg_buf *out,
                        struct hg_meta *meta)
{
    struct place at;
    struct stat st;
    int fd = -1;
    enum hg_io result = resolve(root, path, &at);

    if (result != HG_IO_OK) {
        return result;
    }
    *meta = describe(&at.st);
    /* Checked before opening, because opening a device may have effects, and again after. */
    if (!S_ISREG(at.st.st_mode)) {
        result = fail(root, "not a regular file");
    } else if ((fd = openat(current(&at), at.name, OPEN_FILE)) < 0 || fstat(fd, &st) != 0) {
        result = fail(root, strerror(errno));
    } else if (!S_ISREG(st.st_mode)) {
        result = fail(root, "not a regular file");
    } else {
        *meta = describe(&st);
        result = read_all(root, fd, max, out);
    }
    if (fd >= 0) {
        close(fd);
    }
    leave(&at);
    return result;
}

const char *hg_file_read(const char *path, size_t max, struct hg_buf *out)
{
    struct hg_root none = {.fd = -1};
    struct stat st;
    int fd = -1;

    if (stat(path, &st) != 0) {
        fail(&none, strerror(errno));
    } else if (!S_ISREG(st.st_mode)) {
        fail(&none, "not a regular file");
    } else if ((fd = open(path, OPEN_FILE & ~O_NOFOLLOW)) < 0 || fstat(fd, &st) != 0) {
        fail(&none, strerror(errno));
    } else if (!S_ISREG(st.st_mode)) {
        fail(&none, "not a regular file");
    } else {
        read_all(&none, fd, max, out);
    }
    if (fd >= 0) {
        close(fd);
    }
    return none.why;
}

/* NULL at the end, or on an error if `*why` was set. Skips "." and "..". */
static const char *next_name(DIR *dir, const char **why)
{
    const struct dirent *entry;

    do {
        errno = 0;
        entry = readdir(dir);
    } while (entry != NULL &&
             (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0));
    if (entry == NULL && errno != 0) {
        *why = strerror(errno);
    }
    return entry == NULL ? NULL : entry->d_name;
}

static DIR *open_dir(int parent, const char *name)
{
    int fd = openat(parent, name, OPEN_DIR);
    DIR *dir = fd < 0 ? NULL : fdopendir(fd);

    if (dir == NULL && fd >= 0) {
        int saved = errno;

        close(fd);
        errno = saved;
    }
    return dir;
}

enum hg_io hg_root_names(struct hg_root *root, const char *path, size_t max, struct hg_list *out)
{
    struct place at;
    DIR *dir;
    const char *name;
    const char *why = NULL;
    enum hg_io result = resolve(root, path, &at);

    if (result != HG_IO_OK) {
        return result;
    }
    if (!S_ISDIR(at.st.st_mode)) {
        leave(&at);
        return HG_IO_MISSING;
    }
    dir = open_dir(current(&at), at.name);
    if (dir == NULL) {
        result = fail(root, strerror(errno));
        leave(&at);
        return result;
    }
    while (why == NULL && (name = next_name(dir, &why)) != NULL) {
        if (out->len == max) {
            why = "too many entries";
        } else {
            hg_list_add(out, name, strlen(name));
        }
    }
    closedir(dir);
    leave(&at);
    hg_list_sort(out);
    return why == NULL ? HG_IO_OK : fail(root, why);
}

bool hg_root_links_to(struct hg_root *root, const char *dir, const char *name,
                      const char *target)
{
    char got[32]; /* a longer one is cut, and is not the same */
    size_t len = strlen(target);
    bool same = false;
    struct place at;
    int fd;

    if (resolve(root, dir, &at) != HG_IO_OK) {
        return false;
    }
    fd = openat(current(&at), at.name, OPEN_DIR);
    if (fd >= 0) {
        ssize_t size = readlinkat(fd, name, got, sizeof(got));

        same = size > 0 && (size_t)size == len && len < sizeof(got) &&
               memcmp(got, target, len) == 0;
        close(fd);
    }
    leave(&at);
    return same;
}

static char *join(const char *dir, const char *name)
{
    struct hg_buf path = {0};

    hg_buf_str(&path, dir);
    if (path.len == 0 || path.data[path.len - 1] != '/') {
        hg_buf_str(&path, "/");
    }
    hg_buf_str(&path, name);
    return path.data;
}

/* The recursion is bounded by MAX_TREE_DEPTH. */
static void walk_dir(struct hg_walk *walk, int parent, const char *name, const char *path,
                     unsigned levels)
{
    DIR *dir = open_dir(parent, name);
    const char *entry;
    const char *why = NULL;

    if (dir == NULL) {
        if (errno != ENOENT) { /* removed since it was listed */
            walk->error(walk->ctx, path, strerror(errno));
        }
        return;
    }
    while (why == NULL && (entry = next_name(dir, &why)) != NULL) {
        struct stat st;
        struct hg_meta meta;
        char *full;

        if (walk->budget == 0) {
            why = "too many entries";
            break;
        }
        walk->budget--;
        full = join(path, entry);
        if (fstatat(dirfd(dir), entry, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno != ENOENT) {
                walk->error(walk->ctx, full, strerror(errno));
            }
            free(full);
            continue;
        }
        meta = describe(&st);
        if (meta.type != HG_LINK) {
            walk->visit(walk->ctx, full, &meta);
        }
        if (meta.type == HG_DIR && levels > 1) {
            walk_dir(walk, dirfd(dir), entry, full, levels - 1);
        } else if (meta.type == HG_DIR && levels == 1) {
            walk->error(walk->ctx, full, "too many nested directories");
        }
        free(full);
    }
    if (why != NULL) {
        walk->error(walk->ctx, path, why);
    }
    closedir(dir);
}

enum hg_io hg_root_walk(struct hg_root *root, const char *path, enum hg_depth depth,
                        struct hg_walk *walk)
{
    struct place at;
    struct hg_meta meta;
    enum hg_io result = resolve(root, path, &at);

    if (result != HG_IO_OK) {
        return result;
    }
    meta = describe(&at.st);
    for (size_t i = 0; i < walk->seen_len; i++) {
        if (walk->seen[i].dev == meta.dev && walk->seen[i].ino == meta.ino) {
            leave(&at);
            return HG_IO_OK;
        }
    }
    walk->seen = hg_grow(walk->seen, walk->seen_len, &walk->seen_cap, sizeof(*walk->seen));
    walk->seen[walk->seen_len++] = meta;
    walk->visit(walk->ctx, path, &meta);
    if (meta.type == HG_DIR && depth != HG_ITSELF) {
        walk_dir(walk, current(&at), at.name, path, depth == HG_TREE ? MAX_TREE_DEPTH : 0);
    }
    leave(&at);
    return HG_IO_OK;
}
