#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fs.h"
#include "rootfs.h"
#include "test.h"

/* What reading `path` gives: the text, "missing" or "error: why". */
static void check_read(struct hg_root *root, const char *path, size_t max, const char *expected,
                       int line)
{
    struct hg_buf text = {0};
    struct hg_buf got = {0};
    struct hg_meta meta;
    enum hg_io io = hg_root_read(root, path, max, &text, &meta);

    if (io == HG_IO_OK) {
        hg_buf_add(&got, text.data, text.len);
    } else {
        hg_buf_str(&got, io == HG_IO_MISSING ? "missing" : "error: ");
        hg_buf_str(&got, io == HG_IO_MISSING ? "" : root->why);
    }
    test_text(got.data, expected, __FILE__, line);
    hg_buf_free(&text);
    hg_buf_free(&got);
}

#define READ(path, expected) check_read(&root, path, 100, expected, __LINE__)

static void test_links(void)
{
    struct hg_root root;
    struct hg_buf deep = {0};
    char name[32];
    char target[32];

    fs_dir("tree");
    fs_dir("tree/etc");
    fs_dir("tree/etc/dir");
    fs_file("tree/etc/real", "inside");
    fs_file("tree/etc/dir/file", "deep");
    fs_file("secret", "OUTSIDE");
    CHECK_NUMBER(hg_root_open(&root, "tree"), HG_IO_OK);

    READ("/etc/real", "inside");
    READ("etc/real", "inside");
    READ("//etc/.//real", "inside");
    READ("/etc/none", "missing");
    READ("/none/real", "missing");
    READ("/etc/real/more", "missing");
    READ("/etc", "error: not a regular file");
    READ("/", "error: not a regular file");
    READ("", "error: not a regular file");
    for (size_t i = 0; i < 2043; i++) {
        hg_buf_str(&deep, "/.");
    }
    hg_buf_str(&deep, "/etc/real");
    READ(deep.data, "inside"); /* 4095 bytes */
    hg_buf_free(&deep);
    for (size_t i = 0; i < 2043; i++) {
        hg_buf_str(&deep, "/.");
    }
    hg_buf_str(&deep, "//etc/real");
    READ(deep.data, "error: path too long");
    hg_buf_free(&deep);

    /* `..` stops at the root, as in a chroot. */
    READ("/../secret", "missing");
    READ("/etc/../../../secret", "missing");
    READ("/../../etc/dir/../real", "inside");

    fs_link("real", "tree/etc/relative");
    fs_link("/etc/real", "tree/etc/absolute");
    fs_link("../etc/dir/", "tree/etc/directory");
    fs_link("../../../../../etc/real", "tree/etc/climbing");
    READ("/etc/relative", "inside");
    READ("/etc/absolute", "inside");
    READ("/etc/climbing", "inside");
    READ("/etc/directory/file", "deep");
    READ("/etc/directory/../real", "inside"); /* the parent of the target */
    READ("/etc/directory/none", "missing");
    READ("/etc/relative/more", "missing");

    /* Out of the tree there is nothing to find, by any path. */
    fs_link("../../secret", "tree/etc/escape");
    fs_link("/etc/hostname-of-the-real-system", "tree/etc/outside");
    fs_link("none/file", "tree/etc/halfway");
    READ("/etc/escape", "error: dangling symbolic link");
    READ("/etc/outside", "error: dangling symbolic link");
    READ("/etc/halfway", "error: dangling symbolic link");
    fs_file("tree/secret", "decoy");
    READ("/etc/escape", "decoy");
    fs_remove("tree/secret");

    /* The same links that Linux has: /proc/net -> self/net and /proc/self -> <pid>. */
    fs_dir("tree/proc");
    fs_dir("tree/proc/7");
    fs_dir("tree/proc/7/net");
    fs_file("tree/proc/7/net/tcp", "table");
    fs_link("7", "tree/proc/self");
    fs_link("self/net", "tree/proc/net");
    READ("/proc/net/tcp", "table");
    READ("/proc/net/tcp6", "missing"); /* without IPv6: not a dangling link */

    fs_link("loop-b", "tree/etc/loop-a");
    fs_link("loop-a", "tree/etc/loop-b");
    fs_link("itself/x", "tree/etc/itself");
    READ("/etc/loop-a", "error: too many symbolic links");
    READ("/etc/itself", "error: too many symbolic links");
    fs_link("real", "tree/etc/chain0");
    for (int i = 1; i <= 40; i++) {
        snprintf(name, sizeof(name), "chain%d", i);
        snprintf(target, sizeof(target), "chain%d", i - 1);
        CHECK(chdir("tree/etc") == 0);
        fs_link(target, name);
        CHECK(chdir("../..") == 0);
    }
    READ("/etc/chain39", "inside"); /* 40 links */
    READ("/etc/chain40", "error: too many symbolic links");
    hg_root_close(&root);
}

static void test_files(void)
{
    struct hg_root root;
    struct hg_meta meta;
    struct hg_buf deep = {0};
    char hundred[102];

    CHECK_NUMBER(hg_root_open(&root, "tree"), HG_IO_OK);
    memset(hundred, 'x', sizeof(hundred));
    hundred[101] = '\0';
    fs_file("tree/large", hundred);
    READ("/large", "error: larger than the limit");
    hundred[100] = '\0';
    fs_file("tree/large", hundred);
    READ("/large", hundred);
    fs_file("tree/empty", "");
    CHECK_NUMBER(hg_root_stat(&root, "/empty", &meta), HG_IO_OK);
    CHECK_NUMBER(meta.type, HG_FILE);
    CHECK_NUMBER(meta.uid, geteuid());

    /* It would wait for a writer for ever. */
    fs_fifo("tree/fifo");
    READ("/fifo", "error: not a regular file");
    /* Its owner and mode are known even if it cannot be read. */
    fs_mode("tree/fifo", 0642);
    CHECK_NUMBER(hg_root_read(&root, "/fifo", 9, &deep, &meta), HG_IO_ERROR);
    CHECK_NUMBER(meta.mode, 0642);
    meta.mode = 0;
    CHECK_NUMBER(hg_root_read(&root, "/none", 9, &deep, &meta), HG_IO_MISSING);
    CHECK_NUMBER(meta.mode, 0);
    CHECK(mknod("tree/socket", S_IFSOCK | 0600, 0) == 0);
    READ("/socket", "error: not a regular file"); /* not even tried */
    CHECK_NUMBER(hg_root_stat(&root, "/fifo", &meta), HG_IO_OK);
    CHECK_NUMBER(meta.type, HG_OTHER);

    fs_mode("tree/etc/real", 04751);
    CHECK_NUMBER(hg_root_stat(&root, "/etc/absolute", &meta), HG_IO_OK);
    CHECK_NUMBER(meta.type, HG_FILE); /* the target and not the link */
    CHECK_NUMBER(meta.mode, 04751);

    if (geteuid() != 0) {
        fs_mode("tree/etc/real", 0);
        fs_mode("tree/etc/dir", 0);
        READ("/etc/real", "error: Permission denied");
        READ("/etc/dir/file", "error: Permission denied");
        CHECK_NUMBER(hg_root_stat(&root, "/etc/real", &meta), HG_IO_OK);
        fs_mode("tree/etc/dir", 0444); /* its names can be listed, and nothing more */
        READ("/etc/dir/file", "error: Permission denied");
        READ("/etc/dir/none", "error: Permission denied");
        fs_mode("tree/etc/dir", 0755);
    }
    fs_mode("tree/etc/real", 0644);

    /* 64 directories, and one more. */
    CHECK(chdir("tree") == 0);
    for (int i = 0; i < 65; i++) {
        fs_dir("d");
        CHECK(chdir("d") == 0);
        if (i == 63 || i == 64) {
            fs_file("file", "bottom");
        }
    }
    for (int i = 0; i < 66; i++) {
        CHECK(chdir("..") == 0);
    }
    for (int i = 0; i < 64; i++) {
        hg_buf_str(&deep, "/d");
    }
    hg_buf_str(&deep, "/file");
    READ(deep.data, "bottom");
    hg_buf_free(&deep);
    for (int i = 0; i < 65; i++) {
        hg_buf_str(&deep, "/d");
    }
    hg_buf_str(&deep, "/file");
    READ(deep.data, "error: too many nested directories");
    hg_buf_free(&deep);
    hg_root_close(&root);

    CHECK_NUMBER(hg_root_open(&root, "none"), HG_IO_ERROR);
    CHECK_NUMBER(hg_root_open(&root, "secret"), HG_IO_ERROR);
}

static void check_names(struct hg_root *root, const char *path, size_t max, const char *expected,
                        int line)
{
    struct hg_list names = {0};
    enum hg_io io = hg_root_names(root, path, max, &names);
    char *got = test_join(&names);

    test_text(io == HG_IO_OK ? got : (io == HG_IO_MISSING ? "missing" : root->why), expected,
              __FILE__, line);
    free(got);
    hg_list_free(&names);
}

static void add_visit(void *ctx, const char *path, const struct hg_meta *meta)
{
    (void)meta;
    hg_list_add(ctx, path, strlen(path));
}

static void add_walk_error(void *ctx, const char *path, const char *why)
{
    struct hg_buf text = {0};

    hg_buf_str(&text, path);
    hg_buf_str(&text, ": ");
    hg_buf_str(&text, why);
    hg_list_take(ctx, &text);
}

static void check_walk(struct hg_root *root, struct hg_walk *walk, const char *path,
                       enum hg_depth depth, const char *expected, int line)
{
    struct hg_list seen = {0};
    char *got;

    walk->ctx = &seen;
    test_number(hg_root_walk(root, path, depth, walk), HG_IO_OK, __FILE__, line);
    walk->ctx = NULL;
    hg_list_sort(&seen);
    got = test_join(&seen);
    test_text(got, expected, __FILE__, line);
    free(got);
    hg_list_free(&seen);
}

#define WALK(path, depth, expected) check_walk(&root, &walk, path, depth, expected, __LINE__)

static void test_directories(void)
{
    struct hg_root root;
    struct hg_walk walk = {.visit = add_visit, .error = add_walk_error, .budget = 100};
    struct hg_list ignored = {0};

    fs_dir("walk");
    fs_dir("walk/bin");
    fs_dir("walk/bin/sub");
    fs_dir("walk/bin/sub/low");
    fs_file("walk/bin/b", "");
    fs_file("walk/bin/a", "");
    fs_file("walk/bin/sub/c", "");
    fs_link("/bin/a", "walk/bin/link");
    fs_link("bin", "walk/alias");
    fs_link("none", "walk/dangling");
    CHECK_NUMBER(hg_root_open(&root, "walk"), HG_IO_OK);

    check_names(&root, "/bin", 4, "a|b|link|sub", __LINE__);
    check_names(&root, "/alias/", 4, "a|b|link|sub", __LINE__);
    check_names(&root, "/bin", 3, "too many entries", __LINE__);
    check_names(&root, "/bin/a", 4, "missing", __LINE__);
    check_names(&root, "/none", 4, "missing", __LINE__);
    check_names(&root, "/dangling", 4, "dangling symbolic link", __LINE__);

    WALK("/bin", HG_ENTRIES, "/bin|/bin/a|/bin/b|/bin/sub");
    WALK("/alias", HG_TREE, ""); /* already seen as /bin */
    WALK("/bin/sub", HG_ITSELF, "/bin/sub");
    walk.seen_len = 0;
    WALK("/alias", HG_TREE, "/alias|/alias/a|/alias/b|/alias/sub|/alias/sub/c|/alias/sub/low");
    walk.ctx = &ignored;
    CHECK_NUMBER(hg_root_walk(&root, "/none", HG_TREE, &walk), HG_IO_MISSING);
    CHECK_NUMBER(hg_root_walk(&root, "/dangling", HG_TREE, &walk), HG_IO_ERROR);
    CHECK_NUMBER(ignored.len, 0);

    walk.seen_len = 0;
    walk.budget = 0;
    WALK("/bin", HG_ENTRIES, "/bin|/bin: too many entries");
    if (geteuid() != 0) {
        walk.seen_len = 0;
        walk.budget = 100;
        fs_mode("walk/bin/sub", 0);
        WALK("/bin", HG_TREE,
             "/bin|/bin/a|/bin/b|/bin/sub|/bin/sub: Permission denied");
        fs_mode("walk/bin/sub", 0755);
    }
    hg_root_close(&root);

    /* The tree of test_files() has 65 levels. */
    CHECK_NUMBER(hg_root_open(&root, "tree"), HG_IO_OK);
    walk.seen_len = 0;
    walk.budget = 100;
    walk.ctx = &ignored;
    CHECK_NUMBER(hg_root_walk(&root, "/d", HG_TREE, &walk), HG_IO_OK);
    CHECK_NUMBER(ignored.len, 34); /* itself, 32 levels and the error */
    CHECK(strstr(ignored.items[33], "/d/d: too many nested directories") != NULL);
    hg_list_free(&ignored);
    hg_root_close(&root);
    free(walk.seen);
}

void test_rootfs(void)
{
    int before = fs_open_descriptors();

    alarm(120); /* nothing here may wait for ever */
    test_links();
    test_files();
    test_directories();
    CHECK_NUMBER(fs_open_descriptors(), before);
}
