#include "fs.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "buf.h"

static void must(int ok, const char *what, const char *path)
{
    if (!ok) {
        fprintf(stderr, "the test could not %s ", what);
        perror(path);
        exit(EXIT_FAILURE);
    }
}

void fs_dir(const char *path)
{
    must(mkdir(path, 0755) == 0, "create the directory", path);
}

void fs_file(const char *path, const char *text)
{
    FILE *file = fopen(path, "wb");

    must(file != NULL, "create", path);
    must(fwrite(text, 1, strlen(text), file) == strlen(text), "write", path);
    must(fclose(file) == 0, "write", path);
}

void fs_link(const char *target, const char *path)
{
    must(symlink(target, path) == 0, "link", path);
}

void fs_fifo(const char *path)
{
    must(mkfifo(path, 0644) == 0, "create the FIFO", path);
}

void fs_mode(const char *path, mode_t mode)
{
    must(chmod(path, mode) == 0, "change the mode of", path);
}

void fs_remove(const char *path)
{
    must(remove(path) == 0, "remove", path);
}

char *fs_read(const char *path)
{
    struct hg_buf text = {0};
    char chunk[4096];
    size_t got;
    FILE *file = fopen(path, "rb");

    must(file != NULL, "open", path);
    hg_buf_str(&text, "");
    while ((got = fread(chunk, 1, sizeof(chunk), file)) > 0) {
        hg_buf_add(&text, chunk, got);
    }
    must(ferror(file) == 0, "read", path);
    fclose(file);
    return text.data;
}

int fs_open_descriptors(void)
{
    int count = 0;

    for (int fd = 0; fd < 256; fd++) {
        count += fcntl(fd, F_GETFD) != -1 ? 1 : 0;
    }
    return count;
}
