#ifndef HG_TEST_FS_H
#define HG_TEST_FS_H

#include <sys/types.h>

/* All of them stop the tests if they fail: without the scene there is nothing to check. */
void fs_dir(const char *path);
void fs_file(const char *path, const char *text);
void fs_link(const char *target, const char *path);
void fs_fifo(const char *path);
void fs_mode(const char *path, mode_t mode);
void fs_remove(const char *path);
/* The text of a file, to be freed by the caller. */
char *fs_read(const char *path);
int fs_open_descriptors(void);

#endif
