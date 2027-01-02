#ifndef HG_MODPROBE_H
#define HG_MODPROBE_H

#include <stdbool.h>
#include <stddef.h>

#include "findings.h"

/* File systems that hardly anything uses today. */
#define HG_OLD_FS 6U
extern const char *const hg_old_fs[HG_OLD_FS];

/* What the files of modprobe.d say about them, all together. */
struct hg_modprobe {
    bool blacklisted[HG_OLD_FS];
    bool stopped[HG_OLD_FS];  /* an `install` runs a program that does nothing */
    bool replaced[HG_OLD_FS]; /* and another one runs something else */
};

void hg_modprobe_parse(struct hg_modprobe *state, const char *file, const char *text, size_t len,
                       struct hg_findings *errors);
bool hg_modprobe_disables(const struct hg_modprobe *state, size_t fs);

#endif
