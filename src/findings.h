#ifndef HG_FINDINGS_H
#define HG_FINDINGS_H

#include <stddef.h>

#include "buf.h"

/* More are not kept: with the first one, the result is already incomplete. */
#define HG_MAX_CONFIG_ERRORS 1000U

/* Where something was found. `line` is 0 when it is not about one line. */
struct hg_place {
    const char *path;
    size_t line;
};

struct hg_finding {
    char *text; /* what the reports show */
    char *path;
    size_t line;
};

struct hg_findings {
    struct hg_finding *items;
    size_t len;
    size_t cap;
};

/* Moves `text` to the end of the list. */
void hg_find(struct hg_findings *list, struct hg_place at, struct hg_buf *text);
/* The same, for "path: problem" or "path:line: problem". */
void hg_find_at(struct hg_findings *list, struct hg_place at, const char *problem);
/* For the parsers, where one hostile file could have a million errors. */
void hg_config_error(struct hg_findings *errors, struct hg_place at, const char *problem);
/* Byte order of the texts, without repeated ones. */
void hg_findings_sort(struct hg_findings *list);
void hg_findings_free(struct hg_findings *list);

/* Adds "path" or "path:line" to `out`. */
void hg_place_text(struct hg_buf *out, struct hg_place at);

#endif
