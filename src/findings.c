#include "findings.h"

#include <stdlib.h>
#include <string.h>

void hg_place_text(struct hg_buf *out, struct hg_place at)
{
    hg_buf_str(out, at.path);
    if (at.line > 0) {
        hg_buf_str(out, ":");
        hg_buf_uint(out, at.line);
    }
}

void hg_find(struct hg_findings *list, struct hg_place at, struct hg_buf *text)
{
    size_t size = text->len + strlen(at.path);

    if (size > HG_MAX_FINDINGS - list->bytes) {
        list->cut = true;
        hg_buf_free(text);
        return;
    }
    list->bytes += size;
    list->items = hg_grow(list->items, list->len, &list->cap, sizeof(*list->items));
    list->items[list->len++] = (struct hg_finding){
        .text = hg_copy(text->data, text->len),
        .path = hg_copy(at.path, strlen(at.path)),
        .line = at.line,
    };
    hg_buf_free(text);
}

void hg_find_at(struct hg_findings *list, struct hg_place at, const char *problem)
{
    struct hg_buf text = {0};

    hg_place_text(&text, at);
    hg_buf_str(&text, ": ");
    hg_buf_str(&text, problem);
    hg_find(list, at, &text);
}

void hg_config_error(struct hg_findings *errors, struct hg_place at, const char *problem)
{
    if (errors->len < HG_MAX_CONFIG_ERRORS) {
        hg_find_at(errors, at, problem);
    }
}

static int compare(const void *left, const void *right)
{
    const struct hg_finding *a = left;
    const struct hg_finding *b = right;
    int order = strcmp(a->text, b->text);

    if (order == 0) {
        order = strcmp(a->path, b->path);
    }
    return order != 0 ? order : (a->line > b->line) - (a->line < b->line);
}

static void free_finding(struct hg_finding *finding)
{
    free(finding->text);
    free(finding->path);
}

void hg_findings_sort(struct hg_findings *list)
{
    size_t kept = 0;

    if (list->len < 2) {
        return;
    }
    qsort(list->items, list->len, sizeof(*list->items), compare);
    for (size_t i = 1; i < list->len; i++) {
        if (strcmp(list->items[kept].text, list->items[i].text) == 0) {
            free_finding(&list->items[i]);
        } else {
            list->items[++kept] = list->items[i];
        }
    }
    list->len = kept + 1;
}

void hg_findings_move(struct hg_findings *from, const bool *flags, struct hg_findings *to)
{
    size_t kept = 0;

    for (size_t i = 0; i < from->len; i++) {
        if (flags[i]) {
            to->items = hg_grow(to->items, to->len, &to->cap, sizeof(*to->items));
            to->items[to->len++] = from->items[i];
        } else {
            from->items[kept++] = from->items[i];
        }
    }
    from->len = kept;
}

void hg_findings_free(struct hg_findings *list)
{
    for (size_t i = 0; i < list->len; i++) {
        free_finding(&list->items[i]);
    }
    free(list->items);
    *list = (struct hg_findings){0};
}
