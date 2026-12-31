#include "buf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *hg_resize(void *items, size_t count, size_t size)
{
    void *grown = NULL;

    if (count > 0 && size > 0 && count <= SIZE_MAX / size) {
        grown = realloc(items, count * size);
    }
    if (grown == NULL) {
        fputs("hostguard: out of memory\n", stderr);
        exit(HG_EXIT_INCOMPLETE);
    }
    return grown;
}

void *hg_grow(void *items, size_t len, size_t *cap, size_t size)
{
    if (len < *cap) {
        return items;
    }
    *cap = *cap == 0 ? 8 : (*cap > SIZE_MAX / 2 ? SIZE_MAX : *cap * 2);
    return hg_resize(items, *cap, size);
}

char *hg_copy(const char *text, size_t len)
{
    char *copy = hg_resize(NULL, len == SIZE_MAX ? 0 : len + 1, 1);

    if (len > 0) {
        memcpy(copy, text, len);
    }
    copy[len] = '\0';
    return copy;
}

void hg_buf_add(struct hg_buf *buf, const char *data, size_t len)
{
    if (len >= SIZE_MAX - buf->len) {
        buf->data = hg_resize(buf->data, 0, 1);
    }
    if (buf->len + len + 1 > buf->cap) {
        size_t need = buf->len + len + 1;
        size_t twice = buf->cap > SIZE_MAX / 2 ? SIZE_MAX : buf->cap * 2;

        buf->cap = need > twice ? need : twice;
        buf->data = hg_resize(buf->data, buf->cap, 1);
    }
    if (len > 0) {
        memcpy(buf->data + buf->len, data, len);
    }
    buf->len += len;
    buf->data[buf->len] = '\0';
}

void hg_buf_str(struct hg_buf *buf, const char *text)
{
    hg_buf_add(buf, text, strlen(text));
}

void hg_buf_uint(struct hg_buf *buf, uint64_t value)
{
    char digits[20]; /* UINT64_MAX has 20 */
    size_t start = sizeof(digits);

    do {
        digits[--start] = (char)('0' + (int)(value % 10));
        value /= 10;
    } while (value > 0);
    hg_buf_add(buf, digits + start, sizeof(digits) - start);
}

void hg_buf_mode(struct hg_buf *buf, uint32_t mode)
{
    char digits[4];

    for (size_t i = 0; i < sizeof(digits); i++) {
        digits[i] = (char)('0' + (int)((mode >> (9 - 3 * i)) & 7U));
    }
    hg_buf_add(buf, digits, sizeof(digits));
}

void hg_buf_free(struct hg_buf *buf)
{
    free(buf->data);
    *buf = (struct hg_buf){0};
}

void hg_list_add(struct hg_list *list, const char *text, size_t len)
{
    list->items = hg_grow(list->items, list->len, &list->cap, sizeof(*list->items));
    list->items[list->len++] = hg_copy(text, len);
}

void hg_list_take(struct hg_list *list, struct hg_buf *buf)
{
    hg_list_add(list, buf->data, buf->len);
    hg_buf_free(buf);
}

static int compare(const void *left, const void *right)
{
    return strcmp(*(char *const *)left, *(char *const *)right);
}

void hg_list_sort(struct hg_list *list)
{
    size_t kept = 0;

    if (list->len < 2) {
        return;
    }
    qsort(list->items, list->len, sizeof(*list->items), compare);
    for (size_t i = 1; i < list->len; i++) {
        if (strcmp(list->items[kept], list->items[i]) == 0) {
            free(list->items[i]);
        } else {
            list->items[++kept] = list->items[i];
        }
    }
    list->len = kept + 1;
}

void hg_list_free(struct hg_list *list)
{
    for (size_t i = 0; i < list->len; i++) {
        free(list->items[i]);
    }
    free(list->items);
    *list = (struct hg_list){0};
}
