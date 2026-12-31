#ifndef HG_BUF_H
#define HG_BUF_H

#include <stddef.h>
#include <stdint.h>

/*
 * Growable memory. Running out of it, or a size that overflows, ends the program with
 * HG_EXIT_INCOMPLETE: there is no partial result worth reporting.
 */
#define HG_EXIT_INCOMPLETE 3

void *hg_resize(void *items, size_t count, size_t size);
/* Makes room for one more item, doubling the capacity when it is full. */
void *hg_grow(void *items, size_t len, size_t *cap, size_t size);
/* A NUL-terminated copy, to be freed by the caller. */
char *hg_copy(const char *text, size_t len);

/* `data` is NULL while empty and NUL-terminated afterwards. */
struct hg_buf {
    char *data;
    size_t len;
    size_t cap;
};

void hg_buf_add(struct hg_buf *buf, const char *data, size_t len);
void hg_buf_str(struct hg_buf *buf, const char *text);
void hg_buf_uint(struct hg_buf *buf, uint64_t value);
/* Permission bits, always with four digits. */
void hg_buf_mode(struct hg_buf *buf, uint32_t mode);
void hg_buf_free(struct hg_buf *buf);

struct hg_list {
    char **items;
    size_t len;
    size_t cap;
};

void hg_list_add(struct hg_list *list, const char *text, size_t len);
/* Moves the contents of `buf` to the end of the list. */
void hg_list_take(struct hg_list *list, struct hg_buf *buf);
/* Byte order, without repeated items. */
void hg_list_sort(struct hg_list *list);
void hg_list_free(struct hg_list *list);

#endif
