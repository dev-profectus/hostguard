#include "netlisten.h"

#include <string.h>

#include "buf.h"

/* States of include/net/tcp_states.h; an unconnected UDP socket is "closed". */
#define LISTENING 0x0AU
#define UNCONNECTED 0x07U

struct field {
    const char *text;
    size_t len;
};

static struct field next_field(const char **cursor, const char *end)
{
    struct field field;

    while (*cursor < end && **cursor == ' ') {
        (*cursor)++;
    }
    field.text = *cursor;
    while (*cursor < end && **cursor != ' ') {
        (*cursor)++;
    }
    field.len = (size_t)(*cursor - field.text);
    return field;
}

static bool read_hex(const char *text, size_t len, uint32_t *value)
{
    *value = 0;
    for (size_t i = 0; i < len; i++) {
        char c = text[i];
        uint32_t digit;

        if (c >= '0' && c <= '9') {
            digit = (uint32_t)(c - '0');
        } else if (c >= 'A' && c <= 'F') {
            digit = (uint32_t)(c - 'A') + 10U;
        } else if (c >= 'a' && c <= 'f') {
            digit = (uint32_t)(c - 'a') + 10U;
        } else {
            return false;
        }
        *value = (*value << 4) | digit;
    }
    return true;
}

/*
 * `ADDRESS:PORT`. The kernel prints an address as 32-bit words in the byte order of the machine;
 * it only matters here for ::ffff:0.0.0.0, which also accepts every IPv4 address.
 */
static bool read_endpoint(struct field field, bool v6, bool *any, uint32_t *port)
{
    size_t digits = v6 ? 32 : 8;
    uint32_t words[4] = {0};

    if (field.len != digits + 5 || field.text[digits] != ':' ||
        !read_hex(field.text + digits + 1, 4, port)) {
        return false;
    }
    for (size_t i = 0; i < digits / 8; i++) {
        if (!read_hex(field.text + 8 * i, 8, &words[i])) {
            return false;
        }
    }
    *any = words[0] == 0 && words[1] == 0 && words[3] == 0 &&
           (words[2] == 0 || words[2] == 0xFFFF0000U || words[2] == 0x0000FFFFU);
    return true;
}

static bool is_slot(struct field field)
{
    if (field.len < 2 || field.text[field.len - 1] != ':') {
        return false;
    }
    for (size_t i = 0; i + 1 < field.len; i++) {
        if (field.text[i] < '0' || field.text[i] > '9') {
            return false;
        }
    }
    return true;
}

static bool parse_line(const char *line, const char *end, enum hg_proto proto, bool v6,
                       struct hg_sockets *out)
{
    bool any = false;
    bool any_peer = false;
    uint32_t port = 0;
    uint32_t peer_port = 0;
    uint32_t state = 0;
    struct field slot = next_field(&line, end);
    struct field local = next_field(&line, end);
    struct field remote = next_field(&line, end);
    struct field status = next_field(&line, end);

    if (!is_slot(slot) || !read_endpoint(local, v6, &any, &port) ||
        !read_endpoint(remote, v6, &any_peer, &peer_port) || status.len != 2 ||
        !read_hex(status.text, status.len, &state)) {
        return false;
    }
    if (any && (proto == HG_TCP ? state == LISTENING
                                : state == UNCONNECTED && any_peer && peer_port == 0)) {
        out->items = hg_grow(out->items, out->len, &out->cap, sizeof(*out->items));
        out->items[out->len++] = (struct hg_socket){.port = (uint16_t)port, .v6 = v6};
    }
    return true;
}

size_t hg_net_parse(const char *text, size_t len, enum hg_proto proto, bool v6,
                    struct hg_sockets *out)
{
    const char *cursor = text;
    const char *end;
    size_t number = 1;

    if (len == 0) { /* `text` may be NULL */
        return number;
    }
    end = text + len;
    while (cursor < end) {
        const char *stop = memchr(cursor, '\n', (size_t)(end - cursor));

        if (stop == NULL) {
            return number; /* the kernel ends every line: this one was cut */
        }
        if (number == 1) {
            struct field heading = next_field(&cursor, stop);

            if (heading.len != 2 || memcmp(heading.text, "sl", 2) != 0) {
                return number;
            }
        } else if (!parse_line(cursor, stop, proto, v6, out)) {
            return number;
        }
        cursor = stop + 1;
        number++;
    }
    return 0;
}
