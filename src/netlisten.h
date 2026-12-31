#ifndef HG_NETLISTEN_H
#define HG_NETLISTEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum hg_proto { HG_TCP, HG_UDP };

/* A socket that accepts traffic on every interface. */
struct hg_socket {
    uint16_t port;
    bool v6;
};

struct hg_sockets {
    struct hg_socket *items;
    size_t len;
    size_t cap;
};

/*
 * Adds the wildcard sockets of a /proc/net/{tcp,tcp6,udp,udp6} table. Returns 0, or the number of
 * the first line that does not have the kernel's format, where it stops.
 */
size_t hg_net_parse(const char *text, size_t len, enum hg_proto proto, bool v6,
                    struct hg_sockets *out);

#endif
