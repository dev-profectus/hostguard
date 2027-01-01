#include "utf8.h"

size_t hg_utf8_length(const unsigned char *text, size_t left)
{
    unsigned char low = 0x80;
    unsigned char high = 0xBF;
    size_t len;

    if (left == 0) {
        return 0;
    }
    if (text[0] < 0x80) {
        return 1;
    }
    if (text[0] >= 0xC2 && text[0] <= 0xDF) {
        len = 2;
    } else if (text[0] >= 0xE0 && text[0] <= 0xEF) {
        len = 3;
        low = text[0] == 0xE0 ? 0xA0 : low;   /* overlong */
        high = text[0] == 0xED ? 0x9F : high; /* surrogates */
    } else if (text[0] >= 0xF0 && text[0] <= 0xF4) {
        len = 4;
        low = text[0] == 0xF0 ? 0x90 : low;   /* overlong */
        high = text[0] == 0xF4 ? 0x8F : high; /* above U+10FFFF */
    } else {
        return 0;
    }
    for (size_t i = 1; i < len; i++) {
        if (i >= left || text[i] < low || text[i] > high) {
            return 0;
        }
        low = 0x80;
        high = 0xBF;
    }
    return len;
}

uint32_t hg_utf8_code(const unsigned char *text, size_t len)
{
    uint32_t code = len == 1 ? text[0] : text[0] & (0x7FU >> len);

    for (size_t i = 1; i < len; i++) {
        code = (code << 6) | (text[i] & 0x3FU);
    }
    return code;
}
