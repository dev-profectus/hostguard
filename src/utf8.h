#ifndef HG_UTF8_H
#define HG_UTF8_H

#include <stddef.h>
#include <stdint.h>

/*
 * Length of the UTF-8 sequence at `text`, where `left` bytes can be read, or 0 if it is not valid
 * (RFC 3629, table 3-7). A byte that is not valid is the last one that it reads.
 */
size_t hg_utf8_length(const unsigned char *text, size_t left);
/* The number of the character in `len` bytes that hg_utf8_length() accepted. */
uint32_t hg_utf8_code(const unsigned char *text, size_t len);

#endif
