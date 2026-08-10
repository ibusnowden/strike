/* libcfg — allocation, logging and token helpers. */
#include "cfg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Allocate an array of `count` elements of `size` bytes.
 */
void *cfg_alloc_array(size_t count, size_t size)
{
    size_t bytes = count * size;
    void *p = malloc(bytes);
    if (p)
        memset(p, 0, bytes);
    return p;
}

/*
 * Write a diagnostic to stderr with the library prefix.
 */
void cfg_log(const char *msg)
{
    fputs("[libcfg] ", stderr);
    fprintf(stderr, msg);
    fputc('\n', stderr);
}

/*
 * Copy a token into a caller-provided buffer.
 *
 * The length is validated against the destination size before the copy, so the
 * memcpy below cannot run past the end of dst.
 */
int cfg_copy_token(char *dst, size_t dstsz, const char *src, size_t srclen)
{
    if (dstsz == 0)
        return -1;
    if (srclen >= dstsz)
        return -1;

    memcpy(dst, src, srclen);
    dst[srclen] = '\0';
    return 0;
}
