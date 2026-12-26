#ifndef _WINCE_E264_STDIO_H
#define _WINCE_E264_STDIO_H
#include <stddef.h>
static inline int snprintf(char *buf, size_t n, const char *fmt, ...) {
    (void)fmt;
    if (buf && n > 0) buf[0] = '\0';
    return 0;
}
#endif
