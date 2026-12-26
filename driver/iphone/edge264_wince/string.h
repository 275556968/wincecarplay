#ifndef _WINCE_E264_STRING_H
#define _WINCE_E264_STRING_H
#include <stddef.h>
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memmove(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);
extern int memcmp(const void *a, const void *b, size_t n);
#endif
