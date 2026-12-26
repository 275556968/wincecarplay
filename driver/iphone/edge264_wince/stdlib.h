#ifndef _WINCE_E264_STDLIB_H
#define _WINCE_E264_STDLIB_H
#include <stddef.h>
extern void *edge264_wince_aligned_alloc(size_t alignment, size_t size);
extern void edge264_wince_free(void *ptr);
#define aligned_alloc(alignment, size) edge264_wince_aligned_alloc((alignment), (size))
static inline void free(void *ptr) { edge264_wince_free(ptr); }
static inline void *malloc(size_t size) { return edge264_wince_aligned_alloc(16, size); }
static inline int atoi(const char *s) { (void)s; return 1; }
static inline char *getenv(const char *k) { (void)k; return (char *)0; }
static inline int abs(int x) { return x < 0 ? -x : x; }
static inline long long llabs(long long x) { return x < 0 ? -x : x; }
#endif
