#ifndef _WINCE_E264_UNISTD_H
#define _WINCE_E264_UNISTD_H
#include <stddef.h>
typedef ptrdiff_t ssize_t;
#define _SC_NPROCESSORS_ONLN 1
static inline long sysconf(int name) { (void)name; return 1L; }
#endif
