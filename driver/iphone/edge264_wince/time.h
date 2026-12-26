#ifndef _WINCE_E264_TIME_H
#define _WINCE_E264_TIME_H
#include <stdint.h>
#define CLOCK_PROCESS_CPUTIME_ID 2
struct timespec {
    long tv_sec;
    long tv_nsec;
};
static inline int clock_gettime(int clk, struct timespec *tp) {
    (void)clk;
    if (tp) { tp->tv_sec = 0; tp->tv_nsec = 0; }
    return 0;
}
#endif
