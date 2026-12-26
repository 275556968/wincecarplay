#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct {
    unsigned reqCount;
    unsigned m1Flags;
    unsigned m1Len;
    unsigned m2Sent;
    unsigned m3Seen;
    unsigned m3Ok;
    unsigned m4Sent;
    unsigned m5Seen;
    unsigned m5DecOk;
    unsigned m6Sent;
    unsigned pvSeen;
    unsigned pvM1Len;
    unsigned lastErr;
    unsigned stageMs;
#ifdef NET651
    unsigned m1Method;
    unsigned m4MfiSent;
    unsigned m4Len;
    unsigned m4MfiErr;
    unsigned postM4Bytes;
    unsigned postM4First;
#endif
} Pair649Stats;

void pair649_init(const uint8_t mac[6]);
#ifdef NET651
void pair651_set_mfi(const uint8_t *cert, size_t cert_len, const uint8_t key[32]);
void pair651_clear_mfi(void);
#endif
void pair649_reset_conn(void);
size_t pair649_feed(const uint8_t *in, size_t in_len, unsigned now_ms,
                    uint8_t *out, size_t out_cap);
const Pair649Stats *pair649_stats(void);
#ifdef NET655
const unsigned *pair655_stats(void);
#endif
#ifdef NET656
const unsigned *pair656_stats(void);
void pair656_set(unsigned idx, unsigned val);
void pair656_inc(unsigned idx);
#endif
#ifdef NET657
const unsigned *pair657_stats(void);
void pair657_set(unsigned idx, unsigned val);
void pair657_inc(unsigned idx);
#endif
#ifdef NET658
const unsigned *pair658_stats(void);
void pair658_set(unsigned idx, unsigned val);
void pair658_inc(unsigned idx);
#endif
#ifdef NET665
unsigned pair665_pending(void);
void pair665_cancel(void);
size_t pair665_step(unsigned now_ms, uint8_t *out, size_t out_cap, unsigned max_bits);
#endif
#ifdef NET680
void pair680_reseed_srp(unsigned tick);
#endif
#ifdef NET667
void pair667_set(unsigned idx, unsigned val);
void pair667_inc(unsigned idx);
#endif
#ifdef NET670
void pair670_set(unsigned idx, unsigned val);
void pair670_inc(unsigned idx);
#endif
