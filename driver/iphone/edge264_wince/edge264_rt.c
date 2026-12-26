#include <stddef.h>
#include <stdint.h>

/* WinCE 6 COREDLL heap APIs (used ONLY inside IPSD680.EXE, never IPUSB680.DLL). */
extern void *LocalAlloc(unsigned int flags, unsigned int bytes);
extern void *LocalFree(void *mem);

#ifdef EDGE264_SKIP_DEBLOCK_VAR
volatile unsigned edge264_skip_deblock = 1u;
#endif

typedef struct {
    void *raw;
    size_t bytes;
} E264AllocHdr;

void *edge264_wince_aligned_alloc(size_t alignment, size_t size) {
    size_t align = alignment < sizeof(void *) ? sizeof(void *) : alignment;
    size_t total;
    uint8_t *raw;
    uintptr_t addr;
    E264AllocHdr *hdr;
    if (size == 0) size = 1;
    if ((align & (align - 1u)) != 0u) return (void *)0;
    total = size + align + sizeof(E264AllocHdr);
    if (total < size) return (void *)0;
    raw = (uint8_t *)LocalAlloc(0x0040u, (unsigned int)total); /* LPTR = LMEM_FIXED | LMEM_ZEROINIT */
    if (!raw) return (void *)0;
    addr = ((uintptr_t)raw + sizeof(E264AllocHdr) + (align - 1u)) & ~(uintptr_t)(align - 1u);
    hdr = ((E264AllocHdr *)addr) - 1;
    hdr->raw = raw;
    hdr->bytes = total;
    return (void *)addr;
}

void edge264_wince_free(void *ptr) {
    E264AllocHdr *hdr;
    volatile uint8_t *p;
    size_t n;
    void *raw;
    if (!ptr) return;
    hdr = ((E264AllocHdr *)ptr) - 1;
    raw = hdr->raw;
    n = hdr->bytes;
    if (raw && n) {
        p = (volatile uint8_t *)raw;
        if (((uintptr_t)p & 3u) == 0u) {
            volatile uint32_t *pw = (volatile uint32_t *)p;
            size_t w = n >> 2;
            while (w--) *pw++ = 0u;
            p = (volatile uint8_t *)pw;
            n &= 3u;
        }
        while (n--) *p++ = 0;
        LocalFree(raw);
    }
}

#ifndef EDGE264_RT_NO_LIBC
#ifdef EDGE264_RT_FAST_MEM
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if ((((uintptr_t)d | (uintptr_t)s) & 3u) == 0u && n >= 4u) {
        uint32_t *dw = (uint32_t *)d;
        const uint32_t *sw = (const uint32_t *)s;
        while (n >= 32u) {
            uint32_t w0 = sw[0], w1 = sw[1], w2 = sw[2], w3 = sw[3];
            uint32_t w4 = sw[4], w5 = sw[5], w6 = sw[6], w7 = sw[7];
            dw[0] = w0; dw[1] = w1; dw[2] = w2; dw[3] = w3;
            dw[4] = w4; dw[5] = w5; dw[6] = w6; dw[7] = w7;
            dw += 8; sw += 8; n -= 32u;
        }
        while (n >= 4u) {
            *dw++ = *sw++;
            n -= 4u;
        }
        d = (uint8_t *)dw;
        s = (const uint8_t *)sw;
    }
    while (n--) *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0u) return dst;
    if (d < s) return memcpy(dst, src, n);
    d += n;
    s += n;
    if ((((uintptr_t)d | (uintptr_t)s) & 3u) == 0u && n >= 4u) {
        uint32_t *dw = (uint32_t *)d;
        const uint32_t *sw = (const uint32_t *)s;
        while (n >= 4u) {
            *--dw = *--sw;
            n -= 4u;
        }
        d = (uint8_t *)dw;
        s = (const uint8_t *)sw;
    }
    while (n--) *--d = *--s;
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    if (((uintptr_t)d & 3u) == 0u && n >= 16u) {
        uint32_t wv = (uint32_t)b * 0x01010101u;
        uint32_t *dw = (uint32_t *)d;
        while (n >= 16u) {
            dw[0] = wv; dw[1] = wv; dw[2] = wv; dw[3] = wv;
            dw += 4; n -= 16u;
        }
        while (n >= 4u) {
            *dw++ = wv;
            n -= 4u;
        }
        d = (uint8_t *)dw;
    }
    while (n--) *d++ = b;
    return dst;
}

void __aeabi_memclr(void *dst, size_t n) {
    memset(dst, 0, n);
}

void __aeabi_memclr4(void *dst, size_t n) {
    memset(dst, 0, n);
}

void __aeabi_memcpy(void *dst, const void *src, size_t n) {
    memcpy(dst, src, n);
}
#else
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if ((((uintptr_t)d | (uintptr_t)s) & 3u) == 0u) {
        size_t w = n >> 2;
        uint32_t *dw = (uint32_t *)d;
        const uint32_t *sw = (const uint32_t *)s;
        while (w--) *dw++ = *sw++;
        d = (uint8_t *)dw;
        s = (const uint8_t *)sw;
        n &= 3u;
    }
    while (n--) *d++ = *s++;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0) return dst;
    if (d < s) return memcpy(dst, src, n);
    d += n;
    s += n;
    while (n--) *--d = *--s;
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    if (((uintptr_t)d & 3u) == 0u && n >= 16u) {
        uint32_t wv = (uint32_t)b * 0x01010101u;
        size_t w = n >> 2;
        uint32_t *dw = (uint32_t *)d;
        while (w--) *dw++ = wv;
        d = (uint8_t *)dw;
        n &= 3u;
    }
    while (n--) *d++ = b;
    return dst;
}
#endif

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a;
    const uint8_t *y = (const uint8_t *)b;
    while (n--) {
        if (*x != *y) return (int)*x - (int)*y;
        x++;
        y++;
    }
    return 0;
}

void __aeabi_memcpy4(void *dst, const void *src, size_t n) {
    memcpy(dst, src, n);
}
#else
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);
#endif

void __aeabi_memclr8(void *dst, size_t n) {
    memset(dst, 0, n);
}

void __aeabi_memcpy8(void *dst, const void *src, size_t n) {
    memcpy(dst, src, n);
}

unsigned int __aeabi_uidiv(unsigned int num, unsigned int den) {
    unsigned int q = 0, r = 0;
    int i;
    if (den == 0u) return 0u;
    if (num < den) return 0u;
    if ((den & (den - 1u)) == 0u) {
        while (den > 1u) { num >>= 1; den >>= 1; }
        return num;
    }
    for (i = 31; i >= 0; i--) {
        r = (r << 1) | ((num >> i) & 1u);
        if (r >= den) {
            r -= den;
            q |= (1u << i);
        }
    }
    return q;
}

#if !defined(EDGE264_RT_NO_LIBC) && !defined(EDGE264_RT_NO_IDIV)
int __aeabi_idiv(int num, int den) {
    int neg = (num < 0) ^ (den < 0);
    unsigned int un = num < 0 ? (0u - (unsigned int)num) : (unsigned int)num;
    unsigned int ud = den < 0 ? (0u - (unsigned int)den) : (unsigned int)den;
    unsigned int q = __aeabi_uidiv(un, ud);
    return neg ? -(int)q : (int)q;
}
#endif

int __clzsi2(unsigned int x) {
#if defined(EDGE264_OPT696) && defined(__arm__) && !defined(__thumb__)
    int n;
    __asm__("clz %0, %1" : "=r"(n) : "r"(x));
    return n;
#else
    int n = 0;
    if (x == 0u) return 32;
    if ((x & 0xFFFF0000u) == 0u) { n += 16; x <<= 16; }
    if ((x & 0xFF000000u) == 0u) { n += 8;  x <<= 8;  }
    if ((x & 0xF0000000u) == 0u) { n += 4;  x <<= 4;  }
    if ((x & 0xC0000000u) == 0u) { n += 2;  x <<= 2;  }
    if ((x & 0x80000000u) == 0u) { n += 1; }
    return n;
#endif
}

/* Single-threaded WinCE 6 process (edge264 n_threads = 1): no worker threads exist. */
uint8_t __atomic_exchange_1(volatile void *ptr, uint8_t val, int model) {
    uint8_t old = *(volatile uint8_t *)ptr;
    (void)model;
    *(volatile uint8_t *)ptr = val;
    __asm__ __volatile__("" ::: "memory");
    return old;
}

uint32_t __atomic_fetch_sub_4(volatile void *ptr, uint32_t val, int model) {
    uint32_t old = *(volatile uint32_t *)ptr;
    (void)model;
    *(volatile uint32_t *)ptr = old - val;
    __asm__ __volatile__("" ::: "memory");
    return old;
}

void __atomic_store_1(volatile void *ptr, uint8_t val, int model) {
    (void)model;
    __asm__ __volatile__("" ::: "memory");
    *(volatile uint8_t *)ptr = val;
    __asm__ __volatile__("" ::: "memory");
}

void __atomic_store_4(volatile void *ptr, uint32_t val, int model) {
    (void)model;
    __asm__ __volatile__("" ::: "memory");
    *(volatile uint32_t *)ptr = val;
    __asm__ __volatile__("" ::: "memory");
}
