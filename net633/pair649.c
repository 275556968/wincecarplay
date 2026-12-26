#include "pair649.h"
#include "pair649_n.h"
#ifdef NET655
#include "verify655_fields.h"
#endif
#ifdef NET656
#include "postm4_656_fields.h"
#endif
#ifdef NET657
#include "postm4_657_fields.h"
#endif
#ifdef NET658
#include "postm4_658_fields.h"
#endif
#ifdef NET667
#include "postm4_667_fields.h"
#endif
#ifdef NET688
#include "info688_bplist.h"
#ifdef NET689
#include "info689_bplist.h"
#endif
#ifdef NET696
#include "info696_bplist.h"
#endif
#ifdef NET693
#include "info693_bplist.h"
#endif
#include "setup688_bplist.h"
#include "setup683_bplist.h"
extern void port684_on_info_audio_res(void);
extern void port684_on_audio_buf(uint32_t sz);
extern unsigned port687_video_res_mode(void);
extern void port687_on_info_res(unsigned mode);
extern void port687_on_setup_stream(uint32_t type, uint32_t is_aud, uint64_t fmt);
extern void port687_on_aud_reject(uint32_t bit);
extern unsigned port688_audio_profile(void);
extern void port688_on_info_audio_profile(unsigned prof);
extern void port688_on_setup1_flags(uint32_t flags);
extern void port688_on_aud_rate(uint32_t type, uint32_t rate);
#elif defined(NET687)
#include "info684_bplist.h"
#include "info687_640_bplist.h"
#include "info686_bplist.h"
#include "setup683_bplist.h"
extern void port684_on_info_audio_res(void);
extern void port684_on_audio_buf(uint32_t sz);
extern unsigned port687_video_res_mode(void);
extern void port687_on_info_res(unsigned mode);
extern void port687_on_setup_stream(uint32_t type, uint32_t is_aud, uint64_t fmt);
extern void port687_on_aud_reject(uint32_t bit);
#elif defined(NET686)
#include "info686_bplist.h"
#include "setup683_bplist.h"
extern void port684_on_info_audio_res(void);
extern void port684_on_audio_buf(uint32_t sz);
#elif defined(NET684)
#include "info684_bplist.h"
#include "setup683_bplist.h"
extern void port684_on_info_audio_res(void);
extern void port684_on_audio_buf(uint32_t sz);
#elif defined(NET683)
#include "info683_bplist.h"
#include "setup683_bplist.h"
#elif defined(NET669)
#include "info669_bplist.h"
#endif
#ifdef NET670
#include "postm4_670_fields.h"
#include "setup670_bplist.h"
#endif
#include "inner.h"
#include <string.h>

/* AirPlay Ed25519 long-term keypair matching 0x4301 airplay_pub637.
   The 32-byte private key is intentionally NOT in this snapshot. Restore it
   from your local, git-ignored driver/iphone/airplay_key637.h before building. */
static const uint8_t pair649_ed_priv[32] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
};
static const uint8_t pair649_ed_pub[32] = {
    0x20,0x20,0x08,0xb4,0x4d,0x96,0x91,0x0b,0xba,0x59,0x89,0x64,0x7d,0xa2,0xf7,0x60,
    0x59,0x2e,0xc1,0x0e,0x9a,0x02,0x8c,0xb5,0xd1,0x7d,0x76,0x00,0xf5,0xd3,0x3d,0x9c
};

/* Ed25519 curve constants (big-endian 32 bytes). */
static const uint8_t ed_P_be[32] = {
    0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xed
};
static const uint8_t ed_Pm2_be[32] = {
    0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xeb
};
static const uint8_t ed_L_be[32] = {
    0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x14,0xde,0xf9,0xde,0xa2,0xf7,0x9c,0xd6,0x58,0x12,0x63,0x1a,0x5c,0xf5,0xd3,0xed
};
static const uint8_t ed_D_be[32] = {
    0x52,0x03,0x6c,0xee,0x2b,0x6f,0xfe,0x73,0x8c,0xc7,0x40,0x79,0x77,0x79,0xe8,0x98,
    0x00,0x70,0x0a,0x4d,0x41,0x41,0xd8,0xab,0x75,0xeb,0x4d,0xca,0x13,0x59,0x78,0xa3
};
static const uint8_t ed_Bx_be[32] = {
    0x21,0x69,0x36,0xd3,0xcd,0x6e,0x53,0xfe,0xc0,0xa4,0xe2,0x31,0xfd,0xd6,0xdc,0x5c,
    0x69,0x2c,0xc7,0x60,0x95,0x25,0xa7,0xb2,0xc9,0x56,0x2d,0x60,0x8f,0x25,0xd5,0x1a
};
static const uint8_t ed_By_be[32] = {
    0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
    0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x58
};

#define SRP_WORDS 104
#define ED_WORDS  12

static Pair649Stats st649;
static uint8_t mac_str[18];
static unsigned boot_seq;

/* Precomputed SRP-6a 3072-bit server state */
static uint32_t srp_N[SRP_WORDS];
static uint32_t srp_n0i;
static uint32_t srp_v[SRP_WORDS];
static uint8_t srp_salt[16];
static uint8_t srp_b[32];
static uint8_t srp_B_pad[384];
static unsigned srp_B_off;
static uint8_t srp_K[64];
static unsigned srp_have_K;

/* RTSP TCP stream buffer */
#ifdef NET655
#ifdef NET669
static uint8_t rxbuf[16384];
#else
static uint8_t rxbuf[3072];
#endif
static unsigned st655[VERIFY655_COUNT];
#ifdef NET656
static unsigned st656[POSTM4_656_COUNT];
#endif
#ifdef NET657
static unsigned st657[POSTM4_657_COUNT];
#endif
#ifdef NET658
static unsigned st658[POSTM4_658_COUNT];
#endif
static unsigned pv_seq;
static uint8_t pv_shared[32];
#ifdef NET676
#include "bplist676.h"
static uint8_t scr_shared676[32];
static unsigned scr_have_shared676;
extern void scr676_on_setup2_key(const uint8_t key[32], unsigned shared_ready, unsigned conn_id_ok);
#endif
#ifdef NET678
extern void cmd678_on_ev_key(const uint8_t key[32]);
extern void cmd678_on_ctrl_command(const uint8_t *body, size_t len);
extern void cmd678_on_wipe(void);
#endif
#ifdef NET680
extern void cmd680_on_ev_read_key(const uint8_t key[32]);
extern void port680_on_setup1_timing(unsigned peer_port);
extern void port680_on_seed_mixed(void);
#ifdef NET683
extern int aud683_on_setup(unsigned type, unsigned is_media, unsigned rate, unsigned ch, const uint8_t key[32]);
extern void aud683_on_teardown(unsigned type);
extern unsigned aud683_is_enabled(void);
#endif
static uint32_t srp_seed680;
static unsigned srp_seed_set680;
static uint8_t init_mac680[6];
void pair680_set_seed(unsigned tick) {
    srp_seed680 = (uint32_t)tick;
    srp_seed_set680 = 1u;
}
static void srp_precompute(const uint8_t mac[6]);
void pair680_reseed_srp(unsigned tick) {
    srp_seed680 ^= (uint32_t)tick;
    srp_seed_set680 = 1u;
    srp_precompute(init_mac680);
}
#endif
static uint8_t pv_enc_key[32];
static unsigned pv_have_shared;
static uint8_t hap_rx_key[32];
static uint8_t hap_tx_key[32];
static uint64_t hap_rx_nonce;
static uint64_t hap_tx_nonce;
static unsigned hap_active;
#ifdef NET669
static uint8_t hap_inbuf[16416];
static uint8_t plain_resp669[4096];
#ifdef NET670
static uint8_t sap_body669[3200];
#else
static uint8_t sap_body669[1200];
#endif
#ifdef NET688
static uint8_t info_buf669[sizeof(info688_800_p1_bplist)];
_Static_assert(sizeof(info688_800_p0_bplist) <= sizeof(info_buf669) &&
               sizeof(info688_640_p0_bplist) <= sizeof(info_buf669) &&
               sizeof(info688_640_p1_bplist) <= sizeof(info_buf669) &&
               sizeof(info688_480_p0_bplist) <= sizeof(info_buf669) &&
               sizeof(info688_480_p1_bplist) <= sizeof(info_buf669), "6.88 info buf");
#ifdef NET696
_Static_assert(sizeof(info696_800_p0_bplist) <= sizeof(info_buf669) &&
               sizeof(info696_800_bt_bplist) <= sizeof(info_buf669) &&
               sizeof(info696_640_p0_bplist) <= sizeof(info_buf669) &&
               sizeof(info696_640_bt_bplist) <= sizeof(info_buf669) &&
               sizeof(info696_480_p0_bplist) <= sizeof(info_buf669) &&
               sizeof(info696_480_bt_bplist) <= sizeof(info_buf669) &&
               sizeof(info696_400_p0_bplist) <= sizeof(info_buf669) &&
               sizeof(info696_400_bt_bplist) <= sizeof(info_buf669), "6.96 info buf");
#endif
#elif defined(NET687)
static uint8_t info_buf669[sizeof(info684_bplist)];
_Static_assert(sizeof(info687_640_bplist) <= sizeof(info_buf669) && sizeof(info686_bplist) <= sizeof(info_buf669), "6.87 info buf");
#elif defined(NET686)
static uint8_t info_buf669[sizeof(info686_bplist)];
#elif defined(NET684)
static uint8_t info_buf669[sizeof(info684_bplist)];
#elif defined(NET683)
static uint8_t info_buf669[sizeof(info683_bplist)];
#else
static uint8_t info_buf669[sizeof(info669_bplist)];
#endif
#else
static uint8_t hap_inbuf[2048];
#endif
static size_t hap_inlen;
#else
static uint8_t rxbuf[2048];
#endif
static size_t rxlen;

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static void mod_add_i31(uint32_t *a, const uint32_t *b, const uint32_t *m) {
    uint32_t c = br_i31_add(a, b, 1);
    uint32_t borrow = br_i31_sub(a, m, 0);
    br_i31_sub(a, m, c | (borrow ^ 1u));
}

static void mod_sub_i31(uint32_t *a, const uint32_t *b, const uint32_t *m) {
    uint32_t borrow = br_i31_sub(a, b, 1);
    br_i31_add(a, m, borrow);
}

static unsigned strip_leading_zero(const uint8_t *p, unsigned len) {
    unsigned off = 0;
    while (off + 1 < len && p[off] == 0) off++;
    return off;
}

/* HKDF-SHA-512 (32-byte output) */
static void hkdf_sha512_32(uint8_t out[32],
                           const uint8_t *ikm, size_t ikm_len,
                           const char *salt, const char *info) {
    br_hmac_key_context kc;
    br_hmac_context hc;
    uint8_t prk[64], okm[64], one = 1;
    br_hmac_key_init(&kc, &br_sha512_vtable, salt, strlen(salt));
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, ikm, ikm_len);
    br_hmac_out(&hc, prk);

    br_hmac_key_init(&kc, &br_sha512_vtable, prk, 64);
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, info, strlen(info));
    br_hmac_update(&hc, &one, 1);
    br_hmac_out(&hc, okm);
    memcpy(out, okm, 32);
}

/* --- Ed25519 signing using BearSSL br_i31 modular arithmetic --- */
typedef struct {
    uint32_t X[ED_WORDS], Y[ED_WORDS], Z[ED_WORDS], T[ED_WORDS];
} EdPt;

static uint32_t ed_P[ED_WORDS], ed_L[ED_WORDS], ed_d2_m[ED_WORDS];
static uint32_t ed_p0i, ed_l0i;
static EdPt ed_base_m, ed_id_m;
static unsigned ed_ready;

static void ed_copy(uint32_t *dst, const uint32_t *src) {
    memcpy(dst, src, ED_WORDS * sizeof(uint32_t));
}

static void ed_init_tables(void) {
    if (ed_ready) return;
    br_i31_decode(ed_P, ed_P_be, 32);
    ed_p0i = br_i31_ninv31(ed_P[1]);
    br_i31_decode(ed_L, ed_L_be, 32);
    ed_l0i = br_i31_ninv31(ed_L[1]);

    uint32_t d_m[ED_WORDS];
    br_i31_decode_reduce(d_m, ed_D_be, 32, ed_P);
    br_i31_to_monty(d_m, ed_P);
    ed_copy(ed_d2_m, d_m);
    mod_add_i31(ed_d2_m, d_m, ed_P); /* 2*d in Montgomery form */

    uint8_t one_be[1] = {1};
    uint32_t one_m[ED_WORDS];
    br_i31_decode_reduce(one_m, one_be, 1, ed_P);
    br_i31_to_monty(one_m, ed_P);

    /* Identity (0, 1, 1, 0) in Montgomery form */
    br_i31_zero(ed_id_m.X, ed_P[0]);
    ed_copy(ed_id_m.Y, one_m);
    ed_copy(ed_id_m.Z, one_m);
    br_i31_zero(ed_id_m.T, ed_P[0]);

    /* Base point B in Montgomery form */
    br_i31_decode_reduce(ed_base_m.X, ed_Bx_be, 32, ed_P);
    br_i31_to_monty(ed_base_m.X, ed_P);
    br_i31_decode_reduce(ed_base_m.Y, ed_By_be, 32, ed_P);
    br_i31_to_monty(ed_base_m.Y, ed_P);
    ed_copy(ed_base_m.Z, one_m);
    br_i31_montymul(ed_base_m.T, ed_base_m.X, ed_base_m.Y, ed_P, ed_p0i);
    ed_ready = 1;
}

/* Complete twisted Edwards addition (a = -1): r = p + q (all Montgomery form). */
static void ed_add(EdPt *r, const EdPt *p, const EdPt *q) {
    uint32_t t1[ED_WORDS], t2[ED_WORDS], A[ED_WORDS], B[ED_WORDS];
    uint32_t C[ED_WORDS], D[ED_WORDS], E[ED_WORDS], F[ED_WORDS];
    uint32_t G[ED_WORDS], H[ED_WORDS];

    ed_copy(t1, p->Y); mod_sub_i31(t1, p->X, ed_P);
    ed_copy(t2, q->Y); mod_sub_i31(t2, q->X, ed_P);
    br_i31_montymul(A, t1, t2, ed_P, ed_p0i);

    ed_copy(t1, p->Y); mod_add_i31(t1, p->X, ed_P);
    ed_copy(t2, q->Y); mod_add_i31(t2, q->X, ed_P);
    br_i31_montymul(B, t1, t2, ed_P, ed_p0i);

    br_i31_montymul(t1, p->T, q->T, ed_P, ed_p0i);
    br_i31_montymul(C, t1, ed_d2_m, ed_P, ed_p0i);

    br_i31_montymul(t1, p->Z, q->Z, ed_P, ed_p0i);
    ed_copy(D, t1); mod_add_i31(D, t1, ed_P);

    ed_copy(E, B); mod_sub_i31(E, A, ed_P);
    ed_copy(F, D); mod_sub_i31(F, C, ed_P);
    ed_copy(G, D); mod_add_i31(G, C, ed_P);
    ed_copy(H, B); mod_add_i31(H, A, ed_P);

    br_i31_montymul(r->X, E, F, ed_P, ed_p0i);
    br_i31_montymul(r->Y, G, H, ed_P, ed_p0i);
    br_i31_montymul(r->T, E, H, ed_P, ed_p0i);
    br_i31_montymul(r->Z, F, G, ed_P, ed_p0i);
}

static void ed_scalarmult_base(uint8_t out32[32], const uint8_t scalar_le[32]) {
    EdPt acc, base, tmp;
    memcpy(&acc, &ed_id_m, sizeof(acc));
    memcpy(&base, &ed_base_m, sizeof(base));
    for (unsigned i = 0; i < 256; i++) {
        if ((scalar_le[i >> 3] >> (i & 7)) & 1u) {
            ed_add(&tmp, &acc, &base);
            memcpy(&acc, &tmp, sizeof(acc));
        }
        ed_add(&tmp, &base, &base);
        memcpy(&base, &tmp, sizeof(base));
    }
    uint32_t z[ED_WORDS], t1[ED_WORDS], t2[ED_WORDS];
    ed_copy(z, acc.Z);
    br_i31_from_monty(z, ed_P, ed_p0i);
    br_i31_modpow(z, ed_Pm2_be, 32, ed_P, ed_p0i, t1, t2); /* z^-1 mod p */
    /* acc.X and acc.Y are in Montgomery form; montymul(X_m, z^-1) = X * z^-1 mod p */
    uint32_t x[ED_WORDS], y[ED_WORDS];
    br_i31_montymul(x, acc.X, z, ed_P, ed_p0i);
    br_i31_montymul(y, acc.Y, z, ed_P, ed_p0i);
    uint8_t xb[32], yb[32];
    br_i31_encode(xb, 32, x);
    br_i31_encode(yb, 32, y);
    for (unsigned i = 0; i < 32; i++) out32[i] = yb[31 - i];
    out32[31] = (uint8_t)((out32[31] & 0x7fu) | ((xb[31] & 1u) << 7));
}

static void rev_bytes(uint8_t *dst, const uint8_t *src, size_t n) {
    for (size_t i = 0; i < n; i++) dst[i] = src[n - 1 - i];
}

static void ed25519_sign649(uint8_t sig[64], const uint8_t *msg, size_t mlen,
                            const uint8_t seed[32], const uint8_t pub[32]) {
    ed_init_tables();
    br_sha512_context sh;
    uint8_t az[64], r_hash[64], k_hash[64];
    uint8_t r_be[64], k_be[64], a_be[32], r_le[32], s_be[32];
    uint32_t r_mod[ED_WORDS], k_mod[ED_WORDS], a_mod[ED_WORDS], s_mod[ED_WORDS];

    br_sha512_init(&sh);
    br_sha512_update(&sh, seed, 32);
    br_sha512_out(&sh, az);
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;

    br_sha512_init(&sh);
    br_sha512_update(&sh, az + 32, 32);
    br_sha512_update(&sh, msg, mlen);
    br_sha512_out(&sh, r_hash);

    rev_bytes(r_be, r_hash, 64);
    br_i31_decode_reduce(r_mod, r_be, 64, ed_L);
    br_i31_encode(s_be, 32, r_mod);
    rev_bytes(r_le, s_be, 32);
    ed_scalarmult_base(sig, r_le); /* R -> sig[0..31] */

    br_sha512_init(&sh);
    br_sha512_update(&sh, sig, 32);
    br_sha512_update(&sh, pub, 32);
    br_sha512_update(&sh, msg, mlen);
    br_sha512_out(&sh, k_hash);

    rev_bytes(k_be, k_hash, 64);
    br_i31_decode_reduce(k_mod, k_be, 64, ed_L);
    rev_bytes(a_be, az, 32);
    br_i31_decode_reduce(a_mod, a_be, 32, ed_L);
    br_i31_to_monty(k_mod, ed_L);
    br_i31_montymul(s_mod, k_mod, a_mod, ed_L, ed_l0i);
    mod_add_i31(s_mod, r_mod, ed_L);
    br_i31_encode(s_be, 32, s_mod);
    rev_bytes(sig + 32, s_be, 32);
}

/* --- SRP-6a 3072-bit server (RFC 5054, g=5, SHA-512, "Pair-Setup", "3939") --- */
static void srp_compute_k(uint8_t k_out[64]) {
    br_sha512_context sh;
    uint8_t g_pad[384];
    memset(g_pad, 0, sizeof(g_pad));
    g_pad[383] = 5;
    br_sha512_init(&sh);
    br_sha512_update(&sh, srp649_N, 384);
    br_sha512_update(&sh, g_pad, 384);
    br_sha512_out(&sh, k_out);
}

static void srp_precompute(const uint8_t mac[6]) {
    br_i31_decode(srp_N, srp649_N, 384);
    srp_n0i = br_i31_ninv31(srp_N[1]);

    /* Deterministic-safe ephemeral salt & server private b per boot */
    boot_seq++;
    br_sha512_context sh;
    uint8_t seed[64];
    br_sha512_init(&sh);
    br_sha512_update(&sh, "CEProbe649-SRP", 14);
    br_sha512_update(&sh, mac, 6);
    br_sha512_update(&sh, pair649_ed_priv, 32);
    br_sha512_update(&sh, &boot_seq, sizeof(boot_seq));
#ifdef NET680
    if (srp_seed_set680) {
        br_sha512_update(&sh, &srp_seed680, sizeof(srp_seed680));
        port680_on_seed_mixed();
    }
#endif
    br_sha512_out(&sh, seed);
    memcpy(srp_salt, seed, 16);
    memcpy(srp_b, seed + 16, 32);
    srp_b[0] |= 1u; /* ensure non-zero */

    /* x = SHA512(salt || SHA512("Pair-Setup:3939")) */
    uint8_t up[64], x_hash[64];
    br_sha512_init(&sh);
    br_sha512_update(&sh, "Pair-Setup:3939", 15);
    br_sha512_out(&sh, up);
    br_sha512_init(&sh);
    br_sha512_update(&sh, srp_salt, 16);
    br_sha512_update(&sh, up, 64);
    br_sha512_out(&sh, x_hash);

    /* v = g^x mod N, gb = g^b mod N */
    uint8_t g_byte[1] = {5};
    uint32_t t1[SRP_WORDS], t2[SRP_WORDS], gb[SRP_WORDS], k_i[SRP_WORDS], kv[SRP_WORDS];
    br_i31_decode_reduce(srp_v, g_byte, 1, srp_N);
    br_i31_modpow(srp_v, x_hash, 64, srp_N, srp_n0i, t1, t2);

    uint8_t k_hash[64];
    srp_compute_k(k_hash);
    br_i31_decode_reduce(k_i, k_hash, 64, srp_N);
    br_i31_to_monty(k_i, srp_N);
#ifdef NET669
    uint32_t kv_base[SRP_WORDS];
    br_i31_montymul(kv_base, k_i, srp_v, srp_N, srp_n0i);
    for (unsigned attempt = 0; attempt < 16; attempt++) {
        if (attempt) {
            srp_b[31] = (uint8_t)(srp_b[31] + 1u);
            srp_b[0] |= 1u;
        }
        br_i31_decode_reduce(gb, g_byte, 1, srp_N);
        br_i31_modpow(gb, srp_b, 32, srp_N, srp_n0i, t1, t2);
        memcpy(kv, kv_base, sizeof(kv));
        mod_add_i31(kv, gb, srp_N);
        br_i31_encode(srp_B_pad, 384, kv);
        if (srp_B_pad[0] != 0) break;
    }
    srp_B_off = strip_leading_zero(srp_B_pad, 384);
#else
    br_i31_decode_reduce(gb, g_byte, 1, srp_N);
    br_i31_modpow(gb, srp_b, 32, srp_N, srp_n0i, t1, t2);
    br_i31_montymul(kv, k_i, srp_v, srp_N, srp_n0i);
    mod_add_i31(kv, gb, srp_N);
    br_i31_encode(srp_B_pad, 384, kv);
    srp_B_off = strip_leading_zero(srp_B_pad, 384);
#endif
    srp_have_K = 0;
}

#if defined(NET650) && !defined(NET664)
static uint8_t init_mac[6];
static unsigned srp_ready;
#endif
#ifdef NET651
#ifdef NET670
static uint8_t mfi_cert[3072];
#else
static uint8_t mfi_cert[1024];
#endif
static size_t mfi_cert_len;
static uint8_t mfi_key[32];
static unsigned mfi_ready;

static void wipe651(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

#ifdef NET655
static void wipe655_session(void) {
    wipe651(pv_shared, sizeof(pv_shared));
    wipe651(pv_enc_key, sizeof(pv_enc_key));
    wipe651(hap_rx_key, sizeof(hap_rx_key));
    wipe651(hap_tx_key, sizeof(hap_tx_key));
    pv_have_shared = 0;
    hap_active = 0;
    hap_rx_nonce = 0;
    hap_tx_nonce = 0;
    hap_inlen = 0;
#ifdef NET676
    wipe651(scr_shared676, sizeof(scr_shared676));
    scr_have_shared676 = 0;
#endif
#ifdef NET678
    cmd678_on_wipe();
#endif
}
#endif

void pair651_clear_mfi(void) {
    wipe651(mfi_key, sizeof(mfi_key));
    wipe651(mfi_cert, sizeof(mfi_cert));
    mfi_cert_len = 0;
    mfi_ready = 0;
#ifdef NET655
    wipe655_session();
#endif
}

void pair651_set_mfi(const uint8_t *cert, size_t cert_len, const uint8_t key[32]) {
    pair651_clear_mfi();
    if (!cert || !key || cert_len == 0 || cert_len > sizeof(mfi_cert)) return;
    memcpy(mfi_cert, cert, cert_len);
    mfi_cert_len = cert_len;
    memcpy(mfi_key, key, 32);
    mfi_ready = 1;
#ifdef NET670
    pair670_set(P670_MfiCertLen, (unsigned)cert_len);
#endif
}
#endif

void pair649_init(const uint8_t mac[6]) {
    static const char hx[] = "0123456789abcdef";
    memset(&st649, 0, sizeof(st649));
#ifdef NET655
    memset(st655, 0, sizeof(st655));
    wipe655_session();
#endif
#ifdef NET656
    memset(st656, 0, sizeof(st656));
#endif
#ifdef NET657
    memset(st657, 0, sizeof(st657));
#endif
#ifdef NET658
    memset(st658, 0, sizeof(st658));
#endif
    rxlen = 0;
    for (unsigned i = 0; i < 6; i++) {
        mac_str[i * 3]     = (uint8_t)hx[mac[i] >> 4];
        mac_str[i * 3 + 1] = (uint8_t)hx[mac[i] & 15];
        mac_str[i * 3 + 2] = (i < 5) ? ':' : 0;
    }
    ed_init_tables();
#if defined(NET650) && !defined(NET664)
    memcpy(init_mac, mac, 6);
    srp_ready = 0;
#else
#ifdef NET680
    memcpy(init_mac680, mac, 6);
#endif
    srp_precompute(mac);
#endif
#ifdef NET651
    pair651_clear_mfi();
#endif
#ifdef NET665
    pair665_cancel();
#endif
}

void pair649_reset_conn(void) {
    rxlen = 0;
    srp_have_K = 0;
#ifdef NET655
    wipe655_session();
#endif
#ifdef NET665
    pair665_cancel();
#endif
}

const Pair649Stats *pair649_stats(void) {
    return &st649;
}
#ifdef NET655
const unsigned *pair655_stats(void) {
    return st655;
}
#endif
#ifdef NET656
const unsigned *pair656_stats(void) {
    return st656;
}
void pair656_set(unsigned idx, unsigned val) {
    if (idx < POSTM4_656_COUNT) st656[idx] = val;
}
void pair656_inc(unsigned idx) {
    if (idx < POSTM4_656_COUNT) st656[idx]++;
}
#endif
#ifdef NET657
const unsigned *pair657_stats(void) {
    return st657;
}
void pair657_set(unsigned idx, unsigned val) {
    if (idx < POSTM4_657_COUNT) st657[idx] = val;
}
void pair657_inc(unsigned idx) {
    if (idx < POSTM4_657_COUNT) st657[idx]++;
}
#endif
#ifdef NET658
const unsigned *pair658_stats(void) {
    return st658;
}
void pair658_set(unsigned idx, unsigned val) {
    if (idx < POSTM4_658_COUNT) st658[idx] = val;
}
void pair658_inc(unsigned idx) {
    if (idx < POSTM4_658_COUNT) st658[idx]++;
}
#endif

/* --- TLV8 helpers --- */
static size_t tlv_append(uint8_t *dst, size_t at, size_t cap,
                         uint8_t tag, const uint8_t *val, size_t len) {
    if (len == 0) {
        if (at + 2 > cap) return 0;
        dst[at++] = tag;
        dst[at++] = 0;
        return at;
    }
    size_t pos = 0;
    while (pos < len) {
        size_t chunk = len - pos;
        if (chunk > 255) chunk = 255;
        if (at + 2 + chunk > cap) return 0;
        dst[at++] = tag;
        dst[at++] = (uint8_t)chunk;
        memcpy(dst + at, val + pos, chunk);
        at += chunk;
        pos += chunk;
    }
    return at;
}

/* Extract concatenated bytes for a given TLV8 tag. Returns 1 if found. */
static int tlv_find(const uint8_t *buf, size_t len, uint8_t target,
                    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t pos = 0, got = 0;
    int found = 0;
    while (pos + 2 <= len) {
        uint8_t tag = buf[pos];
        uint8_t l = buf[pos + 1];
        pos += 2;
        if (pos + l > len) return 0;
        if (tag == target) {
            found = 1;
            if (out && got + l <= out_cap) memcpy(out + got, buf + pos, l);
            got += l;
        }
        pos += l;
    }
    if (out_len) *out_len = got;
    return found;
}

/* --- RTSP response helper --- */
static size_t fmt_uint(char *dst, unsigned v) {
    char tmp[16];
    size_t n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    for (size_t i = 0; i < n; i++) dst[i] = tmp[n - 1 - i];
    return n;
}

static size_t build_rtsp_200(uint8_t *out, size_t out_cap, unsigned cseq,
                             const uint8_t *body, size_t body_len) {
    char hdr[256];
    size_t h = 0;
    const char *p1 = "RTSP/1.0 200 OK\r\nCSeq: ";
#ifdef NET669
    const char *p2 = "\r\nContent-Type: application/pairing+tlv8\r\nContent-Length: ";
    const char *p3 = "\r\n\r\n";
#else
    const char *p2 = "\r\nContent-Type: application/octet-stream\r\nContent-Length: ";
    const char *p3 = "\r\nServer: AirPlay/950.7.1\r\n\r\n";
#endif
    memcpy(hdr + h, p1, strlen(p1)); h += strlen(p1);
    h += fmt_uint(hdr + h, cseq);
    memcpy(hdr + h, p2, strlen(p2)); h += strlen(p2);
    h += fmt_uint(hdr + h, (unsigned)body_len);
    memcpy(hdr + h, p3, strlen(p3)); h += strlen(p3);
    if (h + body_len > out_cap) return 0;
    memcpy(out, hdr, h);
    if (body_len) memcpy(out + h, body, body_len);
    return h + body_len;
}

#ifdef NET667
/* Record only top-level TLV types/counts and lengths; never body bytes. */
static void observe_m4_667(const uint8_t *tlv, size_t tlen, unsigned rlen,
                           unsigned cseq, unsigned now_ms,
                           unsigned mfi_plain, unsigned mfi_cert, unsigned mfi_sig) {
    unsigned mask = 0, cnt = 0, state = 0, proof = 0, enc = 0, other = 0;
    size_t pos = 0;
    while (pos + 2 <= tlen) {
        unsigned tag = tlv[pos], len = tlv[pos + 1];
        pos += 2;
        if (pos + len > tlen) break;
        cnt++;
        if (tag == 0x06) {
            mask |= 1;
            if (len) state = tlv[pos];
        } else if (tag == 0x04) {
            mask |= 2; proof += len;
        } else if (tag == 0x05) {
            mask |= 4; enc += len;
        } else if (tag == 0x07) {
            mask |= 8;
        } else if (tag == 0x09) {
            mask |= 16;
        } else if (tag == 0x0a) {
            mask |= 32;
        } else {
            mask |= 64; other++;
        }
        pos += len;
    }
    (void)other;
    pair667_set(P667_GenMs, now_ms);
    pair667_set(P667_GenLen, rlen);
    pair667_set(P667_GenBodyLen, (unsigned)tlen);
    pair667_set(P667_GenCseq, cseq);
    pair667_set(P667_GenTlvMask, mask);
    pair667_set(P667_GenTlvCnt, cnt);
    pair667_set(P667_GenState, state);
    pair667_set(P667_GenProofLen, proof);
    pair667_set(P667_GenEncLen, enc);
    pair667_set(P667_GenCertLen, mfi_cert);
    pair667_set(P667_GenSigLen, mfi_sig);
    pair667_set(P667_GenMfiLen, mfi_plain);
}
#endif

#ifdef NET665
typedef struct {
    unsigned stage;
    unsigned bit;
    unsigned cseq;
    unsigned A_off;
    uint8_t A_pad[384];
    uint8_t M1_cli[64];
    uint8_t u_hash[64];
    uint32_t A_i[SRP_WORDS];
    uint32_t x[SRP_WORDS];
    uint32_t t1[SRP_WORDS];
} M3Job665;
static M3Job665 m3job665;

static void pair665_wipe_job(void) {
    volatile uint8_t *v = (volatile uint8_t *)&m3job665;
    for (size_t i = 0; i < sizeof(m3job665); i++) v[i] = 0;
}

unsigned pair665_pending(void) {
    return m3job665.stage != 0;
}

void pair665_cancel(void) {
    pair665_wipe_job();
}

static size_t pair665_finish_m4(const uint32_t S_i[SRP_WORDS], const uint8_t A_pad[384],
                                unsigned A_off, const uint8_t M1_cli[64], unsigned cseq,
                                unsigned now_ms, uint8_t *out, size_t out_cap) {
#ifdef NET651
    uint8_t tlv[1536];
#else
    uint8_t tlv[600];
#endif
    size_t tlen = 0;
#ifdef NET667
    unsigned m4_plain_len = 0, m4_cert_len = 0, m4_sig_len = 0;
#endif
    uint8_t S_pad[384];
    br_i31_encode(S_pad, 384, S_i);
    unsigned S_off = strip_leading_zero(S_pad, 384);

    br_sha512_context sh;
    br_sha512_init(&sh);
    br_sha512_update(&sh, S_pad + S_off, 384 - S_off);
    br_sha512_out(&sh, srp_K);

    uint8_t hN[64], hg[64], hI[64], hNx[64], M1_calc[64], M2_calc[64];
    uint8_t g_min = 5;
    br_sha512_init(&sh); br_sha512_update(&sh, srp649_N, 384); br_sha512_out(&sh, hN);
    br_sha512_init(&sh); br_sha512_update(&sh, &g_min, 1); br_sha512_out(&sh, hg);
    for (unsigned i = 0; i < 64; i++) hNx[i] = (uint8_t)(hN[i] ^ hg[i]);
    br_sha512_init(&sh); br_sha512_update(&sh, "Pair-Setup", 10); br_sha512_out(&sh, hI);

    br_sha512_init(&sh);
    br_sha512_update(&sh, hNx, 64);
    br_sha512_update(&sh, hI, 64);
    br_sha512_update(&sh, srp_salt, 16);
    br_sha512_update(&sh, A_pad + A_off, 384 - A_off);
    br_sha512_update(&sh, srp_B_pad + srp_B_off, 384 - srp_B_off);
    br_sha512_update(&sh, srp_K, 64);
    br_sha512_out(&sh, M1_calc);

    if (!ct_eq(M1_calc, M1_cli, 64)) {
        st649.m3Ok = 2;
        st649.lastErr = 5;
        uint8_t s4 = 4, err_auth = 2;
        tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s4, 1);
        tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x07, &err_auth, 1);
        return build_rtsp_200(out, out_cap, cseq, tlv, tlen);
    }
    st649.m3Ok = 1;
    srp_have_K = 1;

    br_sha512_init(&sh);
#if defined(NET669) && !defined(NET680)
    br_sha512_update(&sh, A_pad, 384);
#else
    br_sha512_update(&sh, A_pad + A_off, 384 - A_off);
#endif
    br_sha512_update(&sh, M1_calc, 64);
    br_sha512_update(&sh, srp_K, 64);
    br_sha512_out(&sh, M2_calc);

    uint8_t s4 = 4;
    tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s4, 1);
    tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x04, M2_calc, 64);
#ifdef NET651
    if (tlen && st649.m1Method == 1) {
        if (!mfi_ready || !mfi_cert_len || mfi_cert_len > sizeof(mfi_cert)) {
            st649.m4MfiErr = 1;
        } else {
            uint8_t mfi_chal[32], mfi_sig[64], enc_key[32], sub[1280];
            hkdf_sha512_32(mfi_chal, srp_K, 64, "MFi-Pair-Setup-Salt", "MFi-Pair-Setup-Info");
            br_ec_private_key sk;
            sk.curve = BR_EC_secp256r1;
            sk.x = mfi_key;
            sk.xlen = 32;
            size_t sig_len = br_ecdsa_i15_sign_raw(&br_ec_p256_m15, &br_sha256_vtable,
                                                   mfi_chal, &sk, mfi_sig);
            if (sig_len != 64) {
                st649.m4MfiErr = 2;
            } else {
                size_t slen = tlv_append(sub, 0, sizeof(sub) - 16, 0x09, mfi_cert, mfi_cert_len);
                if (slen) slen = tlv_append(sub, slen, sizeof(sub) - 16, 0x0a, mfi_sig, 64);
                if (!slen) {
                    st649.m4MfiErr = 3;
                } else {
#ifdef NET667
                    m4_plain_len = (unsigned)slen;
                    m4_cert_len = (unsigned)mfi_cert_len;
                    m4_sig_len = 64;
#endif
                    hkdf_sha512_32(enc_key, srp_K, 64, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info");
                    static const uint8_t nonce4[12] = {0,0,0,0,'P','S','-','M','s','g','0','4'};
                    br_poly1305_ctmul32_run(enc_key, nonce4, sub, slen, 0, 0,
                                            sub + slen, br_chacha20_ct_run, 1);
                    size_t ntlen = tlv_append(tlv, tlen, sizeof(tlv), 0x05, sub, slen + 16);
                    if (!ntlen) {
                        st649.m4MfiErr = 3;
                    } else {
                        tlen = ntlen;
                        st649.m4MfiSent = 1;
                    }
                }
            }
            wipe651(mfi_chal, sizeof(mfi_chal));
            wipe651(mfi_sig, sizeof(mfi_sig));
            wipe651(enc_key, sizeof(enc_key));
        }
    }
#endif
    if (!tlen) { st649.lastErr = 6; return 0; }
    size_t rlen = build_rtsp_200(out, out_cap, cseq, tlv, tlen);
    if (rlen) {
#ifdef NET667
        observe_m4_667(tlv, tlen, (unsigned)rlen, cseq, now_ms,
                       m4_plain_len, m4_cert_len, m4_sig_len);
#endif
        st649.m4Sent = 1;
        st649.stageMs = now_ms;
#ifdef NET651
        st649.m4Len = (unsigned)rlen;
#endif
    }
    return rlen;
}

size_t pair665_step(unsigned now_ms, uint8_t *out, size_t out_cap, unsigned max_bits) {
    if (!m3job665.stage || !max_bits) return 0;
    size_t mlen = ((srp_N[0] + 63) >> 5) * sizeof(uint32_t);
    uint32_t t2[SRP_WORDS];
    const uint8_t *e = (m3job665.stage == 1) ? m3job665.u_hash : srp_b;
    size_t elen = (m3job665.stage == 1) ? 64u : 32u;
    unsigned total = (unsigned)(elen << 3);
    for (unsigned n = 0; n < max_bits && m3job665.bit < total; n++, m3job665.bit++) {
        uint32_t k = m3job665.bit;
        uint32_t ctl = (e[elen - 1 - (k >> 3)] >> (k & 7)) & 1u;
        br_i31_montymul(t2, m3job665.x, m3job665.t1, srp_N, srp_n0i);
        CCOPY(ctl, m3job665.x, t2, mlen);
        br_i31_montymul(t2, m3job665.t1, m3job665.t1, srp_N, srp_n0i);
        memcpy(m3job665.t1, t2, mlen);
    }
    if (m3job665.bit < total) return 0;
    if (m3job665.stage == 1) {
        br_i31_to_monty(m3job665.A_i, srp_N);
        br_i31_montymul(m3job665.t1, m3job665.A_i, m3job665.x, srp_N, srp_n0i);
        br_i31_to_monty(m3job665.t1, srp_N);
        br_i31_zero(m3job665.x, srp_N[0]);
        m3job665.x[1] = 1;
        m3job665.bit = 0;
        m3job665.stage = 2;
        return 0;
    }
    size_t rlen = pair665_finish_m4(m3job665.x, m3job665.A_pad, m3job665.A_off,
                                    m3job665.M1_cli, m3job665.cseq, now_ms, out, out_cap);
    pair665_wipe_job();
    return rlen;
}
#endif

/* --- Pair-Setup M1 / M3 / M5 handlers --- */
static size_t handle_pair_setup(const uint8_t *body, size_t blen,
                                unsigned cseq, unsigned now_ms,
                                uint8_t *out, size_t out_cap) {
    uint8_t state_val[4] = {0};
    size_t state_len = 0;
    if (!tlv_find(body, blen, 0x06, state_val, sizeof(state_val), &state_len) || state_len != 1) {
        st649.lastErr = 1;
        return 0;
    }
    uint8_t st = state_val[0];
#ifdef NET651
    uint8_t tlv[1536];
#else
    uint8_t tlv[600];
#endif
    size_t tlen = 0;

    if (st == 1) {
        /* M1 -> M2 */
#ifdef NET656
        st656[P656_M1Cseq] = cseq;
#endif
#if defined(NET650) && !defined(NET664)
        if (!srp_ready) {
            srp_precompute(init_mac);
            srp_ready = 1;
        }
#endif
        uint8_t fbuf[4] = {0};
        size_t flen = 0;
        st649.m1Len = (unsigned)blen;
        if (tlv_find(body, blen, 0x13, fbuf, sizeof(fbuf), &flen) && flen >= 1) {
            unsigned fl = 0;
            for (size_t i = 0; i < flen && i < 4; i++) fl |= ((unsigned)fbuf[i]) << (8 * i);
            st649.m1Flags = fl;
        }
#ifdef NET651
        {
            uint8_t mbuf[4] = {0};
            size_t mlen = 0;
            if (tlv_find(body, blen, 0x00, mbuf, sizeof(mbuf), &mlen) && mlen >= 1)
                st649.m1Method = mbuf[0];
            else
                st649.m1Method = 255;
        }
#endif
        uint8_t s2 = 2;
        tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s2, 1);
        tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x03, srp_B_pad + srp_B_off, 384 - srp_B_off);
        tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x02, srp_salt, 16);
        if (!tlen) { st649.lastErr = 2; return 0; }
        size_t rlen = build_rtsp_200(out, out_cap, cseq, tlv, tlen);
        if (rlen) { st649.m2Sent = 1; st649.stageMs = now_ms; }
        return rlen;
    }

    if (st == 3) {
        /* M3 -> M4 */
        st649.m3Seen = 1;
#ifdef NET667
        unsigned m4_plain_len = 0, m4_cert_len = 0, m4_sig_len = 0;
#endif
#ifdef NET656
        st656[P656_M3Cseq] = cseq;
        st656[P656_M3Ms] = now_ms;
#endif
        uint8_t A_raw[400], M1_cli[64];
        size_t A_len = 0, M1_len = 0;
        if (!tlv_find(body, blen, 0x03, A_raw, sizeof(A_raw), &A_len) || A_len == 0 || A_len > 384 ||
            !tlv_find(body, blen, 0x04, M1_cli, sizeof(M1_cli), &M1_len) || M1_len != 64) {
            st649.lastErr = 3;
            return 0;
        }
        uint32_t A_i[SRP_WORDS], vu[SRP_WORDS], S_i[SRP_WORDS], t1[SRP_WORDS], t2[SRP_WORDS];
        br_i31_decode_reduce(A_i, A_raw, A_len, srp_N);
        if (br_i31_iszero(A_i)) {
            st649.m3Ok = 3;
            st649.lastErr = 4;
            return 0;
        }
        uint8_t A_pad[384], S_pad[384], u_hash[64];
        br_i31_encode(A_pad, 384, A_i);
        unsigned A_off = strip_leading_zero(A_pad, 384);

        br_sha512_context sh;
        br_sha512_init(&sh);
        br_sha512_update(&sh, A_pad, 384);
        br_sha512_update(&sh, srp_B_pad, 384);
        br_sha512_out(&sh, u_hash);
#ifdef NET665
        {
            size_t mlen = ((srp_N[0] + 63) >> 5) * sizeof(uint32_t);
            pair665_wipe_job();
            m3job665.cseq = cseq;
            m3job665.A_off = A_off;
            memcpy(m3job665.A_pad, A_pad, 384);
            memcpy(m3job665.M1_cli, M1_cli, 64);
            memcpy(m3job665.u_hash, u_hash, 64);
            memcpy(m3job665.A_i, A_i, mlen);
            memcpy(m3job665.t1, srp_v, mlen);
            br_i31_to_monty(m3job665.t1, srp_N);
            br_i31_zero(m3job665.x, srp_N[0]);
            m3job665.x[1] = 1;
            m3job665.bit = 0;
            m3job665.stage = 1;
            return 0;
        }
#endif
        memcpy(vu, srp_v, sizeof(vu));
        br_i31_modpow(vu, u_hash, 64, srp_N, srp_n0i, t1, t2);
        br_i31_to_monty(A_i, srp_N);
        br_i31_montymul(S_i, A_i, vu, srp_N, srp_n0i);
        br_i31_modpow(S_i, srp_b, 32, srp_N, srp_n0i, t1, t2);
        br_i31_encode(S_pad, 384, S_i);
        unsigned S_off = strip_leading_zero(S_pad, 384);

        br_sha512_init(&sh);
        br_sha512_update(&sh, S_pad + S_off, 384 - S_off);
        br_sha512_out(&sh, srp_K);

        /* M1 = H((H(N) XOR H(g_min)) || H("Pair-Setup") || salt || min(A) || min(B) || K) */
        uint8_t hN[64], hg[64], hI[64], hNx[64], M1_calc[64], M2_calc[64];
        uint8_t g_min = 5;
        br_sha512_init(&sh); br_sha512_update(&sh, srp649_N, 384); br_sha512_out(&sh, hN);
        br_sha512_init(&sh); br_sha512_update(&sh, &g_min, 1); br_sha512_out(&sh, hg);
        for (unsigned i = 0; i < 64; i++) hNx[i] = (uint8_t)(hN[i] ^ hg[i]);
        br_sha512_init(&sh); br_sha512_update(&sh, "Pair-Setup", 10); br_sha512_out(&sh, hI);

        br_sha512_init(&sh);
        br_sha512_update(&sh, hNx, 64);
        br_sha512_update(&sh, hI, 64);
        br_sha512_update(&sh, srp_salt, 16);
        br_sha512_update(&sh, A_pad + A_off, 384 - A_off);
        br_sha512_update(&sh, srp_B_pad + srp_B_off, 384 - srp_B_off);
        br_sha512_update(&sh, srp_K, 64);
        br_sha512_out(&sh, M1_calc);

        if (!ct_eq(M1_calc, M1_cli, 64)) {
            st649.m3Ok = 2;
            st649.lastErr = 5;
            uint8_t s4 = 4, err_auth = 2;
            tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s4, 1);
            tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x07, &err_auth, 1);
            return build_rtsp_200(out, out_cap, cseq, tlv, tlen);
        }
        st649.m3Ok = 1;
        srp_have_K = 1;

        br_sha512_init(&sh);
#if defined(NET669) && !defined(NET680)
        br_sha512_update(&sh, A_pad, 384);
#else
        br_sha512_update(&sh, A_pad + A_off, 384 - A_off);
#endif
        br_sha512_update(&sh, M1_calc, 64);
        br_sha512_update(&sh, srp_K, 64);
        br_sha512_out(&sh, M2_calc);

        uint8_t s4 = 4;
        tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s4, 1);
        tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x04, M2_calc, 64);
#ifdef NET651
        if (tlen && st649.m1Method == 1) {
            if (!mfi_ready || !mfi_cert_len || mfi_cert_len > sizeof(mfi_cert)) {
                st649.m4MfiErr = 1;
            } else {
                uint8_t mfi_chal[32], mfi_sig[64], enc_key[32], sub[1280];
                hkdf_sha512_32(mfi_chal, srp_K, 64, "MFi-Pair-Setup-Salt", "MFi-Pair-Setup-Info");
                br_ec_private_key sk;
                sk.curve = BR_EC_secp256r1;
                sk.x = mfi_key;
                sk.xlen = 32;
                size_t sig_len = br_ecdsa_i15_sign_raw(&br_ec_p256_m15, &br_sha256_vtable,
                                                       mfi_chal, &sk, mfi_sig);
                if (sig_len != 64) {
                    st649.m4MfiErr = 2;
                } else {
                    size_t slen = tlv_append(sub, 0, sizeof(sub) - 16, 0x09, mfi_cert, mfi_cert_len);
                    if (slen) slen = tlv_append(sub, slen, sizeof(sub) - 16, 0x0a, mfi_sig, 64);
                    if (!slen) {
                        st649.m4MfiErr = 3;
                    } else {
#ifdef NET667
                        m4_plain_len = (unsigned)slen;
                        m4_cert_len = (unsigned)mfi_cert_len;
                        m4_sig_len = 64;
#endif
                        hkdf_sha512_32(enc_key, srp_K, 64, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info");
                        static const uint8_t nonce4[12] = {0,0,0,0,'P','S','-','M','s','g','0','4'};
                        br_poly1305_ctmul32_run(enc_key, nonce4, sub, slen, 0, 0,
                                                sub + slen, br_chacha20_ct_run, 1);
                        size_t ntlen = tlv_append(tlv, tlen, sizeof(tlv), 0x05, sub, slen + 16);
                        if (!ntlen) {
                            st649.m4MfiErr = 3;
                        } else {
                            tlen = ntlen;
                            st649.m4MfiSent = 1;
                        }
                    }
                }
                wipe651(mfi_chal, sizeof(mfi_chal));
                wipe651(mfi_sig, sizeof(mfi_sig));
                wipe651(enc_key, sizeof(enc_key));
            }
        }
#endif
        if (!tlen) { st649.lastErr = 6; return 0; }
        size_t rlen = build_rtsp_200(out, out_cap, cseq, tlv, tlen);
        if (rlen) {
#ifdef NET667
            observe_m4_667(tlv, tlen, (unsigned)rlen, cseq, now_ms,
                           m4_plain_len, m4_cert_len, m4_sig_len);
#endif
            st649.m4Sent = 1;
            st649.stageMs = now_ms;
#ifdef NET651
            st649.m4Len = (unsigned)rlen;
#endif
        }
        return rlen;
    }

    if (st == 5) {
        /* M5 -> M6 */
        st649.m5Seen = 1;
#ifdef NET656
        st656[P656_M5Cseq] = cseq;
        st656[P656_M5Ms] = now_ms;
#endif
        if (!srp_have_K) { st649.lastErr = 7; return 0; }
        uint8_t enc[512];
        size_t elen = 0;
        if (!tlv_find(body, blen, 0x05, enc, sizeof(enc), &elen) || elen <= 16 || elen > sizeof(enc)) {
            st649.lastErr = 8;
            return 0;
        }
        uint8_t enc_key[32], tag_calc[16];
        hkdf_sha512_32(enc_key, srp_K, 64, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info");
        static const uint8_t nonce5[12] = {0,0,0,0,'P','S','-','M','s','g','0','5'};
        size_t ct_len = elen - 16;
        br_poly1305_ctmul32_run(enc_key, nonce5, enc, ct_len, 0, 0, tag_calc, br_chacha20_ct_run, 0);
        if (!ct_eq(tag_calc, enc + ct_len, 16)) {
            st649.m5DecOk = 2;
            st649.lastErr = 9;
            uint8_t s6 = 6, err_auth = 2;
            tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s6, 1);
            tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x07, &err_auth, 1);
            return build_rtsp_200(out, out_cap, cseq, tlv, tlen);
        }
        st649.m5DecOk = 1;

        /* Build M6 AccessoryInfo & Ed25519 signature */
        uint8_t acc_x[32], acc_info[32 + 17 + 32], acc_sig[64];
        hkdf_sha512_32(acc_x, srp_K, 64, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info");
        memcpy(acc_info, acc_x, 32);
        memcpy(acc_info + 32, mac_str, 17);
        memcpy(acc_info + 49, pair649_ed_pub, 32);
        ed25519_sign649(acc_sig, acc_info, sizeof(acc_info), pair649_ed_priv, pair649_ed_pub);

        uint8_t sub[256];
        size_t slen = 0;
        slen = tlv_append(sub, 0, sizeof(sub) - 16, 0x01, mac_str, 17);
        slen = tlv_append(sub, slen, sizeof(sub) - 16, 0x03, pair649_ed_pub, 32);
        slen = tlv_append(sub, slen, sizeof(sub) - 16, 0x0a, acc_sig, 64);
        if (!slen) { st649.lastErr = 10; return 0; }

        static const uint8_t nonce6[12] = {0,0,0,0,'P','S','-','M','s','g','0','6'};
        br_poly1305_ctmul32_run(enc_key, nonce6, sub, slen, 0, 0, sub + slen, br_chacha20_ct_run, 1);

        uint8_t s6 = 6;
        tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s6, 1);
        tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x05, sub, slen + 16);
        if (!tlen) { st649.lastErr = 11; return 0; }
        size_t rlen = build_rtsp_200(out, out_cap, cseq, tlv, tlen);
        if (rlen) {
            st649.m6Sent = 1; st649.stageMs = now_ms;
#ifdef NET657
            st657[P657_M6RespLen] = (unsigned)rlen;
#endif
        }
        return rlen;
    }

    st649.lastErr = 12;
    return 0;
}

#ifdef NET655
#ifndef NET669
/* Verified minimal Apple bplist00 for GET /info (800x480@30fps, mac_str patched at offset 95). */
static const uint8_t info655_bplist[426] = {
    0x62,0x70,0x6c,0x69,0x73,0x74,0x30,0x30,0xd8,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x1b,0x1c,0x1c,0x1d,0x1e,0x1f,0x58,0x64,0x65,0x76,0x69,0x63,0x65,
    0x49,0x44,0x58,0x64,0x69,0x73,0x70,0x6c,0x61,0x79,0x73,0x58,0x66,0x65,0x61,0x74,
    0x75,0x72,0x65,0x73,0x55,0x6d,0x6f,0x64,0x65,0x6c,0x54,0x6e,0x61,0x6d,0x65,0x52,
    0x70,0x6b,0x5d,0x73,0x6f,0x75,0x72,0x63,0x65,0x56,0x65,0x72,0x73,0x69,0x6f,0x6e,
    0x5b,0x73,0x74,0x61,0x74,0x75,0x73,0x46,0x6c,0x61,0x67,0x73,0x5f,0x10,0x11,0x30,
    0x30,0x3a,0x31,0x31,0x3a,0x32,0x32,0x3a,0x33,0x33,0x3a,0x34,0x34,0x3a,0x35,0x35,
    0xa1,0x0b,0xd8,0x03,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x5e,0x68,0x65,0x69,0x67,0x68,0x74,0x50,0x68,0x79,0x73,0x69,0x63,
    0x61,0x6c,0x5c,0x68,0x65,0x69,0x67,0x68,0x74,0x50,0x69,0x78,0x65,0x6c,0x73,0x56,
    0x6d,0x61,0x78,0x46,0x50,0x53,0x5f,0x10,0x12,0x70,0x72,0x69,0x6d,0x61,0x72,0x79,
    0x49,0x6e,0x70,0x75,0x74,0x44,0x65,0x76,0x69,0x63,0x65,0x54,0x75,0x75,0x69,0x64,
    0x5d,0x77,0x69,0x64,0x74,0x68,0x50,0x68,0x79,0x73,0x69,0x63,0x61,0x6c,0x5b,0x77,
    0x69,0x64,0x74,0x68,0x50,0x69,0x78,0x65,0x6c,0x73,0x10,0x0e,0x10,0x5a,0x11,0x01,
    0xe0,0x10,0x1e,0x10,0x01,0x5f,0x10,0x24,0x65,0x35,0x66,0x37,0x61,0x36,0x38,0x64,
    0x2d,0x37,0x62,0x30,0x66,0x2d,0x34,0x33,0x30,0x35,0x2d,0x39,0x38,0x34,0x62,0x2d,
    0x39,0x37,0x34,0x66,0x36,0x37,0x37,0x61,0x31,0x35,0x30,0x62,0x10,0x96,0x11,0x03,
    0x20,0x12,0x5a,0x7f,0xff,0xf7,0x57,0x43,0x45,0x50,0x72,0x6f,0x62,0x65,0x4f,0x10,
    0x20,0x20,0x20,0x08,0xb4,0x4d,0x96,0x91,0x0b,0xba,0x59,0x89,0x64,0x7d,0xa2,0xf7,
    0x60,0x59,0x2e,0xc1,0x0e,0x9a,0x02,0x8c,0xb5,0xd1,0x7d,0x76,0x00,0xf5,0xd3,0x3d,
    0x9c,0x56,0x32,0x32,0x30,0x2e,0x36,0x38,0x10,0x44,0x00,0x08,0x00,0x19,0x00,0x22,
    0x00,0x2b,0x00,0x34,0x00,0x3a,0x00,0x3f,0x00,0x42,0x00,0x50,0x00,0x5c,0x00,0x70,
    0x00,0x72,0x00,0x83,0x00,0x92,0x00,0x9f,0x00,0xa6,0x00,0xbb,0x00,0xc0,0x00,0xce,
    0x00,0xda,0x00,0xdc,0x00,0xde,0x00,0xe1,0x00,0xe3,0x00,0xe5,0x01,0x0c,0x01,0x0e,
    0x01,0x11,0x01,0x16,0x01,0x1e,0x01,0x41,0x01,0x48,0x00,0x00,0x00,0x00,0x00,0x00,
    0x02,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x4a
};
#endif

static void hap_nonce_le(uint8_t nonce[12], uint64_t ctr) {
    nonce[0] = nonce[1] = nonce[2] = nonce[3] = 0;
    for (unsigned i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)((ctr >> (8u * i)) & 0xffu);
}

static size_t hap_encrypt_frames(const uint8_t *plain, size_t plen,
                                 uint8_t *out, size_t out_cap) {
    size_t off = 0, w = 0;
    while (off < plen) {
        size_t chunk = plen - off;
        if (chunk > 1024) chunk = 1024;
        if (w + 2 + chunk + 16 > out_cap) return 0;
        uint8_t aad[2] = { (uint8_t)(chunk & 0xffu), (uint8_t)((chunk >> 8) & 0xffu) };
        uint8_t nonce[12];
        hap_nonce_le(nonce, hap_tx_nonce);
        out[w] = aad[0];
        out[w + 1] = aad[1];
        memcpy(out + w + 2, plain + off, chunk);
        br_poly1305_ctmul32_run(hap_tx_key, nonce, out + w + 2, chunk,
                                aad, 2, out + w + 2 + chunk, br_chacha20_ct_run, 1);
        hap_tx_nonce++;
        st655[V655_HapEncFrames]++;
        st655[V655_HapEncBytes] += (unsigned)chunk;
        w += 2 + chunk + 16;
        off += chunk;
    }
    return w;
}

static size_t build_rtsp_200_ct(uint8_t *out, size_t out_cap, unsigned cseq,
                                const char *ctype, const uint8_t *body, size_t body_len) {
    char hdr[256];
    size_t h = 0;
    const char *p1 = "RTSP/1.0 200 OK\r\nCSeq: ";
    const char *p2 = "\r\nContent-Type: ";
    const char *p3 = "\r\nContent-Length: ";
#ifdef NET669
    const char *p4 = "\r\n\r\n";
#else
    const char *p4 = "\r\nServer: AirPlay/950.7.1\r\n\r\n";
#endif
    memcpy(hdr + h, p1, strlen(p1)); h += strlen(p1);
    h += fmt_uint(hdr + h, cseq);
    if (ctype) {
        memcpy(hdr + h, p2, strlen(p2)); h += strlen(p2);
        memcpy(hdr + h, ctype, strlen(ctype)); h += strlen(ctype);
    }
    memcpy(hdr + h, p3, strlen(p3)); h += strlen(p3);
    h += fmt_uint(hdr + h, (unsigned)body_len);
    memcpy(hdr + h, p4, strlen(p4)); h += strlen(p4);
    if (h + body_len > out_cap) return 0;
    memcpy(out, hdr, h);
    if (body_len) memcpy(out + h, body, body_len);
    return h + body_len;
}

static size_t handle_pair_verify(const uint8_t *body, size_t blen,
                                 unsigned cseq, unsigned now_ms,
                                 uint8_t *out, size_t out_cap) {
    uint8_t state_val[4] = {0};
    size_t state_len = 0;
    if (!tlv_find(body, blen, 0x06, state_val, sizeof(state_val), &state_len) || state_len != 1) {
        st655[V655_PvLastErr] = 101;
        return 0;
    }
    uint8_t st = state_val[0];
    uint8_t tlv[256];
    size_t tlen = 0;

    if (st == 1) {
        /* M1 -> M2 */
        st655[V655_PvM1Seen]++;
#ifdef NET656
        st656[P656_PvM1Cseq] = cseq;
        st656[P656_PvM1Ms] = now_ms;
#endif
        uint8_t cli_pk[32];
        size_t pk_len = 0;
        if (!tlv_find(body, blen, 0x03, cli_pk, sizeof(cli_pk), &pk_len) || pk_len != 32) {
            st655[V655_PvLastErr] = 102;
            return 0;
        }
        /* Ephemeral Curve25519 keypair */
        uint8_t seed[64], pv_sk[32], pv_pk[32];
        br_sha512_context sh;
        pv_seq++;
        br_sha512_init(&sh);
        br_sha512_update(&sh, "PV655", 5);
        br_sha512_update(&sh, mac_str, 17);
        br_sha512_update(&sh, &now_ms, sizeof(now_ms));
        br_sha512_update(&sh, &boot_seq, sizeof(boot_seq));
        br_sha512_update(&sh, &pv_seq, sizeof(pv_seq));
        br_sha512_update(&sh, cli_pk, 32);
        br_sha512_update(&sh, srp_K, 64);
        br_sha512_out(&sh, seed);
        memcpy(pv_sk, seed, 32);

        size_t glen = br_ec_c25519_m31.mulgen(pv_pk, pv_sk, 32, BR_EC_curve25519);
        memcpy(pv_shared, cli_pk, 32);
        uint32_t mul_ok = br_ec_c25519_m31.mul(pv_shared, 32, pv_sk, 32, BR_EC_curve25519);
        wipe651(pv_sk, sizeof(pv_sk));
        wipe651(seed, sizeof(seed));
        uint8_t nz = 0;
        for (unsigned i = 0; i < 32; i++) nz |= pv_shared[i];
        if (glen != 32 || !mul_ok || !nz) {
            st655[V655_PvLastErr] = 103;
            wipe651(pv_shared, sizeof(pv_shared));
            return 0;
        }

        /* AccessoryInfo = acc_pk (32) || mac_str (17) || cli_pk (32) */
        uint8_t acc_info[32 + 17 + 32], acc_sig[64];
        memcpy(acc_info, pv_pk, 32);
        memcpy(acc_info + 32, mac_str, 17);
        memcpy(acc_info + 49, cli_pk, 32);
        ed25519_sign649(acc_sig, acc_info, sizeof(acc_info), pair649_ed_priv, pair649_ed_pub);

        uint8_t sub[160];
        size_t slen = tlv_append(sub, 0, sizeof(sub) - 16, 0x01, mac_str, 17);
        slen = tlv_append(sub, slen, sizeof(sub) - 16, 0x0a, acc_sig, 64);
        if (!slen) { st655[V655_PvLastErr] = 104; return 0; }

        hkdf_sha512_32(pv_enc_key, pv_shared, 32, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info");
        static const uint8_t nonce2[12] = {0,0,0,0,'P','V','-','M','s','g','0','2'};
        br_poly1305_ctmul32_run(pv_enc_key, nonce2, sub, slen, 0, 0, sub + slen, br_chacha20_ct_run, 1);

        uint8_t s2 = 2;
        tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s2, 1);
        tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x03, pv_pk, 32);
        tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x05, sub, slen + 16);
        if (!tlen) { st655[V655_PvLastErr] = 104; return 0; }
        size_t rlen = build_rtsp_200(out, out_cap, cseq, tlv, tlen);
        if (rlen) {
            pv_have_shared = 1;
            st655[V655_PvM2Sent] = 1;
            st655[V655_PvM2Ms] = now_ms;
            st655[V655_PvStageMs] = now_ms;
        }
        return rlen;
    }

    if (st == 3) {
        /* M3 -> M4 */
        st655[V655_PvM3Seen]++;
#ifdef NET656
        st656[P656_PvM3Cseq] = cseq;
        st656[P656_PvM3BodyLen] = (unsigned)blen;
        st656[P656_PvM3Ms] = now_ms;
#endif
        if (!pv_have_shared) { st655[V655_PvLastErr] = 105; return 0; }
        uint8_t enc[384];
        size_t elen = 0;
        if (!tlv_find(body, blen, 0x05, enc, sizeof(enc), &elen) || elen <= 16 || elen > sizeof(enc)) {
            st655[V655_PvLastErr] = 106;
            return 0;
        }
        uint8_t tag_calc[16];
        static const uint8_t nonce3[12] = {0,0,0,0,'P','V','-','M','s','g','0','3'};
        size_t ct_len = elen - 16;
        br_poly1305_ctmul32_run(pv_enc_key, nonce3, enc, ct_len, 0, 0, tag_calc, br_chacha20_ct_run, 0);
        if (!ct_eq(tag_calc, enc + ct_len, 16)) {
            st655[V655_PvM3DecOk] = 2;
            st655[V655_PvLastErr] = 107;
            uint8_t s4 = 4, err_auth = 2;
            tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s4, 1);
            tlen = tlv_append(tlv, tlen, sizeof(tlv), 0x07, &err_auth, 1);
            return build_rtsp_200(out, out_cap, cseq, tlv, tlen);
        }
        st655[V655_PvM3DecOk] = 1;
        size_t id_len = 0, sig_len = 0;
        if (tlv_find(enc, ct_len, 0x01, 0, 0, &id_len) && id_len > 0 &&
            tlv_find(enc, ct_len, 0x0a, 0, 0, &sig_len) && sig_len == 64) {
            st655[V655_PvM3HasSig] = 1;
        }

        uint8_t s4 = 4;
        tlen = tlv_append(tlv, 0, sizeof(tlv), 0x06, &s4, 1);
        size_t rlen = build_rtsp_200(out, out_cap, cseq, tlv, tlen);
        if (rlen) {
            /* Derive HAP control session encryption keys immediately after M4 */
            hkdf_sha512_32(hap_rx_key, pv_shared, 32, "Control-Salt", "Control-Write-Encryption-Key");
            hkdf_sha512_32(hap_tx_key, pv_shared, 32, "Control-Salt", "Control-Read-Encryption-Key");
            hap_rx_nonce = 0;
            hap_tx_nonce = 0;
            hap_active = 1;
            hap_inlen = 0;
#ifdef NET676
            memcpy(scr_shared676, pv_shared, 32);
            scr_have_shared676 = 1;
#endif
#ifdef NET678
            {
                uint8_t ev_wk678[32];
                hkdf_sha512_32(ev_wk678, pv_shared, 32, "Events-Salt", "Events-Write-Encryption-Key");
                cmd678_on_ev_key(ev_wk678);
                wipe651(ev_wk678, sizeof(ev_wk678));
#ifdef NET680
                uint8_t ev_rk680[32];
                hkdf_sha512_32(ev_rk680, pv_shared, 32, "Events-Salt", "Events-Read-Encryption-Key");
                cmd680_on_ev_read_key(ev_rk680);
                wipe651(ev_rk680, sizeof(ev_rk680));
#endif
            }
#endif
            wipe651(pv_shared, sizeof(pv_shared));
            wipe651(pv_enc_key, sizeof(pv_enc_key));
            pv_have_shared = 0;
            st655[V655_PvM4Sent] = 1;
            st655[V655_HapActive] = 1;
            st655[V655_PvStageMs] = now_ms;
#ifdef NET656
            st656[P656_PvM4RespLen] = (unsigned)rlen;
#endif
        }
        return rlen;
    }

    st655[V655_PvLastErr] = 108;
    return 0;
}

static unsigned classify_method655(const uint8_t *line, size_t len) {
    if (len >= 4 && !memcmp(line, "GET ", 4)) return 1;
    if (len >= 5 && !memcmp(line, "POST ", 5)) return 2;
    if (len >= 6 && !memcmp(line, "SETUP ", 6)) return 3;
    if (len >= 7 && !memcmp(line, "RECORD ", 7)) return 4;
    if (len >= 14 && !memcmp(line, "SET_PARAMETER ", 14)) return 5;
    if (len >= 14 && !memcmp(line, "GET_PARAMETER ", 14)) return 6;
    if (len >= 6 && !memcmp(line, "FLUSH ", 6)) return 7;
    if (len >= 9 && !memcmp(line, "TEARDOWN ", 9)) return 8;
    return 9;
}

static unsigned classify_path655(const uint8_t *line, size_t len) {
    size_t sp = 0;
    while (sp < len && line[sp] != ' ') sp++;
    if (sp + 1 >= len) return 7;
    const uint8_t *pt = line + sp + 1;
    size_t rem = len - (sp + 1);
    if (rem >= 5 && !memcmp(pt, "/info", 5)) return 1;
    if (rem >= 8 && !memcmp(pt, "/command", 8)) return 2;
    if (rem >= 9 && !memcmp(pt, "/feedback", 9)) return 3;
    if (rem >= 12 && !memcmp(pt, "/pair-verify", 12)) return 4;
    if (rem >= 11 && !memcmp(pt, "/pair-setup", 11)) return 5;
    if (rem >= 7 && !memcmp(pt, "rtsp://", 7)) return 6;
#ifdef NET656
    if (rem >= 11 && !memcmp(pt, "/auth-setup", 11)) return 8;
#endif
    return 7;
}
#endif

static int ci_starts(const uint8_t *line, size_t len, const char *prefix) {
    size_t plen = strlen(prefix);
    if (len < plen) return 0;
    for (size_t i = 0; i < plen; i++) {
        uint8_t a = line[i], b = (uint8_t)prefix[i];
        if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
        if (a != b) return 0;
    }
    return 1;
}

static unsigned parse_uint_val(const uint8_t *p, size_t len) {
    size_t i = 0;
    while (i < len && (p[i] == ' ' || p[i] == '\t')) i++;
    unsigned v = 0;
    while (i < len && p[i] >= '0' && p[i] <= '9') {
        v = v * 10u + (unsigned)(p[i] - '0');
        i++;
    }
    return v;
}

size_t pair649_feed(const uint8_t *in, size_t in_len, unsigned now_ms,
                    uint8_t *out, size_t out_cap) {
    if (!in || !in_len) return 0;
#ifdef NET651
    if (st649.m4Sent) {
        if (!st649.postM4Bytes) st649.postM4First = in[0];
        st649.postM4Bytes += (unsigned)in_len;
    }
#endif
#ifdef NET655
    if (hap_active) {
#ifdef NET658
        if (!st658[P658_PostM4BytesRaw]) {
            if (in_len >= 2) st658[P658_PostM4First2] = ((unsigned)in[0] << 8) | in[1];
            if (in_len >= 4 && (!memcmp(in, "POST", 4) || !memcmp(in, "GET ", 4) ||
                                !memcmp(in, "SETU", 4) || !memcmp(in, "RECO", 4) ||
                                !memcmp(in, "OPTI", 4) || !memcmp(in, "TEAR", 4)))
                st658[P658_PostM4Plain] = 1;
        }
        st658[P658_PostM4BytesRaw] += (unsigned)in_len;
#endif
        if (hap_inlen + in_len > sizeof(hap_inbuf)) {
            st655[V655_PvLastErr] = 109;
            hap_inlen = 0;
            return 0;
        }
        memcpy(hap_inbuf + hap_inlen, in, in_len);
        hap_inlen += in_len;
        while (hap_inlen >= 2) {
            unsigned blen = (unsigned)hap_inbuf[0] | ((unsigned)hap_inbuf[1] << 8);
#ifdef NET669
            if (blen == 0 || blen > 16384) {
#else
            if (blen == 0 || blen > 1024) {
#endif
                st655[V655_HapDecErr]++;
                st655[V655_PvLastErr] = 110;
                hap_inlen = 0;
                break;
            }
            if (hap_inlen < 2u + blen + 16u) break;
            uint8_t nonce[12], tag_calc[16];
            hap_nonce_le(nonce, hap_rx_nonce);
            br_poly1305_ctmul32_run(hap_rx_key, nonce, hap_inbuf + 2, blen,
                                    hap_inbuf, 2, tag_calc, br_chacha20_ct_run, 0);
            if (!ct_eq(tag_calc, hap_inbuf + 2 + blen, 16)) {
                st655[V655_HapDecErr]++;
                st655[V655_PvLastErr] = 111;
                hap_inlen = 0;
                break;
            }
            hap_rx_nonce++;
            st655[V655_HapDecFrames]++;
            st655[V655_HapDecBytes] += blen;
            if (rxlen + blen <= sizeof(rxbuf)) {
                memcpy(rxbuf + rxlen, hap_inbuf + 2, blen);
                rxlen += blen;
            } else {
                st655[V655_PvLastErr] = 112;
                rxlen = 0;
            }
            size_t fsize = 2u + blen + 16u;
            if (hap_inlen > fsize) memmove(hap_inbuf, hap_inbuf + fsize, hap_inlen - fsize);
            hap_inlen -= fsize;
        }
        /* Parse decrypted RTSP request(s) */
        size_t total_out = 0;
        for (;;) {
            size_t hdr_end = 0;
            for (size_t i = 0; i + 4 <= rxlen; i++) {
                if (rxbuf[i] == '\r' && rxbuf[i + 1] == '\n' &&
                    rxbuf[i + 2] == '\r' && rxbuf[i + 3] == '\n') {
                    hdr_end = i + 4;
                    break;
                }
            }
            if (!hdr_end) break;
            unsigned cseq = 0, clen = 0;
            size_t first_eol = 0;
            while (first_eol + 1 < hdr_end && !(rxbuf[first_eol] == '\r' && rxbuf[first_eol + 1] == '\n'))
                first_eol++;
            size_t pos = first_eol + 2;
            while (pos + 2 < hdr_end) {
                size_t eol = pos;
                while (eol + 1 < hdr_end && !(rxbuf[eol] == '\r' && rxbuf[eol + 1] == '\n')) eol++;
                size_t llen = eol - pos;
                if (ci_starts(rxbuf + pos, llen, "cseq:"))
                    cseq = parse_uint_val(rxbuf + pos + 5, llen - 5);
                else if (ci_starts(rxbuf + pos, llen, "content-length:"))
                    clen = parse_uint_val(rxbuf + pos + 15, llen - 15);
                pos = eol + 2;
            }
            if (hdr_end + clen > sizeof(rxbuf)) {
                st655[V655_PvLastErr] = 113;
                rxlen = 0;
                break;
            }
            if (rxlen < hdr_end + clen) break;

            unsigned meth = classify_method655(rxbuf, first_eol);
            unsigned path = classify_path655(rxbuf, first_eol);
            st655[V655_EncReqCount]++;
#ifdef NET656
            if (meth == 2 && path == 8) st656[P656_AuthSetupSeen]++;
#endif
            if (st655[V655_EncReqCount] == 1) {
                st655[V655_EncFirstMethod] = meth;
                st655[V655_EncFirstPath] = path;
                st655[V655_EncFirstLen] = clen;
                st655[V655_EncFirstMs] = now_ms;
            } else if (st655[V655_EncReqCount] == 2) {
                st655[V655_EncSecondMethod] = meth;
                st655[V655_EncSecondPath] = path;
            }
            st655[V655_EncLastMethod] = meth;
            st655[V655_EncLastPath] = path;
            st655[V655_EncLastMs] = now_ms;

#ifdef NET669
            uint8_t *plain_resp = plain_resp669;
            size_t plain_cap = sizeof(plain_resp669);
#else
            uint8_t plain_resp[768];
            size_t plain_cap = sizeof(plain_resp);
#endif
            size_t prlen = 0;
            if (meth == 1 && path == 1) {
                /* GET /info */
#ifdef NET688
                {
                    unsigned rm688 = port687_video_res_mode();
                    unsigned ap688 = port688_audio_profile();
                    const uint8_t *src688;
                    size_t slen688;
                    size_t moff688;
#ifdef NET696
                    if (rm688 == 1u) {
                        src688 = ap688 ? info696_640_bt_bplist : info696_640_p0_bplist;
                        slen688 = ap688 ? sizeof(info696_640_bt_bplist) : sizeof(info696_640_p0_bplist);
                        moff688 = ap688 ? INFO696_640_BT_MAC_OFFSET : INFO696_640_P0_MAC_OFFSET;
                    } else if (rm688 == 2u) {
                        src688 = ap688 ? info696_480_bt_bplist : info696_480_p0_bplist;
                        slen688 = ap688 ? sizeof(info696_480_bt_bplist) : sizeof(info696_480_p0_bplist);
                        moff688 = ap688 ? INFO696_480_BT_MAC_OFFSET : INFO696_480_P0_MAC_OFFSET;
                    } else if (rm688 == 3u) {
                        src688 = ap688 ? info696_400_bt_bplist : info696_400_p0_bplist;
                        slen688 = ap688 ? sizeof(info696_400_bt_bplist) : sizeof(info696_400_p0_bplist);
                        moff688 = ap688 ? INFO696_400_BT_MAC_OFFSET : INFO696_400_P0_MAC_OFFSET;
                    } else {
                        rm688 = 0u;
                        src688 = ap688 ? info696_800_bt_bplist : info696_800_p0_bplist;
                        slen688 = ap688 ? sizeof(info696_800_bt_bplist) : sizeof(info696_800_p0_bplist);
                        moff688 = ap688 ? INFO696_800_BT_MAC_OFFSET : INFO696_800_P0_MAC_OFFSET;
                    }
#elif defined(NET689)
                    if (rm688 == 1u) {
                        src688 = ap688 ? info689_640_bt_bplist : info688_640_p0_bplist;
                        slen688 = ap688 ? sizeof(info689_640_bt_bplist) : sizeof(info688_640_p0_bplist);
                        moff688 = ap688 ? INFO689_640_BT_MAC_OFFSET : INFO688_640_P0_MAC_OFFSET;
                    } else if (rm688 == 2u) {
                        src688 = ap688 ? info689_480_bt_bplist : info688_480_p0_bplist;
                        slen688 = ap688 ? sizeof(info689_480_bt_bplist) : sizeof(info688_480_p0_bplist);
                        moff688 = ap688 ? INFO689_480_BT_MAC_OFFSET : INFO688_480_P0_MAC_OFFSET;
#ifdef NET693
                    } else if (rm688 == 3u) {
                        src688 = ap688 ? info693_400_bt_bplist : info693_400_p0_bplist;
                        slen688 = ap688 ? sizeof(info693_400_bt_bplist) : sizeof(info693_400_p0_bplist);
                        moff688 = ap688 ? INFO693_400_BT_MAC_OFFSET : INFO693_400_P0_MAC_OFFSET;
#endif
                    } else {
                        rm688 = 0u;
                        src688 = ap688 ? info689_800_bt_bplist : info688_800_p0_bplist;
                        slen688 = ap688 ? sizeof(info689_800_bt_bplist) : sizeof(info688_800_p0_bplist);
                        moff688 = ap688 ? INFO689_800_BT_MAC_OFFSET : INFO688_800_P0_MAC_OFFSET;
                    }
#else
                    if (rm688 == 1u) {
                        src688 = ap688 ? info688_640_p1_bplist : info688_640_p0_bplist;
                        slen688 = ap688 ? sizeof(info688_640_p1_bplist) : sizeof(info688_640_p0_bplist);
                        moff688 = ap688 ? INFO688_640_P1_MAC_OFFSET : INFO688_640_P0_MAC_OFFSET;
                    } else if (rm688 == 2u) {
                        src688 = ap688 ? info688_480_p1_bplist : info688_480_p0_bplist;
                        slen688 = ap688 ? sizeof(info688_480_p1_bplist) : sizeof(info688_480_p0_bplist);
                        moff688 = ap688 ? INFO688_480_P1_MAC_OFFSET : INFO688_480_P0_MAC_OFFSET;
                    } else {
                        rm688 = 0u;
                        src688 = ap688 ? info688_800_p1_bplist : info688_800_p0_bplist;
                        slen688 = ap688 ? sizeof(info688_800_p1_bplist) : sizeof(info688_800_p0_bplist);
                        moff688 = ap688 ? INFO688_800_P1_MAC_OFFSET : INFO688_800_P0_MAC_OFFSET;
                    }
#endif
                    memcpy(info_buf669, src688, slen688);
                    memcpy(info_buf669 + moff688, mac_str, 17);
                    port684_on_info_audio_res();
                    port687_on_info_res(rm688);
                    port688_on_info_audio_profile(ap688);
                    prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                              "application/x-apple-binary-plist",
                                              info_buf669, slen688);
                }
#elif defined(NET687)
                {
                    unsigned rm687 = port687_video_res_mode();
                    const uint8_t *src687 = info684_bplist;
                    size_t slen687 = sizeof(info684_bplist);
                    size_t moff687 = INFO684_MAC_OFFSET;
                    if (rm687 == 1u) {
                        src687 = info687_640_bplist;
                        slen687 = sizeof(info687_640_bplist);
                        moff687 = INFO687_640_MAC_OFFSET;
                    } else if (rm687 == 2u) {
                        src687 = info686_bplist;
                        slen687 = sizeof(info686_bplist);
                        moff687 = INFO686_MAC_OFFSET;
                    } else {
                        rm687 = 0u;
                    }
                    memcpy(info_buf669, src687, slen687);
                    memcpy(info_buf669 + moff687, mac_str, 17);
                    port684_on_info_audio_res();
                    port687_on_info_res(rm687);
                    prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                              "application/x-apple-binary-plist",
                                              info_buf669, slen687);
                }
#elif defined(NET686)
                memcpy(info_buf669, info686_bplist, sizeof(info686_bplist));
                memcpy(info_buf669 + INFO686_MAC_OFFSET, mac_str, 17);
                port684_on_info_audio_res();
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                          "application/x-apple-binary-plist",
                                          info_buf669, sizeof(info686_bplist));
#elif defined(NET684)
                memcpy(info_buf669, info684_bplist, sizeof(info684_bplist));
                memcpy(info_buf669 + INFO684_MAC_OFFSET, mac_str, 17);
                port684_on_info_audio_res();
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                          "application/x-apple-binary-plist",
                                          info_buf669, sizeof(info684_bplist));
#elif defined(NET683)
                memcpy(info_buf669, info683_bplist, sizeof(info683_bplist));
                memcpy(info_buf669 + INFO683_MAC_OFFSET, mac_str, 17);
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                          "application/x-apple-binary-plist",
                                          info_buf669, sizeof(info683_bplist));
#elif defined(NET669)
                memcpy(info_buf669, info669_bplist, sizeof(info669_bplist));
                memcpy(info_buf669 + INFO669_MAC_OFFSET, mac_str, 17);
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                          "application/x-apple-binary-plist",
                                          info_buf669, sizeof(info669_bplist));
#else
                uint8_t plist[sizeof(info655_bplist)];
                memcpy(plist, info655_bplist, sizeof(plist));
                memcpy(plist + 95, mac_str, 17);
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                          "application/x-apple-binary-plist",
                                          plist, sizeof(plist));
#endif
                if (prlen) st655[V655_EncInfoSent] = 1;
            } else if (meth == 2 && path == 3) {
                /* POST /feedback */
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq, 0, 0, 0);
#ifdef NET670
                pair670_inc(P670_FeedbackSeen);
#endif
#ifdef NET669
            } else if (meth == 2 && path == 8) {
                /* POST /auth-setup (MFi-SAP v1, WinXPlay/DiPlay aligned) */
                st658[P658_AuthSetupMode] = clen > 0 ? (unsigned)rxbuf[hdr_end] : 255u;
                if (clen == 33 && rxbuf[hdr_end] == 0x01 &&
                    mfi_ready && mfi_cert_len > 0 && mfi_cert_len <= sizeof(mfi_cert)) {
                    const uint8_t *peer_pub = rxbuf + hdr_end + 1;
                    uint8_t sap_seed[64], sap_sk[32], sap_pk[32], sap_shared[32];
                    br_sha512_context sh512;
                    pv_seq++;
                    br_sha512_init(&sh512);
                    br_sha512_update(&sh512, "SAP669", 6);
                    br_sha512_update(&sh512, mac_str, 17);
                    br_sha512_update(&sh512, &now_ms, sizeof(now_ms));
                    br_sha512_update(&sh512, &boot_seq, sizeof(boot_seq));
                    br_sha512_update(&sh512, &pv_seq, sizeof(pv_seq));
                    br_sha512_update(&sh512, peer_pub, 32);
                    br_sha512_out(&sh512, sap_seed);
                    memcpy(sap_sk, sap_seed, 32);
                    size_t glen = br_ec_c25519_m31.mulgen(sap_pk, sap_sk, 32, BR_EC_curve25519);
                    memcpy(sap_shared, peer_pub, 32);
                    uint32_t mok = br_ec_c25519_m31.mul(sap_shared, 32, sap_sk, 32, BR_EC_curve25519);
                    uint8_t nz = 0;
                    for (unsigned si = 0; si < 32; si++) nz |= sap_shared[si];
                    if (glen == 32 && mok && nz) {
                        uint8_t sha1_k[20], sha1_iv[20], digest[32], raw_sig[64];
                        br_sha1_context sh1;
                        br_sha1_init(&sh1);
                        br_sha1_update(&sh1, "AES-KEY", 7);
                        br_sha1_update(&sh1, sap_shared, 32);
                        br_sha1_out(&sh1, sha1_k);
                        br_sha1_init(&sh1);
                        br_sha1_update(&sh1, "AES-IV", 6);
                        br_sha1_update(&sh1, sap_shared, 32);
                        br_sha1_out(&sh1, sha1_iv);
                        br_sha256_context sh256;
                        br_sha256_init(&sh256);
                        br_sha256_update(&sh256, sap_pk, 32);
                        br_sha256_update(&sh256, peer_pub, 32);
                        br_sha256_out(&sh256, digest);
                        br_ec_private_key msk;
                        msk.curve = BR_EC_secp256r1;
                        msk.x = mfi_key;
                        msk.xlen = 32;
                        size_t slen = br_ecdsa_i15_sign_raw(&br_ec_p256_m15, &br_sha256_vtable,
                                                            digest, &msk, raw_sig);
                        if (slen == 64 && 32u + 4u + mfi_cert_len + 4u + 64u <= sizeof(sap_body669)) {
                            br_aes_ct_ctr_keys actx;
                            uint8_t ctr[16];
                            br_aes_ct_ctr_init(&actx, sha1_k, 16);
                            memcpy(ctr, sha1_iv, 16);
                            for (unsigned blk = 0; blk < 64; blk += 16) {
                                uint32_t cc = ((uint32_t)ctr[12] << 24) | ((uint32_t)ctr[13] << 16) |
                                              ((uint32_t)ctr[14] << 8) | (uint32_t)ctr[15];
                                br_aes_ct_ctr_run(&actx, ctr, cc, raw_sig + blk, 16);
                                for (int ci = 15; ci >= 0; ci--) {
                                    if (++ctr[ci] != 0) break;
                                }
                            }
                            size_t w = 0;
                            memcpy(sap_body669 + w, sap_pk, 32); w += 32;
                            sap_body669[w++] = (uint8_t)((mfi_cert_len >> 24) & 0xffu);
                            sap_body669[w++] = (uint8_t)((mfi_cert_len >> 16) & 0xffu);
                            sap_body669[w++] = (uint8_t)((mfi_cert_len >> 8) & 0xffu);
                            sap_body669[w++] = (uint8_t)(mfi_cert_len & 0xffu);
                            memcpy(sap_body669 + w, mfi_cert, mfi_cert_len); w += mfi_cert_len;
                            sap_body669[w++] = 0; sap_body669[w++] = 0;
                            sap_body669[w++] = 0; sap_body669[w++] = 64;
                            memcpy(sap_body669 + w, raw_sig, 64); w += 64;
                            prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                                      "application/octet-stream",
                                                      sap_body669, w);
                            if (prlen) {
                                st658[P658_AuthSetupResp]++;
#ifdef NET670
                                pair670_set(P670_SapBodyLen, (unsigned)w);
#endif
                            }
                        }
                        wipe651(sha1_k, sizeof(sha1_k));
                        wipe651(sha1_iv, sizeof(sha1_iv));
                        wipe651(digest, sizeof(digest));
                        wipe651(raw_sig, sizeof(raw_sig));
                    }
                    wipe651(sap_seed, sizeof(sap_seed));
                    wipe651(sap_sk, sizeof(sap_sk));
                    wipe651(sap_shared, sizeof(sap_shared));
                }
#ifdef NET670
            } else if (meth == 3) {
                /* SETUP: Phase 1 (session) vs Phase 2 (media streams) */
                unsigned has_streams = 0;
                for (size_t si = 0; si + 7 <= clen; si++) {
                    if (!memcmp(rxbuf + hdr_end + si, "streams", 7)) { has_streams = 1; break; }
                }
                if (!has_streams) {
                    pair670_inc(P670_Setup1Seen);
#ifdef NET680
                    {
                        Bp676 bp680;
                        uint64_t tp_idx680 = 0, tp_val680 = 0;
                        if (bp676_init(&bp680, rxbuf + hdr_end, clen) &&
                            bp676_dict_get(&bp680, bp680.top_obj, "timingPort", &tp_idx680) &&
                            bp676_read_uint(&bp680, tp_idx680, &tp_val680) &&
                            tp_val680 > 0u && tp_val680 <= 65535u) {
                            port680_on_setup1_timing((unsigned)tp_val680);
                        }
                    }
#endif
#ifdef NET688
                    {
                        Bp676 bp688;
                        uint64_t tmp_idx = 0;
                        uint32_t s1flags = 0u;
                        if (bp676_init(&bp688, rxbuf + hdr_end, clen)) {
                            if (bp676_dict_get(&bp688, bp688.top_obj, "timingPort", &tmp_idx)) s1flags |= (1u << 0);
                            if (bp676_dict_get(&bp688, bp688.top_obj, "keepAlivePort", &tmp_idx)) s1flags |= (1u << 1);
                            if (bp676_dict_get(&bp688, bp688.top_obj, "macAddress", &tmp_idx)) s1flags |= (1u << 2);
                            if (bp676_dict_get(&bp688, bp688.top_obj, "osInfo", &tmp_idx)) s1flags |= (1u << 3);
                            if (bp676_dict_get(&bp688, bp688.top_obj, "features", &tmp_idx)) s1flags |= (1u << 4);
                            if (bp676_dict_get(&bp688, bp688.top_obj, "eiv", &tmp_idx) ||
                                bp676_dict_get(&bp688, bp688.top_obj, "ekey", &tmp_idx)) s1flags |= (1u << 5);
                            if (bp676_dict_get(&bp688, bp688.top_obj, "sessionUUID", &tmp_idx)) s1flags |= (1u << 6);
                        }
                        port688_on_setup1_flags(s1flags);
                    }
                    prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                              "application/x-apple-binary-plist",
                                              setup1_688_bplist, sizeof(setup1_688_bplist));
#else
                    prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                              "application/x-apple-binary-plist",
                                              setup1_670_bplist, sizeof(setup1_670_bplist));
#endif
                } else {
                    pair670_inc(P670_Setup2Seen);
#ifdef NET683
                    {
                        Setup683Req sreq;
                        Setup683RespItem sresp[SETUP683_MAX_STREAMS];
                        uint8_t srep_bp[512];
                        size_t rcnt = 0, rlen = 0, si;
                        unsigned scr_handled = 0u;
                        (void)setup683_parse_streams(rxbuf + hdr_end, clen, &sreq);
                        for (si = 0; si < sreq.count; si++) {
                            const Setup683ReqItem *it = &sreq.items[si];
                            uint8_t sk683[32];
                            char salt683[40];
#ifdef NET687
                            port687_on_setup_stream(it->type, (it->type >= 100u && it->type <= 103u) ? 1u : 0u,
                                                    it->has_fmt ? it->audio_format : 0u);
#endif
                            if (it->type == 110u) {
                                memset(sk683, 0, sizeof(sk683));
                                if (scr_have_shared676 && it->has_cid) {
                                    scr676_format_salt(salt683, it->conn_id);
                                    hkdf_sha512_32(sk683, scr_shared676, 32, salt683,
                                                   "DataStream-Output-Encryption-Key");
                                }
                                scr676_on_setup2_key(sk683, scr_have_shared676, it->has_cid);
                                wipe651(sk683, sizeof(sk683));
                                wipe651(salt683, sizeof(salt683));
                                scr_handled = 1u;
                                sresp[rcnt].type = 110u;
                                sresp[rcnt].data_port = 7003u;
                                sresp[rcnt].ctrl_port = 0u;
                                sresp[rcnt].conn_id = 0u;
                                rcnt++;
                            } else if (it->type == 100u || it->type == 101u) {
                                uint32_t arate = 0u, ach = 0u;
#ifdef NET687
                                if (!aud683_is_enabled()) {
                                    port687_on_aud_reject(1u << 0);
                                } else if (!scr_have_shared676) {
                                    port687_on_aud_reject(1u << 1);
                                } else if (!it->has_cid) {
                                    port687_on_aud_reject(1u << 2);
                                } else if (!it->has_fmt) {
                                    port687_on_aud_reject(1u << 3);
                                } else if (!aud683_parse_lpcm_format(it->audio_format, &arate, &ach)) {
                                    port687_on_aud_reject(1u << 4);
                                } else {
                                    memset(sk683, 0, sizeof(sk683));
                                    scr676_format_salt(salt683, it->conn_id);
                                    hkdf_sha512_32(sk683, scr_shared676, 32, salt683,
                                                   "DataStream-Output-Encryption-Key");
                                    if (aud683_on_setup(it->type, it->is_media, arate, ach, sk683)) {
                                        sresp[rcnt].type = it->type;
                                        sresp[rcnt].data_port = (it->type == 100u) ? 7004u : 7006u;
                                        sresp[rcnt].ctrl_port = (it->type == 100u) ? 7005u : 7007u;
                                        sresp[rcnt].conn_id = it->conn_id;
#ifdef NET684
                                        sresp[rcnt].audio_buf_size = (arate * ach * 2u) / 4u;
                                        port684_on_audio_buf(sresp[rcnt].audio_buf_size);
#endif
#ifdef NET688
                                        port688_on_aud_rate(it->type, arate);
#endif
                                        rcnt++;
                                    } else {
                                        port687_on_aud_reject(1u << 5);
                                    }
                                    wipe651(sk683, sizeof(sk683));
                                    wipe651(salt683, sizeof(salt683));
                                }
#else
                                if (aud683_is_enabled() && scr_have_shared676 && it->has_cid &&
                                    it->has_fmt && aud683_parse_lpcm_format(it->audio_format, &arate, &ach)) {
                                    memset(sk683, 0, sizeof(sk683));
                                    scr676_format_salt(salt683, it->conn_id);
                                    hkdf_sha512_32(sk683, scr_shared676, 32, salt683,
                                                   "DataStream-Output-Encryption-Key");
                                    if (aud683_on_setup(it->type, it->is_media, arate, ach, sk683)) {
                                        sresp[rcnt].type = it->type;
                                        sresp[rcnt].data_port = (it->type == 100u) ? 7004u : 7006u;
                                        sresp[rcnt].ctrl_port = (it->type == 100u) ? 7005u : 7007u;
                                        sresp[rcnt].conn_id = it->conn_id;
#ifdef NET684
                                        sresp[rcnt].audio_buf_size = (arate * ach * 2u) / 4u;
                                        port684_on_audio_buf(sresp[rcnt].audio_buf_size);
#endif
                                        rcnt++;
                                    }
                                    wipe651(sk683, sizeof(sk683));
                                    wipe651(salt683, sizeof(salt683));
                                }
#endif
                            }
#ifdef NET687
                            else if (it->type == 102u || it->type == 103u) {
                                port687_on_aud_reject(1u << 6);
                            }
#endif
                        }
                        if (!scr_handled && sreq.count == 0u) {
                            uint8_t zkey[32];
                            memset(zkey, 0, sizeof(zkey));
                            scr676_on_setup2_key(zkey, scr_have_shared676, 0u);
                        }
                        if (rcnt > 0u) {
                            rlen = setup683_encode_reply(sresp, rcnt, srep_bp, sizeof(srep_bp));
                        }
                        if (rlen > 0u) {
                            prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                                      "application/x-apple-binary-plist",
                                                      srep_bp, rlen);
                        } else {
                            prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                                      "application/x-apple-binary-plist",
                                                      setup2_670_bplist, sizeof(setup2_670_bplist));
                        }
                    }
#else
#ifdef NET676
                    {
                        uint64_t cid676 = 0;
                        unsigned cid_ok = bplist676_find_stream_conn_id(rxbuf + hdr_end, clen, 110u, &cid676) ? 1u : 0u;
                        uint8_t sk676[32];
                        char salt676[40];
                        memset(sk676, 0, sizeof(sk676));
                        if (scr_have_shared676 && cid_ok) {
                            scr676_format_salt(salt676, cid676);
                            hkdf_sha512_32(sk676, scr_shared676, 32, salt676, "DataStream-Output-Encryption-Key");
                        }
                        scr676_on_setup2_key(sk676, scr_have_shared676, cid_ok);
                        wipe651(sk676, sizeof(sk676));
                        wipe651(salt676, sizeof(salt676));
                    }
#endif
                    prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq,
                                              "application/x-apple-binary-plist",
                                              setup2_670_bplist, sizeof(setup2_670_bplist));
#endif
                }
            } else if (meth == 4) {
                /* RECORD */
                pair670_inc(P670_RecordSeen);
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq, 0, 0, 0);
            } else if (meth == 2 && path == 2) {
                /* POST /command */
                pair670_inc(P670_CommandSeen);
#ifdef NET678
                cmd678_on_ctrl_command(rxbuf + hdr_end, clen);
#endif
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq, 0, 0, 0);
            } else if (meth == 8) {
                /* TEARDOWN */
#ifdef NET683
                {
                    uint32_t td_all = 0u, td_110 = 0u, td_100 = 0u, td_101 = 0u;
                    setup683_parse_teardown(rxbuf + hdr_end, clen, &td_all, &td_110, &td_100, &td_101);
                    if (td_all || td_100) aud683_on_teardown(100u);
                    if (td_all || td_101) aud683_on_teardown(101u);
                    if (td_all || td_110) pair670_inc(P670_TeardownSeen);
                }
#else
                pair670_inc(P670_TeardownSeen);
#endif
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq, 0, 0, 0);
            } else if (meth == 5 || meth == 6 || meth == 7) {
                /* SET_PARAMETER / GET_PARAMETER / FLUSH */
                pair670_inc(P670_OtherRtspSeen);
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq, 0, 0, 0);
#endif
#elif defined(NET658)
            } else if (meth == 2 && path == 8) {
                /* POST /auth-setup */
                st658[P658_AuthSetupMode] = clen > 0 ? (unsigned)rxbuf[hdr_end] : 255u;
                prlen = build_rtsp_200_ct(plain_resp, plain_cap, cseq, 0, 0, 0);
                if (prlen) st658[P658_AuthSetupResp]++;
#endif
            }
            if (prlen) {
                size_t el = hap_encrypt_frames(plain_resp, prlen,
                                               out + total_out, out_cap - total_out);
                if (el) {
                    total_out += el;
                    st655[V655_EncRespCount]++;
                    st655[V655_EncRespBytes] += (unsigned)prlen;
                }
#ifdef NET670
                else pair670_inc(P670_EncRespErr);
#endif
            }
#ifdef NET670
            else pair670_inc(P670_EncRespErr);
#endif

            size_t consumed = hdr_end + clen;
            if (rxlen > consumed) memmove(rxbuf, rxbuf + consumed, rxlen - consumed);
            rxlen -= consumed;
        }
        return total_out;
    }
#endif
    if (rxlen + in_len > sizeof(rxbuf)) {
        st649.lastErr = 20;
        rxlen = 0;
        return 0;
    }
    memcpy(rxbuf + rxlen, in, in_len);
    rxlen += in_len;

    /* Find \r\n\r\n */
    size_t hdr_end = 0;
    for (size_t i = 0; i + 4 <= rxlen; i++) {
        if (rxbuf[i] == '\r' && rxbuf[i + 1] == '\n' &&
            rxbuf[i + 2] == '\r' && rxbuf[i + 3] == '\n') {
            hdr_end = i + 4;
            break;
        }
    }
    if (!hdr_end) return 0;

    unsigned cseq = 0, clen = 0;
#ifdef NET657
    unsigned ct657 = 0, hkp657 = 0, hcnt657 = 0, hmask657 = 0;
#endif
#ifdef NET658
    unsigned hmask2_658 = 0, unk658 = 0;
#endif
    size_t pos = 0;
    /* Skip request line, parse headers */
    size_t first_eol = 0;
    while (first_eol + 1 < hdr_end && !(rxbuf[first_eol] == '\r' && rxbuf[first_eol + 1] == '\n'))
        first_eol++;
    pos = first_eol + 2;
    while (pos + 2 < hdr_end) {
        size_t eol = pos;
        while (eol + 1 < hdr_end && !(rxbuf[eol] == '\r' && rxbuf[eol + 1] == '\n')) eol++;
        size_t llen = eol - pos;
#ifdef NET657
        if (llen) hcnt657++;
#endif
        if (ci_starts(rxbuf + pos, llen, "cseq:"))
            cseq = parse_uint_val(rxbuf + pos + 5, llen - 5);
        else if (ci_starts(rxbuf + pos, llen, "content-length:"))
            clen = parse_uint_val(rxbuf + pos + 15, llen - 15);
#ifdef NET657
        else if (ci_starts(rxbuf + pos, llen, "content-type:")) {
            hmask657 |= 1u;
            size_t vp = pos + 13;
            while (vp < eol && (rxbuf[vp] == ' ' || rxbuf[vp] == '\t')) vp++;
            size_t vl = eol - vp;
            if (ci_starts(rxbuf + vp, vl, "application/octet-stream")) ct657 = 1u;
            else if (ci_starts(rxbuf + vp, vl, "application/x-apple-binary-plist")) ct657 = 2u;
            else ct657 = 3u;
        } else if (ci_starts(rxbuf + pos, llen, "x-apple-hkp:")) {
            hmask657 |= 2u;
            hkp657 = parse_uint_val(rxbuf + pos + 12, llen - 12);
        } else if (ci_starts(rxbuf + pos, llen, "user-agent:")) {
            hmask657 |= 4u;
        } else if (ci_starts(rxbuf + pos, llen, "dacp-id:")) {
            hmask657 |= 8u;
        } else if (ci_starts(rxbuf + pos, llen, "active-remote:")) {
            hmask657 |= 16u;
        } else if (ci_starts(rxbuf + pos, llen, "x-apple-protocolversion:")) {
            hmask657 |= 32u;
        } else if (ci_starts(rxbuf + pos, llen, "connection:")) {
            hmask657 |= 64u;
        } else if (ci_starts(rxbuf + pos, llen, "session:") || ci_starts(rxbuf + pos, llen, "x-apple-session-id:")) {
            hmask657 |= 128u;
        }
#ifdef NET658
        else if (ci_starts(rxbuf + pos, llen, "x-apple-client-name:")) hmask2_658 |= 1u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-device-id:")) hmask2_658 |= 2u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-absolutetime:")) hmask2_658 |= 4u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-pd:")) hmask2_658 |= 8u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-et:")) hmask2_658 |= 16u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-client-instance-id:")) hmask2_658 |= 32u;
        else if (ci_starts(rxbuf + pos, llen, "accept:")) hmask2_658 |= 64u;
        else if (ci_starts(rxbuf + pos, llen, "host:")) hmask2_658 |= 128u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-stream-id:")) hmask2_658 |= 256u;
        else if (ci_starts(rxbuf + pos, llen, "date:")) hmask2_658 |= 512u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-dacp-id:") || ci_starts(rxbuf + pos, llen, "x-apple-activeremote:")) hmask2_658 |= 1024u;
        else if (ci_starts(rxbuf + pos, llen, "content-encoding:")) hmask2_658 |= 2048u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-client-info:") || ci_starts(rxbuf + pos, llen, "x-apple-client-type:")) hmask2_658 |= 4096u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-pairing-flags:") || ci_starts(rxbuf + pos, llen, "x-apple-pairing-method:")) hmask2_658 |= 8192u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-bluetooth-id:") || ci_starts(rxbuf + pos, llen, "x-apple-bt-id:")) hmask2_658 |= 16384u;
        else if (ci_starts(rxbuf + pos, llen, "x-apple-")) hmask2_658 |= 32768u;
        else if (llen) unk658++;
#endif
#endif
        pos = eol + 2;
    }

    if (hdr_end + clen > sizeof(rxbuf)) {
        st649.lastErr = 21;
        rxlen = 0;
        return 0;
    }
    if (rxlen < hdr_end + clen) return 0; /* wait for remaining body */

    st649.reqCount++;
    size_t resp_len = 0;
    if (first_eol >= 16 && !memcmp(rxbuf, "POST /pair-setup", 16)) {
#ifdef NET657
        if (!st649.m2Sent) {
            st657[P657_M1Ct] = ct657;
            st657[P657_M1Hkp] = hkp657;
            st657[P657_M1HdrCnt] = hcnt657;
            st657[P657_M1HdrMask] = hmask657;
#ifdef NET658
            st658[P658_M1Proto] = (first_eol >= 8 && !memcmp(rxbuf + first_eol - 8, "RTSP/1.0", 8)) ? 1u :
                                  (first_eol >= 8 && !memcmp(rxbuf + first_eol - 8, "HTTP/1.1", 8)) ? 2u : 3u;
            st658[P658_M1HdrMask2] = hmask2_658;
            st658[P658_M1UnkHdrs] = unk658;
#endif
        }
#endif
        resp_len = handle_pair_setup(rxbuf + hdr_end, clen, cseq, now_ms, out, out_cap);
    } else if (first_eol >= 17 && !memcmp(rxbuf, "POST /pair-verify", 17)) {
        st649.pvSeen++;
        if (!st649.pvM1Len) st649.pvM1Len = clen;
        st649.stageMs = now_ms;
#ifdef NET657
        if (st649.pvSeen == 1) {
            st657[P657_PvM1Ct] = ct657;
            st657[P657_PvM1Hkp] = hkp657;
            st657[P657_PvM1HdrMask] = hmask657;
#ifdef NET658
            st658[P658_PvM1Proto] = (first_eol >= 8 && !memcmp(rxbuf + first_eol - 8, "RTSP/1.0", 8)) ? 1u :
                                    (first_eol >= 8 && !memcmp(rxbuf + first_eol - 8, "HTTP/1.1", 8)) ? 2u : 3u;
            st658[P658_PvM1HdrMask2] = hmask2_658;
#endif
        } else {
            st657[P657_PvM3Ct] = ct657;
            st657[P657_PvM3Hkp] = hkp657;
            st657[P657_PvM3HdrCnt] = hcnt657;
            st657[P657_PvM3HdrMask] = hmask657;
#ifdef NET658
            st658[P658_PvM3HdrMask2] = hmask2_658;
#endif
        }
#endif
#ifdef NET656
        if (st649.pvSeen >= 2) {
            unsigned proto = 3;
            if (first_eol >= 8 && !memcmp(rxbuf + first_eol - 8, "RTSP/1.0", 8)) proto = 1;
            else if (first_eol >= 8 && !memcmp(rxbuf + first_eol - 8, "HTTP/1.1", 8)) proto = 2;
            st656[P656_PvM3Proto] = proto;
        }
#endif
#ifdef NET655
        resp_len = handle_pair_verify(rxbuf + hdr_end, clen, cseq, now_ms, out, out_cap);
#endif
    }

    size_t consumed = hdr_end + clen;
    if (rxlen > consumed) memmove(rxbuf, rxbuf + consumed, rxlen - consumed);
    rxlen -= consumed;
    return resp_len;
}
