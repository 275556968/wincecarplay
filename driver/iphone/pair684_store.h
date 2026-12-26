#ifndef PAIR684_STORE_H
#define PAIR684_STORE_H

/* User-mode ONLY persistent Lockdown PairRecord store for CEProbe 6.84 SD.
   Stored exclusively on the user's own test SD card (\Storage Card\CEProbe\PAIR684.DAT).
   NEVER included in IPUSB684.DLL, NEVER logged to QHxx.TXT, git, or HANDOFF.md.
   User explicitly consented ("同意") and may wipe anytime via Settings -> "忘记已配对手机". */

#define PAIR684_MAGIC   0x34383650u
#define PAIR684_VERSION 1u
#define PAIR684_PATH    USB L"PAIR684.DAT"
#define PAIR684_TMP     USB L"PAIR684.TMP"

typedef struct {
    U magic, version, crc32;
    U rootDerLen, hostDerLen, devDerLen;
    U plen, qlen, dpLen, dqLen, iqLen;
    U nlen, elen;
    U devPubFmt, devPubDerLen;
    B rootPriv[640];
    B rootPub[260];
    B rootDer[1024];
    B hostDer[1024];
    B hostId[40];
    B systemBuid[40];
    B devPubDer[512];
} Pair684File;

static Pair684File pair684Pending;
static U pair684PendingValid;
static U pairSaved684, pairWrote684, pairWiped684;

static U pair684_crc32(const B *p, U n) {
    U crc = 0xffffffffu;
    for (U i = 0; i < n; i++) {
        crc ^= (U)p[i];
        for (U b = 0; b < 8u; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

static U pair684_uuid_ok(const B s[40]) {
    if (s[36] != 0) return 0u;
    for (U i = 0; i < 36u; i++) {
        B c = s[i];
        if (i == 8u || i == 13u || i == 18u || i == 23u) {
            if (c != '-') return 0u;
        } else {
            int hex = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
            if (!hex) return 0u;
        }
    }
    return 1u;
}

static U pair684_body_crc(const Pair684File *f) {
    U off = (U)offsetof(Pair684File, rootDerLen);
    return pair684_crc32(((const B *)f) + off, (U)sizeof(Pair684File) - off);
}

static int pair684_validate(const Pair684File *f) {
    if (!f || f->magic != PAIR684_MAGIC || f->version != PAIR684_VERSION) return 0;
    if (f->crc32 != pair684_body_crc(f)) return 0;
    if (!f->plen || f->plen > 256u || !f->qlen || f->qlen > 256u ||
        !f->dpLen || f->dpLen > 256u || !f->dqLen || f->dqLen > 256u ||
        !f->iqLen || f->iqLen > 256u) return 0;
    if (f->plen + f->qlen + f->dpLen + f->dqLen + f->iqLen > sizeof(f->rootPriv)) return 0;
    if (f->nlen != 256u || !f->elen || f->elen > 4u ||
        f->nlen + f->elen > sizeof(f->rootPub)) return 0;
    if (f->rootDerLen < 100u || f->rootDerLen > sizeof(f->rootDer)) return 0;
    if (f->hostDerLen < 100u || f->hostDerLen > sizeof(f->hostDer)) return 0;
    if (f->devDerLen < 100u || f->devDerLen > 1024u) return 0;
    if (f->devPubFmt != 1u && f->devPubFmt != 2u) return 0;
    if (f->devPubDerLen < 64u || f->devPubDerLen > sizeof(f->devPubDer)) return 0;
    if (!pair684_uuid_ok(f->hostId) || !pair684_uuid_ok(f->systemBuid)) return 0;
    return 1;
}

static int pair684_read_file(const C *path, Pair684File *out) {
    U fd = CreateFileW(path, 0x80000000u, 1u, 0, 3u, 0x80u, 0);
    if (fd == BAD) return 0;
    U got = 0u, total = 0u;
    B *dst = (B *)out;
    while (total < (U)sizeof(*out)) {
        U n = 0u;
        if (!ReadFile(fd, dst + total, (U)sizeof(*out) - total, &n, 0) || !n) break;
        total += n;
    }
    B extra = 0u;
    U en = 0u;
    U ok = ReadFile(fd, &extra, 1u, &en, 0);
    got = total;
    return CloseHandle(fd) && ok && got == (U)sizeof(*out) && en == 0u;
}

static inline int pair684_write_verify(const C *path, const Pair684File *src) {
    U fd = CreateFileW(path, 0x40000000u, 0, 0, 2u, 0x80u, 0); /* CREATE_ALWAYS */
    if (fd == BAD) return 0;
    U wrote = 0u;
    const B *p = (const B *)src;
    while (wrote < (U)sizeof(*src)) {
        U n = 0u;
        if (!WriteFile(fd, p + wrote, (U)sizeof(*src) - wrote, &n, 0) || !n) {
            (void)CloseHandle(fd);
            return 0;
        }
        wrote += n;
    }
    U (*flush)(U) = find(L"FlushFileBuffers");
    U flushed = !flush || flush(fd);
    if (!CloseHandle(fd) || !flushed) return 0;

    static Pair684File check;
    int ok = pair684_read_file(path, &check) &&
             pair684_validate(&check) &&
             prep46_equal((const B *)&check, (const B *)src, (U)sizeof(*src));
    wipe46(&check, sizeof(check));
    return ok;
}

#ifdef NEXT692
#define PAIR692_MAGIC   0x32393650u
#define PAIR692_VERSION 1u
#define PAIR692_PATH    USB L"PAIR692.DAT"
#define PAIR692_TMP     USB L"PAIR692.TMP"

typedef struct {
    U devPubFmt, devPubDerLen, devDerLen;
    B hostId[40];
    B systemBuid[40];
    B devPubDer[512];
} Pair692Phone;

typedef struct {
    U magic, version, crc32;
    U rootDerLen, hostDerLen;
    U plen, qlen, dpLen, dqLen, iqLen;
    U nlen, elen;
    U phoneCount;
    B rootPriv[640];
    B rootPub[260];
    B rootDer[1024];
    B hostDer[1024];
    Pair692Phone phones[PAIR692_MAX_PHONES];
} Pair692File;

static Pair692File pair692Pending;
static U pair692PendingValid;

static U pair692_body_crc(const Pair692File *f) {
    U off = (U)offsetof(Pair692File, rootDerLen);
    return pair684_crc32(((const B *)f) + off, (U)sizeof(Pair692File) - off);
}

static int pair692_phone_ok(const Pair692Phone *p) {
    if (!p) return 0;
    if (p->devDerLen < 100u || p->devDerLen > 1024u) return 0;
    if (p->devPubFmt != 1u && p->devPubFmt != 2u) return 0;
    if (p->devPubDerLen < 64u || p->devPubDerLen > sizeof(p->devPubDer)) return 0;
    if (!pair684_uuid_ok(p->hostId) || !pair684_uuid_ok(p->systemBuid)) return 0;
    return 1;
}

static int pair692_validate(const Pair692File *f) {
    if (!f || f->magic != PAIR692_MAGIC || f->version != PAIR692_VERSION) return 0;
    if (f->crc32 != pair692_body_crc(f)) return 0;
    if (!f->plen || f->plen > 256u || !f->qlen || f->qlen > 256u ||
        !f->dpLen || f->dpLen > 256u || !f->dqLen || f->dqLen > 256u ||
        !f->iqLen || f->iqLen > 256u) return 0;
    if (f->plen + f->qlen + f->dpLen + f->dqLen + f->iqLen > sizeof(f->rootPriv)) return 0;
    if (f->nlen != 256u || !f->elen || f->elen > 4u ||
        f->nlen + f->elen > sizeof(f->rootPub)) return 0;
    if (f->rootDerLen < 100u || f->rootDerLen > sizeof(f->rootDer)) return 0;
    if (f->hostDerLen < 100u || f->hostDerLen > sizeof(f->hostDer)) return 0;
    if (f->phoneCount == 0u || f->phoneCount > PAIR692_MAX_PHONES) return 0;
    for (U i = 0u; i < f->phoneCount; i++) {
        if (!pair692_phone_ok(&f->phones[i])) return 0;
    }
    return 1;
}

static int pair692_read_file(const C *path, Pair692File *out) {
    U fd = CreateFileW(path, 0x80000000u, 1u, 0, 3u, 0x80u, 0);
    if (fd == BAD) return 0;
    U total = 0u;
    B *dst = (B *)out;
    while (total < (U)sizeof(*out)) {
        U n = 0u;
        if (!ReadFile(fd, dst + total, (U)sizeof(*out) - total, &n, 0) || !n) break;
        total += n;
    }
    B extra = 0u;
    U en = 0u;
    U ok = ReadFile(fd, &extra, 1u, &en, 0);
    return CloseHandle(fd) && ok && total == (U)sizeof(*out) && en == 0u;
}

static int pair692_write_verify(const C *path, const Pair692File *src) {
    U fd = CreateFileW(path, 0x40000000u, 0, 0, 2u, 0x80u, 0);
    if (fd == BAD) return 0;
    U wrote = 0u;
    const B *p = (const B *)src;
    while (wrote < (U)sizeof(*src)) {
        U n = 0u;
        if (!WriteFile(fd, p + wrote, (U)sizeof(*src) - wrote, &n, 0) || !n) {
            (void)CloseHandle(fd);
            return 0;
        }
        wrote += n;
    }
    U (*flush)(U) = find(L"FlushFileBuffers");
    U flushed = !flush || flush(fd);
    if (!CloseHandle(fd) || !flushed) return 0;
    static Pair692File check;
    int ok = pair692_read_file(path, &check) &&
             pair692_validate(&check) &&
             prep46_equal((const B *)&check, (const B *)src, (U)sizeof(*src));
    wipe46(&check, sizeof(check));
    return ok;
}

static int pair692_zero_file(const C *path, U bytes) {
    U fd = CreateFileW(path, 0x40000000u, 0, 0, 3u, 0x80u, 0);
    if (fd != BAD) {
        static B zeros[512];
        U rem = bytes;
        while (rem > 0u) {
            U chunk = rem > sizeof(zeros) ? (U)sizeof(zeros) : rem;
            U n = 0u;
            if (!WriteFile(fd, zeros, chunk, &n, 0) || !n) break;
            rem -= n;
        }
        (void)CloseHandle(fd);
    }
    U (*delFn)(const C *) = find(L"DeleteFileW");
    if (delFn && delFn(path)) return 1;
    return delFn && GetLastError() == 2u;
}

static int pair692_read_or_migrate(Pair692File *out) {
    wipe46(out, sizeof(*out));
    if (pair692_read_file(PAIR692_PATH, out) && pair692_validate(out)) return 1;
    wipe46(out, sizeof(*out));
    static Pair684File leg;
    int ok = pair684_read_file(PAIR684_PATH, &leg) && pair684_validate(&leg);
    if (ok) {
        out->magic = PAIR692_MAGIC;
        out->version = PAIR692_VERSION;
        out->rootDerLen = leg.rootDerLen;
        out->hostDerLen = leg.hostDerLen;
        out->plen = leg.plen; out->qlen = leg.qlen;
        out->dpLen = leg.dpLen; out->dqLen = leg.dqLen; out->iqLen = leg.iqLen;
        out->nlen = leg.nlen; out->elen = leg.elen;
        out->phoneCount = 1u;
        memcpy(out->rootPriv, leg.rootPriv, sizeof(out->rootPriv));
        memcpy(out->rootPub, leg.rootPub, sizeof(out->rootPub));
        memcpy(out->rootDer, leg.rootDer, sizeof(out->rootDer));
        memcpy(out->hostDer, leg.hostDer, sizeof(out->hostDer));
        out->phones[0].devPubFmt = leg.devPubFmt;
        out->phones[0].devPubDerLen = leg.devPubDerLen;
        out->phones[0].devDerLen = leg.devDerLen;
        memcpy(out->phones[0].hostId, leg.hostId, sizeof(out->phones[0].hostId));
        memcpy(out->phones[0].systemBuid, leg.systemBuid, sizeof(out->phones[0].systemBuid));
        memcpy(out->phones[0].devPubDer, leg.devPubDer, leg.devPubDerLen);
        out->crc32 = pair692_body_crc(out);
        ok = pair692_validate(out);
    }
    wipe46(&leg, sizeof(leg));
    if (!ok) wipe46(out, sizeof(*out));
    return ok;
}

static void pair684_wipe_pending(void) {
    wipe46(&pair692Pending, sizeof(pair692Pending));
    pair692PendingValid = 0u;
    wipe46(&pair684Pending, sizeof(pair684Pending));
    pair684PendingValid = 0u;
}

static int pair684_exists(void) {
    static Pair692File tmp;
    int ok = our_drive() && pair692_read_or_migrate(&tmp);
    wipe46(&tmp, sizeof(tmp));
    pairSaved684 = ok ? 1u : 0u;
    return ok;
}

static int pair684_load_into_prep(void) {
    static Pair692File f;
    if (!our_drive() || !pair692_read_or_migrate(&f)) {
        wipe46(&f, sizeof(f));
        pairSaved684 = 0u;
        return 0;
    }
    if (!prep46_seed()) {
        wipe46(&f, sizeof(f));
        return 0;
    }
    Pair46Pre *pre = &prep46.pre;
    br_hmac_drbg_generate(&prep46.drbg, pre->tlsSeed, sizeof(pre->tlsSeed));
    prep46_uuid(&prep46.drbg, pre->hostId);
    prep46_uuid(&prep46.drbg, pre->systemBuid);
    wipe46(&prep46.drbg, sizeof(prep46.drbg));

    pre->rootBits = 2048u;
    pre->rootMs = 0u;
    pre->hostMs = 0u;
    pre->prepCertMs = 0u;
    pre->provErr = prepProvErr46;
    pre->rootDerLen = f.rootDerLen;
    pre->hostDerLen = f.hostDerLen;
    pre->plen = f.plen; pre->qlen = f.qlen;
    pre->dpLen = f.dpLen; pre->dqLen = f.dqLen; pre->iqLen = f.iqLen;
    pre->nlen = f.nlen; pre->elen = f.elen;
    memcpy(pre->rootPriv, f.rootPriv, sizeof(f.rootPriv));
    memcpy(pre->rootPub, f.rootPub, sizeof(f.rootPub));
    memcpy(pre->rootDer, f.rootDer, sizeof(f.rootDer));
    memcpy(pre->hostDer, f.hostDer, sizeof(f.hostDer));
    pre->pair684Cached = 1u;
    pre->devPubFmt684 = f.phones[0].devPubFmt;
    pre->devPubDerLen684 = f.phones[0].devPubDerLen;
    pre->devDerLen684 = f.phones[0].devDerLen;
    wipe46(pre->devPubDer684, sizeof(pre->devPubDer684));
    memcpy(pre->devPubDer684, f.phones[0].devPubDer, f.phones[0].devPubDerLen);
    pre->phoneCount692 = f.phoneCount;
    wipe46(pre->phones692, sizeof(pre->phones692));
    for (U i = 0u; i < f.phoneCount; i++) {
        pre->phones692[i].devPubFmt = f.phones[i].devPubFmt;
        pre->phones692[i].devPubDerLen = f.phones[i].devPubDerLen;
        pre->phones692[i].devDerLen = f.phones[i].devDerLen;
        memcpy(pre->phones692[i].hostId, f.phones[i].hostId, sizeof(pre->phones692[i].hostId));
        memcpy(pre->phones692[i].systemBuid, f.phones[i].systemBuid, sizeof(pre->phones692[i].systemBuid));
        memcpy(pre->phones692[i].devPubDer, f.phones[i].devPubDer, f.phones[i].devPubDerLen);
    }
    pre->ready = 1u;

    pair692Pending = f;
    pair692PendingValid = 1u;
    wipe46(&f, sizeof(f));

    prepDone46 = 1u;
    prepFail46 = 0u;
    prepRootBits46 = 2048u;
    prepRootMs46 = 0u;
    prepHostMs46 = 0u;
    prepCertMs46 = 0u;
    prepRootDerLen46 = pre->rootDerLen;
    prepHostDerLen46 = pre->hostDerLen;
    pairSaved684 = 1u;
    return 1;
}

static void pair684_snapshot_from_prep(void) {
    const Pair46Pre *pre = &prep46.pre;
    wipe46(&pair692Pending, sizeof(pair692Pending));
    pair692PendingValid = 0u;
    if (pre->ready != 1u || pre->rootBits != 2048u) return;
    pair692Pending.rootDerLen = pre->rootDerLen;
    pair692Pending.hostDerLen = pre->hostDerLen;
    pair692Pending.plen = pre->plen; pair692Pending.qlen = pre->qlen;
    pair692Pending.dpLen = pre->dpLen; pair692Pending.dqLen = pre->dqLen; pair692Pending.iqLen = pre->iqLen;
    pair692Pending.nlen = pre->nlen; pair692Pending.elen = pre->elen;
    pair692Pending.phoneCount = 0u;
    memcpy(pair692Pending.rootPriv, pre->rootPriv, sizeof(pre->rootPriv));
    memcpy(pair692Pending.rootPub, pre->rootPub, sizeof(pre->rootPub));
    memcpy(pair692Pending.rootDer, pre->rootDer, sizeof(pre->rootDer));
    memcpy(pair692Pending.hostDer, pre->hostDer, sizeof(pre->hostDer));
    pair692PendingValid = 1u;
}

static void pair684_commit_if_ready(Session20 *x) {
    if (!x) return;
    if (x->pairFastOk684 && pair692PendingValid) pair684_wipe_pending();
    if (x->pairOut684.ready != 1u) return;
    if (!pair692PendingValid) {
        wipe46(&x->pairOut684, sizeof(x->pairOut684));
        return;
    }
    U fmt = x->pairOut684.devPubFmt;
    U dplen = x->pairOut684.devPubDerLen;
    U dlen = x->pairOut684.devDerLen;
    const B *hid = pair684_uuid_ok(x->pairOut684.hostId) ? x->pairOut684.hostId : prep46.pre.hostId;
    const B *buid = pair684_uuid_ok(x->pairOut684.systemBuid) ? x->pairOut684.systemBuid : prep46.pre.systemBuid;
    if ((fmt == 1u || fmt == 2u) && dplen >= 64u && dplen <= sizeof(pair692Pending.phones[0].devPubDer) &&
        dlen >= 100u && dlen <= 1024u && pair684_uuid_ok(hid) && pair684_uuid_ok(buid)) {
        static Pair692Phone entry;
        wipe46(&entry, sizeof(entry));
        entry.devPubFmt = fmt;
        entry.devPubDerLen = dplen;
        entry.devDerLen = dlen;
        memcpy(entry.hostId, hid, sizeof(entry.hostId));
        memcpy(entry.systemBuid, buid, sizeof(entry.systemBuid));
        memcpy(entry.devPubDer, x->pairOut684.devPubDer, dplen);

        U cnt = pair692Pending.phoneCount;
        if (cnt > PAIR692_MAX_PHONES) cnt = PAIR692_MAX_PHONES;
        U match = cnt;
        for (U i = 0u; i < cnt; i++) {
            if (pair692Pending.phones[i].devPubFmt == fmt &&
                pair692Pending.phones[i].devPubDerLen == dplen &&
                prep46_equal(pair692Pending.phones[i].devPubDer, entry.devPubDer, dplen)) {
                match = i;
                break;
            }
        }
        U limit = (match < cnt) ? match : (cnt < PAIR692_MAX_PHONES ? cnt : PAIR692_MAX_PHONES - 1u);
        for (U i = limit; i > 0u; i--) {
            pair692Pending.phones[i] = pair692Pending.phones[i - 1u];
        }
        pair692Pending.phones[0] = entry;
        wipe46(&entry, sizeof(entry));
        if (match == cnt && cnt < PAIR692_MAX_PHONES) cnt++;
        pair692Pending.phoneCount = cnt;
        for (U i = cnt; i < PAIR692_MAX_PHONES; i++) {
            wipe46(&pair692Pending.phones[i], sizeof(pair692Pending.phones[i]));
        }
        pair692Pending.magic = PAIR692_MAGIC;
        pair692Pending.version = PAIR692_VERSION;
        pair692Pending.crc32 = pair692_body_crc(&pair692Pending);
        if (pair692_validate(&pair692Pending) && our_drive()) {
            int ok = 0;
            U (*moveFn)(const C *, const C *) = find(L"MoveFileW");
            U (*delFn)(const C *, const C *) = 0;
            U (*delFile)(const C *) = find(L"DeleteFileW");
            (void)delFn;
            if (moveFn && delFile) {
                if (pair692_write_verify(PAIR692_TMP, &pair692Pending)) {
                    (void)delFile(PAIR692_PATH);
                    ok = moveFn(PAIR692_TMP, PAIR692_PATH) && pair684_exists();
                }
                if (!ok) {
                    (void)pair692_zero_file(PAIR692_TMP, (U)sizeof(Pair692File));
                    (void)pair684_exists();
                }
            }
            if (ok) {
                pairWrote684 = 1u;
                pairSaved684 = 1u;
                if (vid680.ring && vid680.ring->magic == VID680_MAGIC) {
                    vid680.ring->cfg684.pair_wrote = 1u;
                    vid680.ring->cfg684.pair_saved = 1u;
                }
            }
        }
    }
    wipe46(&x->pairOut684, sizeof(x->pairOut684));
    pair684_wipe_pending();
}

static int pair684_forget(void) {
    pair684_wipe_pending();
    if (!our_drive()) return 0;
    int r1 = pair692_zero_file(PAIR692_PATH, (U)sizeof(Pair692File));
    int r2 = pair692_zero_file(PAIR692_TMP, (U)sizeof(Pair692File));
    int r3 = pair692_zero_file(PAIR684_PATH, (U)sizeof(Pair684File));
    int r4 = pair692_zero_file(PAIR684_TMP, (U)sizeof(Pair684File));
    if (!r1 || !r2 || !r3 || !r4) return 0;
    pairSaved684 = 0u;
    pairWiped684 = 1u;
    return 1;
}
#else
static void pair684_wipe_pending(void) {
    wipe46(&pair684Pending, sizeof(pair684Pending));
    pair684PendingValid = 0u;
}

static int pair684_exists(void) {
    static Pair684File tmp;
    int ok = our_drive() && pair684_read_file(PAIR684_PATH, &tmp) && pair684_validate(&tmp);
    wipe46(&tmp, sizeof(tmp));
    pairSaved684 = ok ? 1u : 0u;
    return ok;
}

/* Load saved PairRecord into prep46.pre (preserving already-loaded MFi identity fields)
   and generate a fresh 64-byte TLS random seed. Returns 1 if ready to skip PREPARE46. */
static int pair684_load_into_prep(void) {
    static Pair684File f;
    if (!our_drive() || !pair684_read_file(PAIR684_PATH, &f) || !pair684_validate(&f)) {
        wipe46(&f, sizeof(f));
        pairSaved684 = 0u;
        return 0;
    }
    if (!prep46_seed()) {
        wipe46(&f, sizeof(f));
        return 0;
    }
    Pair46Pre *pre = &prep46.pre;
    br_hmac_drbg_generate(&prep46.drbg, pre->tlsSeed, sizeof(pre->tlsSeed));
    wipe46(&prep46.drbg, sizeof(prep46.drbg));

    pre->rootBits = 2048u;
    pre->rootMs = 0u;
    pre->hostMs = 0u;
    pre->prepCertMs = 0u;
    pre->provErr = prepProvErr46;
    pre->rootDerLen = f.rootDerLen;
    pre->hostDerLen = f.hostDerLen;
    pre->plen = f.plen; pre->qlen = f.qlen;
    pre->dpLen = f.dpLen; pre->dqLen = f.dqLen; pre->iqLen = f.iqLen;
    pre->nlen = f.nlen; pre->elen = f.elen;
    memcpy(pre->rootPriv, f.rootPriv, sizeof(f.rootPriv));
    memcpy(pre->rootPub, f.rootPub, sizeof(f.rootPub));
    memcpy(pre->rootDer, f.rootDer, sizeof(f.rootDer));
    memcpy(pre->hostDer, f.hostDer, sizeof(f.hostDer));
    memcpy(pre->hostId, f.hostId, sizeof(f.hostId));
    memcpy(pre->systemBuid, f.systemBuid, sizeof(f.systemBuid));
    pre->pair684Cached = 1u;
    pre->devPubFmt684 = f.devPubFmt;
    pre->devPubDerLen684 = f.devPubDerLen;
    pre->devDerLen684 = f.devDerLen;
    memcpy(pre->devPubDer684, f.devPubDer, f.devPubDerLen);
    pre->ready = 1u;

    /* Retain copy in case IPUSB684.DLL falls back to re-pair and returns a new devPubDer. */
    pair684Pending = f;
    pair684PendingValid = 1u;
    wipe46(&f, sizeof(f));

    prepDone46 = 1u;
    prepFail46 = 0u;
    prepRootBits46 = 2048u;
    prepRootMs46 = 0u;
    prepHostMs46 = 0u;
    prepCertMs46 = 0u;
    prepRootDerLen46 = pre->rootDerLen;
    prepHostDerLen46 = pre->hostDerLen;
    pairSaved684 = 1u;
    return 1;
}

/* Snapshot freshly generated RSA root key & certs right after prep46_step2() succeeds. */
static void pair684_snapshot_from_prep(void) {
    const Pair46Pre *pre = &prep46.pre;
    wipe46(&pair684Pending, sizeof(pair684Pending));
    pair684PendingValid = 0u;
    if (pre->ready != 1u || pre->rootBits != 2048u) return;
    pair684Pending.rootDerLen = pre->rootDerLen;
    pair684Pending.hostDerLen = pre->hostDerLen;
    pair684Pending.plen = pre->plen; pair684Pending.qlen = pre->qlen;
    pair684Pending.dpLen = pre->dpLen; pair684Pending.dqLen = pre->dqLen; pair684Pending.iqLen = pre->iqLen;
    pair684Pending.nlen = pre->nlen; pair684Pending.elen = pre->elen;
    memcpy(pair684Pending.rootPriv, pre->rootPriv, sizeof(pre->rootPriv));
    memcpy(pair684Pending.rootPub, pre->rootPub, sizeof(pre->rootPub));
    memcpy(pair684Pending.rootDer, pre->rootDer, sizeof(pre->rootDer));
    memcpy(pair684Pending.hostDer, pre->hostDer, sizeof(pre->hostDer));
    memcpy(pair684Pending.hostId, pre->hostId, sizeof(pre->hostId));
    memcpy(pair684Pending.systemBuid, pre->systemBuid, sizeof(pre->systemBuid));
    pair684PendingValid = 1u;
}

static int pair684_zero_file(const C *path);

/* Stage, read back, then rename. Never truncate DAT after a failed TMP write. */
static void pair684_commit_if_ready(Session20 *x) {
    if (!x) return;
    if (x->pairFastOk684 && pair684PendingValid) pair684_wipe_pending();
    if (x->pairOut684.ready != 1u) return;
    if (!pair684PendingValid) {
        wipe46(&x->pairOut684, sizeof(x->pairOut684));
        return;
    }
    U fmt = x->pairOut684.devPubFmt;
    U dplen = x->pairOut684.devPubDerLen;
    U dlen = x->pairOut684.devDerLen;
    if ((fmt == 1u || fmt == 2u) && dplen >= 64u && dplen <= sizeof(pair684Pending.devPubDer) &&
        dlen >= 100u && dlen <= 1024u) {
        pair684Pending.devPubFmt = fmt;
        pair684Pending.devPubDerLen = dplen;
        pair684Pending.devDerLen = dlen;
        wipe46(pair684Pending.devPubDer, sizeof(pair684Pending.devPubDer));
        memcpy(pair684Pending.devPubDer, x->pairOut684.devPubDer, dplen);
        pair684Pending.magic = PAIR684_MAGIC;
        pair684Pending.version = PAIR684_VERSION;
        pair684Pending.crc32 = pair684_body_crc(&pair684Pending);
        if (pair684_validate(&pair684Pending) && our_drive()) {
            int ok = 0;
            U (*moveFn)(const C *, const C *) = find(L"MoveFileW");
            U (*delFn)(const C *) = find(L"DeleteFileW");
            if (moveFn && delFn) {
                if (pair684_write_verify(PAIR684_TMP, &pair684Pending)) {
                    (void)delFn(PAIR684_PATH);
                    ok = moveFn(PAIR684_TMP, PAIR684_PATH) && pair684_exists();
                }
                if (!ok) {
                    (void)pair684_zero_file(PAIR684_TMP);
                    (void)pair684_exists();
                }
            }
            if (ok) {
                pairWrote684 = 1u;
                pairSaved684 = 1u;
                if (vid680.ring && vid680.ring->magic == VID680_MAGIC) {
                    vid680.ring->cfg684.pair_wrote = 1u;
                    vid680.ring->cfg684.pair_saved = 1u;
                }
            }
        }
    }
    wipe46(&x->pairOut684, sizeof(x->pairOut684));
    pair684_wipe_pending();
}

static int pair684_zero_file(const C *path) {
    U fd = CreateFileW(path, 0x40000000u, 0, 0, 3u, 0x80u, 0); /* OPEN_EXISTING */
    if (fd != BAD) {
        static B zeros[512];
        U rem = (U)sizeof(Pair684File);
        while (rem > 0u) {
            U chunk = rem > sizeof(zeros) ? (U)sizeof(zeros) : rem;
            U n = 0u;
            if (!WriteFile(fd, zeros, chunk, &n, 0) || !n) break;
            rem -= n;
        }
        (void)CloseHandle(fd);
    }
    U (*delFn)(const C *) = find(L"DeleteFileW");
    if (delFn && delFn(path)) return 1;
    return delFn && GetLastError() == 2u; /* ERROR_FILE_NOT_FOUND */
}

static int pair684_forget(void) {
    pair684_wipe_pending();
    if (!our_drive()) return 0;
    int removed = pair684_zero_file(PAIR684_PATH);
    int temp_removed = pair684_zero_file(PAIR684_TMP);
    if (!removed || !temp_removed) return 0;
    pairSaved684 = 0u;
    pairWiped684 = 1u;
    return 1;
}
#endif

#endif
