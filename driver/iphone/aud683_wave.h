#ifndef AUD683_WAVE_H
#define AUD683_WAVE_H

/* Isolated WinCE 6 user-mode waveOut audio playback thread for 6.83 wired CarPlay LPCM.
   Runs ONLY inside IPSD683.EXE (never inside device.exe / IPUSB683.DLL).
   Any audio device error sets cfg683.waveOpenErr and cleanly exits only the audio thread
   without ever affecting video rendering or touch input. */

#include "../../net633/aud683_ring.h"

#define AUD683_OUT_RATE    44100u
#ifdef NEXT689
#define AUD683_BUF_COUNT   12u
#else
#define AUD683_BUF_COUNT   6u
#endif
#define AUD683_BUF_FRAMES  1024u
#define AUD683_BUF_BYTES   (AUD683_BUF_FRAMES * 4u) /* 16-bit stereo */
#define AUD683_DUCK_TAIL   11025u                   /* ~250 ms tail at 44.1 kHz */

typedef struct {
    void *data;
    U size, recorded, user;
    volatile U flags;
    U loops, next, reserved;
} WaveHdr683;

typedef U (*FnWaveOpen683)(U *, U, void *, U, U, U);
typedef U (*FnWaveBuf683)(U, WaveHdr683 *, U);
typedef U (*FnWaveDev683)(U);
typedef U (*FnAudCreateThread683)(void *, U, U (*)(void *), void *, U, U *);

static struct {
    U map;
    AudRing683 *ring;
    U thread;
    volatile U stop;
    volatile U failed;
    volatile U opened;
    U hwo;
#ifdef NEXT688
    U outRate;
    U invOutRateQ28;
#endif
    U wfx[5];
    WaveHdr683 hdrs[AUD683_BUF_COUNT];
    B bufs[AUD683_BUF_COUNT][AUD683_BUF_BYTES];

    /* Per-channel streaming resampler state (ch 0 = media, ch 1 = prompt). */
    short curBuf[2][AUD683_SLOT_CAP / 2u];
    U curFrames[2], curPos[2], curRate[2], curCh[2];
    int prevL[2], prevR[2];
    U frac[2];
    U duckHold;

    FnWaveOpen683 waveOpen;
    FnWaveBuf683 wavePrepare;
    FnWaveBuf683 waveWrite;
    FnWaveBuf683 waveUnprepare;
    FnWaveDev683 waveReset;
    FnWaveDev683 waveClose;
    void (*sleepFn)(U);
} aud683;

static inline int aud683_clamp16(int v) {
    if (v > 32767) return 32767;
    if (v < -32768) return -32768;
    return v;
}

static int aud683_pop_slot(U ch_idx) {
    AudRing683 *r = aud683.ring;
    if (!r || r->magic != AUD683_MAGIC) return 0;
    AudChanHdr683 *h = &r->ch[ch_idx];
    U rd = h->rd_seq;
    U wr = h->wr_seq;
    if (rd == wr) return 0;
    aud683_barrier();
    U cap = (ch_idx == AUD683_MEDIA) ? AUD683_MEDIA_SLOTS : AUD683_PROMPT_SLOTS;
    AudSlot683 *sl = (ch_idx == AUD683_MEDIA) ? &r->media[rd & (cap - 1u)] : &r->prompt[rd & (cap - 1u)];
    U bytes = sl->len;
    U rate = sl->rate;
    U ch = sl->channels;
    if (bytes == 0u || bytes > AUD683_SLOT_CAP || (ch != 1u && ch != 2u) || rate < 8000u || rate > 48000u) {
        aud683_barrier();
        h->rd_seq = rd + 1u;
        return 0;
    }
    U sample_bytes = bytes & ~(ch * 2u - 1u);
    if (sample_bytes == 0u) {
        aud683_barrier();
        h->rd_seq = rd + 1u;
        return 0;
    }
    vid680_fast_copy((B *)aud683.curBuf[ch_idx], sl->data, sample_bytes);
    aud683_barrier();
    h->rd_seq = rd + 1u;
    aud683.curFrames[ch_idx] = sample_bytes / (ch * 2u);
    aud683.curPos[ch_idx] = 0u;
    aud683.curRate[ch_idx] = rate;
    aud683.curCh[ch_idx] = ch;
    return 1;
}

static int aud683_next_stereo(U ch_idx, int *outL, int *outR) {
    while (aud683.curPos[ch_idx] >= aud683.curFrames[ch_idx]) {
        if (!aud683_pop_slot(ch_idx)) return 0;
    }
    U rate = aud683.curRate[ch_idx];
    U ch = aud683.curCh[ch_idx];
#ifdef NEXT688
    U outRate = aud683.outRate ? aud683.outRate : AUD683_OUT_RATE;
    U invQ28 = aud683.invOutRateQ28 ? aud683.invOutRateQ28 : 6087u;
    if (rate == outRate) {
        U p = aud683.curPos[ch_idx]++;
        int l = aud683.curBuf[ch_idx][p * ch];
        int r = (ch > 1u) ? aud683.curBuf[ch_idx][p * ch + 1u] : l;
        aud683.prevL[ch_idx] = l;
        aud683.prevR[ch_idx] = r;
        aud683.frac[ch_idx] = 0u;
        *outL = l;
        *outR = r;
        return 1;
    }
    /* Division-free fixed-point linear interpolation: step = rate / outRate. */
    while (aud683.frac[ch_idx] >= outRate) {
        U p = aud683.curPos[ch_idx]++;
        int l = aud683.curBuf[ch_idx][p * ch];
        int r = (ch > 1u) ? aud683.curBuf[ch_idx][p * ch + 1u] : l;
        aud683.prevL[ch_idx] = l;
        aud683.prevR[ch_idx] = r;
        aud683.frac[ch_idx] -= outRate;
        if (aud683.curPos[ch_idx] >= aud683.curFrames[ch_idx]) {
            if (!aud683_pop_slot(ch_idx)) {
                *outL = aud683.prevL[ch_idx];
                *outR = aud683.prevR[ch_idx];
                return 1;
            }
            ch = aud683.curCh[ch_idx];
            rate = aud683.curRate[ch_idx];
        }
    }
    {
        U p = aud683.curPos[ch_idx];
        int l1 = aud683.curBuf[ch_idx][p * ch];
        int r1 = (ch > 1u) ? aud683.curBuf[ch_idx][p * ch + 1u] : l1;
        int q = (int)((aud683.frac[ch_idx] * invQ28) >> 14);
        *outL = aud683.prevL[ch_idx] + (((l1 - aud683.prevL[ch_idx]) * q) >> 14);
        *outR = aud683.prevR[ch_idx] + (((r1 - aud683.prevR[ch_idx]) * q) >> 14);
        aud683.frac[ch_idx] += rate;
    }
    return 1;
#else
    if (rate == AUD683_OUT_RATE) {
        U p = aud683.curPos[ch_idx]++;
        int l = aud683.curBuf[ch_idx][p * ch];
        int r = (ch > 1u) ? aud683.curBuf[ch_idx][p * ch + 1u] : l;
        aud683.prevL[ch_idx] = l;
        aud683.prevR[ch_idx] = r;
        aud683.frac[ch_idx] = 0u;
        *outL = l;
        *outR = r;
        return 1;
    }
    /* Fixed-point linear interpolation: step = rate / 44100 per output frame. */
    while (aud683.frac[ch_idx] >= AUD683_OUT_RATE) {
        U p = aud683.curPos[ch_idx]++;
        int l = aud683.curBuf[ch_idx][p * ch];
        int r = (ch > 1u) ? aud683.curBuf[ch_idx][p * ch + 1u] : l;
        aud683.prevL[ch_idx] = l;
        aud683.prevR[ch_idx] = r;
        aud683.frac[ch_idx] -= AUD683_OUT_RATE;
        if (aud683.curPos[ch_idx] >= aud683.curFrames[ch_idx]) {
            if (!aud683_pop_slot(ch_idx)) {
                *outL = aud683.prevL[ch_idx];
                *outR = aud683.prevR[ch_idx];
                return 1;
            }
            ch = aud683.curCh[ch_idx];
            rate = aud683.curRate[ch_idx];
        }
    }
    {
        U p = aud683.curPos[ch_idx];
        int l1 = aud683.curBuf[ch_idx][p * ch];
        int r1 = (ch > 1u) ? aud683.curBuf[ch_idx][p * ch + 1u] : l1;
        int q = (int)((aud683.frac[ch_idx] << 14) / AUD683_OUT_RATE);
        *outL = aud683.prevL[ch_idx] + (((l1 - aud683.prevL[ch_idx]) * q) >> 14);
        *outR = aud683.prevR[ch_idx] + (((r1 - aud683.prevR[ch_idx]) * q) >> 14);
        aud683.frac[ch_idx] += rate;
    }
    return 1;
#endif
}

/* Pure-C mixer helper (also exercised directly by ARMv4T unit tests).
   Ducks media to 25% while prompt audio is active (or within AUD683_DUCK_TAIL frames). */
static U aud683_mix_block(short *out_stereo_le, U max_frames, U *out_duck_events) {
    U produced = 0u, ducks = 0u;
    U prev_duck = aud683.duckHold;
    for (U i = 0u; i < max_frames; i++) {
        int ml = 0, mr = 0, pl = 0, pr = 0;
        int has_m = aud683_next_stereo(AUD683_MEDIA, &ml, &mr);
        int has_p = aud683_next_stereo(AUD683_PROMPT, &pl, &pr);
        if (!has_m && !has_p) break;
        if (has_p) {
            if (prev_duck == 0u) ducks++;
            aud683.duckHold = AUD683_DUCK_TAIL;
            prev_duck = AUD683_DUCK_TAIL;
        } else if (aud683.duckHold > 0u) {
            aud683.duckHold--;
            prev_duck = aud683.duckHold;
        }
        if (aud683.duckHold > 0u) {
            ml >>= 2;
            mr >>= 2;
        }
        out_stereo_le[i * 2u]      = (short)aud683_clamp16(ml + pl);
        out_stereo_le[i * 2u + 1u] = (short)aud683_clamp16(mr + pr);
        produced++;
    }
    if (out_duck_events) *out_duck_events += ducks;
    return produced;
}

static void aud683_close_device(void) {
    if (!aud683.hwo) return;
    if (aud683.waveReset) aud683.waveReset(aud683.hwo);
    if (aud683.waveUnprepare) {
        for (U i = 0u; i < AUD683_BUF_COUNT; i++) {
            if (aud683.hdrs[i].flags & 2u) { /* WHDR_PREPARED */
                aud683.waveUnprepare(aud683.hwo, &aud683.hdrs[i], sizeof(WaveHdr683));
            }
        }
    }
    if (aud683.waveClose) aud683.waveClose(aud683.hwo);
    aud683.hwo = 0u;
    aud683.opened = 0u;
}

static int aud683_open_device(void) {
    if (aud683.hwo) return 1;
    if (!aud683.waveOpen || !aud683.wavePrepare || !aud683.waveWrite ||
        !aud683.waveUnprepare || !aud683.waveReset || !aud683.waveClose) {
        if (vid680.ring) vid680.ring->cfg683.waveOpenErr = 127u;
        aud683.failed = 1u;
        return 0;
    }
#ifdef NEXT688
    /* Prefer native 48 kHz (zero resampling for wired CarPlay); fall back to 44.1 kHz. */
    static const U try_rates[2] = { 48000u, 44100u };
    U dev = 0u, rc = 1u, chosen = 0u;
    for (U ri = 0u; ri < 2u; ri++) {
        U sr = try_rates[ri];
        aud683.wfx[0] = 0x00020001u;
        aud683.wfx[1] = sr;
        aud683.wfx[2] = sr * 4u;
        aud683.wfx[3] = 0x00100004u;
        aud683.wfx[4] = 0u;
        rc = aud683.waveOpen(&dev, 0u, aud683.wfx, 0u, 0u, 0u);
        if (rc != 0u) rc = aud683.waveOpen(&dev, 0xffffffffu, aud683.wfx, 0u, 0u, 0u);
        if (rc == 0u && dev) { chosen = sr; break; }
    }
    if (rc != 0u || !dev) {
        if (vid680.ring) vid680.ring->cfg683.waveOpenErr = rc ? rc : 1u;
        aud683.failed = 1u;
        return 0;
    }
    aud683.outRate = chosen;
    aud683.invOutRateQ28 = (chosen == 48000u) ? 5592u : 6087u;
    if (vid680.ring && vid680.ring->magic == VID680_MAGIC) {
        vid680.ring->cfg688.wave_out_rate = chosen;
    }
#else
    /* WAVEFORMATEX: PCM (1), 2 ch, 44100 Hz, 176400 B/s, blockAlign 4, 16-bit */
    aud683.wfx[0] = 0x00020001u;
    aud683.wfx[1] = AUD683_OUT_RATE;
    aud683.wfx[2] = AUD683_OUT_RATE * 4u;
    aud683.wfx[3] = 0x00100004u;
    aud683.wfx[4] = 0u;
    U dev = 0u;
    U rc = aud683.waveOpen(&dev, 0u, aud683.wfx, 0u, 0u, 0u);
    if (rc != 0u) rc = aud683.waveOpen(&dev, 0xffffffffu, aud683.wfx, 0u, 0u, 0u);
    if (rc != 0u || !dev) {
        if (vid680.ring) vid680.ring->cfg683.waveOpenErr = rc ? rc : 1u;
        aud683.failed = 1u;
        return 0;
    }
#endif
    aud683.hwo = dev;
    for (U i = 0u; i < AUD683_BUF_COUNT; i++) {
        vid680_wipe_mem(&aud683.hdrs[i], sizeof(WaveHdr683));
        aud683.hdrs[i].data = aud683.bufs[i];
        aud683.hdrs[i].size = AUD683_BUF_BYTES;
#ifdef NEXT693
        /* 6.93: one-time waveOutPrepareHeader across the fixed buffer pool at device open. */
        U prc = aud683.wavePrepare(aud683.hwo, &aud683.hdrs[i], sizeof(WaveHdr683));
        if (prc != 0u) {
            if (vid680.ring) vid680.ring->cfg683.waveOpenErr = prc;
            aud683_close_device();
            aud683.failed = 1u;
            return 0;
        }
        aud683.hdrs[i].flags |= 1u; /* WHDR_DONE: slot is prepared and free to fill */
#else
        aud683.hdrs[i].flags = 1u; /* mark free until prepared */
#endif
    }
    aud683.opened = 1u;
    if (vid680.ring) vid680.ring->cfg683.waveOpenOk = 1u;
    return 1;
}

#ifdef NEXT693
/* Estimate total buffered output frames across current resampler buffer + shared ring. */
static U aud683_avail_frames_ch(AudRing683 *r, U ch_idx) {
    U total = (aud683.curPos[ch_idx] < aud683.curFrames[ch_idx]) ?
              (aud683.curFrames[ch_idx] - aud683.curPos[ch_idx]) : 0u;
    AudChanHdr683 *h = &r->ch[ch_idx];
    U rd = h->rd_seq, wr = h->wr_seq;
    U cap = (ch_idx == AUD683_MEDIA) ? AUD683_MEDIA_SLOTS : AUD683_PROMPT_SLOTS;
    AudSlot683 *slots = (ch_idx == AUD683_MEDIA) ? r->media : r->prompt;
    U n = (U)(wr - rd);
    if (n > cap) n = cap;
    for (U i = 0u; i < n && total < AUD683_BUF_FRAMES * 6u; i++) {
        AudSlot683 *sl = &slots[(rd + i) & (cap - 1u)];
        U ch = sl->channels;
        if (ch == 1u || ch == 2u) {
            total += sl->len / (ch * 2u);
        }
    }
    return total;
}
static U aud683_avail_frames(AudRing683 *r) {
    U m = aud683_avail_frames_ch(r, AUD683_MEDIA);
    U p = aud683_avail_frames_ch(r, AUD683_PROMPT);
    return (m >= p) ? m : p;
}
#endif

static U aud683_thread_proc(void *arg) {
    U next_buf = 0u;
#ifdef NEXT693
    U primed = 0u;
    U wait_ms = 0u;
#endif
    (void)arg;
    while (!aud683.stop && !aud683.failed) {
        AudRing683 *r = aud683.ring;
        if (!r || r->magic != AUD683_MAGIC || r->stop_flag) break;
        U enabled = (vid680.ring && vid680.ring->magic == VID680_MAGIC) ?
                    vid680.ring->cfg683.audioEnabled : r->audio_enabled;
        if (!enabled) {
            /* Drain silently when muted so ring stays fresh without lagging on unmute. */
            while (aud683_pop_slot(AUD683_MEDIA)) {}
            while (aud683_pop_slot(AUD683_PROMPT)) {}
            aud683.curFrames[0] = aud683.curPos[0] = 0u;
            aud683.curFrames[1] = aud683.curPos[1] = 0u;
            if (aud683.hwo) aud683_close_device();
#ifdef NEXT693
            primed = 0u;
            wait_ms = 0u;
#endif
            if (aud683.sleepFn) aud683.sleepFn(20u);
            continue;
        }
        U have_data = (aud683.curPos[0] < aud683.curFrames[0]) ||
                      (aud683.curPos[1] < aud683.curFrames[1]) ||
                      (r->ch[0].wr_seq != r->ch[0].rd_seq) ||
                      (r->ch[1].wr_seq != r->ch[1].rd_seq);
        if (!have_data) {
#ifdef NEXT693
            if (primed) {
                U in_flight = 0u;
                for (U bi = 0u; bi < AUD683_BUF_COUNT; bi++) {
                    if (!(aud683.hdrs[bi].flags & 1u)) { in_flight = 1u; break; }
                }
                if (!in_flight) primed = 0u;
            }
            wait_ms = 0u;
#endif
            if (aud683.sleepFn) aud683.sleepFn(10u);
            continue;
        }
        if (!aud683.hwo && !aud683_open_device()) break;
#ifdef NEXT693
        /* 6.93: pre-buffer ~64-85 ms (4x1024=85.3ms @48kHz, 3x1024=69.7ms @44.1kHz) before
           starting playback, and coalesce packets into full 1024-frame blocks (~21 ms) rather
           than writing 7.3 ms micro-fragments. */
        {
            U prebuf_frames = ((aud683.outRate == 48000u) ? 4u : 3u) * AUD683_BUF_FRAMES;
            U avail = aud683_avail_frames(r);
            if (!primed) {
                if (avail < prebuf_frames && wait_ms < 120u) {
                    if (aud683.sleepFn) aud683.sleepFn(5u);
                    wait_ms += 5u;
                    continue;
                }
                primed = 1u;
                wait_ms = 0u;
            } else if (avail < AUD683_BUF_FRAMES && wait_ms < 30u) {
                if (aud683.sleepFn) aud683.sleepFn(5u);
                wait_ms += 5u;
                continue;
            } else {
                wait_ms = 0u;
            }
        }
#endif
        WaveHdr683 *wh = &aud683.hdrs[next_buf];
        if (!(wh->flags & 1u)) { /* WHDR_DONE == 1 */
            if (aud683.sleepFn) aud683.sleepFn(5u);
            continue;
        }
#ifndef NEXT693
        if (wh->flags & 2u) {
            (void)aud683.waveUnprepare(aud683.hwo, wh, sizeof(WaveHdr683));
        }
#endif
        U ducks = 0u;
        U frames = aud683_mix_block((short *)aud683.bufs[next_buf], AUD683_BUF_FRAMES, &ducks);
        if (ducks && vid680.ring) vid680.ring->cfg683.audDuckEvents += ducks;
        if (frames == 0u) {
            if (vid680.ring) vid680.ring->cfg683.waveUnderruns++;
#ifdef NEXT693
            primed = 0u;
#endif
            if (aud683.sleepFn) aud683.sleepFn(5u);
            continue;
        }
#ifdef NEXT693
        wh->size = frames * 4u;
        wh->flags &= ~1u; /* clear WHDR_DONE while keeping WHDR_PREPARED (2u) intact */
        U wrc = aud683.waveWrite(aud683.hwo, wh, sizeof(WaveHdr683));
        if (wrc != 0u) {
            if (vid680.ring) vid680.ring->cfg683.waveOpenErr = wrc;
            aud683.failed = 1u;
            break;
        }
#else
        wh->data = aud683.bufs[next_buf];
        wh->size = frames * 4u;
        wh->recorded = wh->user = wh->loops = wh->next = wh->reserved = 0u;
        wh->flags = 0u;
        U prc = aud683.wavePrepare(aud683.hwo, wh, sizeof(WaveHdr683));
        if (prc != 0u) {
            if (vid680.ring) vid680.ring->cfg683.waveOpenErr = prc;
            aud683.failed = 1u;
            break;
        }
        U wrc = aud683.waveWrite(aud683.hwo, wh, sizeof(WaveHdr683));
        if (wrc != 0u) {
            (void)aud683.waveUnprepare(aud683.hwo, wh, sizeof(WaveHdr683));
            if (vid680.ring) vid680.ring->cfg683.waveOpenErr = wrc;
            aud683.failed = 1u;
            break;
        }
#endif
        if (vid680.ring) vid680.ring->cfg683.waveBufsOut++;
        next_buf = (next_buf + 1u) % AUD683_BUF_COUNT;
    }
    aud683_close_device();
    return 0u;
}

static int aud683_open_ring(U enabled) {
    vid680_wipe_mem(&aud683, sizeof(aud683));
    aud683.map = CreateFileMappingW(BAD, 0, 4u, 0, sizeof(AudRing683), AUD683_MAP);
    if (!aud683.map) return 0;
    aud683.ring = (AudRing683 *)MapViewOfFile(aud683.map, 2u, 0, 0, sizeof(AudRing683));
    if (!aud683.ring) {
        CloseHandle(aud683.map);
        aud683.map = 0u;
        return 0;
    }
    aud683_wipe_mem(aud683.ring, sizeof(AudRing683));
    aud683.ring->audio_enabled = enabled ? 1u : 0u;
    aud683_barrier();
    aud683.ring->magic = AUD683_MAGIC;
    aud683_barrier();
    return 1;
}

static void aud683_start_worker(void) {
    if (!aud683.ring || aud683.thread) return;
    U lib = GetModuleHandleW(L"coredll.dll");
    if (!lib) return;
    aud683.waveOpen      = (FnWaveOpen683)GetProcAddressW(lib, L"waveOutOpen");
    aud683.wavePrepare   = (FnWaveBuf683)GetProcAddressW(lib, L"waveOutPrepareHeader");
    aud683.waveWrite     = (FnWaveBuf683)GetProcAddressW(lib, L"waveOutWrite");
    aud683.waveUnprepare = (FnWaveBuf683)GetProcAddressW(lib, L"waveOutUnprepareHeader");
    aud683.waveReset     = (FnWaveDev683)GetProcAddressW(lib, L"waveOutReset");
    aud683.waveClose     = (FnWaveDev683)GetProcAddressW(lib, L"waveOutClose");
    aud683.sleepFn       = (void (*)(U))GetProcAddressW(lib, L"Sleep");
    FnAudCreateThread683 createTh = (FnAudCreateThread683)GetProcAddressW(lib, L"CreateThread");
    if (!createTh || !aud683.sleepFn || !aud683.waveOpen) return;
    aud683.stop = 0u;
    aud683.failed = 0u;
    aud683.thread = createTh(0, 0, aud683_thread_proc, 0, 0, 0);
#ifdef NEXT684
    if (aud683.thread) {
        typedef int (*FnCeSetPrio684)(U, int);
        FnCeSetPrio684 setPrio = (FnCeSetPrio684)GetProcAddressW(lib, L"CeSetThreadPriority");
#ifdef NEXT689
        U ok = (setPrio && setPrio(aud683.thread, 249)) ? 1u : 0u;
#else
        U ok = (setPrio && setPrio(aud683.thread, 250)) ? 1u : 0u;
#endif
        if (vid680.ring && vid680.ring->magic == VID680_MAGIC) {
            vid680.ring->cfg684.aud_prio_ok = ok;
        }
    }
#endif
}

static void aud683_stop(void) {
    aud683.stop = 1u;
    if (aud683.ring) {
        aud683.ring->stop_flag = 1u;
        aud683_barrier();
    }
    if (aud683.thread) {
        (void)WaitForSingleObject(aud683.thread, 3000u);
        CloseHandle(aud683.thread);
        aud683.thread = 0u;
    }
    aud683_close_device();
    aud683_wipe_mem(aud683.bufs, sizeof(aud683.bufs));
    aud683_wipe_mem(aud683.curBuf, sizeof(aud683.curBuf));
    if (aud683.ring) {
        aud683_wipe_payloads(aud683.ring);
        UnmapViewOfFile(aud683.ring);
        aud683.ring = 0;
    }
    if (aud683.map) {
        CloseHandle(aud683.map);
        aud683.map = 0u;
    }
}

#ifdef NEXT688
static U aud688BeepCount, aud688BeepLastErr, aud688BeepLastRate;
static short aud688BeepBuf[24000u * 2u]; /* 0.5 s stereo at 48 kHz max (96 KB BSS) */

/* Standalone speaker test chime for Settings (runs only outside active CarPlay session).
   Uses integer triangle wave (zero float, zero division). Returns opened sample rate or 0. */
static U aud688_test_beep(void) {
    U lib = GetModuleHandleW(L"coredll.dll");
    if (!lib) { aud688BeepLastErr = 127u; return 0u; }
    FnWaveOpen683 wOpen = (FnWaveOpen683)GetProcAddressW(lib, L"waveOutOpen");
    FnWaveBuf683 wPrep  = (FnWaveBuf683)GetProcAddressW(lib, L"waveOutPrepareHeader");
    FnWaveBuf683 wWrite = (FnWaveBuf683)GetProcAddressW(lib, L"waveOutWrite");
    FnWaveBuf683 wUnpr  = (FnWaveBuf683)GetProcAddressW(lib, L"waveOutUnprepareHeader");
    FnWaveDev683 wReset = (FnWaveDev683)GetProcAddressW(lib, L"waveOutReset");
    FnWaveDev683 wClose = (FnWaveDev683)GetProcAddressW(lib, L"waveOutClose");
    void (*sleepFn)(U)  = (void (*)(U))GetProcAddressW(lib, L"Sleep");
    if (!wOpen || !wPrep || !wWrite || !wUnpr || !wReset || !wClose || !sleepFn) {
        aud688BeepLastErr = 127u;
        return 0u;
    }
    if (aud683.hwo) { aud688BeepLastErr = 16u; return 0u; }

    static const U try_rates[2] = { 48000u, 44100u };
    U dev = 0u, rc = 1u, sr = 0u, wfx[5];
    for (U ri = 0u; ri < 2u; ri++) {
        U r = try_rates[ri];
        wfx[0] = 0x00020001u;
        wfx[1] = r;
        wfx[2] = r * 4u;
        wfx[3] = 0x00100004u;
        wfx[4] = 0u;
        rc = wOpen(&dev, 0u, wfx, 0u, 0u, 0u);
        if (rc != 0u) rc = wOpen(&dev, 0xffffffffu, wfx, 0u, 0u, 0u);
        if (rc == 0u && dev) { sr = r; break; }
    }
    if (rc != 0u || !dev || !sr) {
        aud688BeepLastErr = rc ? rc : 1u;
        return 0u;
    }
    /* Two-tone chime: ~440 Hz then ~660 Hz, 25% FS (~8000), 0.5 s total. */
    U total_frames = sr >> 1;
    U half = total_frames >> 1;
    U step1 = (sr == 48000u) ? 39321600u : 42800000u; /* ~440 Hz in 32-bit phase */
    U step2 = (sr == 48000u) ? 58982400u : 64200000u; /* ~660 Hz in 32-bit phase */
    U phase = 0u;
    for (U i = 0u; i < total_frames; i++) {
        phase += (i < half) ? step1 : step2;
        int tri = (int)((phase >> 17) & 0x3fffu) - 8192;
        if (phase & 0x80000000u) tri = -tri;
        short s = (short)tri; /* symmetric +/- 8192 */
        aud688BeepBuf[i * 2u] = s;
        aud688BeepBuf[i * 2u + 1u] = s;
    }
    WaveHdr683 hdr;
    vid680_wipe_mem(&hdr, sizeof(hdr));
    hdr.data = aud688BeepBuf;
    hdr.size = total_frames * 4u;
    U prc = wPrep(dev, &hdr, sizeof(hdr));
    if (prc != 0u) {
        wClose(dev);
        aud688BeepLastErr = prc;
        return 0u;
    }
    U wrc = wWrite(dev, &hdr, sizeof(hdr));
    if (wrc != 0u) {
        wUnpr(dev, &hdr, sizeof(hdr));
        wClose(dev);
        aud688BeepLastErr = wrc;
        return 0u;
    }
    for (U wait = 0u; wait < 120u && !(hdr.flags & 1u); wait++) {
        sleepFn(10u);
    }
    wReset(dev);
    wUnpr(dev, &hdr, sizeof(hdr));
    wClose(dev);
    aud688BeepCount++;
    aud688BeepLastErr = 0u;
    aud688BeepLastRate = sr;
    return sr;
}
#endif

#endif
