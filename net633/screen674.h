/* 6.74 Passive screen-channel outer-header metadata observer (R1).
 * Strict O(1) state, zero dynamic allocation, zero payload retention.
 * Byte conservation invariant:
 *   RxBytes == CompleteWireBytes + PartialBytes + UnclassifiedBytes
 */
#ifndef CEPROBE_SCREEN674_H
#define CEPROBE_SCREEN674_H

#include "screen674_fields.h"
#include <string.h>

#define SCR674_HDR_LEN 128u
#define SCR674_MAX_BODY (8u * 1024u * 1024u)
#define SCR674_TEN_SEC_MS 10000u

typedef struct {
    unsigned st[SCREEN674_COUNT];
    const void *activePcb;
    unsigned char hdr5[5];
    unsigned hdrHave;
    unsigned inBody;
    unsigned bodyOp;
    unsigned bodyExpected;
    unsigned bodyHave;
    unsigned connUnclassified;
    unsigned acceptClock;
    unsigned tenSecCaptured;
} Screen674State;

static void scr674_reset_state(Screen674State *s) {
    memset(s, 0, sizeof(*s));
}

static int scr674_is_multi(const Screen674State *s) {
    return s->st[S674_Reconnects] > 0u || s->st[S674_ConcurrentAccepts] > 0u;
}

static void scr674_clear_multi_timing(Screen674State *s) {
    s->tenSecCaptured = 0u;
    s->st[S674_StateAt10s] = SCR674_ST10_NOT_REACHED;
    s->st[S674_TimeFlags] &= ~(SCR674_TF_FIRST_RX | SCR674_TF_LAST_RX |
                               SCR674_TF_FIRST_CFG | SCR674_TF_FIRST_CAND |
                               SCR674_TF_STOP | SCR674_TF_TEN_SEC);
    s->st[S674_FirstRxRelMs] = 0u;
    s->st[S674_LastRxRelMs] = 0u;
    s->st[S674_FirstCfgRelMs] = 0u;
    s->st[S674_FirstCandRelMs] = 0u;
    s->st[S674_StopRelMs] = 0u;
}

static unsigned scr674_classify_snapshot(const Screen674State *s) {
    if (s->st[S674_VideoCandMsgs] > 0u) return SCR674_ST10_VIDEO_CAND;
    if (s->st[S674_RxBytes] == 0u) return SCR674_ST10_NO_BYTES;
    if (s->st[S674_UnclassifiedBytes] > 0u || s->st[S674_PartialBytes] > 0u ||
        s->st[S674_EmptyVideoMsgs] > 0u || s->st[S674_NonEmptyKeepaliveMsgs] > 0u ||
        s->st[S674_UnknownOpMsgs] > 0u) {
        return SCR674_ST10_INCOMPLETE_OR_OTHER;
    }
    if (s->st[S674_ConfigMsgs] > 0u) return SCR674_ST10_CONFIG_NO_VIDEO;
    if (s->st[S674_KeepaliveMsgs] > 0u) return SCR674_ST10_KEEPALIVE_ONLY;
    return SCR674_ST10_INCOMPLETE_OR_OTHER;
}

static void scr674_check_10s(Screen674State *s, unsigned now_ms) {
    if (!s->activePcb || !(s->st[S674_TimeFlags] & SCR674_TF_ACCEPT) ||
        scr674_is_multi(s) || s->tenSecCaptured) {
        return;
    }
    if (now_ms - s->acceptClock >= SCR674_TEN_SEC_MS) {
        s->tenSecCaptured = 1u;
        s->st[S674_TimeFlags] |= SCR674_TF_TEN_SEC;
        s->st[S674_StateAt10s] = scr674_classify_snapshot(s);
    }
}

static void scr674_freeze_stop_time(Screen674State *s, unsigned now_ms) {
    if (!scr674_is_multi(s) && (s->st[S674_TimeFlags] & SCR674_TF_ACCEPT) &&
        !(s->st[S674_TimeFlags] & SCR674_TF_STOP)) {
        s->st[S674_StopRelMs] = now_ms - s->acceptClock;
        s->st[S674_TimeFlags] |= SCR674_TF_STOP;
    }
}

static void scr674_on_accept(Screen674State *s, const void *pcb, unsigned now_ms) {
    s->st[S674_Accepts]++;
    if (!(s->st[S674_TimeFlags] & SCR674_TF_ACCEPT)) {
        s->acceptClock = now_ms;
        s->st[S674_AcceptMs] = now_ms;
        s->st[S674_TimeFlags] |= SCR674_TF_ACCEPT;
    }
    if (s->activePcb != 0) {
        s->st[S674_ConcurrentAccepts]++;
        scr674_clear_multi_timing(s);
        return;
    }
    if (s->st[S674_Accepts] > 1u) {
        s->st[S674_Reconnects]++;
        scr674_clear_multi_timing(s);
    }
    s->activePcb = pcb;
    s->hdrHave = 0u;
    s->inBody = 0u;
    s->bodyOp = 0u;
    s->bodyExpected = 0u;
    s->bodyHave = 0u;
    s->connUnclassified = 0u;
    s->st[S674_PartialKind] = 0u;
    s->st[S674_PartialHdrBytes] = 0u;
    s->st[S674_PartialBodyBytes] = 0u;
    s->st[S674_PartialExpected] = 0u;
    memset(s->hdr5, 0, sizeof(s->hdr5));
}

static void scr674_on_segment(Screen674State *s, const void *pcb,
                              const unsigned char *buf, unsigned len, unsigned now_ms) {
    if (!len) return;
    scr674_check_10s(s, now_ms);
    s->st[S674_RxBytes] += len;
    if (!scr674_is_multi(s) && (s->st[S674_TimeFlags] & SCR674_TF_ACCEPT)) {
        unsigned rel = now_ms - s->acceptClock;
        if (!(s->st[S674_TimeFlags] & SCR674_TF_FIRST_RX)) {
            s->st[S674_FirstRxRelMs] = rel;
            s->st[S674_TimeFlags] |= SCR674_TF_FIRST_RX;
        }
        s->st[S674_LastRxRelMs] = rel;
        s->st[S674_TimeFlags] |= SCR674_TF_LAST_RX;
    }
    if (pcb != s->activePcb || s->connUnclassified) {
        s->st[S674_UnclassifiedBytes] += len;
        return;
    }
    unsigned off = 0u;
    while (off < len) {
        if (s->connUnclassified) {
            s->st[S674_UnclassifiedBytes] += (len - off);
            break;
        }
        if (!s->inBody) {
            unsigned need = SCR674_HDR_LEN - s->hdrHave;
            unsigned take = (len - off < need) ? (len - off) : need;
            for (unsigned i = 0u; i < take; i++) {
                unsigned pos = s->hdrHave + i;
                if (pos < 5u) s->hdr5[pos] = buf[off + i];
            }
            s->hdrHave += take;
            off += take;
            s->st[S674_PartialBytes] += take;
            s->st[S674_PartialKind] = 1u;
            s->st[S674_PartialHdrBytes] = s->hdrHave;
            s->st[S674_PartialBodyBytes] = 0u;
            s->st[S674_PartialExpected] = SCR674_HDR_LEN;
            if (s->hdrHave < SCR674_HDR_LEN) continue;

            unsigned bodySize = (unsigned)s->hdr5[0] |
                                ((unsigned)s->hdr5[1] << 8) |
                                ((unsigned)s->hdr5[2] << 16) |
                                ((unsigned)s->hdr5[3] << 24);
            unsigned op = (unsigned)s->hdr5[4];
            if (bodySize > SCR674_MAX_BODY) {
                s->st[S674_PartialBytes] -= SCR674_HDR_LEN;
                s->st[S674_UnclassifiedBytes] += SCR674_HDR_LEN;
                s->hdrHave = 0u;
                s->connUnclassified = 1u;
                s->st[S674_OversizeCount]++;
                s->st[S674_StopReason] = SCR674_STOP_OVERSIZE;
                s->st[S674_PartialKind] = 0u;
                s->st[S674_PartialHdrBytes] = 0u;
                s->st[S674_PartialBodyBytes] = 0u;
                s->st[S674_PartialExpected] = 0u;
                continue;
            }
            if (bodySize == 0u) {
                s->st[S674_PartialBytes] -= SCR674_HDR_LEN;
                s->st[S674_CompleteWireBytes] += SCR674_HDR_LEN;
                s->hdrHave = 0u;
                s->st[S674_PartialKind] = 0u;
                s->st[S674_PartialHdrBytes] = 0u;
                s->st[S674_PartialBodyBytes] = 0u;
                s->st[S674_PartialExpected] = 0u;
                if (op == 2u) {
                    s->st[S674_KeepaliveMsgs]++;
                } else if (op == 1u) {
                    s->st[S674_ConfigMsgs]++;
                    if (!scr674_is_multi(s) && (s->st[S674_TimeFlags] & SCR674_TF_ACCEPT) &&
                        !(s->st[S674_TimeFlags] & SCR674_TF_FIRST_CFG)) {
                        s->st[S674_FirstCfgRelMs] = now_ms - s->acceptClock;
                        s->st[S674_TimeFlags] |= SCR674_TF_FIRST_CFG;
                    }
                } else if (op == 0u) {
                    s->st[S674_EmptyVideoMsgs]++;
                } else {
                    s->st[S674_UnknownOpMsgs]++;
                }
            } else {
                s->inBody = 1u;
                s->bodyOp = op;
                s->bodyExpected = bodySize;
                s->bodyHave = 0u;
                s->hdrHave = 0u;
                s->st[S674_PartialKind] = 2u;
                s->st[S674_PartialHdrBytes] = 0u;
                s->st[S674_PartialBodyBytes] = 0u;
                s->st[S674_PartialExpected] = bodySize;
            }
        } else {
            unsigned need = s->bodyExpected - s->bodyHave;
            unsigned take = (len - off < need) ? (len - off) : need;
            s->bodyHave += take;
            off += take;
            s->st[S674_PartialBytes] += take;
            s->st[S674_PartialBodyBytes] = s->bodyHave;
            if (s->bodyHave == s->bodyExpected) {
                unsigned wire = SCR674_HDR_LEN + s->bodyExpected;
                s->st[S674_PartialBytes] -= wire;
                s->st[S674_CompleteWireBytes] += wire;
                s->inBody = 0u;
                s->bodyHave = 0u;
                s->bodyExpected = 0u;
                s->st[S674_PartialKind] = 0u;
                s->st[S674_PartialHdrBytes] = 0u;
                s->st[S674_PartialBodyBytes] = 0u;
                s->st[S674_PartialExpected] = 0u;
                if (s->bodyOp == 0u) {
                    s->st[S674_VideoCandMsgs]++;
                    if (!scr674_is_multi(s) && (s->st[S674_TimeFlags] & SCR674_TF_ACCEPT) &&
                        !(s->st[S674_TimeFlags] & SCR674_TF_FIRST_CAND)) {
                        s->st[S674_FirstCandRelMs] = now_ms - s->acceptClock;
                        s->st[S674_TimeFlags] |= SCR674_TF_FIRST_CAND;
                    }
                } else if (s->bodyOp == 1u) {
                    s->st[S674_ConfigMsgs]++;
                    if (!scr674_is_multi(s) && (s->st[S674_TimeFlags] & SCR674_TF_ACCEPT) &&
                        !(s->st[S674_TimeFlags] & SCR674_TF_FIRST_CFG)) {
                        s->st[S674_FirstCfgRelMs] = now_ms - s->acceptClock;
                        s->st[S674_TimeFlags] |= SCR674_TF_FIRST_CFG;
                    }
                } else if (s->bodyOp == 2u) {
                    s->st[S674_NonEmptyKeepaliveMsgs]++;
                } else {
                    s->st[S674_UnknownOpMsgs]++;
                }
            }
        }
    }
}

static void scr674_on_eof(Screen674State *s, const void *pcb, unsigned now_ms) {
    s->st[S674_PeerEofCount]++;
    if (pcb != s->activePcb) return;
    scr674_check_10s(s, now_ms);
    scr674_freeze_stop_time(s, now_ms);
    if (s->st[S674_StopReason] != SCR674_STOP_OVERSIZE && !s->connUnclassified) {
        if (s->inBody) s->st[S674_StopReason] = SCR674_STOP_PEER_EOF_PARTIAL_BODY;
        else if (s->hdrHave > 0u) s->st[S674_StopReason] = SCR674_STOP_PEER_EOF_PARTIAL_HDR;
        else s->st[S674_StopReason] = SCR674_STOP_PEER_EOF_CLEAN;
    }
    s->activePcb = 0;
    s->hdrHave = 0u;
    s->inBody = 0u;
    s->bodyHave = 0u;
    s->bodyExpected = 0u;
    s->connUnclassified = 0u;
}

static void scr674_on_err(Screen674State *s, const void *pcb, unsigned now_ms) {
    s->st[S674_ErrCount]++;
    if (pcb != s->activePcb) return;
    scr674_check_10s(s, now_ms);
    scr674_freeze_stop_time(s, now_ms);
    if (s->st[S674_StopReason] != SCR674_STOP_OVERSIZE)
        s->st[S674_StopReason] = SCR674_STOP_TCP_ERR;
    s->activePcb = 0;
    s->hdrHave = 0u;
    s->inBody = 0u;
    s->bodyHave = 0u;
    s->bodyExpected = 0u;
    s->connUnclassified = 0u;
}

static void scr674_on_stop(Screen674State *s, unsigned now_ms) {
    if (!s->activePcb) return;
    scr674_check_10s(s, now_ms);
    scr674_freeze_stop_time(s, now_ms);
    if (s->st[S674_StopReason] != SCR674_STOP_OVERSIZE && !s->connUnclassified) {
        if (s->inBody) s->st[S674_StopReason] = SCR674_STOP_WINDOW_PARTIAL_BODY;
        else if (s->hdrHave > 0u) s->st[S674_StopReason] = SCR674_STOP_WINDOW_PARTIAL_HDR;
        else if (s->st[S674_ConcurrentAccepts] > 0u) s->st[S674_StopReason] = SCR674_STOP_CONCURRENT;
        else s->st[S674_StopReason] = SCR674_STOP_WINDOW_CLEAN;
    }
    s->activePcb = 0;
}

#endif
