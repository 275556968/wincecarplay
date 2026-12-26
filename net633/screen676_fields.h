#ifndef SCREEN676_FIELDS_H
#define SCREEN676_FIELDS_H

#include "timeline675_fields.h"

#define SCREEN676_BASE (TIMELINE675_BASE + TIMELINE675_COUNT)

/* 6.76 pure-memory screen ChaCha20-Poly1305 decrypt + H.264 NAL verification counters.
   Strictly aggregate integers; zero payload, zero keys, zero device IDs. */
#define FIELD676(X) \
    X(Flags,         0)  \
    X(KeyReady,      1)  \
    X(ConnIdOk,      2)  \
    X(AvccOk,        3)  \
    X(Profile,       4)  \
    X(Level,         5)  \
    X(NalLenSize,    6)  \
    X(SpsCount,      7)  \
    X(PpsCount,      8)  \
    X(SpsBytes,      9)  \
    X(PpsBytes,      10) \
    X(DecOk,         11) \
    X(DecFail,       12) \
    X(TooBig,        13) \
    X(PlainBytes,    14) \
    X(MaxFrameBytes, 15) \
    X(NalWalkOk,     16) \
    X(NalWalkErr,    17) \
    X(IdrFrames,     18) \
    X(NonIdrFrames,  19)

enum {
    D676_COUNT = 20,
    SCREEN676_COUNT = D676_COUNT,
    D676_F_SHARED_READY = 1u << 0,
    D676_F_CONNID_FOUND = 1u << 1,
    D676_F_KEY_DERIVED  = 1u << 2,
    D676_F_AVCC_OK      = 1u << 3,
    D676_F_DEC_OK       = 1u << 4,
    D676_F_DEC_FAIL     = 1u << 5,
    D676_F_IDR_SEEN     = 1u << 6,
    D676_F_NONIDR_SEEN  = 1u << 7,
    D676_F_TOO_BIG      = 1u << 8,
    D676_F_NAL_ERR      = 1u << 9
};

#endif
