/* 6.55 Pair-Verify & HAP encrypted control channel numeric report fields (zero PII). */
#ifndef CEPROBE_VERIFY655_FIELDS_H
#define CEPROBE_VERIFY655_FIELDS_H
#define VERIFY655_BASE 238u
#define VERIFY655_ROW0(X) \
    X(PvM1Seen) X(PvM2Sent) X(PvM2Ms) X(PvM3Seen) X(PvM3DecOk) X(PvM3HasSig) X(PvM4Sent) X(PvStageMs) X(PvLastErr) X(HapActive)
#define VERIFY655_ROW1(X) \
    X(HapDecFrames) X(HapDecBytes) X(HapDecErr) X(HapEncFrames) X(HapEncBytes) X(EncReqCount) X(EncFirstMethod) X(EncFirstPath) X(EncFirstLen) X(EncFirstMs) X(EncSecondMethod) X(EncSecondPath)
#define VERIFY655_ROW2(X) \
    X(EncInfoSent) X(EncRespCount) X(EncRespBytes) X(EncLastMethod) X(EncLastPath) X(EncLastMs)
#define VERIFY655_ENUM(k) V655_##k,
enum {
    VERIFY655_ROW0(VERIFY655_ENUM)
    VERIFY655_ROW1(VERIFY655_ENUM)
    VERIFY655_ROW2(VERIFY655_ENUM)
    VERIFY655_COUNT
};
#undef VERIFY655_ENUM
#endif
