/* Wire order shared by the ARM collector, the mapped snapshot and the report.
 * Append only, bump the map ID when this layout changes. */
#ifndef CEPROBE_FIRST652_FIELDS_H
#define CEPROBE_FIRST652_FIELDS_H
#define FIRST652_BASE 139u
#define FIRST652_ROW0(X) \
    X(Short) X(OtherAddr) X(OtherPort) X(BadHeader) X(Empty) X(PaySeg) X(PayBytes) X(PayMatch) X(FirstPayMs) X(FirstPayLen) X(LastTargetMs)
#define FIRST652_ROW1(X) \
    X(PostTarget) X(PostElse) X(PostSyn) X(PostUnmatched) X(PostPay) X(Fin) X(Rst) X(OtherPay) X(LastOtherMs)
#define FIRST652_ROW2(X) \
    X(AcceptMs) X(RecvCalls) X(RecvBytes) X(FirstRecvMs) X(FirstRecvLen) X(LastRecvMs) X(PeerClose) X(Lost) X(StateMask) X(StateChanges) X(PeakActive) X(LastStateMs) X(LastStateMask)
#define FIRST652_ENUM(n) D652_##n,
enum {
    FIRST652_ROW0(FIRST652_ENUM)
    FIRST652_ROW1(FIRST652_ENUM)
    FIRST652_ROW2(FIRST652_ENUM)
    FIRST652_COUNT
};
#undef FIRST652_ENUM
#endif
