/* 6.62 SYN-to-accept/timeout window: SYN-ACK integrity, USB IN re-arm gaps,
 * and 4-way ACK attribution. Compact numeric bitmaps/counts only. */
#ifndef CEPROBE_LINK662_FIELDS_H
#define CEPROBE_LINK662_FIELDS_H
#define LINK662_BASE 374u
#define LINK662_ROW0(X) \
    X(Sa0F) X(Sa1F) X(Sa2F) X(Sa2Ms) X(InGapMax) X(InCnt) X(RxCat) X(WinMs)
#define LINK662_ROW1(X) \
    X(TcpAny) X(TcpMatch) X(AckCand) X(AckIn) X(AckMs) X(TcpFlg) X(AckF) X(OutCnt)
#define LINK662_ENUM(k) L662_##k,
enum {
    LINK662_ROW0(LINK662_ENUM)
    LINK662_ROW1(LINK662_ENUM)
    LINK662_COUNT
};
#undef LINK662_ENUM
#endif
