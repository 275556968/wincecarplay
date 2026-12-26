/* Shared numeric report layout. Each row describes one observed input. */
#ifndef CEPROBE_EVENTS654_FIELDS_H
#define CEPROBE_EVENTS654_FIELDS_H
#define EVENTS654_BASE 202u
#define EVENTS654_ROW0(X) \
    X(PostNo) X(PostMs) X(PostFlags) X(PostLen) X(PostCheck) X(PostBefore) X(PostPos) X(PostInput) X(PostAfter) X(PostDelivered) X(PostError) X(PostClose)
#define EVENTS654_ROW1(X) \
    X(PayNo) X(PayMs) X(PayFlags) X(PayLen) X(PayCheck) X(PayBefore) X(PayPos) X(PayInput) X(PayAfter) X(PayDelivered) X(PayError) X(PayClose)
#define EVENTS654_ROW2(X) \
    X(RstNo) X(RstMs) X(RstFlags) X(RstLen) X(RstCheck) X(RstBefore) X(RstPos) X(RstInput) X(RstAfter) X(RstDelivered) X(RstError) X(RstClose)
#define EVENTS654_ENUM(k) D654_##k,
enum {
    EVENTS654_ROW0(EVENTS654_ENUM)
    EVENTS654_ROW1(EVENTS654_ENUM)
    EVENTS654_ROW2(EVENTS654_ENUM)
    EVENTS654_COUNT
};
#undef EVENTS654_ENUM
#endif
