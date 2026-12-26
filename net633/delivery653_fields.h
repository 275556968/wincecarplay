/* Numeric-only transport counters, shared by driver and SD report writer. */
#ifndef CEPROBE_DELIVERY653_FIELDS_H
#define CEPROBE_DELIVERY653_FIELDS_H
#define DELIVERY653_BASE 172u
#define DELIVERY653_ROW0(X) \
    X(GenLen) X(GenMs) X(IsM2) X(WriteOK) X(WriteErr) X(OutputOK) X(OutputErr) X(Untracked) X(GenWorkMs)
#define DELIVERY653_ROW1(X) \
    X(Queued) X(Submitted) X(SubmitMs) X(SubmitWorkMs) X(Full) X(FullMs) X(FullBytes) X(UniqueBytes) X(CoverMs) X(Cancel) X(Short) X(Error)
#define DELIVERY653_ROW2(X) \
    X(AckCalls) X(AckBytes) X(AckMs) X(AckDoneMs) X(RxNext) X(RxOld) X(RxAhead) X(RxOverlap) X(TailSkip)
#define DELIVERY653_ENUM(n) D653_##n,
enum {
    DELIVERY653_ROW0(DELIVERY653_ENUM)
    DELIVERY653_ROW1(DELIVERY653_ENUM)
    DELIVERY653_ROW2(DELIVERY653_ENUM)
    DELIVERY653_COUNT
};
#undef DELIVERY653_ENUM
#endif
