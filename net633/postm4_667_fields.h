/* 6.67 Pair-Setup M4 generation, write, USB completion and TCP ACK timing.
 * Numeric milestones and TLV type/length metadata only. No bodies, keys,
 * addresses, ports, sequence numbers or pointers are retained. */
#ifndef CEPROBE_POSTM4_667_FIELDS_H
#define CEPROBE_POSTM4_667_FIELDS_H
#define POSTM4_667_BASE 406u
#define POSTM4_667_ROW0(X) \
    X(GenMs) X(GenLen) X(GenBodyLen) X(GenCseq) X(GenTlvMask) X(GenTlvCnt) \
    X(GenState) X(GenProofLen) X(GenEncLen) X(GenCertLen) X(GenSigLen) X(GenMfiLen)
#define POSTM4_667_ROW1(X) \
    X(WriteMs) X(WriteLen) X(WriteOk) X(WriteErr) X(OutputMs) X(OutputOk) \
    X(OutputErr) X(PreUnacked) X(PcbSndBuf) X(WriteTracked)
#define POSTM4_667_ROW2(X) \
    X(SubmitMs) X(EmitFirstMs) X(EmitCount) X(EmitBytes) X(UsbFirstMs) \
    X(UsbDoneMs) X(UsbBytes) X(UsbFrames) X(OutCancel) X(OutError) X(OutShort)
#define POSTM4_667_ROW3(X) \
    X(AckCalls) X(AckBytes) X(AckFirstMs) X(AckDoneMs)
#define POSTM4_667_ENUM(k) P667_##k,
enum {
    POSTM4_667_ROW0(POSTM4_667_ENUM)
    POSTM4_667_ROW1(POSTM4_667_ENUM)
    POSTM4_667_ROW2(POSTM4_667_ENUM)
    POSTM4_667_ROW3(POSTM4_667_ENUM)
    POSTM4_667_COUNT
};
#undef POSTM4_667_ENUM
#endif
