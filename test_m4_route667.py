"""6.67 ARM transport tests: M4 write/emission/USB completion/TCP ACK."""
from pathlib import Path
import re
import tempfile
from struct import unpack_from

import build
from build_sd667 import NETFLAGS
from build_sd665 import dependencies
from test_net652 import Local, BASES, EXPORTS, frame

ROOT = build.root
BASE = ROOT / ".build"
FIELDS = tuple(re.findall(r"\bX\((\w+)\)", (ROOT / "net633/postm4_667_fields.h").read_text("utf8")))
P667_BASE = 406


@__import__("build_sd665").arm_profile()
def fixture():
    src, units = dependencies()
    flags = [f for f in ("-ffunction-sections", "-fdata-sections", *NETFLAGS,
                         "-I", "net633", "-I", "net632", "-I", str(src / "include"))
             if f not in ("-DNET655", "-DNET656", "-DNET657", "-DNET658", "-DNET665")]
    stage = Path(tempfile.mkdtemp(prefix="m4route667_", dir=BASE))
    out = stage / "lwip_objects"
    out.mkdir()
    objects = []
    for f in (src / "netif/ethernet.c", *(src / "core" / (u + ".c") for u in units)):
        obj = out / (f.stem + ".o")
        build.compile_arm(f, obj, *flags)
        objects.append(obj)
    saved = build.work
    try:
        build.work = stage
        build.build("NET667SIM", *flags, "-DOFFLINE667", folder=stage,
                    src="net633/offline667.c", exports=(*EXPORTS, "fixture667"),
                    objects=objects, writable=True)
    finally:
        build.work = saved
    return stage / "NET667SIM.DLL"


def snapshot(m):
    return {k: m.stat(P667_BASE + i) for i, k in enumerate(FIELDS)}


def connect(m):
    frames = m.send(frame())
    synack, = [b for k, b in frames if k == 6 and (b[13] & 0x12) == 0x12]
    ack = (unpack_from(">I", synack, 4)[0] + 1) & 0xffffffff
    m.send(frame(101, ack, 16))
    return ack


def data_segments(frames, minimum=1):
    out = []
    for proto, tcp in frames:
        if proto != 6:
            continue
        head = (tcp[12] >> 4) * 4
        if len(tcp) - head >= minimum:
            out.append(tcp)
    return out


def run_case(dll, base, case):
    m = Local(base, image=dll)
    a = connect(m)
    # First application reply (M2-like), 523 bytes.
    assert m.call("fixture667", 49152, 523, 4) == 0
    first = data_segments(m.send(b""))
    assert len(first) >= 1
    first_seq = unpack_from(">I", first[0], 4)[0]
    first_len = sum(len(t) - (t[12] >> 4) * 4 for t in first)
    assert first_len == 523
    if case != "m4-behind-unacked":
        ack1 = (first_seq + first_len) & 0xffffffff
        m.send(frame(101, ack1, 16))
    # Second application reply is the 182-byte Pair-Setup M4.
    flags = 8 | (1 if case == "write-fail" else 0)
    assert m.call("fixture667", 49152, 182, flags) == 0
    m4 = data_segments(m.send(b""))
    if case == "m4-behind-unacked":
        # M4 was written while the first reply was unacknowledged. ACK only the
        # first reply, which should release M4 from Nagle, then ACK M4.
        m4 = data_segments(m.send(frame(101, (first_seq + 523) & 0xffffffff, 16)))
        if not m4:
            m4 = data_segments(m.send(b""))
    if case == "write-fail":
        assert not m4
    else:
        assert len(m4) >= 1
        m4seq = unpack_from(">I", m4[0], 4)[0]
        m4len = sum(len(t) - (t[12] >> 4) * 4 for t in m4)
        assert m4len == 182
        if case in ("m4-acked", "m4-behind-unacked"):
            m.send(frame(101, m4seq + 182, 16))
    v = snapshot(m)
    if case == "write-fail":
        assert v["WriteMs"] > 0 and v["WriteLen"] == 182 and v["WriteOk"] == 0 and v["WriteErr"] > 0
        assert v["OutputMs"] == 0 and v["WriteTracked"] == 0
        assert v["EmitCount"] == v["UsbBytes"] == v["AckBytes"] == 0
    else:
        assert v["WriteMs"] > 0 and v["WriteLen"] == 182 and v["WriteOk"] == 1 and v["WriteErr"] == 0
        assert v["OutputMs"] >= v["WriteMs"] and v["OutputOk"] == 1 and v["OutputErr"] == 0
        assert v["WriteTracked"] == 1 and v["EmitCount"] >= 1 and v["EmitBytes"] >= 182
        assert v["SubmitMs"] > 0 and v["UsbFirstMs"] > 0
        assert v["UsbBytes"] == 182 and v["UsbDoneMs"] >= v["UsbFirstMs"] and v["UsbFrames"] >= 1
    if case == "m4-unacked":
        assert v["AckCalls"] == v["AckBytes"] == v["AckFirstMs"] == v["AckDoneMs"] == 0
    elif case == "m4-behind-unacked":
        assert v["PreUnacked"] >= 523
        assert v["AckBytes"] == 182 and v["AckDoneMs"] > 0 and v["AckFirstMs"] > 0
    elif case == "m4-acked":
        assert v["PreUnacked"] == 0
        assert v["AckCalls"] >= 1 and v["AckBytes"] == 182 and v["AckDoneMs"] > 0
    elif case == "write-fail":
        pass
    m.step(stop=1, want=2)
    assert not m.pending and m.stat(7) == 2
    print("PASS", case, "base", hex(base), "write", v["WriteMs"], "usb", v["UsbDoneMs"], "ack", v["AckDoneMs"])
    return v


if __name__ == "__main__":
    dll = fixture()
    for case in ("m4-unacked", "m4-acked", "m4-behind-unacked", "write-fail"):
        got = [run_case(dll, base, case) for base in BASES]
        assert got[0] == got[1]
    print("ALL 6.67 M4 transport tests PASSED!")
