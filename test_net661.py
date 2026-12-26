"""6.61 diagnostic-only transport tests: two relocated ARM images, synthetic USB and virtual time."""
from pathlib import Path
import re
from struct import pack, unpack_from
import tempfile

import build
from build_sd661 import BASE, ROOT, arm_profile, network_objects
from driver.iphone import link661
from driver.iphone.mock630 import block
from driver.iphone.mock637 import nonip_frames
from net632.test_receiver import checksum, ip, packet, peer, remote
from test_net652 import BASES, EXPORTS, TARGET, frame
from test_net653 import RAM


@arm_profile()
def fixtures():
    stage = Path(tempfile.mkdtemp(prefix="net661_", dir=BASE))
    objects, flags = network_objects(stage, diagnostic_only=True)
    saved = build.work
    try:
        build.work = stage
        for name, args in (("LINK661", flags), ("REF660", [f for f in flags if f != "-DNET661"])):
            build.build(name, *args, "-DOFFLINE653", folder=stage, src="net633/offline653.c",
                        exports=(*EXPORTS, "fixture653"), objects=objects, writable=True)
    finally:
        build.work = saved
    return stage


def ns_custom(*, target=TARGET, unicast=False, slla=True, slla_len=1, slla_mac=None,
              extra_opt=b"", hop=255, code=0, bad_csum=False):
    if unicast:
        dst = target
        link = b"\x02\x00\x00\x00\x00\x01"
    else:
        dst = ip("ff02::1:ff00:0")[:13] + target[-3:]
        link = b"\x33\x33\xff" + target[-3:]
    opt = b""
    if slla:
        mac = remote if slla_mac is None else slla_mac
        opt += bytes([1, slla_len]) + mac
        if slla_len > 1:
            opt += bytes((slla_len - 1) * 8)
    opt += extra_opt
    body = bytes([135, code, 0, 0, 0, 0, 0, 0]) + target + opt
    cs = checksum(peer, dst, 58, body)
    if bad_csum:
        cs ^= 0x55aa
    body = body[:2] + pack(">H", cs) + body[4:]
    ip6 = pack(">IHBB", 6 << 28, len(body), 58, hop) + peer + dst
    return bytes(block(link + remote + b"\x86\xdd" + ip6 + body))


def wait(m, duration):
    out = []
    while duration > 0:
        step = min(125, duration)
        m.data = b""
        m.step(step)
        out.extend(m.drain())
        duration -= step
    return out


def snap661(m):
    return {k[len(link661.PREFIX):]: m.stat(354 + i) for i, k in enumerate(link661.FIELDS)}


def do_handshake(m, *, ack_data=b""):
    out = m.send(frame())
    sa, = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
    ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
    out += m.send(frame(101, ack, 16, ack_data))
    assert m.stat(0) == 1
    return out, ack


def exchange(m, case):
    out = []
    if case == "ns-noslla-then-slla":
        out += m.send(ns_custom(slla=False))
        out += wait(m, 300)
        out += m.send(ns_custom(slla=True))
    elif case == "ns-bad-slla-len":
        out += m.send(ns_custom(slla=True, slla_len=2))
        out += wait(m, 100)
        out += m.send(ns_custom(slla=True, slla_len=1))
    elif case == "ns-zero-opt-len":
        out += m.send(ns_custom(slla=True, slla_len=0))
        out += wait(m, 100)
        out += m.send(ns_custom(slla=True, slla_len=1))
    elif case == "ns-both-slla":
        out += m.send(ns_custom(slla=True))
        out += wait(m, 200)
        out += m.send(ns_custom(slla=True, unicast=True, slla_mac=b"\x02\xaa\xbb\xcc\xdd\xee"))
    elif case == "ns-bad-hop":
        out += m.send(ns_custom(hop=64))
        out += m.send(ns_custom(hop=255))
    elif case == "ns-bad-csum":
        out += m.send(ns_custom(bad_csum=True))
        out += m.send(ns_custom(bad_csum=False))
    elif case == "ns-usb-fail-then-ok":
        m.data = ns_custom(slla=True)
        m.step()
        m.usb_error = True
        for _ in range(2):
            if m.pending[0] == 5:
                break
            m.step(want=1)
            assert m.pending is None
            m.step()
        m.usb_error = False
        assert m.pending[0] == 5
        out += m.drain()
        out += m.send(ns_custom(slla=True))
    elif case == "ns-multi-frame":
        n1 = ns_custom(slla=True)[28:]
        s1 = frame()[28:]
        out += m.send(bytes(block(n1, s1)))
    elif case == "post-nonip-only":
        out += m.send(ns_custom(slla=True))
        h_out, _ = do_handshake(m)
        out += h_out
        out += wait(m, 250)
        out += m.send(bytes(block(*nonip_frames())))
    elif case == "post-empty-ack-and-nonip":
        out += m.send(ns_custom(slla=True))
        h_out, ack = do_handshake(m)
        out += h_out
        out += m.send(frame(101, ack, 16, b""))
        out += m.send(bytes(block(*nonip_frames())))
    elif case == "post-app-and-close":
        out += m.send(ns_custom(slla=True))
        h_out, ack = do_handshake(m)
        out += h_out
        out += m.send(frame(101, ack, 24, b"hello"))
        out += m.send(frame(106, ack, 17, b""))
    elif case == "post-third-ns-late-syn":
        out += m.send(ns_custom(slla=False))
        out += m.send(ns_custom(slla=True))
        out += wait(m, 500)
        h_out, _ = do_handshake(m)
        out += h_out
        out += m.send(ns_custom(slla=True))
    elif case == "post-drop-v6-and-unk-eth":
        out += m.send(ns_custom(slla=True))
        h_out, _ = do_handshake(m)
        out += h_out
        unk_eth = b"\xff\xff\xff\xff\xff\xff" + remote + b"\x88\xcc" + bytes(20)
        short_v6 = b"\x33\x33\x00\x00\x00\x01" + remote + b"\x86\xdd" + bytes(20)
        out += m.send(bytes(block(unk_eth, short_v6)))
    else:
        raise ValueError(case)
    return out


def exercise(base, image, case, is_661):
    m = RAM(base, image=image)
    out = exchange(m, case)
    v = snap661(m)
    if not is_661:
        assert not any(v.values()), (case, v)
    else:
        if case == "ns-noslla-then-slla":
            f0, f1 = v["Ns0F"], v["Ns1F"]
            assert (f0 & link661.N661_SEEN) and not (f0 & link661.N661_HAS_SLLA), v
            assert (f0 & link661.N661_INPUT_OK) and not (f0 & link661.N661_NA_QUEUED), v
            assert v["Ns0Opt"] == 24 and v["Ns0NaMs"] == 0, v
            assert (f1 & link661.N661_SEEN) and (f1 & link661.N661_HAS_SLLA) and (f1 & link661.N661_SLLA_LEN_OK), v
            assert (f1 & link661.N661_SLLA_EQ_ETH) and (f1 & link661.N661_NA_QUEUED) and (f1 & link661.N661_NA_USB_OK), v
            assert v["Ns1NaMs"] >= v["Ns1Ms"] > v["Ns0Ms"], v
        elif case == "ns-bad-slla-len":
            f0, f1 = v["Ns0F"], v["Ns1F"]
            assert (f0 & link661.N661_HAS_SLLA) and not (f0 & link661.N661_SLLA_LEN_OK), v
            assert (f0 & link661.N661_OPTLEN_OK) and (f0 & link661.N661_NA_USB_OK), v
            assert (f1 & link661.N661_SLLA_LEN_OK) and (f1 & link661.N661_NA_USB_OK), v
        elif case == "ns-zero-opt-len":
            f0, f1 = v["Ns0F"], v["Ns1F"]
            assert (f0 & link661.N661_HAS_SLLA) and not (f0 & link661.N661_OPTLEN_OK), v
            assert (f0 & link661.N661_INPUT_OK), v
            assert (f1 & link661.N661_OPTLEN_OK) and (f1 & link661.N661_NA_USB_OK), v
        elif case == "ns-both-slla":
            f0, f1 = v["Ns0F"], v["Ns1F"]
            assert (f0 & link661.N661_NA_USB_OK) and (f1 & link661.N661_NA_USB_OK), v
            assert ((f0 >> link661.N661_DST_SHIFT) & 3) == 2, v
            assert ((f1 >> link661.N661_DST_SHIFT) & 3) == 1, v
            assert (f0 & link661.N661_SLLA_EQ_ETH) and not (f1 & link661.N661_SLLA_EQ_ETH), v
            assert v["Ns1NaMs"] >= v["Ns1Ms"] > v["Ns0NaMs"] >= v["Ns0Ms"], v
        elif case == "ns-bad-hop":
            assert not (v["Ns0F"] & link661.N661_HOP_OK) and not (v["Ns0F"] & link661.N661_NA_QUEUED), v
            assert (v["Ns1F"] & link661.N661_HOP_OK) and (v["Ns1F"] & link661.N661_NA_USB_OK), v
        elif case == "ns-bad-csum":
            assert not (v["Ns0F"] & link661.N661_CSUM_OK) and not (v["Ns0F"] & link661.N661_NA_QUEUED), v
            assert (v["Ns1F"] & link661.N661_CSUM_OK) and (v["Ns1F"] & link661.N661_NA_USB_OK), v
        elif case == "ns-usb-fail-then-ok":
            f0, f1 = v["Ns0F"], v["Ns1F"]
            assert (f0 & link661.N661_NA_QUEUED) and (f0 & link661.N661_NA_USB_FAIL), v
            assert not (f0 & link661.N661_NA_USB_OK) and v["Ns0NaMs"] == 0, v
            assert (f1 & link661.N661_NA_QUEUED) and (f1 & link661.N661_NA_USB_OK) and v["Ns1NaMs"] >= v["Ns1Ms"], v
        elif case == "ns-multi-frame":
            assert (v["Ns0F"] & link661.N661_MULTI_FRAME) and (v["Ns0F"] & link661.N661_NA_USB_OK), v
        elif case == "post-nonip-only":
            assert (v["PostF"] & link661.P661_PRE_V6) and not (v["PostF"] & link661.P661_POST_V6), v
            assert (v["PostF"] & link661.P661_POST_N6) and v["PostN6LMs"] >= v["PostN6Ms"] > 0, v
            assert v["PostV6In"] == 0 and v["PostTcpRx"] == 0 and v["PostAppRx"] == 0, v
        elif case == "post-empty-ack-and-nonip":
            assert (v["PostF"] & link661.P661_POST_V6) and (v["PostF"] & link661.P661_POST_N6), v
            assert v["PostV6In"] == 1 and v["PostTcpRx"] == 1 and v["PostAppRx"] == 0, v
            assert not (v["PostF"] & link661.P661_POST_TCPPAY), v
        elif case == "post-app-and-close":
            assert v["PostV6In"] == 2 and v["PostTcpRx"] == 2 and v["PostAppRx"] == 1, v
            assert (v["PostF"] & link661.P661_POST_TCPPAY) and (v["PostF"] & link661.P661_POST_APP), v
            assert (v["PostF"] & link661.P661_POST_CLOSED), v
        elif case == "post-third-ns-late-syn":
            assert v["NsMore"] == 1 and v["PostV6In"] == 1 and v["PostTcpRx"] == 0, v
        elif case == "post-drop-v6-and-unk-eth":
            assert v["PostInDrop"] == 2 and v["PostV6In"] == 0, v
            assert ((v["PostF"] >> link661.P661_DROP_SHIFT) & 0xf) == 5, v
    summary_660 = tuple(m.stat(i) for i in (0, 1, 17, 76, 77, 78, 80, *range(326, 354)))
    m.step(stop=1, want=2)
    assert not m.pending and v == snap661(m)
    shape = [(k, b[0] if k == 58 else b[13], len(b)) for k, b in out if k in (6, 58)]
    return v, summary_660, shape


def run(stage):
    names = re.findall(r"\bX\((\w+)\)", (ROOT / "net633/link661_fields.h").read_text(encoding="utf8"))
    assert tuple(link661.PREFIX + k for k in names) == link661.FIELDS
    cases = (
        "ns-noslla-then-slla",
        "ns-bad-slla-len",
        "ns-zero-opt-len",
        "ns-both-slla",
        "ns-bad-hop",
        "ns-bad-csum",
        "ns-usb-fail-then-ok",
        "ns-multi-frame",
        "post-nonip-only",
        "post-empty-ack-and-nonip",
        "post-app-and-close",
        "post-third-ns-late-syn",
        "post-drop-v6-and-unk-eth",
    )
    for case in cases:
        res = []
        for base in BASES:
            cand = exercise(base, stage / "LINK661.DLL", case, True)
            ref = exercise(base, stage / "REF660.DLL", case, False)
            # Zero behavioral drift: 6.61 must produce identical 6.60 stats and TX frame shapes.
            assert cand[1] == ref[1] and cand[2] == ref[2], (case, hex(base), cand[1], ref[1])
            res.append(cand)
        assert res[0] == res[1], case
        print("PASS", case, "both bases, zero drift vs 6.60")
    print("PASS", len(cases), "ARM 6.61 diagnostic scenarios, both bases")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    stage = fixtures()
    print("STAGE", stage)
    run(stage)
