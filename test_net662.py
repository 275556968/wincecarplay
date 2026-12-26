"""6.62 diagnostic-only transport tests: two relocated ARM images, synthetic USB and virtual time."""
from pathlib import Path
import re
from struct import pack, unpack_from
import tempfile

import build
from build_sd662 import BASE, ROOT, arm_profile, network_objects
from driver.iphone import link662
from driver.iphone.mock630 import block
from driver.iphone.mock637 import nonip_frames
from net632.test_receiver import checksum, ip, peer, remote
from test_net652 import BASES, EXPORTS, TARGET, frame
from test_net653 import RAM
from test_net661 import ns_custom, wait


@arm_profile()
def fixtures():
    stage = Path(tempfile.mkdtemp(prefix="net662_", dir=BASE))
    objects, flags = network_objects(stage, diagnostic_only=True)
    saved = build.work
    try:
        build.work = stage
        for name, args in (("LINK662", flags), ("REF661", [f for f in flags if f != "-DNET662"])):
            build.build(name, *args, "-DOFFLINE653", folder=stage, src="net633/offline653.c",
                        exports=(*EXPORTS, "fixture653"), objects=objects, writable=True)
    finally:
        build.work = saved
    return stage


def tcp_frame(*, sport=50000, dport=7000, seq=100, ack=0, flags=2, data=b"", bad_csum=False):
    tcp = pack(">HHIIBBHHH", sport, dport, seq & 0xffffffff, ack & 0xffffffff,
               5 << 4, flags, 65535, 0, 0) + data
    cs = checksum(peer, TARGET, 6, tcp)
    if bad_csum:
        cs ^= 0x55aa
    tcp = tcp[:16] + pack(">H", cs) + tcp[18:]
    ip6 = pack(">IHBB", 6 << 28, len(tcp), 6, 64) + peer + TARGET
    eth = b"\x02\x00\x00\x00\x00\x01" + remote + b"\x86\xdd" + ip6 + tcp
    return bytes(block(eth))


def snap662(m):
    return {k[len(link662.PREFIX):]: m.stat(374 + i) for i, k in enumerate(link662.FIELDS)}


def _sa_ok_bits():
    return (
        link662.S662_QUEUED | link662.S662_SUB_OK | link662.S662_USB_OK
        | link662.S662_ETH_OK | link662.S662_IP_OK | link662.S662_PORT_OK
        | link662.S662_ACK_OK | link662.S662_CSUM_OK | link662.S662_NCM_OK
        | link662.S662_RETX_SAME | link662.S662_IN_REARM_OK
    )


def exchange(m, case):
    out = []
    if case == "no-ack-halfopen-expire":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        # Wait 25s so all SYN-ACK retransmissions occur and SYN_RCVD expires (~20.5s)
        out += wait(m, 25000)
        # Send non-IPv6 and a late ACK after half-open already expired
        out += m.send(bytes(block(*nonip_frames())))
        sa = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12][0]
        ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
        out += m.send(frame(101, ack, 16, b""))
    elif case == "ack-after-sa0":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        sa, = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
        out += m.send(frame(101, ack, 16, b""))
    elif case == "ack-after-sa1":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        out += wait(m, 3500)
        sas = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        assert len(sas) >= 2
        ack = (unpack_from(">I", sas[0], 4)[0] + 1) & 0xffffffff
        out += m.send(frame(101, ack, 16, b""))
    elif case == "ack-after-sa2":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        out += wait(m, 9500)
        sas = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        assert len(sas) >= 3
        ack = (unpack_from(">I", sas[0], 4)[0] + 1) & 0xffffffff
        out += m.send(frame(101, ack, 16, b""))
    elif case == "ack-wrong-tuple":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        sa, = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
        out += m.send(tcp_frame(sport=50001, dport=7000, seq=101, ack=ack, flags=0x10))
        out += wait(m, 500)
    elif case == "ack-wrong-seq":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        sa, = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
        out += m.send(frame(101, ack + 77, 16, b""))
        out += wait(m, 500)
    elif case == "ack-bad-csum":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        sa, = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
        out += m.send(tcp_frame(sport=49152, dport=7000, seq=101, ack=ack, flags=0x10, bad_csum=True))
        out += wait(m, 500)
    elif case == "ack-with-app-data":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        sa, = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
        out += m.send(frame(101, ack, 16, b""))
        out += m.send(frame(101, ack, 24, b"POST /info HTTP/1.1\r\n\r\n"))
        out += m.send(frame(124, ack, 17, b""))
    elif case == "post-accept-nonip-only":
        out += m.send(ns_custom(slla=True))
        out += m.send(frame())
        sa, = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
        out += m.send(frame(101, ack, 16, b""))
        out += wait(m, 250)
        out += m.send(bytes(block(*nonip_frames())))
    elif case == "syn-usb-fail-then-retx":
        out += m.send(ns_custom(slla=True))
        m.data = frame()
        m.step()
        m.usb_error = True
        for _ in range(2):
            if m.pending[0] == 5:
                break
            m.step(want=1)
            assert m.pending is None
            m.step()
        m.usb_error = False
        out += wait(m, 3500)
        sas = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        assert len(sas) >= 1
        ack = (unpack_from(">I", sas[0], 4)[0] + 1) & 0xffffffff
        out += m.send(frame(101, ack, 16, b""))
    elif case == "multi-frame-ntb":
        n1 = ns_custom(slla=True)[28:]
        s1 = frame()[28:]
        out += m.send(bytes(block(n1, s1)))
        sa, = [b for k, b in out if k == 6 and (b[13] & 0x17) == 0x12]
        ack = (unpack_from(">I", sa, 4)[0] + 1) & 0xffffffff
        a1 = frame(101, ack, 16, b"")[28:]
        d1 = frame(101, ack, 24, b"hello")[28:]
        out += m.send(bytes(block(a1, d1)))
    else:
        raise ValueError(case)
    return out


def exercise(base, image, case, is_662):
    m = RAM(base, image=image)
    out = exchange(m, case)
    v = snap662(m)
    if not is_662:
        assert not any(v.values()), (case, v)
    else:
        d = {link662.PREFIX + k: val for k, val in v.items()}
        d["lwSyn7000"] = m.stat(17)
        d["lwAccepted"] = m.stat(0)
        d["lwBytes"] = m.stat(1)
        assert link662.consistent(d), (case, d)
        ok_bits = _sa_ok_bits()
        if case == "no-ack-halfopen-expire":
            assert (v["Sa0F"] & ok_bits) == ok_bits, v
            assert (v["Sa1F"] & ok_bits) == ok_bits, v
            assert (v["Sa2F"] & ok_bits) == ok_bits, v
            assert v["Sa2Ms"] > 0 and v["WinMs"] > v["Sa2Ms"], v
            assert (v["AckF"] & link662.A662_WIN_GONE) and not (v["AckF"] & link662.A662_WIN_ACC), v
            assert v["AckF"] & link662.A662_CAND_AFTER_GONE, v
            assert v["AckCand"] == 0 and v["AckIn"] == 0, v
            assert link662.ack_stage(d) == "NO_ACK_SEEN", d
        elif case == "ack-after-sa0":
            assert (v["Sa0F"] & ok_bits) == ok_bits and v["Sa1F"] == 0, v
            assert v["AckCand"] == 1 and v["AckIn"] == 1 and (v["AckF"] & link662.A662_WIN_ACC), v
            assert link662.ack_stage(d) == "ACCEPTED_NO_DATA", d
        elif case == "ack-after-sa1":
            assert (v["Sa0F"] & ok_bits) == ok_bits and (v["Sa1F"] & ok_bits) == ok_bits, v
            assert v["AckCand"] == 1 and v["AckIn"] == 1 and (v["AckF"] & link662.A662_WIN_ACC), v
            assert link662.ack_stage(d) == "ACCEPTED_NO_DATA", d
        elif case == "ack-after-sa2":
            assert (v["Sa0F"] & ok_bits) == ok_bits and (v["Sa1F"] & ok_bits) == ok_bits and (v["Sa2F"] & ok_bits) == ok_bits, v
            assert v["Sa2Ms"] > 0 and v["AckCand"] == 1 and v["AckIn"] == 1, v
            assert link662.ack_stage(d) == "ACCEPTED_NO_DATA", d
        elif case == "ack-wrong-tuple":
            assert v["AckCand"] == 1 and v["AckIn"] == 0, v
            assert v["AckF"] & link662.A662_CAND_WRONG_TUP, v
            assert link662.ack_stage(d) == "ACK_UNMATCHED", d
        elif case == "ack-wrong-seq":
            assert v["AckCand"] == 1 and v["AckIn"] == 0, v
            assert v["AckF"] & link662.A662_CAND_WRONG_SEQ, v
            assert link662.ack_stage(d) == "ACK_UNMATCHED", d
        elif case == "ack-bad-csum":
            assert v["AckCand"] == 1 and v["AckIn"] == 0, v
            assert v["AckF"] & link662.A662_CAND_BAD_CSUM, v
            assert link662.ack_stage(d) == "ACK_UNMATCHED", d
        elif case == "ack-with-app-data":
            assert (v["Sa0F"] & ok_bits) == ok_bits and (v["AckF"] & link662.A662_WIN_ACC), v
            assert link662.ack_stage(d) == "APP_DATA", d
        elif case == "post-accept-nonip-only":
            assert (v["AckF"] & link662.A662_WIN_ACC) and link662.ack_stage(d) == "ACCEPTED_NO_DATA", d
        elif case == "syn-usb-fail-then-retx":
            assert (v["Sa0F"] & link662.S662_USB_FAIL) and not (v["Sa0F"] & link662.S662_USB_OK), v
            assert (v["Sa1F"] & ok_bits) == ok_bits, v
            assert link662.ack_stage(d) == "ACCEPTED_NO_DATA", d
        elif case == "multi-frame-ntb":
            assert (v["Sa0F"] & ok_bits) == ok_bits and (v["AckF"] & link662.A662_WIN_ACC), v
            assert link662.ack_stage(d) == "APP_DATA", d
    summary_661 = tuple(m.stat(i) for i in (0, 1, 17, 76, 77, 78, 80, *range(326, 374)))
    m.step(stop=1, want=2)
    assert not m.pending and v == snap662(m)
    shape = [(k, b[0] if k == 58 else b[13], len(b)) for k, b in out if k in (6, 58)]
    return v, summary_661, shape


def run(stage):
    names = re.findall(r"\bX\((\w+)\)", (ROOT / "net633/link662_fields.h").read_text(encoding="utf8"))
    assert tuple(link662.PREFIX + k for k in names) == link662.FIELDS
    cases = (
        "no-ack-halfopen-expire",
        "ack-after-sa0",
        "ack-after-sa1",
        "ack-after-sa2",
        "ack-wrong-tuple",
        "ack-wrong-seq",
        "ack-bad-csum",
        "ack-with-app-data",
        "post-accept-nonip-only",
        "syn-usb-fail-then-retx",
        "multi-frame-ntb",
    )
    for case in cases:
        res = []
        for base in BASES:
            cand = exercise(base, stage / "LINK662.DLL", case, True)
            ref = exercise(base, stage / "REF661.DLL", case, False)
            # Zero behavioral drift vs 6.61 reference image
            assert cand[1:] == ref[1:], (case, base, cand[1:], ref[1:])
            res.append(cand)
        assert res[0] == res[1], (case, res)
        print("PASS 6.62", case, flush=True)


if __name__ == "__main__":
    run(fixtures())
