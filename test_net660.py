"""6.60 peer-first transport: two relocated ARM images, synthetic USB and virtual time."""
from pathlib import Path
import re
from struct import pack, unpack_from
import tempfile

import build
from build_sd660 import BASE, ROOT, arm_profile, network_objects
from driver.iphone import link660
from driver.iphone.mock630 import block
from driver.iphone.mock637 import nonip_frames
from net632.test_receiver import checksum, ip, packet, peer, remote
from test_net652 import BASES, EXPORTS, TARGET, frame
from test_net653 import RAM


@arm_profile()
def fixtures():
    stage = Path(tempfile.mkdtemp(prefix="net660_", dir=BASE))
    objects, flags = network_objects(stage, diagnostic_only=True)
    saved = build.work
    try:
        build.work = stage
        for name, args in (("LINK660", flags), ("REF659", [f for f in flags if f != "-DNET660"])):
            build.build(name, *args, "-DOFFLINE653", folder=stage, src="net633/offline653.c",
                        exports=(*EXPORTS, "fixture653"), objects=objects, writable=True)
    finally:
        build.work = saved
    return stage


def ns(target=TARGET, dad=False):
    dst = ip("ff02::1:ff00:0")[:13] + target[-3:]
    link = b"\x33\x33\xff" + target[-3:]
    body = bytes([135]) + bytes(7) + target
    if not dad:
        return packet(58, body + b"\x01\x01" + remote, dst, link)
    zero = bytes(16)
    body = body[:2] + pack(">H", checksum(zero, dst, 58, body)) + body[4:]
    ip6 = pack(">IHBB", 6 << 28, len(body), 58, 255) + zero + dst
    return bytes(block(link + remote + b"\x86\xdd" + ip6 + body))


def na():
    return packet(58, bytes([136, 0, 0, 0, 0x60, 0, 0, 0]) + peer + b"\x02\x01" + remote, TARGET)


def snapshot(m):
    return {k[len(link660.PREFIX):]: m.stat(326+i) for i, k in enumerate(link660.FIELDS)}


def wait(m, duration):
    """Advance the synthetic host, servicing lwIP timers without a real sleep."""
    out = []
    while duration > 0:
        step = min(125, duration)
        m.data = b""
        m.step(step)
        out.extend(m.drain())
        duration -= step
    return out


def pick(frames, kind):
    return [body for proto, body in frames if proto == 58 and body[0] == kind]


def exchange(m, mode):
    if mode == "idle":
        return []
    if mode == "ipv4":
        return m.send(bytes(block(*nonip_frames())))
    if mode == "dad":
        return m.send(ns(dad=True))
    if mode == "ns-other":
        return m.send(ns(peer))
    if mode == "na-first":
        return m.send(na())
    if mode == "rs-first":
        return m.send(packet(58, bytes([133])+bytes(7), ip("ff02::2"), b"\x33\x33\x00\x00\x00\x02"))
    if mode == "ns-only":
        return m.send(ns())
    if mode == "na-usb-fail":
        # A rejected OUT returns +1 and the following pump resubmits IN
        # (or sends the next queued frame in the 6.59 reference).
        m.data = ns()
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
        return m.drain()
    out = []
    if mode in ("ns-first", "slow", "after-syn", "same-block"):
        out += m.send(bytes(block(*nonip_frames())))
    if mode in ("ns-first", "slow"):
        if mode == "slow":
            out += wait(m, 5100)
        out += m.send(ns())
        if mode == "slow":
            out += wait(m, 14000)
    if mode == "same-block":
        out += m.send(bytes(block(ns()[28:], frame()[28:])))
    else:
        out += m.send(frame(ext=mode == "extension"))
    sa, = [b for k,b in out if k == 6 and b[13] & 0x17 == 0x12]
    if mode == "no-ack":
        return out
    if mode == "after-syn":
        out += m.send(ns())
    if mode == "slow":
        for _ in range(40):
            out += wait(m, 125)
            if m.stat(76) >= 2:
                break
        assert m.stat(76) == 2 and not m.stat(0)
    ack = (unpack_from(">I", sa, 4)[0]+1) & 0xffffffff
    data = b"abc"
    out += m.send(frame(101, ack, 16, data if mode == "ack-data" else b""))
    assert m.stat(0) == 1
    if mode == "aged":
        out += wait(m, 33000)
        m.reply(16)
        out += wait(m, 7000)
        assert m.stat(77) >= 1, "lwIP must still be able to probe a stale neighbour"
        out += m.send(na())
        assert m.stat(81) == 1
    elif mode not in ("slow", "ack-data"):
        out += m.send(frame(101, ack, 24, data))
    assert m.stat(1) == (0 if mode in ("slow","aged") else len(data))
    return out


def exercise(base, image, case, new):
    m = RAM(base, image=image)
    out = exchange(m, case)
    v = snapshot(m)
    ns_count = len(pick(out,135))
    na_count = len(pick(out,136))
    if not new:
        assert not any(v.values())
        assert m.stat(80) == int(case not in ("idle","ipv4","dad")), case
    else:
        assert v["Mode"] == 1 and v["Skip"] == m.stat(79) and m.stat(80) == 0
        assert not ns_count or case == "aged", case
        assert v["SaQ"] == m.stat(76)
        if case in ("idle","ipv4"):
            assert not v["First6"] and not v["Skip"]
            assert v["PreSynV4"] == (4 if case == "ipv4" else 0)
        if case == "dad":
            assert v["First6"] == 1 and v["DadMs"] == v["First6Ms"]
            assert not v["Skip"] and not v["PreSynUs"]
        if case in ("ns-other","na-first","rs-first"):
            assert v["First6"] == {"ns-other":3,"na-first":4,"rs-first":5}[case]
            assert v["Skip"] == 1 and not v["UsMs"]
        if case in ("ns-only","ns-first","slow","same-block","na-usb-fail"):
            assert v["First6"] == 2 and v["PreSyn6"] == v["PreSynUs"] == 1, v
            assert v["First6Ms"] == v["UsMs"] == v["NaQMs"]
            assert na_count == 1
            if case == "na-usb-fail":
                assert not v["NaFullMs"] and not v["PreSynNa"] and not m.stat(78)
            else:
                assert v["NaFullMs"] > v["NaQMs"] and m.stat(78) == 1
                assert v["PreSynNa"] == int(case != "same-block")
        if case in ("ns-first","after-syn","slow","same-block"):
            assert v["PreSynV4"] == 4 and v["PreSynArp"] == v["PreSynDhcp"] == 1
        if case == "after-syn":
            assert v["UsMs"] > v["SaQMs"] and not v["PreSynUs"] and not v["PreSynNa"]
        if m.stat(17):
            assert v["SaQ"] >= 1 and v["SaLastMs"] >= v["SaQMs"]
            assert v["AckSeen"] == v["SynAtAck"] == v["SynAtAccept"] == int(case != "no-ack")
            assert v["AckData"] == int(case == "ack-data")
            if case != "no-ack":
                assert v["AckMs"] == m.sample()["AcceptMs"]
                assert v["SaAtAck"] == v["SaAtAccept"] == (2 if case=="slow" else 1)
        if case == "slow":
            assert v["UsMs"] >= 5100 and v["SaQMs"] >= 19100
            assert v["SaQMs"] < v["Sa2Ms"] == v["SaLastMs"] <= v["AckMs"]
        else:
            assert v["Sa2Ms"] == 0
    before = (m.stat(0), m.stat(1), m.stat(17), m.stat(76), m.stat(78), ns_count)
    m.step(stop=1, want=2)
    assert not m.pending and v == snapshot(m)
    # Compare the useful response types and payload sizes, never persist packets.
    shape = [(k, b[0] if k==58 else b[13], len(b)) for k,b in out if k in (6,58)
             and not (k==58 and b[0] in (130,131,132,135,143))]
    return v, before, shape


def first_response(base, image, incoming):
    """Fixed 6 ms polls, no simulated loss. Output completion is not a peer ACK."""
    m = RAM(base, image=image)
    m.data = incoming
    m.step(dt=6)
    start = m.stat(8)
    history = []
    for _ in range(5):
        if m.pending[0] != 6:
            break
        m.step(dt=6)
        history.append((m.stat(77), m.stat(78), m.stat(76), m.stat(8)-start))
    assert m.pending[0] == 5
    m.drain()
    m.step(stop=1, want=2)
    assert not m.pending
    return history


def run(stage):
    names = re.findall(r"\bX\((\w+)\)", (ROOT/"net633/link660_fields.h").read_text(encoding="utf8"))
    assert tuple(link660.PREFIX+k for k in names) == link660.FIELDS
    for base in BASES:
        for packet_in, na_count, sa_count in ((ns(), 1, 0), (frame(), 0, 1)):
            old = first_response(base, stage/"REF659.DLL", packet_in)
            new = first_response(base, stage/"LINK660.DLL", packet_in)
            assert old == [(1,0,0,6), (1,na_count,sa_count,12)], old
            assert new == [(0,na_count,sa_count,6)], new
        print("PASS", hex(base), "first NS or SYN: NA or SYN-ACK full USB write 12 -> 6 ms (fixed virtual 6 ms poll)")
    cases=("idle","ipv4","dad","ns-other","na-first","rs-first","ns-only","na-usb-fail",
           "syn-first","ns-first","ack-data","extension","no-ack","after-syn","same-block","slow","aged")
    for case in cases:
        results=[]
        for base in BASES:
            candidate = exercise(base,stage/"LINK660.DLL",case,True)
            old = exercise(base,stage/"REF659.DLL",case,False)
            v, counts, shape = candidate
            assert counts[:-1] == old[1][:-1] and shape == old[2], case
            assert counts[-1] + v["Skip"] == old[1][-1], case
            results.append(candidate)
        assert results[0] == results[1], case
        print("PASS", case, "both bases; manual NS removed:", v["Skip"])
    print("PASS",len(cases),"ARM transport scenarios, both bases, old/new comparison")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    stage = fixtures()
    print("STAGE", stage)
    run(stage)
