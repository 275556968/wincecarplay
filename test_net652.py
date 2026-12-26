"""Isolated 6.52 ARM transport regressions. No USB, socket or identity material."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile
from struct import pack, unpack_from

import build
from build_sd652 import BASE, ROOT, network_objects
from driver.iphone.first652 import FIELDS, PREFIX
from driver.iphone.mock630 import block
from net632.test_receiver import checksum, ip, mac, packet, peer, remote
from test_net633 import Model, HOST

BASES = (0x10000000, 0x32000000)
TARGET = ip("fe80::2")
EXPORTS = ("boot", "pump633", "stats633")


def fixtures():
    """Same RAM transport, with and without the read-only observation."""
    stage = Path(tempfile.mkdtemp(prefix="net652_", dir=BASE))
    objects, flags = network_objects(stage, diagnostic_only=True)
    saved = build.work
    try:
        build.work = stage
        for name, gate in (("NET652SIM", flags), ("NET652REF", [f for f in flags if f != "-DNET652"])):
            build.build(name, *gate, folder=stage, src="net633/port.c",
                        exports=EXPORTS, objects=objects, writable=True)
    finally:
        build.work = saved
    return stage


class Local(Model):
    def call(self, name, *args):
        if name == "boot" and args[0] == 5:
            assert super().call(name, *args) == 4
            return super().call(name, 4, args[1])
        return super().call(name, *args)

    def sample(self):
        return {name[len(PREFIX):]: self.stat(139+i) for i, name in enumerate(FIELDS)}


def frame(seq=100, ack=0, flags=2, data=b"", *, to=TARGET, source=49152, port=7000, ext=False):
    body = pack(">HHIIBBHHH", source, port, seq, ack, 80, flags, 4096, 0, 0) + data
    if not ext:
        return packet(6, body, to=to)
    body = body[:16] + pack(">H", checksum(peer, to, 6, body)) + body[18:]
    hop = bytes([6, 0]) + bytes(6)
    ip6 = pack(">IHBB", 6 << 28, len(hop)+len(body), 0, 64) + peer + to
    return bytes(block(mac + remote + b"\x86\xdd" + ip6 + hop + body))


def exercise(base, image, case, enabled):
    """Use identical inputs and compare old counters and outbound frames in RAM."""
    m = Local(base, image=image)
    traces = []

    def send(*frames):
        raw = frames[0] if len(frames) == 1 else bytes(block(*(f[28:] for f in frames)))
        result = m.send(raw)
        traces.append(result)
        return result

    def connect(source=49152, payload=b""):
        result = send(frame(source=source))
        synack, = [body for kind, body in result if kind == 6 and body[13] & 18 == 18]
        reply = (unpack_from(">I", synack, 4)[0]+1) & 0xffffffff
        send(frame(101, reply, 16, payload, source=source))
        return reply

    if case == "no-target":
        send(frame(to=ip("fe80::9")), frame(port=7101))
    elif case == "syn-only":
        send(frame())
    elif case == "empty":
        connect()
        send(frame(1, 0, 16, b"other", to=ip("fe80::9")))
    elif case == "ack-data":
        connect(payload=b"first")
    elif case == "early-data":
        # Out of order: stack has the later bytes but is still waiting for the first.
        a = connect()
        send(frame(107, a, 24, b"later"))
    elif case == "delayed":
        a = connect()
        send(frame(107, a, 24, b"later"))
        m.step(75)
        send(frame(101, a, 24, b"first-"))
    elif case == "duplicate":
        a = connect()
        f = frame(101, a, 24, b"once")
        send(f, f)
    elif case == "extension":
        a = connect()
        send(frame(101, a, 24, b"hop", ext=True))
    elif case == "two-connections":
        connect()
        connect(49153, b"second")
    elif case == "peer-close":
        a = connect()
        send(frame(101, a, 17))
    elif case == "timer-wrap":
        a = connect()
        m.step(150)
        m.step(151, want=1)
        m.step()
        m.drain()
        send(frame(101, a, 24, b"clock"))
    elif case == "other-after":
        connect()
        send(frame(port=7101))
        send(frame(source=49154, flags=16, data=b"not bound"))
    else:
        raise ValueError(case)

    v = m.sample()
    m.step(stop=1, want=2)
    assert not m.pending and not m.stat(5) and m.stat(7) == 2
    assert v == m.sample(), "forced cleanup must not masquerade as a remote close"
    old = tuple(m.stat(i) for i in range(119))
    if enabled:
        assert v["Short"]+v["OtherAddr"]+v["OtherPort"]+old[89] == old[25]+old[54]
        assert v["BadHeader"]+v["Empty"]+v["PaySeg"] == old[89]
        assert v["RecvBytes"] == old[1]
        if case == "no-target":
            assert v["OtherAddr"] == v["OtherPort"] == 1 and not old[89]
        elif case == "syn-only":
            assert old[17] == 1 and old[0] == 0 and v["StateMask"] & (1 << 3)
        elif case == "empty":
            assert old[0] == 1 and v["Empty"] == 2 and not old[1]
            assert v["PostElse"] == v["OtherAddr"] == v["OtherPay"] == 1
            assert v["LastStateMask"] == 16 and v["PeakActive"] == 1
        elif case == "ack-data":
            assert v["PaySeg"] == v["PayMatch"] == v["RecvCalls"] == 1
            assert v["FirstPayMs"] == v["AcceptMs"] == v["FirstRecvMs"]
            assert v["PostPay"] == 0 and v["RecvBytes"] == v["FirstRecvLen"] == 5
        elif case == "early-data":
            assert v["PayMatch"] == v["PostPay"] == 1 and v["RecvCalls"] == 0
        elif case == "delayed":
            assert v["PaySeg"] == 2 and v["RecvBytes"] == 11
            assert v["FirstRecvMs"]-v["FirstPayMs"] >= 75
        elif case == "duplicate":
            assert v["PaySeg"] == 2 and v["PayBytes"] == 8 and v["RecvBytes"] == 4
        elif case == "extension":
            assert old[54] == 1 and v["FirstPayLen"] == v["RecvBytes"] == 3
        elif case == "two-connections":
            assert old[0] == v["PeakActive"] == 2 and v["PostSyn"] == 1
            assert v["PostUnmatched"] == 1 and v["RecvBytes"] == 6
        elif case == "peer-close":
            assert v["PeerClose"] == v["Fin"] == old[2] == 1
        elif case == "timer-wrap":
            assert m.now < 1000 and v["FirstRecvMs"] > 300 and v["RecvBytes"] == 5
        elif case == "other-after":
            assert v["PostElse"] == v["OtherPort"] == v["PostUnmatched"] == 1
            assert v["PaySeg"] == 1 and not v["PayMatch"] and not v["RecvCalls"]
        assert m.call("boot", 4, HOST+256) == 0
        assert not any(m.sample().values()), "stale evidence after boot"
        m.step(stop=1, want=2)
    return old, traces, v


def run(stage):
    fields = re.findall(r"\bX\((\w+)\)", (ROOT / "net633/first652_fields.h").read_text(encoding="utf8"))
    assert tuple(PREFIX + k for k in fields) == FIELDS
    cases = ("no-target", "syn-only", "empty", "ack-data", "early-data", "delayed",
             "duplicate", "extension", "two-connections", "peer-close", "timer-wrap",
             "other-after")
    for case in cases:
        results = []
        for base in BASES:
            ref = exercise(base, stage / "NET652REF.DLL", case, False)
            obs = exercise(base, stage / "NET652SIM.DLL", case, True)
            assert ref[:2] == obs[:2], f"transport changed: {case}"
            results.append(obs)
        assert results[0] == results[1], f"relocation mismatch: {case}"
        print("PASS", case, "both bases + unchanged outputs")
    print("PASS", len(cases), "scenarios, 2 ARM bases, observer on/off")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path)
    try:
        path = parser.parse_args().stage or fixtures()
        print("STAGE", path)
        run(path)
    except subprocess.CalledProcessError as exc:
        if exc.stderr:
            print(exc.stderr)
        raise
