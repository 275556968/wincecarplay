"""Read-only trace comparison on the isolated ARM transport, no app or hardware."""
import argparse
from pathlib import Path
import re
from struct import unpack_from
import tempfile

import build
from build_sd654 import BASE, ROOT, arm_profile, network_objects
from driver.iphone import events654
from driver.iphone.mock630 import block
from test_net633 import HOST
from test_net652 import BASES, EXPORTS, frame
from test_net653 import RAM, run as check_delivery


@arm_profile()
def fixtures():
    stage = Path(tempfile.mkdtemp(prefix="net654_", dir=BASE))
    objects, flags = network_objects(stage, diagnostic_only=True)
    saved = build.work
    try:
        build.work = stage
        # Keep the RAM-only DLL filenames expected by the 6.53 regression.
        for name, args in (("NET653SIM", flags), ("NET653REF", [f for f in flags if f != "-DNET654"])):
            build.build(name, *args, "-DOFFLINE653", folder=stage, src="net633/offline653.c",
                        exports=(*EXPORTS, "fixture653"), objects=objects, writable=True)
    finally:
        build.work = saved
    return stage


def damaged(packet):
    buf = bytearray(packet)
    buf[-4] ^= 1
    return bytes(buf)


def exercise(base, image, case, observed):
    m = RAM(base, image=image)
    trace = []

    def send(*frames):
        data = frames[0] if len(frames)==1 else bytes(block(*(f[28:] for f in frames)))
        out = m.send(data)
        trace.extend(out)
        return out

    if case != "idle":
        synack, = [b for k,b in send(frame()) if k==6 and b[13]&18==18]
        a = (unpack_from(">I",synack,4)[0]+1)&0xffffffff
        send(frame(101,a,16,b"abc" if case=="handshake-data" else b""))
        data = frame(101,a,24,b"abc",ext=case=="extension")
        end = frame(101,a,20)
        if case in ("damaged-reset","peer-reset"):
            # Reproduce the 15,960 ms interval in QM37 using a virtual clock.
            m.data=b""
            m.step(15000)
            trace.extend(m.drain())
            # Timer-driven network output can consume more pump ticks.
            delta = m.stat(8) - m.sample()["AcceptMs"]
            assert 15000 <= delta < 15960
            m.data = damaged(end) if case=="damaged-reset" else end
            m.step(15960-delta)
            trace.extend(m.drain())
        elif case=="peer-fin":
            send(frame(101,a,17))
        elif case=="data-then-fin":
            send(data,frame(104,a,17))
        elif case=="same-tick":
            send(frame(101,a,16),data,frame(104,a,20))
        elif case=="unmatched":
            send(frame(101,a,20,source=49155))
        elif case=="delayed":
            send(frame(104,a,24,b"xyz"))
            send(data)
        elif case=="damaged-data":
            send(damaged(data),data)
        elif case=="extension":
            send(data)
        elif case=="other-port":
            send(frame(101,a,24,b"abc",port=7123))
        elif case=="other-connection":
            other, = [b for k,b in send(frame(source=49153)) if k==6 and b[13]&18==18]
            b = (unpack_from(">I",other,4)[0]+1)&0xffffffff
            send(frame(101,b,16,source=49153))
            send(end)
        elif case=="first-data":
            send(data)
        elif case not in ("quiet","handshake-data"):
            raise ValueError(case)

    def snapshot():
        return {name:m.stat(202+i) for i,name in enumerate(events654.FIELDS)}

    raw = snapshot()
    old = m.sample()
    m.step(stop=1,want=2)
    assert raw==snapshot() and not m.pending
    counters = tuple(m.stat(i) for i in range(202))
    if observed:
        d = {**raw, **{"lwN652"+k:v for k,v in old.items()}, "lwBytes":m.stat(1),
             "lwN648TcpFlags":m.stat(113),"lwN648TcpMaxPay":m.stat(114)}
        assert events654.consistent(d), (case,raw)
        events = events654.events(raw)
        post,pay,rst = (events[k] for k in events654.NAMES)
        if case in ("idle","quiet","other-port"):
            assert not any(raw.values())
        elif case in ("damaged-reset","peer-reset"):
            assert post==rst and not pay["No"] and rst["No"]==3
            assert rst["Before"]==4 and rst["Input"]==rst["Pos"]==1
            assert old["Empty"]==3 and old["Rst"]==1 and not old["PaySeg"]
            assert rst["Ms"]-old["AcceptMs"]==15960
            if case=="peer-reset":
                assert rst["Check"]==rst["Error"]==old["Lost"]==1 and rst["After"]==0
            else:
                assert rst["Check"]==2 and rst["After"]==4 and not rst["Error"]
                assert old["Lost"]==0 and old["LastStateMask"]==16
        elif case=="peer-fin":
            assert post["Close"] and not rst["No"] and not pay["No"]
        elif case in ("first-data","extension","data-then-fin"):
            assert post==pay and pay["Check"]==1 and pay["Delivered"]==3
            assert not pay["Close"] and not rst["No"]
        elif case=="same-tick":
            assert [post["No"],pay["No"],rst["No"]]==[3,4,5]
            assert post["Ms"]==pay["Ms"]==rst["Ms"]
            assert pay["Delivered"]==3 and rst["Error"]==1 and not rst["After"]
        elif case=="unmatched":
            assert not rst["Before"] and not rst["Pos"] and not rst["Error"]
            assert old["LastStateMask"]==16
        elif case=="other-connection":
            assert rst["Before"]==4 and not rst["After"] and rst["Error"]==1
            assert old["LastStateMask"]==16 and old["PeakActive"]==2
        elif case=="delayed":
            assert pay["Pos"]==3 and not pay["Delivered"] and old["RecvBytes"]==6
        elif case=="damaged-data":
            assert pay["Check"]==2 and not pay["Delivered"] and old["RecvBytes"]==3
        elif case=="handshake-data":
            assert pay["Before"]==3 and pay["After"]==4 and pay["Delivered"]==3 and not post["No"]
        assert m.call("boot",4,HOST+256)==0
        assert not any(snapshot().values())
        m.step(stop=1,want=2)
    return counters,trace,raw


def run(stage):
    names=re.findall(r"\bX\((\w+)\)",(ROOT/"net633/events654_fields.h").read_text(encoding="utf8"))
    assert tuple(events654.PREFIX+k for k in names)==events654.FIELDS
    cases=("idle","quiet","first-data","handshake-data","extension","damaged-data","delayed",
           "other-port","peer-fin","data-then-fin","unmatched","damaged-reset","peer-reset",
           "other-connection","same-tick")
    for case in cases:
        outputs=[]
        for base in BASES:
            ref=exercise(base,stage/"NET653REF.DLL",case,False)
            obs=exercise(base,stage/"NET653SIM.DLL",case,True)
            assert ref[:2]==obs[:2], case
            outputs.append(obs)
        assert outputs[0]==outputs[1], case
        print("PASS",case,"both bases; previous counters and output unchanged")
    print("PASS",len(cases),"event scenarios, two ARM bases")
    check_delivery(stage)


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage",type=Path)
    path=parser.parse_args().stage or fixtures()
    print("STAGE",path)
    run(path)
