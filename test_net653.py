"""6.53 ARM-only transport tests. Synthetic peers, no phones, external I/O or app."""
import argparse
import re
import subprocess
import tempfile
from pathlib import Path
from struct import unpack_from

import build
from build_sd653 import BASE, ROOT, arm_profile, network_objects
from driver.iphone.delivery653 import FIELDS, PREFIX, stage as classify
from test_net633 import HOST, REG
from test_net652 import Local, BASES, EXPORTS, frame


@arm_profile()
def fixtures():
    stage = Path(tempfile.mkdtemp(prefix="net653_", dir=BASE))
    objects, flags = network_objects(stage, diagnostic_only=True)
    saved = build.work
    try:
        build.work = stage
        for name, args in (("NET653SIM", flags), ("NET653REF", [f for f in flags if f != "-DNET653"])):
            build.build(name, *args, "-DOFFLINE653", folder=stage, src="net633/offline653.c",
                        exports=(*EXPORTS, "fixture653"), objects=objects, writable=True)
    finally:
        build.work = saved
    return stage


class RAM(Local):
    reject = usb_error = False

    def hook(self, u, pc, size, user):
        api = self.apis[pc]
        port = u.reg_read(REG[0])
        error = u.reg_read(REG[2])
        out = self.pending and self.pending[0] == 6
        super().hook(u, pc, size, user)
        if self.reject and api == 29 and port == 6:
            self.pending = self.data = None
            self.sent.pop()
            u.reg_write(REG[0], 0)
        if self.usb_error and out and api == 33:
            u.mem_write(error, b"\x01\x00\x00\x00")

    def reply(self, n, flags=4, source=49152):
        assert self.call("fixture653", source, n, flags) == 0

    def delivery(self):
        return {key[len(PREFIX):]: self.stat(172+i) for i, key in enumerate(FIELDS)}


def exercise(base, image, case, observe):
    m = RAM(base, image=image)
    trace = []

    def send(packet):
        result = m.send(packet)
        trace.extend(result)
        return result

    def connect(source=49152):
        result = send(frame(source=source))
        synack, = [b for kind,b in result if kind == 6 and b[13] & 18 == 18]
        ack = (unpack_from(">I", synack, 4)[0]+1) & 0xffffffff
        send(frame(101, ack, 16, source=source))
        return ack

    a = connect()
    if case != "idle":
        send(frame(101, a, 24, b"x"*274))
    if case in ("duplicate", "gap", "overlap"):
        seq = {"duplicate":101, "gap":380, "overlap":370}[case]
        send(frame(seq, a, 24, b"x"*274))
    elif case == "idle":
        pass
    elif case == "refused":
        m.reply(128, 5)
    elif case == "output-error":
        m.reply(128, 6)
    elif case in ("short", "cancel", "error", "submit-failure"):
        m.reply(128)
        m.reject = case == "submit-failure"
        m.data = b""
        m.step(want=-6 if m.reject else 0)
        if case == "short":
            m.short = True
            m.step(want=-4)
        elif case == "error":
            m.usb_error = True
            m.step(want=1)
        elif case == "cancel":
            m.data = None
            m.step(301, want=1)
    elif case == "second-pcb":
        b = connect(49153)
        m.reply(128)
        send(b"")
        m.reply(87, 0, 49153)
        send(b"")
        send(frame(101, b+87, 16, source=49153))
    elif case == "later-write":
        m.reply(128)
        send(b"")
        send(frame(375, a+128, 16))
        m.reply(140, 0)
        send(b"")
        send(frame(375, a+268, 16))
    elif case == "coalesced":
        # One peer ACK may release data beyond the first application reply.
        m.reply(128, 6)
        m.reply(240, 0)
        send(b"")
        send(frame(375, a+368, 16))
    elif case == "retransmit":
        m.reply(128)
        send(b"")
        for _ in range(55):
            m.data=b""  # complete the pending IN normally while time advances
            m.step(125)
            trace.extend(m.drain())
            if len([b for k,b in trace if k==6 and len(b)>(b[12]>>4)*4]) >= 2:
                break
        send(frame(375, a+128, 16))
    else:
        n = 2048 if case in ("split", "partial") else 408 if case == "usb-pad" else 128
        m.reply(n, 0 if case=="generic" else 4)
        result = send(b"")
        data = [len(b)-(b[12]>>4)*4 for k,b in result if k==6 and len(b)>(b[12]>>4)*4]
        # The initial congestion window may withhold the final segment.
        if case in ("split", "partial"):
            assert len(data)>1 and sum(data)<=n
            acknowledged = sum(data) if sum(data)<n else n-data[-1]
            extra = send(frame(375, a+acknowledged, 16))
            data.extend(len(b)-(b[12]>>4)*4 for k,b in extra
                        if k==6 and len(b)>(b[12]>>4)*4)
        assert sum(data) == n, (case, data)
        if case not in ("partial", "unconfirmed"):
            send(frame(375, a+n, 16))
            send(frame(375, a+n, 16))  # duplicate ACK must not advance counters
    v, old = m.delivery(), m.sample()
    if m.stat(7) == 1:
        m.step(stop=1, want=2)
    assert not m.pending and m.stat(7)==2 and m.stat(5)==0
    assert v==m.delivery(), "cleanup changed evidence"
    oldstats = tuple(m.stat(i) for i in range(172))
    if observe:
        assert sum(v["Rx"+k] for k in ("Next","Old","Ahead","Overlap"))==old["PayMatch"]
        assert v["AckBytes"]<=v["GenLen"] and v["UniqueBytes"]<=v["GenLen"]
        if case=="idle":
            assert not any(v.values())
        elif case in ("duplicate", "gap", "overlap"):
            assert v["RxNext"]==v["Rx"+{"duplicate":"Old","gap":"Ahead","overlap":"Overlap"}[case]]==1
            assert old["PayBytes"]==548 and old["RecvBytes"]==(543 if case=="overlap" else 274)
            assert classify(v)=="NO_REPLY"
        else:
            assert v["IsM2"]==int(case!="generic") and not v["Untracked"]
            if case=="refused":
                assert v["WriteErr"] and not v["OutputOK"] and classify(v)=="TCP_WRITE_FAILED"
            elif case=="output-error":
                assert v["WriteOK"] and v["OutputErr"] and classify(v)=="OUTPUT_FAILED"
            elif case in ("short","error","cancel","submit-failure"):
                key={"short":"Short","error":"Error","cancel":"Cancel","submit-failure":"Error"}[case]
                assert v[key]==1 and v["Queued"]==1 and v["Full"]==v["AckBytes"]==0
                assert v["Submitted"]==int(case!="submit-failure")
            else:
                assert v["WriteOK"] and v["Queued"]==v["Submitted"]==v["Full"]>0
                assert v["UniqueBytes"]==v["GenLen"]
                if case!="retransmit":
                    assert v["FullBytes"]==v["GenLen"]
                if case in ("second-pcb","unconfirmed"):
                    assert not v["AckCalls"] and classify(v)=="USB_COMPLETE_NO_TCP_ACK"
                elif case=="partial":
                    assert v["AckBytes"]==acknowledged and classify(v)=="TCP_ACK_PARTIAL"
                else:
                    assert classify(v)=="TCP_ACK_COMPLETE" and v["AckCalls"]==(2 if case=="split" else 1)
                    assert v["AckDoneMs"]>=v["AckMs"]>=v["GenMs"]
                    if case=="split":
                        assert v["Full"]>1 and v["GenLen"]==2048
                    if case=="retransmit":
                        assert v["FullBytes"]>=256 and v["UniqueBytes"]==128
                    if case=="usb-pad":
                        assert m.stat(12)>0 and v["FullBytes"]==408
        assert m.call("boot",4,HOST+256)==0
        assert not any(m.delivery().values())
        m.step(stop=1,want=2)
    return oldstats, trace, v


def run(stage):
    fields=re.findall(r"\bX\((\w+)\)", (ROOT/"net633/delivery653_fields.h").read_text(encoding="utf8"))
    assert tuple(PREFIX+k for k in fields)==FIELDS
    cases=("idle","duplicate","gap","overlap","refused","output-error","submit-failure",
           "short","error","cancel","unconfirmed","complete","split","partial","retransmit",
           "second-pcb","later-write","coalesced","generic","usb-pad")
    for case in cases:
        results=[]
        for base in BASES:
            ref=exercise(base,stage/"NET653REF.DLL",case,False)
            obs=exercise(base,stage/"NET653SIM.DLL",case,True)
            assert ref[:2]==obs[:2], f"transport changed: {case}"
            results.append(obs)
        assert results[0]==results[1], f"relocation changed: {case}"
        print("PASS",case,classify(obs[2]),"both bases, prior counters and output unchanged")
    print("PASS",len(cases),"scenarios, two ARM bases, observer on/off")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage",type=Path)
    try:
        path=parser.parse_args().stage or fixtures()
        print("STAGE",path)
        run(path)
    except subprocess.CalledProcessError as exc:
        if exc.stderr:
            print(exc.stderr)
        raise
