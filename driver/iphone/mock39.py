"""Exercise the ARM code on a synthetic configuration 5 attachment. No device I/O."""
import plistlib
import struct
from types import SimpleNamespace

from driver.iphone.mock17 import header, tcp
from driver.iphone.mock18 import Query, QCASES
from driver.iphone.mock21 import Ncm
from driver.iphone.mock22 import Receive, RX, MAPPING

PRE={"noep":2, "openin":3, "openout":4, "badver":10, "ver1":1,"verwait":6}
LINK={"refused":6,"wrongport":5,"synshort":2,"synstop":9,"synfail":2,"oversize":2}
QUERY={name[3:]:code for name,code in QCASES.items()}
SCENARIOS=" ".join("io_sw_rxwc"+k for k in [*PRE,*LINK,*QUERY,"releasefail","closefail","abortfail"])

class Wired(Receive):
    public=False
    expected=QUERY
    size,opened,finished=2008,0x39554950,0x39444e45
    def __init__(self,p):
        super().__init__(p)
        self.kind=self.case[2:] if self.case.startswith("wc") else "ok"
        self.handles=set()
        self.pending=None
        self.phase="version"
        self.completed=False
        self.progress=0
        self.seq=0x11223345
        self.mux=0
        self.ack=65535
        self.req_ack=None
        if self.active5 and self.kind=="noep": self.data[4][57]=0x89

    def bulk39(self,u,args):
        a,b,c,d,e,f,g,_,_=args
        assert self.handles=={133,4} and self.pipe and self.alt=={3:1,5:0}
        assert not self.op and not self.pending and b==c==g==0
        k=self.kind
        phase=self.phase
        state=struct.unpack("<I",u.mem_read(MAPPING+568,4))[0]
        assert state==(14 if phase.startswith("version") else 15 if phase in ("setup","syn","synack","ack") else 16)
        data=b""
        if a==4:
            assert d==256 and f==RX
            packet=bytes(u.mem_read(f,e))
            if phase=="version":
                assert packet==struct.pack(">5I",0,20,2,0,0)
                self.phase="versionReply"
            else:
                assert packet[:16]==header(2 if phase=="setup" else 6,e,self.mux,self.ack)
                self.mux+=1
                if phase=="setup":
                    assert packet[16:]==b"\x07"
                    self.phase="syn"
                elif phase=="syn":
                    assert packet[16:]==tcp(1,62078,0,0,2)
                    self.phase="synack"
                elif phase=="ack":
                    assert packet[16:]==tcp(1,62078,1,self.seq,16)
                    self.phase="query"
                elif phase=="query":
                    assert packet[16:36]==tcp(1,62078,1,self.seq,16)
                    assert packet[36:40]==struct.pack(">I",len(packet)-40)
                    expect={"Request":"GetValue","Key":"DevicePublicKey","Label":"CEProbe"} if self.public else {"Request":"QueryType","Label":"CEProbe"}
                    assert plistlib.loads(packet[40:])==expect
                    if k=="qsend": return 0
                    self.req_ack=e-35
                    fixture=SimpleNamespace(s="io_"+k,qack=self.req_ack,next=self.seq,public=self.public)
                    Query.fixtures(fixture)
                    self.frames=fixture.packets
                    self.phase="read"
                else:
                    assert phase=="read" and e==36
                    flags=packet[29]
                    assert flags in (4,16)
                    if flags==16:
                        assert self.progress
                        self.seq+=self.progress
                        self.progress=0
                    else:
                        if k in ("qover","qzero","qtail"): self.seq+=self.progress
                        if k=="qclose": return 0
                        self.phase="closed"
                        self.completed=True
                    assert packet[16:]==tcp(1,62078,self.req_ack,self.seq,flags)
            length=35 if phase=="syn" and k=="synshort" else e
        else:
            assert (a,d,e)==(133,0x380,512)
            assert f==RX+(20 if phase=="versionReply" else 512) and not any(u.mem_read(f,e))
            if phase=="versionReply":
                data=struct.pack(">5I",0,20,{"badver":9,"ver1":1}.get(k,2),0,0)
                self.phase="setup"
            elif phase=="synack":
                data=header(6,36,11,1,0xfaceface)+tcp(1 if k=="wrongport" else 62078,1,self.seq-1,1,4 if k=="refused" else 18)
                self.phase="ack"
                self.ack=11
            else:
                assert phase=="read" and not self.progress
                data,self.progress=self.frames.pop(0)
                if self.progress and k not in ("qseq","qshort","qport","qoffset","qackbad","qrst","qtimeout","qstop"):
                    self.ack=13 if k=="qack" or (k=="qtcp" and not self.frames) else 12
            length=513 if phase=="synack" and k=="oversize" else len(data)
        self.pending=(phase,f,data,length)
        self.begin=self.time
        self.aborted=False
        return 99

    def run(self,u,name,args):
        a,b,c,*_=args
        k=self.kind
        if name=="open" and self.pipe:
            assert self.alt=={3:1,5:0} and not self.op and not self.pending
            addr=4 if self.handles else 133
            assert a==1234 and bytes(u.mem_read(b,7))==bytes([7,5,addr,2,0,2,0])
            if k==("openout" if addr==4 else "openin"): return 0
            self.handles.add(addr)
            return addr
        if name=="close" and a in self.handles:
            assert not self.pending and self.pipe
            self.handles.remove(a)
            return int(k!="closefail" or a!=133)
        if name=="bulk" and a in self.handles: return self.bulk39(u,args)
        if self.pending:
            phase,ptr,data,n=self.pending
            if name=="GetTickCount": return self.time&0xffffffff
            if name=="Sleep":
                assert a==5
                self.time+=a
                if (k,phase) in (("synstop","synack"),("qstop","read")): self.p.write(MAPPING+980,1)
                return 0
            assert a==99
            wait=(phase=="versionReply" and k=="verwait" or
                  phase=="synack" and k in ("synstop","abortfail") or
                  phase=="read" and data and k in ("qtimeout","qstop"))
            if name=="complete": return int(not wait and self.time-self.begin>=5)
            if name=="abort":
                assert wait and not b and self.time-self.begin==(5 if k.endswith("stop") else 1200)
                self.aborted=True
                return int(k!="abortfail")
            if name=="release":
                assert bool(wait)==self.aborted
                self.pending=None
                return int(not (k=="releasefail" and phase=="synack"))
            assert name=="status" and not wait
            if data: u.mem_write(ptr,data)
            self.p.write(b,n)
            self.p.write(c,4 if k=="synfail" and phase=="synack" else 0)
            return 1
        if name=="bulk": assert self.completed and not self.handles and (k=="ok" or self.expected.get(k)==1)
        if name in ("close","LocalFree","setAlt"): assert not self.handles
        return super().run(u,name,args)

    def next_result(self,before,out,rc):
        k=self.kind
        assert not self.handles and not self.pending and b"plist" not in out and b"lockdown" not in out
        mux,stage,tx,rx,_,_,major,_=struct.unpack_from("<8I",out,1900)
        link,ls,io,ltx,lrx,reads,ctrl,flags=struct.unpack_from("<8I",out,1932)
        query,qs,qio,_,_,_,body,closed=struct.unpack_from("<8I",out,1964)
        if k=="ok" or self.expected.get(k)==1:
            super().next_result(before,out,rc)
            if mux:
                assert (mux,stage,tx,rx,major)==(1,5,20,20,2)
                assert (link,ls,io,ltx,lrx,reads,ctrl,flags)==(1,5,0,89,36,1,0,18)
                assert query==closed==1 and 0<body<=(4092 if self.public else 1020) and self.completed
            else: assert not self.completed and not link and not query and not struct.unpack_from("<I",out,1788)[0]
            return
        Ncm.next_result(self,before,out,rc)
        assert not self.pipe and not self.op and not any(out[1828:1884])
        assert mux==PRE.get(k,1),(k,mux)
        if k in PRE: assert not link and not query
        if k in LINK: assert link==LINK[k] and not query
        if k in self.expected:
            assert link==1 and query==self.expected[k],(k,link,query)
            assert closed==int(k not in ("qclose","qsend","qrst","qstop"))
        uncertain=k in ("abortfail","releasefail","closefail")
        assert self.allocated==uncertain and bool(struct.unpack_from("<I",out,976)[0]&32)==uncertain
        assert self.alt[3]==int(uncertain) and self.alt[5]==0
        assert struct.unpack_from("<I",out,1772)[0]==(9 if k.endswith("stop") else 14)

def check_wired(case,log,msg):
    from driver.iphone.wired_check import assess
    verdict=assess(log)
    public="CEProbe 4.0" in log
    success="PUBLIC_FORMAT_ONLY" if public else "LOCKDOWN_ONLY"
    expected=QUERY
    if public:
        from driver.iphone.mock40 import Public
        expected=Public.expected
        assert "PUBLIC KEY" not in log and "LS0tLS1" not in log
        assert "coreAcquire=1 coreRelease=1 coreRandom=1 coreProtect=1 coreUnprotect=1" in log
    if "CEProbe 4.4" in log:
        from driver.iphone.mock44 import Flow
        expected=Flow.expected
        success="TWO_QUERIES_ONLY"
        if case=="io_sw_rxidle":
            assert assess(log.replace("segments=4","segments=3"))=="FLOW"
            assert assess(log.replace("replies=2","replies=1"))=="FLOW"
    if case=="io_sw_rxidle":
        assert verdict==success,verdict
        if public:
            assert assess(log.replace("keyFormat=1","keyFormat=0"))=="KEY_FORMAT"
            assert assess(log.replace("keyBits=2048","keyBits=127"))=="KEY_FORMAT"
        assert assess(log.replace("closed=1","closed=0"))=="QUERY"
        assert assess(log.replace("RuleAbsent=1","RuleAbsent=0"))=="CLEANUP"
        assert assess(log.replace("restore=1","restore=0"))=="CLEANUP"
        assert assess(log.replace("[END]",""))=="INCOMPLETE"
        assert assess(log+log)=="INCOMPLETE"
    assert "lockdown" not in log.lower().replace("configuration 5 lockdown","") and "<plist" not in log
    k=case.removeprefix("io_sw_rxwc")
    if k in ("closefail","abortfail","releasefail"):
        assert "接口复原未确认" in msg and verdict=="CLEANUP"
    if k in PRE: assert verdict=="MUX",verdict
    if k in LINK: assert verdict==("STOPPED" if k=="synstop" else "LINK"),verdict
    if k in expected: assert verdict==(success if expected[k]==1 else "STOPPED" if k=="qstop" else "QUERY"),verdict
    if k in expected:
        assert f"queryResult={expected[k]} " in log
        assert (("已确认手机公钥格式" if public else "手机控制查询成功") in msg)==(expected[k]==1)
    if k in LINK: assert f"linkResult={LINK[k]} " in log
    if k in PRE: assert f"muxResult={PRE[k]} " in log and "linkResult=0 " in log
