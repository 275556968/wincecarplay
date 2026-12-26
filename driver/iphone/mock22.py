"""Synthetic NTB16 and fake CE USB_FUNCS. No USB hardware is used."""
import struct
from driver.iphone.mock21 import Ncm
from driver.iphone.test_driver import SCRATCH,MAPPING
RX=SCRATCH+8192
TESTS=" ".join("io_sw_rx"+n for n in (
    "idle","silent","stop","abort","close","open","api","alloc","occupied","noalt",
    "back","backread","unplug","size","zero","getwait","seterr","changed","caps",
    "signature","length","chain","overlap","truncated","two","second","pointer"))

def block(case):
    size=160
    p=bytearray(size)
    struct.pack_into("<4sHHHH",p,0,b"NCMH",12,17,size,12)
    struct.pack_into("<4sHHHH",p,12,b"NCM0",16,0,34,60)
    p[46:48]=b"\x86\xdd"
    p[48:54]=b"SECRET"
    if case=="two":
        struct.pack_into("<H",p,16,20)
        struct.pack_into("<HH",p,24,98,60)
        p[110:112]=b"\x08\x00"
    if case=="signature": p[0]=0
    if case=="length": p[8]=161
    if case=="chain": p[18]=12
    if case=="overlap": p[20]=18
    if case=="pointer": p[21]=255
    if case=="truncated": return bytes(p[:10])
    if case=="zero": return b""
    return bytes(p)

class Receive(Ncm):
    size,opened,finished=1884,0x22554950,0x22444e45
    params=(28,3,32764,4,0,4,0,32764,4,0,4,512)
    def __init__(self,p):
        super().__init__(p)
        self.case=self.s.removeprefix("io_post_rx")
        self.op=None
        self.allocated=self.pipe=False
        self.alt={3:0,5:0}
        if self.case=="occupied": self.alt[3]=1
        self.actions=[]
        if self.active5:
            self.data[4]=self.data[4].replace(bytes([6,36,26,0,1,17]),bytes([6,36,26,0,1,187]))
            if self.case=="caps": self.data[4][self.data[4].index(bytes([6,36,26,0,1,187]))+5]^=1
            if self.case=="changed": self.params=(28,1)+self.params[2:]
        for slot,name in ((15,"getAlt"),(16,"setAlt"),(23,"open"),(26,"close"),(29,"bulk")):
            p.write(SCRATCH+4*slot,0 if self.case=="api" and slot==16 else p.stub(name))

    def run(self,u,name,args):
        a,b,c,d,e,f,g,h,i=args
        case=self.case
        if name=="LocalAlloc" and b==32768:
            assert self.active5 and a==64 and not self.allocated and self.ntb==[2,4]
            if case=="alloc": return 0
            self.allocated=True
            u.mem_write(RX,bytes(b)+b"DONE")
            return RX
        if name=="LocalFree" and a==RX:
            assert self.allocated and not self.op and not self.pipe
            assert bytes(u.mem_read(RX+32768,4))==b"DONE"
            self.allocated=False
            return 0
        if name in ("getAlt","setAlt","open","close","bulk"):
            assert self.allocated and not self.live and not self.op
            if name in ("getAlt","setAlt"):
                assert (a,b,c,d)==(1234,0,0,0x100) and e in self.alt and not self.pipe
                self.iface=e
                if name=="getAlt":
                    assert f==RX
                    self.dataIn=bytes([self.alt[e]])
                else:
                    assert f in (0,1)
                    self.alt[e]=f
                    if case=="noalt" and f: self.alt[e]=0
                    if case=="backread" and not f: self.alt[e]=1
                    self.dataIn=b""
                self.actions.append((name,e,f if name=="setAlt" else -1))
            elif name=="open":
                ep=bytes(u.mem_read(b,7))
                assert a==1234 and self.alt[self.iface]==1 and not self.pipe
                assert ep==bytes([7,5,135 if self.iface==3 else 136,2,0,2,0])
                if case=="open": return 0
                self.pipe=True
                return 95
            elif name=="close":
                assert a==95 and self.pipe
                self.pipe=False
                return int(case!="close")
            else:
                assert self.pipe and (a,b,c,d,e,f,g)==(95,0,0,0x380,32768,RX,0)
                if self.iface==3:
                    self.first_bulk=bytes(u.mem_read(MAPPING,self.size))
                self.dataIn=block(case)
            self.op=name
            self.begin=self.time
            self.wait=(name=="bulk" and (case in ("idle","stop","abort") or
                       (case=="silent" and self.iface==3))) or (name=="getAlt" and case=="getwait")
            self.aborted=False
            return 96
        if self.op:
            if name=="GetTickCount": return self.time&0xffffffff
            if name=="Sleep":
                assert a==5
                self.time+=a
                if case=="stop" and self.op=="bulk": self.p.write(MAPPING+564+416,1)
                return 0
            assert a==96
            if name=="complete": return int(not self.wait and self.time-self.begin>=10)
            if name=="abort":
                assert self.wait and b==0 and not self.aborted
                assert self.time-self.begin=={"stop":5,"getwait":500}.get(case,1200)
                self.aborted=True
                return int(case!="abort")
            if name=="release":
                assert self.wait==self.aborted
                self.op=None
                return 1
            assert name=="status" and not self.wait
            error=(self.op=="bulk" and (case=="unplug" or case=="second" and self.iface==5)) or (
                    self.op=="setAlt" and case==("back" if not self.alt[self.iface] else "seterr"))
            self.p.write(c,4 if error else 0)
            self.p.write(b,32769 if case=="size" and self.op=="bulk" else len(self.dataIn))
            if self.dataIn: u.mem_write(RX,self.dataIn)
            return 1
        return super().run(u,name,args)

    def next_result(self,before,out,rc):
        super().next_result(before,out,rc)
        case=self.case
        assert not self.op and not self.pipe and b"SECRET" not in out
        assert self.allocated==(case in ("abort","close"))
        first=struct.unpack_from("<14I",out,1772)
        second=struct.unpack_from("<14I",out,1828)
        if not self.active5 or self.s in ("io_post_badunion","io_post_badcfg","io_post_iad","io_post_adj") or self.s.startswith("io_post_ntb") or case in ("changed","caps"):
            assert not self.actions and first==second==(0,)*14,(case,first,second)
            return
        expected={"api":3,"alloc":4,"occupied":10,"noalt":10,"open":12,"idle":6,"silent":6,
                  "stop":9,"abort":6,"getwait":6,"seterr":7,"unplug":7,"size":8,"zero":8}
        assert first[0]==expected.get(case,1),(case,first,second)
        if case in ("api","alloc","occupied","getwait"):
            assert not any(a[0]=="setAlt" for a in self.actions)
        elif case in ("abort","close","back","backread"):
            assert first[12]!=1 and struct.unpack_from("<I",out,564+388+24)[0]&32
        else:
            assert first[12:]==(1,0) and self.alt=={3:0,5:0}
        if case in ("occupied","getwait","api","alloc","noalt","open","stop","abort","close","back","backread","unplug","seterr","size","zero"):
            assert not any(a[1]==5 for a in self.actions) and not any(second)
            return
        assert second[0]=={"idle":6,"second":7}.get(case,1) and second[12:]==(1,0),(case,second)
        if case in ("idle","silent"): assert not first[8]
        else:
            want={"signature":2,"length":3,"chain":4,"overlap":5,"pointer":5,"truncated":2}.get(case,1)
            assert first[8]==want,(case,first)
            assert first[9:12]==((2,1,1) if case=="two" else (1,1,0) if want==1 else (0,0,0))

def check_report(case,log,msg):
    assert "SECRET" not in log and ("network TX" in log or "one local mDNS query" in log)
    assert log.count("rxIF=")==2
    if case=="io_sw_rxidle": assert ("已确认手机公钥格式" if "CEProbe 4.0" in log else "手机控制查询成功" if ("CEProbe 3.9" in log or "CEProbe 4.4" in log) else "两路已打开") in msg and log.count("restore=1 after=0")==2
    if case=="io_sw_rxsilent": assert ("已确认手机公钥格式" if "CEProbe 4.0" in log else "手机控制查询成功" if ("CEProbe 3.9" in log or "CEProbe 4.4" in log) else "收到 USBMUX 版本" if ("CEProbe 2.8" in log or "CEProbe 2.9" in log) else "收到标有 IPv6") in msg
    if case in ("io_sw_rxabort","io_sw_rxclose","io_sw_rxback","io_sw_rxbackread"):
        assert "接口复原未确认" in msg
    if case in ("io_sw_rxchanged","io_sw_rxcaps"): assert "跳过数据接收" in msg
    if case=="io_sw_rxtwo": assert "frames=2 ipv6=1 ipv4=1" in log
