"""Offline fixtures for 1.8. Inspect every request and reject extra traffic."""
import plistlib
import struct
from driver.iphone.mock17 import Link,CASES,RESULTS,DATA,MAPPING,header,tcp
from driver.iphone.mock16 import Bulk

QCASES={
    "io_qsplit":1,"io_qtcp":1,"io_qack":1,"io_qreverse":1,"io_qbig":1,
    "io_qerror":6,"io_qwrong":5,"io_qbinary":8,"io_qtruncated":7,
    "io_qover":4,"io_qzero":4,"io_qtail":4,"io_qfake":4,"io_qseq":4,
    "io_qshort":4,"io_qport":4,"io_qoffset":4,"io_qackbad":4,"io_qduplicate":4,
    "io_qtimeout":3,"io_qstop":9,"io_qrst":10,"io_qsend":2,"io_qclose":2,
}
class Query(Link):
    alloc=3072
    def __init__(self,p):
        super().__init__(p)
        self.qorder=[]
        self.qack=None
        self.ack=11
        self.next=0 if self.s=="io_wrap" else 0x11223345
        self.mux=3
        self.qactive=False
        self.acked=0
        self.pending=0
    def fixtures(self):
        s=self.s
        info={"Request":"QueryType","Type":"com.apple.mobile.lockdown"}
        if s=="io_qerror": info={"Request":"QueryType","Error":"Denied"}
        if s=="io_qwrong": info["Type"]="com.apple.other"
        if s=="io_qreverse": info=dict(reversed(info.items()))
        body=plistlib.dumps(info,sort_keys=False,fmt=plistlib.FMT_BINARY if s=="io_qbinary" else plistlib.FMT_XML)
        if s=="io_qbig": body=b' '*320+body
        if s=="io_qfake": body=b"garbage"+body
        if s=="io_qduplicate": body=body.replace(b"</dict>",b"<key>Type</key><string>com.apple.mobile.lockdown</string></dict>")
        if getattr(self,"public",False):
            from driver.iphone.mock40 import public_body
            body=public_body(s)
        length={"io_qover":0xffffffff,"io_qzero":0}.get(s,len(body))
        data=struct.pack(">I",length)+body
        if s=="io_qtail": data+=b'x'
        if s=="io_qshort": data+=b'x'*(4096 if getattr(self,'public',False) else 1024)
        def packet(payload,num=12,off=0):
            return (header(6,36+len(payload),num,3,0xfaceface)+
                    tcp(62078,2 if s=="io_qport" else 1,self.next+off+(s=="io_qseq"),
                        self.qack+(s=="io_qackbad"),4 if s=="io_qrst" else 16,
                        3 if s=="io_qoffset" else 5)+payload)
        frame=packet(data)
        self.packets=[(frame[:512],0),(frame[512:],len(data))] if len(frame)>512 else [(frame,len(data))]
        if s=="io_qsplit": self.packets=[(frame[:3],0),(frame[3:39],0),(frame[39:],len(data))]
        if s=="io_qtcp": self.packets=[(packet(data[:2]),2),(packet(data[2:],13,2),len(data)-2)]
        if s=="io_qack": self.packets=[(packet(b"")+packet(data,13),len(data))]
        if s=="io_qtruncated": self.packets=[(frame[j:j+1],0) for j in range(16 if getattr(self,"public",False) else 6)]
        if getattr(self,"public",False):
            self.packets=[(part[i:i+512],n if i+512>=len(part) else 0)
                          for part,n in self.packets for i in range(0,len(part),512)]
    def run(self,u,name,args):
        a,b,c,d,e,f,g=args
        s=self.s
        if name=="bulk" and self.order.count(4)==3:
            assert self.busy=={DATA,4,133} and b==c==g==0
            self.qactive=True
            self.qorder.append(a)
            if a==4:
                assert d==256 and f==DATA and 36<=e<512
                packet=bytes(u.mem_read(f,e))
                assert packet[:16]==header(6,e,self.mux,self.ack),(s,packet[:16].hex(),self.ack)
                self.mux+=1
                if self.qack is None:
                    assert packet[16:36]==tcp(1,62078,1,self.next,16)
                    assert struct.unpack(">I",packet[36:40])[0]==e-40
                    assert plistlib.loads(packet[40:])=={"Label":"CEProbe","Request":"QueryType"}
                    self.qack=e-35
                    self.fixtures()
                    if s=="io_qsend": return 0
                else:
                    assert e==36 and packet[29] in (16,4)
                    if packet[29]==16:
                        assert self.pending and not self.aborted
                        self.next+=self.pending
                        self.pending=0
                        self.acked+=1
                    if s in ("io_qover","io_qzero","io_qtail"): self.next+=self.pending
                    assert packet[16:]==tcp(1,62078,self.qack,self.next,packet[29]),s
                    if packet[29]==4 and s in ("io_endfail","io_qclose"): return 0
                self.length=e
            else:
                assert (a,d,e,f)==(133,0x380,512,DATA+512) and not self.pending
                self.data,self.pending=self.packets.pop(0)
                if self.pending and s not in ("io_qseq","io_qshort","io_qport","io_qoffset","io_qackbad","io_qrst"):
                    self.ack=13 if s=="io_qack" or (s=="io_qtcp" and self.acked) else 12
                self.length=len(self.data)
            self.begin=self.time
            self.busy.add(a+700)
            return a+700
        if self.qactive and self.qorder[-1]==133 and s in ("io_qtimeout","io_qstop"):
            if name=="complete": return 0
            if name=="Sleep" and s=="io_qstop": self.p.write(MAPPING+436,1)
            if name=="abort":
                assert not b and (s=="io_qstop" or self.time-self.begin==1500)
                self.aborted=True
                return 1
            if name=="release":
                self.busy.remove(a)
                self.aborted=False
                self.ack=11
                return 1
        if self.qactive and name=="status":
            assert a==self.qorder[-1]+700
            if a==833: u.mem_write(DATA+512,self.data)
            self.p.write(b,self.length)
            self.p.write(c,0)
            return 1
        return super().run(u,name,args)
    def verify(self,out):
        s=self.s
        if s in CASES or s in QCASES: self.s="cfg3"
        Bulk.verify(self,out)
        self.s=s
        code,stage,io,tx,rx,reads,ctrl,flags=struct.unpack_from("<8I",out,440)
        q,st,err,sent,received,n,body,closed=struct.unpack_from("<8I",out,472)
        if RESULTS.get(s)!=1 and s not in CASES and s not in QCASES or s=="io_v1":
            assert not self.order and out[440:]==bytes(64)
            return
        if CASES.get(s,1)!=1 and s!="io_endfail":
            assert code==CASES[s] and not self.qorder and not q
            return
        assert (code,stage,tx,flags)==(1,5,89,18)
        assert q==QCASES.get(s,2 if s=="io_endfail" else 1),(s,q)
        if q==1: assert closed==1 and self.acked and 0<body<=1020
        assert closed==int(s not in ("io_endfail","io_qclose","io_qsend","io_qrst","io_qstop"))
