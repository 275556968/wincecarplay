"""Model one known iPhone control stream in RAM. Check every outbound byte."""
import struct
from driver.iphone.mock16 import Bulk,DATA,MAPPING,RESULTS
CASES={
    "io_split":1,"io_control":1,"io_coalesce":1,"io_options":1,"io_wrap":1,
    "io_setupfail":2,"io_synshort":2,"io_ackfail":2,"io_endfail":2,
    "io_linktime":3,"io_marker":4,"io_over":4,"io_under":4,"io_header":4,
    "io_port":5,"io_dest":5,"io_refused":6,"io_acknum":7,"io_flags":7,
    "io_trailing":7,"io_fragments":8,"io_linkstop":9,
}
def header(kind,n,seq,ack,marker=0xfeedface):
    return struct.pack(">IIIHH",kind,n,marker,seq,ack)
def tcp(src,dst,seq,ack,flags,offset=5):
    return struct.pack(">HHIIBBHHH",src,dst,seq,ack,offset<<4,flags,512,0,0)
class Link(Bulk):
    def __init__(self,p):
        super().__init__(p)
        s=self.s
        self.order=[]
        self.active=False
        seq=0xffffffff if s=="io_wrap" else 0x11223344
        self.frames=[
            header(2,17,0,65535)+b'\x07',
            header(6,36,1,65535)+tcp(1,62078,0,0,2),
            header(6,36,2,11)+tcp(1,62078,1,(seq+1)&0xffffffff,16),
            header(6,36,3,11)+tcp(1,62078,1,(seq+1)&0xffffffff,4)]
        n={"io_over":449,"io_under":15,"io_options":40}.get(s,36)
        reply=header(6,n,11,1,0 if s=="io_marker" else 0xfaceface)
        reply+=tcp(1 if s=="io_port" else 62078,2 if s=="io_dest" else 1,seq,
                   0 if s=="io_acknum" else 1,{"io_refused":4,"io_flags":16}.get(s,18),
                   {"io_options":6,"io_header":4}.get(s,5))
        if s=="io_options": reply+=bytes(4)
        if s=="io_trailing": reply+=b'\x11'
        ctrl=header(1,17,10,1)+b'\x00'
        self.parts={"io_fragments":[b'\x00']*4,"io_split":[reply[:7],reply[7:18],reply[18:]],
                    "io_control":[ctrl,reply],"io_coalesce":[ctrl+reply]}.get(s,[reply])
    def run(self,u,name,args):
        a,b,c,d,e,f,g=args
        s=self.s
        if name=="bulk" and len(self.calls)==2:
            assert self.busy=={DATA,4,133} and not (b or c or g)
            self.order.append(a)
            self.active=True
            if a==4:
                which=self.order.count(4)-1
                assert (d,e,f)==(0x100,len(self.frames[which]),DATA)
                assert bytes(u.mem_read(f,e))==self.frames[which]
                if s=={0:"io_setupfail",2:"io_ackfail",3:"io_endfail"}.get(which):
                    return 0
                self.length=35 if s=="io_synshort" and which==1 else e
            else:
                assert self.order.count(4)==2 and (a,d,e,f)==(133,0x380,512,DATA+512)
                self.data=self.parts.pop(0)
                self.length=len(self.data)
            self.begin=self.time
            self.busy.add(a+700)
            return a+700
        if self.active:
            wait=s in ("io_linktime","io_linkstop") and self.order[-1]==133
            if name=="Sleep" and wait and s=="io_linkstop": self.p.write(MAPPING+436,1)
            if name=="complete" and wait: return 0
            if name=="abort":
                assert wait and not b and (s=="io_linkstop" or self.time-self.begin==1500)
                self.aborted=True
                return 1
            if name=="release":
                assert self.aborted==wait
                self.busy.remove(a)
                return 1
            if name=="status":
                assert not wait and a==self.order[-1]+700
                if a==833: u.mem_write(DATA+512,self.data)
                self.p.write(b,self.length)
                self.p.write(c,0)
                return 1
        return super().run(u,name,args)
    def verify(self,out):
        s=self.s
        if s in CASES: self.s="cfg3"
        super().verify(out)
        self.s=s
        code,stage,io,tx,rx,reads,ctrl,flags=struct.unpack_from("<8I",out,440)
        if RESULTS.get(s)!=1 and s not in CASES or s=="io_v1":
            assert not self.order and out[440:]==bytes(32)
            return
        assert code==CASES.get(s,1),(s,code)
        if code==1:
            assert self.order==[4,4]+[133]*reads+[4,4]
            assert (stage,io,tx,flags)==(5,0,125,18)
            assert rx==(40 if s=="io_options" else 36+17*ctrl)
            assert ctrl==int(s in ("io_control","io_coalesce"))
        elif s=="io_setupfail": assert self.order==[4] and stage==1
        elif s=="io_synshort": assert self.order==[4,4] and stage==2
        elif s=="io_ackfail": assert self.order==[4,4,133,4] and stage==4
        elif s=="io_endfail": assert self.order==[4,4,133,4,4] and stage==5
        else: assert self.order==[4,4]+[133]*reads and stage==3
