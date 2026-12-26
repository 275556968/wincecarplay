"""Exercise the two independent USB functions in the same attachment."""
import struct
from driver.iphone.mock26 import Mdns
from driver.iphone.mock22 import RX
class Combo(Mdns):
    size,opened,finished=2276,0x28554950,0x28444e45
    def __init__(self,p):
        super().__init__(p)
        self.handles=set()
        self.exchange=0
        self.sent=0
        if self.active5 and self.case=="comboEP": self.data[4][57]=0x89
    def run(self,u,name,args):
        a,b,c,d,e,f,g,h,i=args
        coex=self.size==2292
        if name=="open" and self.iface==5 and (not self.alt[5] or self.pipe):
            assert bool(self.pipe)==coex and self.alt[5]==int(coex) and not self.op and self.allocated and self.alt[3]==0
            if coex: assert self.reads==1
            addr=4 if self.handles else 133
            assert a==1234 and bytes(u.mem_read(b,7))==bytes([7,5,addr,2,0,2,0])
            if addr==4 and self.case=="comboOut": return 0
            self.handles.add(addr)
            return addr
        if name=="close" and a in self.handles:
            assert not self.exchange
            self.handles.remove(a)
            return 1
        if name=="bulk" and a in self.handles:
            assert self.handles=={4,133} and not self.exchange and b==c==g==0
            if a==4:
                assert not self.sent and (d,e,f)==(256,20,RX)
                assert bytes(u.mem_read(f,e))==struct.pack(">5I",0,20,2,0,0)
                self.sent=1
            else:
                assert self.sent and (d,e,f)==(0x380,512,RX+20) and not any(u.mem_read(f,e))
            self.exchange=a
            self.begin=self.time
            return 99
        if self.exchange:
            if name=="Sleep": self.time+=a; return 0
            if name=="GetTickCount": return self.time&0xffffffff
            assert a==99
            if name=="complete": return int(self.case!="comboWait" or self.exchange==4)
            if name=="abort": assert self.time-self.begin==1200; return 1
            if name=="release": self.exchange=0; return 1
            assert name=="status"
            self.p.write(b,17 if self.case=="comboShort" else 20)
            self.p.write(c,0)
            if self.exchange==133:
                u.mem_write(RX+20,struct.pack(">5I",0,20,9 if self.case=="comboBad" else 2,0,0))
            return 1
        if name=="bulk" and self.iface==5 and self.reads and coex:
            assert not self.handles and not self.exchange
        return super().run(u,name,args)
    def next_result(self,before,out,rc):
        super().next_result(before,out,rc)
        assert not self.handles and not self.exchange
        result,stage,tx,rx,usb,os,major,minor=struct.unpack_from("<8I",out,2244)
        if self.size==2292:
            pre,post,blocks,ms=struct.unpack_from("<4I",out,2276)
            if self.dns: assert (pre,post,blocks)==(1,1,1)
            if self.test=="replay": assert (pre,post,blocks)==(1,0,0)
            if self.test=="burst": assert (pre,post,blocks)==(1,8,8)
        if self.case.startswith("combo"):
            assert result=={"comboWait":6,"comboEP":2,"comboBad":10,"comboShort":8,"comboOut":4}[self.case],result
        elif self.sent: assert (result,stage,tx,rx,major,minor)==(1,5,20,20,2,0)
        else: assert not result
