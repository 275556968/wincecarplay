"""Check two messages and partial ACKs on the same mocked mux connection."""
import plistlib
import struct
from driver.iphone.mock17 import tcp,header
from driver.iphone.mock39 import Wired,QUERY,RX

SPECIAL={"coalesced":1,"noacks":1,"early":4,"backack":4,"future":4,"again":6,"oldreply":4}

class Flow(Wired):
    size,opened,finished=2024,0x44554950,0x44444e45
    expected={**QUERY,**SPECIAL}
    def __init__(self,p):
        super().__init__(p)
        self.request=bytearray()
        self.second=False

    def bulk39(self,u,args):
        a,b,c,d,e,f,g,_,_=args
        k=self.kind
        if self.phase=="read" and a==4 and e>36:
            assert not self.progress and not self.frames and not self.pending
            assert self.handles=={133,4} and self.alt=={3:1,5:0}
            assert (b,c,d,f,g)==(0,0,256,RX,0)
            raw=bytes(u.mem_read(f,e))
            assert raw[:16]==header(6,e,self.mux,self.ack)
            assert raw[16:36]==tcp(1,62078,self.req_ack,self.seq,16)
            assert e-36==min(448,1104-len(self.request))
            self.request+=raw[36:]
            self.mux+=1
            self.req_ack+=e-36
            self.pending=("read",f,b"",e)
            self.aborted=False
            self.begin=self.time
            if len(self.request)==1104:
                assert self.request[:4]==struct.pack(">I",1100)
                assert plistlib.loads(bytes(self.request[4:]))=={"Label":"CEProbe","Request":"QueryType"}
                self.second=True
                result={"Request":"QueryType","Type":"com.apple.mobile.lockdown"}
                if k=="again": result={"Request":"QueryType","Error":"Denied"}
                body=plistlib.dumps(result)
                body=struct.pack(">I",len(body))+body
                def packet(num,ack,data=b""):
                    return header(6,36+len(data),num,self.mux-1,0xfaceface)+tcp(62078,1,self.seq,ack,16)+data
                left=self.req_ack-1104
                x=packet(20,left+448)
                y=packet(21,left+896)
                z=packet(22,self.req_ack,body)
                self.frames=[(x,0),(y,0),(z,len(body))]
                if k=="coalesced": self.frames=[(x+y+z,len(body))]
                if k=="noacks": self.frames=[(z,len(body))]
                if k=="backack": self.frames=[(y,0),(x,0)]
                if k=="future": self.frames=[(packet(20,self.req_ack+1),0)]
                if k=="early": self.frames=[(packet(20,left+448,body),0)]
                if k=="oldreply": self.frames=[(packet(20,left-1),0)]
            return 99
        if self.second and a==133:
            assert f==RX+512 and e==512 and not any(u.mem_read(f,e))
            data,self.progress=self.frames.pop(0)
            assert len(data)<=512
            if k not in ("early","future","oldreply") and not (k=="backack" and not self.frames):
                self.ack=22 if self.progress else struct.unpack_from(">H",data,12)[0]
            self.pending=("read",f,data,len(data))
            self.begin=self.time
            self.aborted=False
            return 99
        was=self.phase
        result=super().bulk39(u,args)
        if was=="query" and result:
            if k=="qtruncated": self.frames*=2
            if k=="qshort": self.frames=[(header(6,4097,12,3),0)]
        return result

    def run(self,u,name,args):
        if name=="close" and args[0] in self.handles and self.completed:
            assert not any(u.mem_read(RX,9216))
        return super().run(u,name,args)

    def next_result(self,before,out,rc):
        replies,first,segments,partials=struct.unpack_from("<4I",out,2008)
        if struct.unpack_from("<I",out,1964)[0]==1:
            assert self.second and (replies,segments)==(2,4) and 0<first<=1020
            assert partials==(0 if self.kind=="noacks" else 2)
        super().next_result(before,out,rc)
