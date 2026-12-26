"""Model two CDC-NCM functions, conditional control reads and the helper rendezvous."""
from driver.iphone.mock20 import Trial,BUF,MAPPING,struct
from driver.iphone.test_driver import rawdata

MORE="io_sw_preferr io_sw_preftime io_sw_ntbshort io_sw_ntbwait io_sw_ntbsize io_sw_ntbfail io_sw_nochange io_sw_badcfg io_sw_iad io_sw_adj"
def dual(value,s):
    # Synthetic class descriptors with NC01 sizes. Never treat as observed bytes.
    base=bytearray(rawdata()[value-3])
    base[5]=value
    for j in range(2):
        ctrl=base[4]
        base[4]+=2
        target=ctrl+1
        slave=0 if s=="io_post_badunion" else target
        base+=bytes([9,4,ctrl,0,1-j,2,13,0,0,5,36,0,16,1])
        if s=="io_post_iad":
            base+=bytes([8,11,ctrl,2,2,13,0,0])
        elif s=="io_post_adj": base+=bytes([5,36,0,16,1])
        else: base+=bytes([5,36,6,ctrl,slave])
        n=10 if s=="io_post_iad" else 13
        base+=bytes([n,36,15])+bytes(n-3)+bytes([6,36,26,0,1,17])
        if not j: base+=bytes([7,5,ctrl+132,3,16,0,2])
        base+=bytes([9,4,target,0,0,10,0,1,0,9,4,target,1,2,10,0,1,0,
                     7,5,value+130+j,2,0,2,0, 7,5,value+j,2,0,2,0])
    assert len(base)==(209 if value==5 else 264)
    if s=="io_post_badcfg": base+=bytes([2,36])
    base[2:4]=struct.pack("<H",len(base))
    return base

class Ncm(Trial):
    params=(28,1,16384,4,0,4,0,32768,4,0,4,16)
    size,opened,finished=1772,0x21554950,0x21444e45
    def __init__(self,p):
        super().__init__(p)
        self.pref=None
        self.ntb=[]
        self.active5=False
        if self.follow and self.s not in ("io_post_same","io_post_wrong"):
            self.data=self.data[:4]+[dual(5,self.s),dual(6,self.s)]
            self.active5=self.s!="io_post_nochange"
    def run(self,u,name,args):
        a,b,c,d,e,f,g,h,i=args
        s=self.s
        if name=="Sleep" and a==10:
            assert self.trial and self.calls==["desc"]*8+["getmode"] and not self.live
            self.time+=10
            if s=="io_sw_preftime": return 0
            self.pref=bytes(u.mem_read(MAPPING,self.size))
            assert struct.unpack_from("<I",self.pref,1408)==(1,)
            self.p.write(MAPPING+1408,3 if s=="io_sw_preferr" else 2)
            return 0
        if name=="getmode" and bytes(u.mem_read(e,2))==b'\xc0\x52':
            assert self.pref and struct.unpack("<I",u.mem_read(MAPPING+1408,4))==(2,)
        if name=="getmode" and bytes(u.mem_read(e,1))==b'\xa1':
            assert self.active5 and not self.live and self.owned and len(self.ntb)<2
            assert self.calls==["desc"]*12+["getmode"]
            assert (a,b,c,d,e,f,g)==(1234,0,0,0x180,BUF+1024,BUF,0)
            idx=2+2*len(self.ntb)
            assert bytes(u.mem_read(e,8))==bytes([161,128,0,0,idx,0,28,0])
            assert not any(u.mem_read(f,28))
            self.ntb.append(idx)
            params=list(self.params)
            if s=="io_post_ntbsize": params[2]=32
            self.reply=struct.pack("<HHIHHHHIHHHH",*params)
            self.live=True
            self.wait=s=="io_post_ntbwait"
            self.begin=self.time
            return 82
        if self.ntb and name=="status":
            assert not self.wait and self.live and a==82
            self.p.write(c,4 if s=="io_post_ntbfail" and len(self.ntb)==2 else 0)
            self.p.write(b,27 if s=="io_post_ntbshort" else 28)
            u.mem_write(BUF,self.reply)
            return 1
        ret=super().run(u,name,args)
        if name=="getmode" and self.follow and len(self.data)==6:
            self.reply=bytes([6,4,3,4])
        return ret
    def verify(self,out):
        if self.s in ("io_sw_preferr","io_sw_preftime"):
            assert not self.attempts and not self.owned and not self.live
            assert struct.unpack_from("<I",out,1408)==(3 if self.s=="io_sw_preferr" else 4,)
            return
        super().verify(out)
    def next_result(self,before,out,rc):
        if len(self.data)!=6: return super().next_result(before,out,rc)
        assert rc and not self.attempts and not self.owned and not self.live
        assert out[:564]==before[:564] and out[1128:1152]==before[1128:1152]
        assert struct.unpack_from("<I",out,564)==(self.finished,)
        assert struct.unpack_from("<I",out,564+388)==(1,)
        assert struct.unpack_from("<4I",out,564+420)==(6,4,3,4)
        for j in range(2):
            off=1420+j*112
            assert struct.unpack_from("<II",out,off)==(5+j,2)
            for k in range(2):
                fields=struct.unpack_from("<13I",out,off+8+k*52)
                assert fields[0]==2+j+k*2
                assert fields[10]=={"io_post_adj":3,"io_post_iad":2,"io_post_badunion":0}.get(self.s,1)
                if fields[10] in (1,2,3):
                    assert fields[2:8]==(3+j+k*2,1,135+j+k,5+j+k,512,512)
        goal={"io_post_badcfg":(0,0),"io_post_nochange":(0,0),"io_post_ntbshort":(8,0),
              "io_post_ntbwait":(6,0),"io_post_ntbsize":(10,0),"io_post_ntbfail":(1,7)}.get(self.s,(1,1))
        assert self.ntb==[2,4][:sum(bool(x) for x in goal)]
        for i,r in enumerate(goal):
            fields=struct.unpack_from("<16I",out,1644+i*64)
            assert fields[0]==r,(self.s,i,fields)
            if r==1: assert fields[4:15]==self.params[:6]+self.params[7:]
