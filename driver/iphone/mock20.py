"""Offline tests only. Replay MD01 preconditions and synthetic second callbacks."""
import struct
from driver.iphone.mock19 import Control,BUF,MAPPING
OPEN=0x20554950
DONE=0x20444e45
TRIALS="io_sw_wait io_sw_reject io_sw_lost io_sw_fail io_sw_short io_sw_cancel io_sw_changed io_sw_same io_sw_noattach io_sw_stop io_sw_overlap io_sw_nomode io_sw_badunion io_sw_noid"
def exchange(u,a,b,c):
    old,=struct.unpack("<I",u.mem_read(a,4))
    if old==c: u.mem_write(a,struct.pack("<I",b))
    return old
class Trial(Control):
    size,opened,finished=1408,OPEN,DONE
    def __init__(self,p):
        super().__init__(p)
        s=self.s
        self.trial=s=="cfg3" or s.startswith("io_sw")
        self.follow=s.startswith("io_post")
        self.attempts=0
        if s=="io_sw_changed":
            self.data[0].extend(bytes([2,0x24]))
            self.data[0][2]+=2
        if s in ("io_post","io_post_badunion"):
            # Synthetic configurations with new values, not iPhone measurements.
            extra=self.data[2].copy()
            extra[5]=5
            self.data.append(extra)
            ncm=self.data[3].copy()
            ncm[5]=6
            ncm[4]=5
            ncm+=bytes([9,4,3,0,1,2,13,0,0, 5,36,6,3,4 if s=="io_post" else 2,
                        7,5,135,3,16,0,2, 9,4,4,0,0,10,0,1,0,
                        9,4,4,1,2,10,0,1,0, 7,5,136,2,0,2,0, 7,5,9,2,0,2,0])
            ncm[2:4]=struct.pack("<H",len(ncm))
            self.data.append(ncm)
    def run(self,u,name,args):
        a,b,c,d,e,f,g,h,i=args
        s=self.s
        if name=="getmode" and bytes(u.mem_read(e,2))==b'\xc0\x52':
            assert self.trial and not self.attempts and s not in ("io_sw_changed","io_sw_nomode")
            assert self.owned and not self.live and self.calls==["desc"]*8+["getmode"]
            assert (a,b,c,d,e,f,g)==(1234,0,0,0x180,BUF+1024,BUF,0)
            assert bytes(u.mem_read(e,8))==bytes.fromhex("c052000004000100")
            assert bytes(u.mem_read(f,1))==b'\xff'
            assert struct.unpack("<I",u.mem_read(MAPPING+564,4))[0]==self.opened
            self.attempts+=1
            if s=="io_sw_overlap":
                # A second driver instance receives the fresh phone while the first
                # callback is still inside the mode request. No old handle reuse.
                before=bytes(u.mem_read(MAPPING,self.size))
                assert struct.unpack_from("<2I",before)==(self.opened,9)
                after=type(self.p)("io_post",0x81000000).observe(before)
                u.mem_write(MAPPING,after)

            if s=="io_sw_fail": return 0
            self.live=True
            self.wait=s in ("io_sw_wait","io_sw_cancel")
            self.begin=self.time
            self.reply=bytes([1 if s=="io_sw_reject" else 0])
            return 82
        if self.attempts:
            if name=="status":
                assert a==82 and self.live
                self.p.write(c,4 if s=="io_sw_lost" else 0)
                self.p.write(b,0 if s=="io_sw_short" else 1)
                u.mem_write(BUF,self.reply)
                return 1
            if s=="io_sw_cancel" and name=="Sleep": self.p.write(MAPPING+416,1)
            if s=="io_sw_cancel" and name=="abort":
                assert not b
                self.aborted=True
                return 1
        ret=super().run(u,name,args)
        if name=="getmode" and (self.trial or self.follow) and s!="io_sw_nomode":
            self.reply=bytes([4,4,3,4])
        return ret
    def verify(self,out):
        s=self.s
        if not self.trial:
            assert not self.attempts and out[1128:1152]==bytes(24)
            return super().verify(out)
        assert not self.owned and not self.live and self.calls==["desc"]*8+["getmode"]
        attempt,code,reply,n,usb,os=struct.unpack_from("<6I",out,1128)
        assert attempt==self.attempts==int(s not in ("io_sw_changed","io_sw_nomode"))
        if not attempt: return
        assert struct.unpack_from("<4I",out,420)==(4,4,3,4)
        assert code=={"io_sw_fail":5,"io_sw_wait":6,"io_sw_lost":7,"io_sw_short":8,"io_sw_cancel":9}.get(s,1),(s,code)
        assert reply==(256 if code!=1 else int(s=="io_sw_reject"))
        if code==1: assert (n,usb,os)==(1,0,0)
        if s=="io_sw_lost": assert usb==4
    def next_result(self,before,out,rc):
        assert not self.attempts and out[:564]==before[:564] and out[1128:1152]==before[1128:1152]
        if self.s=="io_post_wrong":
            assert not rc and not self.calls and struct.unpack_from("<I",out,564+20)==(4,)
            return
        assert rc and not self.owned and not self.live
        assert struct.unpack_from("<I",out,564)==(self.finished,)
        assert struct.unpack_from("<I",out,564+388)==(1,)
        assert self.calls==["desc"]*(len(self.data)*2)+["getmode"]
        if len(self.data)==6:
            assert struct.unpack_from("<4I",out,564+436+5*16)==(6,len(self.data[5]),5,15)
            pair=struct.unpack_from("<8I",out,1152+32*5)
            assert pair==((3,135,4,1,136,9,512,512) if self.s=="io_post" else (0,)*8)
