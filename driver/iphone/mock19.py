"""WinCE control endpoint in RAM. Reject any data write, string read or SET_MODE."""
import struct
from driver.iphone.test_driver import SCRATCH,MAPPING,rawdata

BUF=SCRATCH+4096
CASES={
    "io_ncm":1, "io_mode5":1,"io_off":3,"io_oom":4,"io_issue":5,
    "io_wait":6,"io_deadline":6,"io_status":7,"io_disconnect":7,
    "io_short":8,"io_oversize":8,"io_cancel":9,"io_changed":10,"io_badalt":10,
    "io_dlen":10,"io_trunc":10,"io_duplicate":10,"io_big":10,"io_size":10,
    "io_release":11,"io_abort":6,"io_getfail":7,"io_getshort":8,"io_modewait":6,
    "io_free":1,"changed":10,"legacy":2,
}
class Control:
    def __init__(self,p):
        self.p=p
        self.s=p.case
        self.data=[bytearray(x) for x in rawdata()]
        self.calls=[]
        self.live=self.owned=self.aborted=False
        self.time=0xfffffff8
        for slot,name in ((14,'getmode'),(17,'desc'),(32,'complete'),(33,'status'),(35,'abort'),(36,'release')):
            p.write(SCRATCH+4*slot,0 if self.s=="io_off" and slot==14 else p.stub(name))
        if self.s in ("new_ncm","io_ncm"):
            # Synthetic, never label these as phone measurements.
            z=self.data[3]
            if self.s=="new_ncm": z[5]=7
            z[67:70]=bytes([2,13,0])
            z[76:79]=bytes([10,0,1])
        if self.s=="io_badalt": self.data[0][12]=2
        if self.s=="io_duplicate": self.data[1][5]=1
        if self.s=="io_dlen": self.data[0][9]=0
        if self.s=="io_trunc": self.data[0][9]=32
        if self.s=="io_size": self.data[0][13]=4
        if self.s=="io_big": self.data[0][3]=5
    def run(self,u,name,args):
        a,b,c,d,e,f,g,h,i=args
        s=self.s
        if name=="LocalAlloc":
            assert (a,b)==(64,1032) and not self.owned
            if s=="io_oom": return 0
            u.mem_write(BUF,bytes(b)+b'end!')
            self.owned=True
            return BUF
        if name=="GetLastError": return 31
        assert self.owned
        if name=="LocalFree":
            assert a==BUF and not self.live
            if s=="io_free": return a
            self.owned=False
            return 0
        if name=="GetTickCount": return self.time&0xffffffff
        if name=="Sleep":
            assert a==5 and self.live
            if s=="io_cancel": self.p.write(MAPPING+388+28,1)
            self.time+=a
            return 0
        if name in ("desc","getmode"):
            assert not self.live and (a,b,c,d)==(1234,0,0,0x180)
            pos=len(self.calls)
            if name=="desc":
                assert pos<2*len(self.data) and (e,f,g,i)==(2,pos//2,0,BUF)
                row=self.data[f]
                assert h==(len(row) if pos%2 else 9)
                self.reply=bytes(row[:h])
                if s=="io_changed" and pos==1: self.reply=self.reply[:5]+bytes([7])+self.reply[6:]
            else:
                assert pos==2*len(self.data) and (e,f,g)==(BUF+1024,BUF,0)
                assert bytes(u.mem_read(e,8))==bytes.fromhex("c045000000000400")
                self.reply=bytes([5 if s=="io_mode5" else 3,3,3,0])
            assert not any(u.mem_read(BUF,len(self.reply)))
            self.calls.append(name)
            if s=="io_issue": return 0
            self.wait=s in ("io_wait","io_cancel","io_abort") or (name=="getmode" and s=="io_modewait")
            self.live=True
            self.begin=self.time
            return 82
        assert a==82 and self.live
        if name=="complete": return int(not self.wait and self.time-self.begin>=10)
        if name=="abort":
            assert self.wait and not b and (s=="io_cancel" or self.time-self.begin==1000)
            self.aborted=True
            return int(s!="io_abort")
        if name=="release":
            assert self.wait==self.aborted
            self.live=False
            if s=="io_deadline": self.time+=1800
            return int(s!="io_release")
        assert name=="status" and not self.wait
        if s=="io_status": return 0
        mode=self.calls[-1]=="getmode"
        self.p.write(c,4 if s=="io_disconnect" or (mode and s=="io_getfail") else 0)
        self.p.write(b,len(self.reply)+int(s=="io_oversize")-int(s=="io_short" or (mode and s=="io_getshort")))
        u.mem_write(BUF,self.reply)
        return 1
    def verify(self,out):
        s=self.s
        rc,op,idx,n,usb,os,clean,stop,*reply=struct.unpack_from("<12I",out,388)
        assert rc==CASES.get(s,1),(s,rc,op,idx)
        assert not self.live and self.owned==(s in ("io_abort","io_release","io_free"))
        if self.calls: assert bytes(self.p.cpu.mem_read(BUF+1032,4))==b'end!'
        assert clean=={"io_abort":5,"io_release":6,"io_free":8}.get(s,0)
        if rc==1:
            assert self.calls==["desc"]*8+["getmode"]
            assert reply==[5 if s=="io_mode5" else 3,3,3,0]
            for j,row in enumerate(self.data):
                v,length,interfaces,bits=struct.unpack_from("<4I",out,436+j*16)
                flags=[0,0,1,7 if s in ("io_ncm","new_ncm") else 9][j]
                if j==3 and s in ("io_ncm","new_ncm"): flags|=8
                assert (v,length,interfaces,bits)==(row[5],len(row),row[4],flags),(j,bits,s)
        else: assert not any(reply)
