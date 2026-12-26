"""USBDI RAM-only transfer simulator, including abort/close and malformed responses."""
import struct
from driver.iphone.test_driver import SCRATCH,MAPPING,rawdata
EP=SCRATCH+2048
DATA=SCRATCH+4096
SYSTEM={"LocalAlloc","LocalFree","GetLastError","GetTickCount","Sleep"}
RESULTS={
    "cfg3":1,"io_reverse":1,"io_v1":1,"io_ep16":1,"io_fs":1,
    "io_api":3,"io_nomux":4,"io_stride":5,"io_epaddr":5,"io_zptr":5,
    "io_eptype":5,"io_badmax":5,"io_oom":6,"io_in":7,"io_out":8,
    "io_stop":9,"io_tx":10,"io_txwait":11,"io_txusb":12,"io_txshort":13,
    "io_rx":14,"io_rxwait":15,"io_rxstatus":16,"io_rxusb":16,"io_rxshort":17,
    "io_rxlarge":17,"io_protocol":18,"io_length":18,"io_version":18,
    "io_release":19,"io_close":1,"io_abort":15,"io_unplug":16,"io_pending":15
}
class Bulk:
    def __init__(self,p):
        self.s=p.case
        self.p=p
        self.time=0xfffffff0
        self.busy=set()
        self.calls=[]
        self.aborted=False
        for slot,name in [(23,"open"),(26,"close"),(29,"bulk"),(32,"complete"),(33,"status"),(35,"abort"),(36,"release")]:
            p.write(SCRATCH+4*slot,0 if self.s=="io_api" and name=="bulk" else p.stub(name))
    def interface(self,u):
        s=self.s
        if s=="io_nomux": u.mem_write(SCRATCH+778,b"\xfd")
        self.p.write(SCRATCH+768+20,0 if s=="io_zptr" else EP)
        a=rawdata()[2]
        eps=[bytearray(a[48:55]),bytearray(a[55:62])]
        if s=="io_reverse": eps.reverse()
        if s=="io_epaddr": eps[0][2]=5
        if s=="io_eptype": eps[0][3]=3
        if s=="io_badmax": eps[0][4]=1
        if s=="io_fs":
            for ep in eps: ep[4:6]=b"\x40\0"
        width=16 if s=="io_ep16" else 20
        for j,ep in enumerate(eps):
            self.p.write(EP+j*width,8 if j and s=="io_stride" else width)
            u.mem_write(EP+4+j*width,bytes(ep))
    def run(self,u,name,args):
        a,b,c,d,e,f,g=args
        s=self.s
        if name=="LocalAlloc":
            assert (a,b)==(64,getattr(self,"alloc",1024)) and not self.busy
            if s=="io_oom": return 0
            self.busy.add(DATA)
            u.mem_write(DATA,bytes(b))
            return DATA
        if name=="LocalFree":
            assert self.busy=={DATA} and a==DATA
            self.busy.clear()
            return 0
        if name=="Sleep":
            assert a==5
            self.time+=a
            if s=="io_stop": self.p.write(MAPPING+436,1)
            return 0
        if name=="GetTickCount": return self.time&0xffffffff
        if name=="GetLastError": return 31
        if name=="open":
            assert a==1234 and DATA in self.busy and b in (EP+4,EP+20,EP+24)
            addr=u.mem_read(b+2,1)[0]
            assert addr==(4 if 133 in self.busy else 133)
            if s==("io_in" if addr==133 else "io_out"): return 0
            self.busy.add(addr)
            return addr
        if name=="close":
            assert a in (133,4) and not ({704,833}&self.busy)
            self.busy.remove(a)
            return int(s not in ("io_close","io_pending") or a!=133)
        if name=="bulk":
            assert self.busy=={DATA,4,133} and b==c==g==0
            assert not self.calls or self.calls==[4]
            assert a==(133 if self.calls else 4)
            self.calls.append(a)
            if a==4:
                assert (d,e,f)==(0x100,20,DATA)
                assert bytes(u.mem_read(f,e))==struct.pack(">5I",0,20,2,0,0)
                if s=="io_tx": return 0
            else:
                assert (d,e,f)==(0x380,512,DATA+512)
                assert not any(u.mem_read(f,e))
                if s=="io_rx": return 0
            self.begin=self.time
            self.busy.add(a+700)
            return a+700
        assert a in self.busy and a in (704,833)
        rx=a==833
        timeout=(s in ("io_rxwait","io_abort","io_pending") if rx else s in ("io_stop","io_txwait"))
        if name=="complete": return int(not timeout and self.time-self.begin>=10)
        if name=="abort":
            assert timeout and not b and (s=="io_stop" or self.time-self.begin==1500)
            self.aborted=True
            return int(s not in ("io_abort","io_pending"))
        if name=="release":
            assert self.aborted==timeout
            self.busy.remove(a)
            return int(s!="io_release" and not (rx and s=="io_pending"))
        assert name=="status" and not timeout
        if rx and s=="io_unplug":
            self.p.write(b,0)
            self.p.write(c,0xffffffff)
            return 1
        if rx and s=="io_rxstatus": return 0
        if rx:
            reply=[0,20,2,0,0]
            if s=="io_protocol": reply[0]=6
            if s=="io_length": reply[1]=21
            if s=="io_version": reply[2]=42
            if s=="io_v1": reply[2]=1
            u.mem_write(DATA+512,struct.pack(">5I",*reply))
        self.p.write(b,(19 if s=="io_rxshort" else 513 if s=="io_rxlarge" else 20) if rx else 12 if s=="io_txshort" else 20)
        self.p.write(c,4 if s==("io_rxusb" if rx else "io_txusb") else 0)
        return 1
    def verify(self,out):
        result,width,inp,outp,size,tx,rx,err,os,major,minor,cleanup,stop=struct.unpack_from("<13I",out,388)
        assert self.busy==({DATA} if self.s=="io_pending" else set())
        assert self.calls in ([],[4],[4,133])
        assert result==RESULTS.get(self.s,2),(self.s,result)
        if 2<=result<=8: assert not self.calls
        if result==1:
            assert (inp,outp,tx,rx,major,minor)==(133,4,20,20,1 if self.s=="io_v1" else 2,0)
        else: assert major==minor==0
        if self.s=="io_unplug": assert (tx,rx,err)==(20,0,0xffffffff)
        assert cleanup=={"io_release":2,"io_close":8,"io_abort":1,"io_pending":27}.get(self.s,0)

