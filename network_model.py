"""In-memory local-interface fixtures. No host networking calls."""
import struct
from window_model import Window

class NetworkWindow(Window):
    def __init__(self,scenario):
        super().__init__(scenario,[])
        self.manual=False
        self.checks=self.steps=0
        self.timer=self.worker=self.allocated=False
        self.libs=set()
        self.results=[]
    def schedule(self):
        def tap(y):
            for msg in (0x201,0x202):
                self.events.append((msg,1,(y<<16)+410))
        self.steps+=1
        assert self.steps<25
        if self.scenario=="timeout": self.events.append((0x113,1,0))
        elif self.timer:
            self.tick+=11000
            self.events.append((0x113,2,0))
        elif self.checks<(3 if self.scenario=="repeat" else 1):
            self.checks+=1
            tap(330)
        else:
            self.results=[op[3] for op in self.ops if op[0]=="text"]
            tap(435)
    def run(self,call,u,args,readstr,uint):
        a,b,c,d,e,f,g=args
        s=self.scenario
        if call=="GetMessageW" and not self.closed and not self.events: self.schedule()
        if call=="SetTimer" and b==2:
            if s=="timer_fail": return 0
            self.timer=True
        if call=="KillTimer" and b==2: self.timer=False
        if call=="FlushFileBuffers":
            assert a==42
            return 1
        if call=="CreateThread" and s!="threadfail":
            assert not self.worker
            self.worker=True
            if s in ("stuck","wait_error","stop"):
                if s=="stop": self.events.extend([(0x201,1,435*65536+345),(0x202,0,435*65536+345)])
                return 66
        if call=="CloseHandle":
            assert self.worker and a==66
            self.worker=False
            return 1
        if call=="WaitForSingleObject":
            assert a==66 and b==0 and self.worker
            return {"stuck":258,"wait_error":0xffffffff}.get(s,0)
        if call=="LoadLibraryW":
            handle={r"\Windows\iphlpapi.dll":425,r"\Windows\wzcsapi.dll":426}[readstr(a)]
            if s=="no_lib": return 0
            self.libs.add(handle)
            return handle
        if call=="FreeLibrary":
            self.libs.remove(a)
            return 1
        if call in ("GetIfTable","GetIpAddrTable"):
            assert 425 in self.libs and c==0
            if s=="denied": return 5
            rows=[]
            kind=6 if s in ("lan","wzc_only","loopback") else 71
            if call=="GetIfTable":
                for idx,typ in [(1,24),(3,kind)]:
                    buf=bytearray(860)
                    struct.pack_into("<5I",buf,512,idx,typ,1500,10000000,6)
                    struct.pack_into("<2I",buf,540,1,5)
                    rows.append(buf)
            else:
                ip={"lan":[192,168,1,15],"link":[169,254,2,55],"loopback":[0,0,0,0]}.get(s,[172,20,10,33])
                for idx,addr in [(1,[127,0,0,1]),(3,ip)]:
                    rows.append(bytes(addr)+struct.pack("<IIIIHH",idx,0,0,0,0,8 if idx==3 and s=="down" else 0))
            data=struct.pack("<I",400 if s=="malformed" else len(rows))+b"".join(rows)
            assert struct.unpack("<I",u.mem_read(b,4))[0]>=len(data)
            u.mem_write(a,data)
            uint(b,4 if s=="short_table" else len(data))
            return 0
        if call=="WZCEnumInterfaces":
            assert 426 in self.libs and a==0 and not any(u.mem_read(b,8))
            if s=="denied": return 5
            if s not in ("lan","loopback"):
                uint(b,1)
                if s!="malformed":
                    self.allocated=True
                    uint(b+4,0x300d00)
            return 0
        if call=="LocalFree":
            assert a==0x300d00 and self.allocated
            self.allocated=False
            return 0
        return super().run(call,u,args,readstr,uint)
