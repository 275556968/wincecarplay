"""CE 1.0 process handoff and removable media fixtures. No device I/O."""
import struct
from pathlib import Path
from window_model import Window
from import_profile import hardware
from unicorn.arm_const import UC_ARM_REG_SP

ROOT=Path(__file__).parent
GATE=0x320000
USB="\\USB Disk\\CEProbe\\"
ID=USB+"CP10.ID"
class Swap(Window):
    temp="\\Temp\\CPUSB10.EXE"
    def __init__(self,scenario,child):
        super().__init__(scenario,[])
        self.manual=False
        self.child=child
        self.hw=hardware(ROOT/"reports/A4L/HW01.TXT")
        self.reg=self.hw["registry"]["Drivers\\Active"]
        self.image=(ROOT/".build/CPUSB10.EXE").read_bytes()
        self.marker=(ROOT/"release/CEProbe/CP10.ID").read_bytes()
        self.files={ID:self.marker}
        if scenario=="bad_marker": self.files[ID]=b"wrong"
        if child or scenario in ("reuse","cleanup","cancel_cleanup"): self.files[self.temp]=self.image
        if scenario=="occupied": self.files[self.temp]=b"unrelated"
        if scenario=="existing": self.files[USB+"US01.TXT"]=b"old"
        self.where="usb"
        self.handles=set()
        self.libs=set()
        self.messages=[]
        self.started=self.verified=self.timer=self.detached=False
        self.steps=self.retries=self.err=0
        self.views=[]
        self.saves=[]
    def bind(self,cpu):
        cpu.mem_map(GATE,4096)
        if self.child and self.scenario!="standalone" or self.scenario=="busy":
            cpu.mem_write(GATE,struct.pack("<III",0x43503130,55,1))
    def result(self,cpu):
        assert not self.handles and not self.timer and not self.libs
        self.gate=struct.unpack("<III",cpu.mem_read(GATE,12))
        return "\n".join(self.messages+self.views[-1:]),[self.files[n].decode("utf-16") for n in self.saves],self.saves
    def intercepts(self,call):
        return call in ("MessageBoxW","GetLastError","CreateFileW","ReadFile","WriteFile","CloseHandle")
    def tap(self,x,y):
        for msg in (0x201,0x202): self.events.append((msg,1,x+y*65536))
    def schedule(self):
        self.steps+=1
        assert self.steps<40
        visible=[o[3] for o in self.ops if o[0]=="text"]
        self.views.append(" | ".join(visible))
        s=self.scenario
        if "现在可拔 U 盘" in visible:
            assert self.detached and self.handles=={63,GATE}
            if s=="cancel": self.tap(360,430); return
            if s=="timeout": self.events.append((0x113,1,0)); return
            if s=="early" and self.steps==1: self.tap(360,305); return
            self.where="empty"
            self.reg.remove("56")
        elif "请接入 iPhone" in visible:
            self.where="phone"
            if s=="uip_only":
                # US01 logged a non-USB port. Its registry path was not recorded.
                self.reg.append("100")
                self.hw["active"]["100"]={"Name":"UIP1:","Key":r"Drivers\Mock\Other"}
            if s in ("usb","network","ip","existing"):
                self.reg.append("100")
                self.hw["active"]["100"]={"Name":"ABC1:","Key":r"Drivers\USB\ClientDrivers\TestClass\SECRET"}
        elif self.timer:
            self.tick+=500
            self.events.append((0x113,2,0))
            return
        elif "信任提示" in visible:
            self.tap(100 if s=="uip_only" else 270,310)
            return
        elif "拔下手机，插回原 U 盘" in visible:
            self.where="restored"
            self.retries+=1
            if self.retries==1 and s=="wrong_disk": self.files[ID]=b"other drive"
            else: self.files[ID]=self.marker
            if self.retries>1 and s in ("readonly","short","full","bad_readback","flush_error"):
                self.tap(350,430); return
        elif "报告已保存并核对" in visible:
            self.tap(380,430); return
        else: raise AssertionError(visible)
        self.tap(400,320)
    def run(self,call,u,args,readstr,uint):
        a,b,c,d,e,f,g=args
        s=self.scenario
        if call=="GetMessageW" and not self.closed and not self.events: self.schedule()
        if call=="MessageBoxW":
            self.messages.append(readstr(b))
            if d==0x40003: return 7 if s=="cleanup" else 2 if s=="cancel_cleanup" else 6
            return 2 if s=="decline" else 1
        if call=="GetLastError": return self.err
        if call=="GetCurrentProcessId": return 55
        if call=="CreateWindowExW" and not self.child:
            assert readstr(b)=="STATIC"
            return 87
        if call=="GetWindowThreadProcessId": uint(b,55); return 92
        if call=="DestroyWindow" and not self.child: assert a==87; return 1
        if call=="CreateFileMappingW":
            assert (a,b,c,d,e)==(0xffffffff,0,4,0,getattr(self,"gate_size",12)) and readstr(f)=="CEProbe10_launch_gate"
            if s=="map_error": return 0
            self.handles.add(63); return 63
        if call=="MapViewOfFile":
            assert (a,b,c,d,e)==(63,2,0,0,getattr(self,"gate_size",12))
            self.handles.add(GATE); return GATE
        if call in ("UnmapViewOfFile","CloseHandle"):
            self.handles.remove(a); return 1
        if call=="OpenProcess":
            assert self.child and not b and c==55
            if s=="zero_access" and a: return 0
            self.handles.add(88); return 88
        if call=="WaitForSingleObject":
            assert a==88 and 88 in self.handles
            if self.child:
                if b==0: return 0 if s=="dead" else 258
                assert b==10000 and u.mem_read(GATE+8,4)==struct.pack("<I",2)
                if s=="parent_busy": return 258
                if s!="bad_ack": uint(GATE+8,3)
                self.detached=True
                return 0
            assert b==50
            if s=="crash": return 0
            if s!="no_ack": uint(GATE+8,2)
            return 258
        if call=="DeleteFileW":
            assert not self.child and s=="cleanup" and readstr(a)==self.temp and self.files[self.temp]==self.image
            del self.files[self.temp]; return 1
        if call=="CreateProcessW":
            assert not self.child and readstr(a)==self.temp and self.files[self.temp]==self.image
            assert not any(args[1:]) and self.handles=={GATE,63}
            if s=="launch_error": return 0
            sp=u.reg_read(UC_ARM_REG_SP)
            out=struct.unpack("<I",u.mem_read(sp+20,4))[0]
            u.mem_write(out,struct.pack("<4I",88,89,22,33))
            self.started=True
            self.handles.update((88,89)); return 1
        if call=="CreateFileW":
            path=readstr(a)
            assert self.where in ("usb","restored") and 42 not in self.handles
            if self.child: assert self.detached
            if e==1:
                assert b==0x40000000 and c==0
                if self.child:
                    assert path.startswith(USB+"US") and path.endswith(".TXT")
                    assert self.where=="restored" and self.files[ID]==self.marker
                else: assert path==self.temp
                if path in self.files or s=="full": self.err=80; return 0xffffffff
                if s in ("readonly","temp_denied"): self.err=5; return 0xffffffff
                self.files[path]=b""
                if self.child: self.saves.append(path)
            else:
                assert (b,c,e)==(0x80000000,1,3)
                if path not in self.files: self.err=2; return 0xffffffff
            self.fd=path; self.pos=0; self.handles.add(42)
            return 42
        if call=="ReadFile":
            assert a==42 and 42 in self.handles
            v=self.files[self.fd][self.pos:self.pos+c]
            if s=="bad_readback" and self.fd!=ID and v: v=b"?"+v[1:]
            self.pos+=len(v)
            if v: u.mem_write(b,v)
            uint(d,len(v)); return 1
        if call=="WriteFile":
            assert a==42 and 42 in self.handles and not self.files[self.fd]
            data=bytes(u.mem_read(b,c))
            if not self.child: assert data==self.image
            self.files[self.fd]=data
            uint(d,c-(2 if s=="short" else 0)); return 1
        if call=="FlushFileBuffers": assert a==42; return int(s!="flush_error")
        if call=="SetTimer":
            if b==2: self.timer=True; assert c==500
            else: assert b==1 and c==300000
            return b
        if call=="KillTimer" and b==2: self.timer=False
        if call=="LoadLibraryW":
            assert readstr(a)==r"\Windows\iphlpapi.dll"
            if s=="no_ip": return 0
            self.libs.add(425); return 425
        if call=="FreeLibrary": self.libs.remove(a); return 1
        if call in ("GetIfTable","GetIpAddrTable"):
            assert self.where in ("phone","empty")
            rows=[]
            for i,typ in [(1,24),(3,6)]:
                if i==3 and (self.where!="phone" or s not in ("network","ip")): continue
                if call=="GetIfTable":
                    buf=bytearray(860)
                    struct.pack_into("<II",buf,512,i,typ)
                else:
                    addr=[127,0,0,1] if i==1 else [172,20,10,8] if s=="ip" else [169,254,15,8]
                    buf=bytes(addr)+struct.pack("<5I",i,0,0,0,0)
                rows.append(buf)
            data=struct.pack("<I",len(rows))+b"".join(rows)
            u.mem_write(a,data)
            uint(b,len(data)); return 0
        return super().run(call,u,args,readstr,uint)
