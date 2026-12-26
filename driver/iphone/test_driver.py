"""Execute the linked ARM EXE and DLL together. All WinCE I/O is simulated in RAM."""
from pathlib import Path
import json
import struct
import re
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
ROOT=Path(__file__).resolve().parents[2]
PKG=ROOT/"release/CEiPhone"
FOLDER="\\USB Disk\\CEiPhone\\"
API=0x400000
END=API+0xff0
STACK=0x510000
MAPPING=0x600000
SCRATCH=0x700000
def rawdata():
    s=(Path(__file__).with_name("captured.h")).read_text('ascii')
    data=[bytes(int(v,16) for v in re.findall("0x([0-9a-f]{2})",vals)) for vals in re.findall(r"config\d\[\]=\{([^}]+)",s)]
    real=ROOT/"reports/A4L/iphone_usb_01.json"
    if real.exists():
        assert [v.hex() for v in data]==json.loads(real.read_text())["configurations"]
    assert [len(v) for v in data]==[39,149,62,117]
    return data

class Pair:
    def __init__(self,relocated=False,case="normal"):
        self.case=case
        self.cpu=u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        self.calls={}
        self.log=b""
        self.open=False
        self.msg=[]
        self.libs=set()
        self.keys=set()
        self.children={500:["1452_4776","1452","Default"],501:["Default"],
                       502:["255_253_1","8"],503:["MockNetwork"],504:["Mass_Storage_Class"]}
        if case=="limit": self.children[503]=[f"client{i}" for i in range(60)]
        self.maps=self.views=self.attempts=0
        u.mem_map(API,4096)
        u.mem_map(STACK-65536,65536)
        u.mem_map(MAPPING,4096)
        u.mem_map(SCRATCH,65536)
        self.exe=0x80000 if relocated else 0x10000
        self.dll=0x3200000 if relocated else 0x10000000
        self.main=self.load("IPCHECK.EXE",self.exe)
        self.entry=self.load("IPUSB11.DLL",self.dll)
        self.optional={name:self.stub(name) for name in ("LoadLibraryW","FreeLibrary","FlushFileBuffers",
                                                       "RegOpenKeyExW","RegEnumKeyExW","RegCloseKey")}
        u.hook_add(UC_HOOK_CODE,self.hook,begin=API,end=max(self.calls))
        assert self.call(self.entry,self.dll,1,0)==1
    def stub(self,s):
        addr=API+4*len(self.calls)
        self.cpu.mem_write(addr,struct.pack("<I",0xe12fff1e))
        self.calls[addr]=s
        return addr
    def load(self,name,base):
        p=pefile.PE(str(PKG/name))
        assert p.FILE_HEADER.Machine==0x1c0 and p.OPTIONAL_HEADER.Subsystem==9
        assert p.is_dll()==name.endswith(".DLL") and not p.get_warnings()
        if base!=p.OPTIONAL_HEADER.ImageBase: p.relocate_image(base)
        self.cpu.mem_map(base,p.OPTIONAL_HEADER.SizeOfImage)
        self.cpu.mem_write(base,p.get_memory_mapped_image())
        lib,=p.DIRECTORY_ENTRY_IMPORT
        assert lib.dll.lower()==b"coredll.dll"
        for entry in lib.imports:
            symbol=entry.name.decode()
            if p.is_dll():
                assert symbol in ("CreateFileMappingW","MapViewOfFile","CloseHandle","UnmapViewOfFile")
            self.write(entry.address,self.stub(symbol))
        if p.is_dll():
            self.exports={s.name.decode():base+s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols}
            assert set(self.exports)=={"USBDeviceAttach","IPDescribe","IPInspect"}
        return base+p.OPTIONAL_HEADER.AddressOfEntryPoint
    def text(self,addr):
        out=bytearray()
        for i in range(2048):
            x=self.cpu.mem_read(addr+i*2,2)
            if x==b'\0\0': return out.decode('utf-16le')
            out+=x
        raise AssertionError('no NUL')
    def write(self,addr,x): self.cpu.mem_write(addr,struct.pack("<I",x))
    def call(self,addr,*args):
        u=self.cpu
        for i,x in enumerate(args):
            if i<4: u.reg_write(UC_ARM_REG_R0+i,x)
            else: self.write(STACK-128+4*(i-4),x)
        u.reg_write(UC_ARM_REG_SP,STACK-128)
        u.reg_write(UC_ARM_REG_LR,END)
        u.emu_start(addr,END,count=3000000)
        assert u.reg_read(UC_ARM_REG_PC)==END
        return u.reg_read(UC_ARM_REG_R0)
    def hook(self,u,pc,size,ctx):
        name=self.calls[pc]
        a,b,c,d=(u.reg_read(UC_ARM_REG_R0+i) for i in range(4))
        e,f,g=struct.unpack("<III",u.mem_read(u.reg_read(UC_ARM_REG_SP),12))
        ret=1
        s=self.case
        if name=="GetModuleHandleW":
            assert self.text(a)=="coredll.dll"
            ret=77
        elif name=="GetModuleFileNameW":
            file=FOLDER+("IPCHECK.EXE" if not a else "IPUSB11.DLL")
            if (s=="wrongdir" and not a) or (s=="wrongdll" and a): file=file.replace("USB Disk","Internal")
            u.mem_write(b,(file+"\0").encode("utf-16le"))
            ret=len(file)
        elif name=="LoadLibraryW":
            lib=self.text(a)
            if lib==FOLDER+"IPUSB11.DLL": ret=0 if s=="load_fail" else self.dll
            else:
                assert lib==r"\Windows\usbd.dll"
                ret=0 if s=="no_usbd" else 90
            if ret: self.libs.add(ret)
        elif name=="FreeLibrary": self.libs.remove(a)
        elif name=="GetProcAddressW":
            key=self.text(b)
            if a==77: ret=0 if s=="no_reg" and key.startswith("Reg") else self.optional[key]
            elif a==self.dll and a in self.libs:
                ret=0 if s=="missing" and key=="IPInspect" else self.exports[key]
            else:
                assert a==90 and a in self.libs
                # These deliberately point to unmapped pages. Executing a system registration fails the test.
                ret=0 if s=="no_host_api" else 0x990000
        elif name=="RegOpenKeyExW":
            key=self.text(b)
            assert c==d==0
            if a==0x80000002:
                assert key==r"Drivers\USB\LoadClients"
                k=500
            else:
                assert a in self.keys and key in self.children[a]
                k=a+1+self.children[a].index(key) if a!=500 else 501
            if s=="denied": ret=5
            elif key.startswith("1452"): ret=2
            else:
                assert k not in self.keys
                self.keys.add(k)
                self.write(e,k)
                ret=0
        elif name=="RegEnumKeyExW":
            assert a in self.keys and not (e or f or g)
            assert u.mem_read(d,4)==struct.pack("<I",96)
            if s=="too_long": ret=234
            elif b>=len(self.children[a]): ret=259
            else:
                key=self.children[a][b]
                self.write(d,len(key))
                u.mem_write(c,(key+"\0").encode("utf-16le"))
                ret=0
        elif name=="RegCloseKey":
            self.keys.remove(a)
            ret=0
        elif name=="CreateFileMappingW":
            assert (a,b,c,d,e)==(0xffffffff,0,4,0,44)
            assert self.text(f)=="CEProbe_A4L_IPUSB11_diag"
            if s=="map_fail": ret=0
            else: self.maps+=1; ret=135
        elif name=="MapViewOfFile":
            assert (a,b,c,d,e)==(135,2,0,0,44)
            self.views+=1;ret=MAPPING
        elif name=="UnmapViewOfFile":
            assert a==MAPPING and self.views
            self.views-=1
        elif name=="GetLastError": ret=80 if s=="existing" else 5
        elif name=="CreateFileW":
            self.attempts+=1
            assert self.text(a)==FOLDER+f"IP{self.attempts:02}.TXT"
            assert (b,c,d,e,f,g)==(0x40000000,0,0,1,128,0)
            if s=="readonly" or (s=="existing" and self.attempts==1): ret=0xffffffff
            else: self.open=True;ret=42
        elif name=="CloseHandle":
            if a==135: self.maps-=1
            else: assert self.open and a==42;self.open=False
        elif name=="WriteFile":
            assert self.open and a==42
            self.log+=u.mem_read(b,c)
            self.write(d,c-int(s=="short"))
        elif name=="FlushFileBuffers": assert self.open and a==42
        elif name=="MessageBoxW": self.msg.append(self.text(b))
        else: raise AssertionError(name)
        u.reg_write(UC_ARM_REG_R0,ret)
    def replay(self):
        if self.case=="busy": self.write(MAPPING,123)
        rc=self.call(self.main)
        assert not (self.libs or self.maps or self.views or self.open or self.keys)
        assert len(self.msg)==1
        log=self.log.decode("utf-16")
        if self.case in ("normal","existing","no_usbd","no_host_api","no_reg","limit","denied","too_long"):
            assert rc==0 and "Replay PASS" in log and "simulated accept=00000000" in log
            assert "IP02.TXT" in self.msg[0] if self.case=="existing" else "IP01.TXT" in self.msg[0]
            assert log.endswith("[END]\r\n")
            expected={"no_reg":"Registry API unavailable","limit":"[rule limit]",
                      "denied":"LoadClients open=00000005","too_long":"enum=000000EA"}
            assert expected.get(self.case,"      MockNetwork\r\n    8\r\n      Mass_Storage_Class") in log
        else:
            assert rc and "Replay PASS" not in log
            if self.case=="busy": assert self.cpu.mem_read(MAPPING,4)==struct.pack("<I",123)
        return log
    def describe(self,buf,vid=1452,pid=4776):
        ptr=SCRATCH+0x8000
        self.cpu.mem_write(SCRATCH,buf)
        rc=self.call(self.exports["IPDescribe"],vid,pid,SCRATCH,len(buf),ptr)
        fields=struct.unpack("<10I",self.cpu.mem_read(ptr,40))
        assert fields[0]==rc
        if rc: assert not any(fields[4:9])
        return fields

def tests():
    data=rawdata()
    for reloc in (False,True):
        for case in ("normal","existing","load_fail","missing","no_usbd","no_host_api","busy","map_fail","wrongdir","wrongdll","readonly","short",
                     "no_reg","limit","denied","too_long"):
            log=Pair(reloc,case).replay()
        p=Pair(reloc)
        for i,buf in enumerate(data):
            assert p.describe(buf)[0]==(2 if i<3 else 0)
            for size in range(len(buf)): assert p.describe(buf[:size])[0]==4
        raw=data[3]
        assert p.describe(raw)==(0,4,2,1,134,5,512,512,6,0)
        assert p.describe(raw,vid=1)[0]==p.describe(raw,pid=1)[0]==1
        # Interface length/type, endpoint length, duplicate IN, non-bulk OUT,
        # invalid packet size, duplicate alt, endpoint type, endpoint 0, bad IN size.
        for i,x in [(9,0),(10,5),(80,1),(89,0x86),(90,3),(91,255),(97,0),(88,0),(82,0x80),(84,1)]:
            bad=bytearray(raw);bad[i]=x
            assert bad!=raw and p.describe(bytes(bad))[0]==4, (i,bad[i],raw[i])
        no_alt=bytearray(raw[:71]);no_alt[2]=71
        assert p.describe(bytes(no_alt))[0]==3
        # OS calls absent/no session or non-USB device cannot grant control.
        p.write(SCRATCH,1)
        assert not p.call(p.exports["USBDeviceAttach"],0,0,0,0,SCRATCH,0,0)
        assert p.cpu.mem_read(SCRATCH,4)==bytes(4) and not p.maps and not p.views
        assert not p.call(p.exports["USBDeviceAttach"],0,0,0,0,0,0,0)
        assert p.call(p.exports["IPInspect"],0,0,0,SCRATCH)==5
        print("PASS", "relocated" if reloc else "preferred", "EXE + DLL, fixtures, truncations, malformed input")
if __name__=="__main__": tests()
