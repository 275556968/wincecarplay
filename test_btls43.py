"""Independent CE SSPI model. Run real ARM instructions, never host SSPI or device I/O."""
import struct
from pathlib import Path
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC
EXE=Path(__file__).resolve().parent/"release/CEProbe/BTLS43.EXE"
CORE=["FlushFileBuffers","CryptAcquireContextW","CryptReleaseContext","CryptGenRandom"]
IMPORTS=set("CloseHandle CreateFileW GetLastError GetModuleFileNameW GetModuleHandleW GetProcAddressW GetTickCount MessageBoxW ReadFile WriteFile".split())


def run(case,base,exe=EXE):
    pe=pefile.PE(str(exe))
    assert pe.FILE_HEADER.Machine==0x1c0 and pe.OPTIONAL_HEADER.Subsystem==9
    if base!=pe.OPTIONAL_HEADER.ImageBase:
        pe.relocate_image(base)
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    u.mem_map(base,pe.OPTIONAL_HEADER.SizeOfImage)
    u.mem_write(base,pe.get_memory_mapped_image())
    u.mem_map(0x200000,0x20000)
    u.mem_map(0x300000,0x1000)
    end=0x300ff0
    u.reg_write(UC_ARM_REG_SP,0x20fff0)
    u.reg_write(UC_ARM_REG_LR,end)
    calls={}
    def num(ptr,value):
        u.mem_write(ptr,struct.pack("<I",value))
    def read(ptr):
        raw=bytearray()
        for i in range(512):
            b=u.mem_read(ptr+i*2,2)
            if b==b"\0\0": return raw.decode("utf-16le")
            raw+=b
        raise AssertionError("unterminated")
    def stub(name):
        addr=0x300000+4*len(calls)
        num(addr,0xe12fff1e)
        calls[addr]=name
        return addr
    assert len(pe.DIRECTORY_ENTRY_IMPORT)==1
    dll=pe.DIRECTORY_ENTRY_IMPORT[0]
    assert dll.dll.lower()==b"coredll.dll" and {s.name.decode() for s in dll.imports}==IMPORTS
    for item in dll.imports: num(item.address,stub(item.name.decode()))
    extra={s:stub(s) for s in CORE}
    directory="\\USB Disk\\CEProbe\\"
    boxes=[]; attempts=[]; held=set()
    data=b""; error=0; tick=0
    def alloc(token):
        assert token not in held
        held.add(token)
        return token
    def api(name,a,b,c,d,e,f,g,h,i,j,k,l):
        nonlocal data,error,tick
        if name=="GetModuleFileNameW":
            text=(directory if case!="wrongdir" else "\\Windows\\")+"BTLS43.EXE"
            u.mem_write(b,(text+"\0").encode("utf-16le"))
            return len(text)
        if name=="MessageBoxW":
            assert "4.3" in read(c)
            boxes.append(read(b))
            if d==0x40104:
                assert "不接手机" in boxes[-1]
                return 7 if case=="decline" else 6
            assert d==0x40000
            return 1
        if name=="GetLastError": return error
        if name=="GetTickCount":
            tick+=31000 if case=='timeout' else 5
            return tick
        if name=="GetModuleHandleW":
            assert read(a)=="coredll.dll"
            return 10
        if name=="GetProcAddressW":
            symbol=read(b)
            assert a==10 and symbol in CORE
            if case=="missing_"+symbol: return 0
            return extra[symbol]
        if name=="CryptAcquireContextW":
            assert b==c==0 and d==24 and e==0xf0000000
            if case=="acquire": error=5; return 0
            num(a,alloc(17))
            return 1
        if name=="CryptGenRandom":
            assert a==17 and a in held and b==64
            if case=="rng": error=13; return 0
            u.mem_write(c,bytes(64) if case=="stuck" else bytes(range(64)))
            return 1
        if name=="CryptReleaseContext":
            held.remove(a)
            return int(case!="cleanup")
        if name=="CreateFileW":
            assert d==g==0 and f==128
            if b==0x40000000:
                assert not held and (c,e)==(0,1)
                attempts.append(read(a))
                assert attempts[-1]==directory+f"BT{len(attempts):02}.TXT"
                if case=="denied": error=5; return 0xffffffff
                if case=="full" or case=="existing" and len(attempts)<12:
                    error=80 if len(attempts)%2 else 183
                    return 0xffffffff
                return alloc(31)
            assert (b,c,e)==(0x80000000,1,3) and read(a)==attempts[-1]
            return alloc(32)
        if name=="WriteFile":
            assert a==31 and a in held and not data
            data=bytes(u.mem_read(b,c))
            num(d,c-int(case=="short"))
            return 1
        if name=="FlushFileBuffers":
            assert a==31 and a in held
            return int(case!="flush")
        if name=="CloseHandle":
            held.remove(a)
            return int(case!="close")
        if name=="ReadFile":
            assert a==32 and a in held and c>=len(data)
            u.mem_write(b,data if case!="corrupt" else bytes(len(data)))
            num(d,len(data))
            return 1
        raise AssertionError(name)
    def hook(cpu,addr,size,user):
        args=[cpu.reg_read(UC_ARM_REG_R0+j) for j in range(4)]
        args.extend(struct.unpack("<8I",cpu.mem_read(cpu.reg_read(UC_ARM_REG_SP),32)))
        cpu.reg_write(UC_ARM_REG_R0,api(calls[addr],*args))
    u.hook_add(UC_HOOK_CODE,hook,begin=0x300000,end=max(calls))
    u.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,timeout=30000000)
    assert u.reg_read(UC_ARM_REG_PC)==end and not held
    if case in ("wrongdir","decline","missing_FlushFileBuffers"):
        assert not attempts and not data
        return
    if case in ("full","denied","short","flush","close","corrupt"):
        assert "失败" in boxes[-1] and "已保存" not in boxes[-1]
        if case=="full": assert len(attempts)==99
        return
    assert len(boxes)==2 and "已保存并核对" in boxes[-1] and attempts[-1][-8:] in boxes[-1]
    report=data.decode("utf-16")
    assert ("双向收发通过" in boxes[-1])==(case in ("normal","existing"))
    return report

if __name__=="__main__":
    from driver.iphone.btls_check import assess
    from build_tls43 import build,flags,out,prepare
    cases="normal existing wrongdir decline acquire rng stuck cleanup timeout full denied short flush close corrupt".split()
    cases+=["missing_"+s for s in CORE]
    for base in (0x10000,0x50000):
        for case in cases:
            report=run(case,base)
            if case in ("normal","existing"):
                assert assess(report)=="LOCAL_TLS12_ONLY",report
                assert assess(report+report)=="INCOMPLETE"
                assert assess(report.replace("closed=1","closed=0"))=="INCONSISTENT"
                assert assess(report.replace("s2c=4092","s2c=1"))=="INCONSISTENT"
                assert assess(report.replace("clientErr=0","clientErr=56"))=="INCONSISTENT"
                assert assess(report.replace("cleanup=0","cleanup=1"))=="CLEANUP"
            elif case=="cleanup": assert assess(report)=="CLEANUP"
            elif case=="timeout": assert assess(report)=="HANDSHAKE"
            elif report: assert assess(report)=="RANDOM"
        print("PASS BTLS43",hex(base),len(cases),"cases")
    objects=prepare()
    for flag,stage,error in [("NOCLIENT","HANDSHAKE","serverErr=29"),("WRONGNAME","HANDSHAKE","clientErr=56"),("CORRUPT","C2S","serverErr=7")]:
        build(flag,*flags,"-DBT43_"+flag,"-Wno-unused-const-variable",src="probe/btls43.c",folder=out,objects=objects)
        report=run(flag,0x50000,out/(flag+".EXE"))
        assert assess(report)==stage and error in report,report
        print("PASS",flag,stage)
