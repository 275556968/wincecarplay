"""Independent CE SSPI model. Run real ARM instructions, never host SSPI or device I/O."""
import struct
from pathlib import Path
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC
from driver.iphone.tls_memory import samples
from driver.iphone.tls_check import assess

EXE=Path(__file__).resolve().parent/"release/CEProbe/TLS42.EXE"
CORE=["FlushFileBuffers","LoadLibraryW","FreeLibrary"]
SSPI=["AcquireCredentialsHandleW","InitializeSecurityContextW","FreeCredentialsHandle",
      "DeleteSecurityContext","FreeContextBuffer"]
IMPORTS=set("CloseHandle CreateFileW GetLastError GetModuleFileNameW GetModuleHandleW GetProcAddressW GetTickCount MessageBoxW ReadFile WriteFile".split())


def two(n):
    return n.to_bytes(2,"big")


def fake(v=769,ext=b"",ciphers=b"\x00\x2f",extra=b""):
    body=two(v)+b"Z"*32+b"\0"+two(len(ciphers))+ciphers+b"\1\0"
    if ext: body+=two(len(ext))+ext
    msg=b"\1"+len(body).to_bytes(3,"big")+body
    return b"\x16\x03\x01"+two(len(msg))+msg+extra


def fixture(case,mode,hellos):
    versions=b"\x00\x2b\x00\x03\x02\x03\x04"
    compat=b"\1\3\1"+two(3)+two(0)+two(16)+b"\0\0\x2f"+b"Q"*16
    if case=="compat": return two(0x8000+len(compat))+compat
    if case in ("old","ignore","unsupported"): return fake()
    if case=="overlap": return fake(771,ciphers=b"\xc0\x2f")
    if case=="legacy13": return fake(771,b"\x00\x2b\x00\x03\x02\x03\x01")
    if case=="nosuite": return fake(771,versions)
    if case=="duplicate": return fake(771,versions*2)
    if case=="wronglegacy": return fake(769,versions)
    if case=="badext": return fake(771,versions[:-1])
    if case=="odd": return fake(771,ciphers=b"\x01")
    if case=="trailing": return fake(771,extra=b"!")
    if case=="truncated": return hellos[772][:-1]
    if case=="empty": return b""
    if case=="forced" and not mode: return fake()
    return hellos[771 if mode else 772]


def run(case,base,hellos):
    pe=pefile.PE(str(EXE))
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
    extra={s:stub(s) for s in CORE+SSPI}
    directory="\\USB Disk\\CEProbe\\"
    boxes=[]; attempts=[]; checks=[]; held=set()
    data=b""; error=0; tick=0
    def alloc(token):
        assert token not in held
        held.add(token)
        return token
    def api(name,a,b,c,d,e,f,g,h,i,j,k,l):
        nonlocal data,error,tick
        if name=="GetModuleFileNameW":
            text=(directory if case!="wrongdir" else "\\Windows\\")+"TLS42.EXE"
            u.mem_write(b,(text+"\0").encode("utf-16le"))
            return len(text)
        if name=="MessageBoxW":
            assert "4.2" in read(c)
            boxes.append(read(b))
            if d==0x40104:
                assert "不接手机" in boxes[-1]
                return 7 if case=="decline" else 6
            assert d==0x40000
            return 1
        if name=="GetLastError": return error
        if name=="GetTickCount":
            tick+=5
            return tick
        if name=="GetModuleHandleW":
            assert read(a)=="coredll.dll"
            return 10
        if name=="GetProcAddressW":
            symbol=read(b)
            assert symbol in {10:CORE,12:SSPI}[a] and (a==10 or a in held)
            if case=="missing_"+symbol: return 0
            return extra[symbol]
        if name=="LoadLibraryW":
            assert read(a)==r"\Windows\secur32.dll"
            if case=="no_lib": error=126; return 0
            return alloc(12)
        if name=="FreeLibrary":
            assert held=={12}
            held.remove(a)
            return int(case!="lib_cleanup")
        if name=="AcquireCredentialsHandleW":
            assert held=={12} and (a,c,d,f,g)==(0,2,0,0,0)
            assert read(b)=="Microsoft Unified Security Protocol Provider"
            params=struct.unpack("<14I",u.mem_read(e,56))
            mode=2048 if checks else 0
            assert params==(4,0,0,0,0,0,0,0,mode,0,0,0,16,0)
            checks.append(mode)
            if case=="no_cred" or (mode and case in ("unsupported","old")): return 0x80090302
            u.mem_write(h,struct.pack("<II",alloc(51),1))
            u.mem_write(i,bytes(8))
            return 0
        if name=="InitializeSecurityContextW":
            assert (b,d,e,f,g,h)==(0,0x819c,0,16,0,0)
            assert read(c)=="offline.invalid" and held=={12,51}
            assert struct.unpack("<II",u.mem_read(a,8))==(51,1)
            ver,count,ptr=struct.unpack("<III",u.mem_read(j,12))
            assert (ver,count)==(0,1) and struct.unpack("<III",u.mem_read(ptr,12))==(0,2,0)
            if case=="no_init": return 0x80090304
            body=fixture(case,checks[-1],hellos)
            if body:
                token=alloc(0x210000)
                u.mem_write(token,body)
                size=32769 if case=="oversize" else len(body)
                u.mem_write(ptr,struct.pack("<III",size,3 if case=="badtype" else 2,token))
            if case=="init_error_token": return 0x80090308
            u.mem_write(i,struct.pack("<II",alloc(52),2))
            num(k,d)
            u.mem_write(l,bytes(8))
            return 0 if case=="unexpected_ok" else 0x90312
        if name=="FreeContextBuffer":
            assert a==0x210000
            if case!="oversize":
                assert not any(u.mem_read(a,len(fixture(case,checks[-1],hellos))))
            held.remove(a)
            return 5 if case=="token_cleanup" else 0
        if name=="DeleteSecurityContext":
            assert struct.unpack("<II",u.mem_read(a,8))==(52,2)
            held.remove(52)
            return 5 if case=="context_cleanup" else 0
        if name=="FreeCredentialsHandle":
            assert struct.unpack("<II",u.mem_read(a,8))==(51,1)
            held.remove(51)
            return 5 if case=="cred_cleanup" else 0
        if name=="CreateFileW":
            assert d==g==0 and f==128
            if b==0x40000000:
                assert not held and (c,e)==(0,1)
                attempts.append(read(a))
                assert attempts[-1]==directory+f"TL{len(attempts):02}.TXT"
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
    u.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=1000000)
    assert u.reg_read(UC_ARM_REG_PC)==end and not held
    if case in ("wrongdir","decline","missing_FlushFileBuffers"):
        assert not attempts and not checks and not data
        return
    if case in ("full","denied","short","flush","close","corrupt"):
        assert "失败" in boxes[-1] and "已保存" not in boxes[-1]
        if case=="full": assert len(attempts)==99
        return
    assert len(boxes)==2 and "已保存并核对" in boxes[-1] and attempts[-1][-8:] in boxes[-1]
    report=data.decode("utf-16")
    verdict=assess(report)
    assert "offline.invalid" not in report and "ZZZZ" not in report
    if case.endswith("_cleanup"):
        assert verdict=="CLEANUP" and "释放" in boxes[-1]
        if case!="lib_cleanup": assert checks==[0]
    elif case=="no_lib" or case.startswith("missing_"):
        assert verdict=="MISSING_API" and not checks
    elif case in ("no_cred","no_init","init_error_token","unexpected_ok"):
        assert verdict=="NO_TOKEN",report
    elif case in ("old","ignore","unsupported","compat","legacy13","nosuite"):
        assert verdict=="NO_MODERN_OFFER_SEEN",report
    elif case in ("normal","existing","forced","overlap"):
        assert checks==[0,2048] and verdict=="MODERN_OFFER_ONLY",report
        assert "首包提出" in boxes[-1]
        if case=="normal":
            assert "legacy=771 versions=8 " in report,report
            assert assess(report.replace("modernOffer=1","modernOffer=0"))=="INCONSISTENT"
            assert assess(report+report)=="INCOMPLETE"
            assert assess(report.replace("requested=2048","requested=0"))=="INCONSISTENT"
            assert assess(report.replace("cleanup=0","cleanup=1"))=="CLEANUP"
            assert assess(report.replace("[END]",""))=="INCOMPLETE"
            assert assess(report.replace("enabled=1","enabled=1 enabled=1"))=="INCOMPLETE"
        if case=="overlap": assert "ecdheRsaGcm=1" in report
    else:
        assert verdict=="UNRECOGNIZED",report


if __name__=="__main__":
    cases="""normal existing wrongdir decline no_lib old ignore unsupported compat forced overlap
    legacy13 nosuite duplicate wronglegacy badext odd trailing truncated empty oversize badtype
    no_cred no_init init_error_token unexpected_ok token_cleanup context_cleanup cred_cleanup lib_cleanup
    full denied short flush close corrupt""".split()
    cases+=["missing_"+s for s in CORE+SSPI]
    hellos=samples()
    for base in (0x10000,0x50000):
        for case in cases:
            try: run(case,base,hellos)
            except Exception:
                print("FAILED",case,hex(base))
                raise
        print("PASS TLS42",hex(base),len(cases),"cases")
