"""Exercise the actual ARM executable with an in-memory CE shim, never the host APIs."""
import hashlib
import struct
from pathlib import Path

import pefile
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC

from driver.iphone.crypto_check import assess

EXE = Path(__file__).resolve().parent / "release/CEProbe/CRYPT41.EXE"
CORE = """FlushFileBuffers LoadLibraryW FreeLibrary CryptAcquireContextW CryptReleaseContext
CryptGenRandom CryptCreateHash CryptHashData CryptGetHashParam CryptDestroyHash CryptImportKey
CryptDestroyKey CryptVerifySignatureW CryptProtectData CryptUnprotectData LocalFree""".split()
CERT = ["CertCreateCertificateContext","CertFreeCertificateContext"]
SSPI = """QuerySecurityPackageInfoW FreeContextBuffer AcquireCredentialsHandleW FreeCredentialsHandle
InitializeSecurityContextW DeleteSecurityContext EncryptMessage DecryptMessage InitSecurityInterfaceW""".split()
IMPORTS = set("CloseHandle CreateFileW GetLastError GetModuleFileNameW GetModuleHandleW GetProcAddressW GetTickCount MessageBoxW ReadFile WriteFile".split())


def run(case,base):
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
    extra={s:stub(s) for s in CORE+CERT+SSPI}
    directory="\\USB Disk\\CEProbe\\"
    boxes=[]; attempts=[]; checks=[]; held=set()
    data=b""; error=0; sample=0; public=None; tick=0; provider=0
    def alloc(token):
        assert token not in held
        held.add(token)
        return token
    def api(name,a,b,c,d,e,f,g):
        nonlocal data,error,sample,public,tick,provider
        if name=="GetModuleFileNameW":
            text=(directory if case!="wrongdir" else "\\Windows\\")+"CRYPT41.EXE"
            u.mem_write(b,(text+"\0").encode("utf-16le"))
            return len(text)
        if name=="MessageBoxW":
            assert "4.1" in read(c)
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
            assert symbol in {10:CORE,11:CERT,12:SSPI}[a] and (a==10 or a in held)
            if case=="missing_"+symbol: return 0
            return extra[symbol]
        if name=="LoadLibraryW":
            lib={"\\Windows\\crypt32.dll":11,"\\Windows\\secur32.dll":12}[read(a)]
            if case=="no_lib": error=126; return 0
            return alloc(lib)
        if name=="FreeLibrary":
            held.remove(a)
            return int(case!="lib_cleanup")
        if name=="CryptAcquireContextW":
            assert b==c==0 and d in (1,24) and e==0xf0000000
            if case=="no_provider" or case=="fallback" and d==24:
                error=0x80090017
                return 0
            provider=d
            num(a,alloc(22))
            return 1
        if name=="CryptReleaseContext":
            assert (a,b)==(22,0) and 23 not in held and 24 not in held
            held.remove(22)
            return int(case!="release")
        if name=="CryptGenRandom":
            assert a==22 and a in held and b==32
            sample+=1
            if case=="random_error": error=5; return 0
            same=case=="repeat" or case=="split" and provider==1
            u.mem_write(c,bytes(32) if case=="zeros" else bytes(range(32)) if same else bytes(range(sample,sample+32)))
            return 1
        if name=="CryptCreateHash":
            assert a in held and (a,b,c,d)==(22,0x800c,0,0)
            if case=="no_sha" or case=="split" and provider==24: error=0x80090008; return 0
            num(e,alloc(23))
            return 1
        if name=="CryptHashData":
            assert a==23 and a in held and bytes(u.mem_read(b,c))==b"abc" and not d
            if case=="hash_error": error=5; return 0
            return 1
        if name=="CryptGetHashParam":
            assert a in held and (a,b,e)==(23,2,0) and u.mem_read(d,4)==struct.pack("<I",32)
            u.mem_write(c,hashlib.sha256(b"abc" if case!="digest" else b"x").digest())
            num(d,32)
            return 1
        if name=="CryptDestroyHash":
            held.remove(23)
            return int(case!="hash_cleanup")
        if name=="CryptImportKey":
            assert a in held and (a,c,d,e)==(22,276,0,0)
            raw=bytes(u.mem_read(b,c))
            assert struct.unpack("<BBHIIII",raw[:20])==(6,2,0,0x2400,0x31415352,2048,65537)
            public=rsa.RSAPublicNumbers(65537,int.from_bytes(raw[20:],"little")).public_key()
            if case=="bad_import": error=13; return 0
            num(f,alloc(24))
            return 1
        if name=="CryptVerifySignatureW":
            assert (a,c,d,e,f)==(23,256,24,0,0) and a in held and d in held
            try:
                public.verify(bytes(u.mem_read(b,c))[::-1], b"abc", padding.PKCS1v15(), hashes.SHA256())
                checks.append(True)
                if case=="reject_good": error=0x80090006; return 0
                return 1
            except InvalidSignature:
                checks.append(False)
                error=5 if case=="wrong_error" else 0x80090006
                return int(case=="accept_bad")
        if name=="CryptDestroyKey":
            held.remove(24)
            return 1
        if name in ("CryptProtectData","CryptUnprotectData"):
            assert (c,d,e,f)==(0,0,0,1)
            n,ptr=struct.unpack("<II",u.mem_read(a,8))
            raw=bytes(u.mem_read(ptr,n))
            text=b"CEProbe 4.1 offline sample"
            if name=="CryptProtectData":
                assert raw==text and read(b)==""
                if case=="dp_fail": error=50; return 0
                addr=alloc(0x210000)
                blob=raw if case=="clear" else b"mock sealed data"
            else:
                assert not b and raw==b"mock sealed data"
                if case=="unseal": error=13; return 0
                addr=alloc(0x211000)
                blob=text if case!="mismatch" else bytes(len(text))
            u.mem_write(addr,blob)
            u.mem_write(g,struct.pack("<II",len(blob),addr))
            return 1
        if name=="LocalFree":
            held.remove(a)
            return a if case=="free" else 0
        if name=="CertCreateCertificateContext":
            assert 11 in held and a==1
            cert=x509.load_der_x509_certificate(bytes(u.mem_read(b,c)))
            assert cert.public_key().key_size==2048 and cert.serial_number==41
            cert.public_key().verify(cert.signature,cert.tbs_certificate_bytes,padding.PKCS1v15(),hashes.SHA256())
            if public: assert cert.public_key().public_numbers()==public.public_numbers()
            if case=="cert": error=13; return 0
            return alloc(26)
        if name=="CertFreeCertificateContext":
            held.remove(a)
            return 1
        if name=="QuerySecurityPackageInfoW":
            assert 12 in held and read(a)=="Microsoft Unified Security Protocol Provider"
            if case=="no_pkg": return 0x80090305
            num(b,alloc(27))
            return 0
        if name=="FreeContextBuffer":
            held.remove(a)
            return 5 if case=="pkg_cleanup" else 0
        if name=="CreateFileW":
            assert d==g==0 and f==128
            if b==0x40000000:
                assert not held and (c,e)==(0,1)
                attempts.append(read(a))
                assert attempts[-1]==directory+f"CR{len(attempts):02}.TXT"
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
        args.extend(struct.unpack("<3I",cpu.mem_read(cpu.reg_read(UC_ARM_REG_SP),12)))
        cpu.reg_write(UC_ARM_REG_R0,api(calls[addr],*args))
    u.hook_add(UC_HOOK_CODE,hook,begin=0x300000,end=max(calls))
    u.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=1000000)
    assert u.reg_read(UC_ARM_REG_PC)==end and not held
    if case in ("wrongdir","decline","missing_FlushFileBuffers"):
        assert not attempts and not sample and not data
        return
    if case in ("full","denied","short","flush","close","corrupt"):
        assert "失败" in boxes[-1] and "已保存" not in boxes[-1]
        if case=="full": assert len(attempts)==99
        return
    assert len(boxes)==2 and "已保存并核对" in boxes[-1] and attempts[-1][-8:] in boxes[-1]
    report=data.decode("utf-16")
    verdict=assess(report)
    assert "offline sample" not in report and "sealed" not in report
    if case in ("normal","fallback","existing"):
        assert verdict=="LOCAL_CHECKS_ONLY" and "本地检查通过" in boxes[-1],report
        assert checks==[True,False]*(1 if case=="fallback" else 2)
        assert assess(report+report)=="INCOMPLETE"
        assert assess(report.replace("[END]",""))=="INCOMPLETE"
        assert assess(report.replace("package=1","package=0"))=="INCONSISTENT"
        assert assess(report.replace("rsaReject=1","rsaReject=0"))=="INCONSISTENT"
        assert assess(report.replace("match=1","match=1 match=1"))=="INCOMPLETE"
        assert assess(report.replace("cleanup=0","cleanup=1"))=="CLEANUP"
    elif case in ("release","hash_cleanup","lib_cleanup","pkg_cleanup","free"):
        assert verdict=="CLEANUP" and "释放" in boxes[-1],report
    else:
        assert verdict.startswith("PARTIAL ") and "部分" in boxes[-1],report


if __name__=="__main__":
    cases="""normal existing fallback decline wrongdir no_provider split no_sha hash_error digest random_error
    repeat zeros bad_import reject_good accept_bad wrong_error release hash_cleanup lib_cleanup pkg_cleanup
    dp_fail clear unseal mismatch free cert no_lib no_pkg full denied short flush close corrupt""".split()
    cases+=["missing_"+s for s in CORE+CERT+SSPI[:2]]
    for base in (0x10000,0x50000):
        for case in cases:
            try: run(case,base)
            except Exception:
                print("FAILED",case,hex(base))
                raise
        print("PASS CRYPT41",hex(base),len(cases),"cases")
