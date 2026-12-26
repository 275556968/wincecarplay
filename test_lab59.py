"""Run the isolated WinCE verifier under Unicorn. No host API passthrough."""
from pathlib import Path
import hashlib
import re
import struct
import sys

import pefile
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from driver.iphone.lab59_check import HEADER, assess
from driver.iphone.pair_check import assess as assess_device

ROOT = Path(__file__).resolve().parent
EXE = ROOT / "release/CEProbe/V1LAB59.EXE"
IMPORTS = set("""CloseHandle CreateFileW GetLastError GetModuleFileNameW
GetModuleHandleW GetProcAddressW GetTickCount MessageBoxW ReadFile WriteFile""".split())


def public_checks():
    text = (ROOT / "probe/fixture59.h").read_text(encoding="ascii")
    vectors = {key: bytes(map(int,re.findall(r"\d+", values))) for key, values in
               re.findall(r"static const B (\w+)\[\]=\{([^}]+)\};", text)}
    assert set(vectors)=={"exampleCert","examplePoint","exampleChecksum","exampleDigest","exampleSignature"}
    der = vectors["exampleCert"]
    assert hashlib.sha256(der).digest()==vectors["exampleChecksum"] and len(der)==323
    cert = x509.load_der_x509_certificate(der)
    assert cert.issuer==cert.subject and cert.serial_number==59 and cert.not_valid_after_utc.year==2001
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    pub = cert.public_key()
    assert pub.curve.name=="secp256r1"
    pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    assert pub.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.UncompressedPoint)==vectors["examplePoint"]
    digest = hashlib.sha256(b"CEProbe 5.9, local verification test only").digest()
    assert digest==vectors["exampleDigest"]
    sig = vectors["exampleSignature"]
    assert len(sig)==64
    signed = utils.encode_dss_signature(int.from_bytes(sig[:32],"big"), int.from_bytes(sig[32:],"big"))
    algorithm = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    pub.verify(signed, digest, algorithm)
    try:
        pub.verify(signed, bytes(32), algorithm)
    except InvalidSignature:
        pass
    else:
        raise AssertionError("tampered digest accepted")
    raw = EXE.read_bytes()
    assert all(token in raw for token in vectors.values())
    for word in ["offline-mfi","identity.pk8","certificate.p7b","IPUSB","IPRUN","CarKit","LoadLibraryW"]:
        assert all(word.encode(encoding) not in raw for encoding in ("utf-16le","ascii"))
    with (ROOT / ".build/V1LAB59.elf").open("rb") as src:
        symbols = {s.name for s in ELFFile(src).get_section_by_name(".symtab").iter_symbols()}
        assert "br_ecdsa_i15_vrfy_raw" in symbols
        assert not any(re.search("ecdsa.*sign|USBDeviceAttach|tls46|auth55|keygen", s) for s in symbols)
    print("Fixed public test vector, independent signature checks and link isolation OK",flush=True)
    return vectors


def verify_report(text):
    assert assess(text)=="LAB_SELFTEST_ONLY"
    assert assess_device(text)=="WRONG_VERSION"
    real = (ROOT / "reports/A4L/V101.TXT").read_bytes().decode("utf-16")
    assert assess(real)=="NOT_LAB59"
    # The sum, not only each individual duration, must fit inside the full run.
    timed = re.sub(r"(authMs|verifyMs)=\d+", r"\g<1>=1", text)
    timed = re.sub(r"elapsedMs=\d+", "elapsedMs=15", timed)
    assert assess(timed)=="LAB_SELFTEST_ONLY"
    assert assess(timed.replace("elapsedMs=15", "elapsedMs=14"))=="LAB_INCONSISTENT"
    assert assess(re.sub(r"authMs=\d+", "authMs=4294967295", text, count=1))=="LAB_INCONSISTENT"
    assert assess(re.sub(r"(authMs|verifyMs|elapsedMs)=\d+", r"\g<1>=0", text))=="LAB_SELFTEST_ONLY"
    for line in text.splitlines()[1:-1]:
        assert assess_device(real.replace("[END]", line+"\n[END]"))=="MIXED_REPORT"
    assert assess(text+text)=="LAB_INCOMPLETE"
    assert assess(text.replace("[END]", ""))=="LAB_INCOMPLETE"
    for a,b in (("phone=0","phone=1"),("liveAuth=0","liveAuth=1"),("case=1 ","case=2 "),
                ("labOnly=1","labOnly=0"),("authResult=2 ","authResult=1 "),
                ("challenge=31","challenge=32"), ("follow=1","follow=2"),
                ("signature=64","signature=0"), ("turns=2","turns=1"),
                ("authIo=1","authIo=0"),("authErr=9","authErr=0"),
                ("verifyOK=1","verifyOK=0"),("cleanup=0","cleanup=1"),
                ("checksPass=1","checksPass=1 leak=1"),("cases=14","cases=15")):
        assert a in text and assess(text.replace(a,b,1))!="LAB_SELFTEST_ONLY", a


def run(case,base,fixtures):
    raw = EXE.read_bytes()
    damaged = {"bad_signature":"exampleSignature", "bad_sample":"exampleCert", "bad_digest":"exampleDigest"}
    if case in damaged:
        original = fixtures[damaged[case]]
        assert raw.count(original)==1
        raw = raw.replace(original,original[:-1]+bytes([original[-1]^1]))
    pe=pefile.PE(data=raw)
    assert pe.FILE_HEADER.Machine==0x1c0 and pe.OPTIONAL_HEADER.Subsystem==9
    assert pe.OPTIONAL_HEADER.Magic==0x10b and not pe.FILE_HEADER.Characteristics & 0x2000
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[0].Size==0 and not hasattr(pe, "DIRECTORY_ENTRY_EXPORT")
    assert 0<pe.OPTIONAL_HEADER.SizeOfImage<=0x40000
    assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size
    if base!=pe.OPTIONAL_HEADER.ImageBase:
        pe.relocate_image(base)
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    u.mem_map(base,pe.OPTIONAL_HEADER.SizeOfImage)
    u.mem_write(base,pe.get_memory_mapped_image())
    u.mem_map(0x200000,0x10000)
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
    flush=stub("FlushFileBuffers")
    directory="\\USB Disk\\CEProbe\\"
    boxes=[]; attempts=[]; held=set()
    data=b""; error=0; tick=0xfffffff0
    def api(name,a,b,c,d,e,f,g):
        nonlocal data,error,tick
        if name=="GetModuleFileNameW":
            text=(directory if case!="wrongdir" else "\\Windows\\")+EXE.name
            u.mem_write(b,(text+"\0").encode("utf-16le"))
            return len(text)
        if name=="MessageBoxW":
            assert "5.9 LAB" in read(c)
            boxes.append(read(b))
            if d==0x40104:
                assert "不接手机" in boxes[-1] and "不拔" in boxes[-1]
                return 7 if case=="decline" else 6
            assert d==0x40000
            return 1
        if name=="GetLastError": return error
        if name=="GetTickCount":
            tick=(tick+5)&0xffffffff
            return tick
        if name=="GetModuleHandleW":
            assert read(a)=="coredll.dll"
            return 10
        if name=="GetProcAddressW":
            assert a==10 and read(b)=="FlushFileBuffers"
            return 0 if case=="no_flush" else flush
        if name=="CreateFileW":
            assert d==g==0 and f==128 and not held
            if b==0x40000000:
                assert (c,e)==(0,1)
                attempts.append(read(a))
                assert attempts[-1]==directory+f"LB{len(attempts):02}.TXT"
                if case=="denied": error=5; return 0xffffffff
                if case=="full" or case=="existing" and len(attempts)<12:
                    error=80 if len(attempts)%2 else 183
                    return 0xffffffff
                held.add(31)
                return 31
            assert (b,c,e)==(0x80000000,1,3) and data and read(a)==attempts[-1]
            held.add(32)
            return 32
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
    u.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=150000000)
    assert u.reg_read(UC_ARM_REG_PC)==end and not held
    if case in ("wrongdir","decline","no_flush"):
        assert not attempts and not data
        return
    if case in ("full","denied","short","flush","close","corrupt"):
        assert "失败" in boxes[-1] and "已保存" not in boxes[-1]
        if case=="full": assert len(attempts)==99
        return
    assert len(boxes)==2 and "已保存并核对" in boxes[-1] and attempts[-1][-8:] in boxes[-1]
    report=data.decode("utf-16")
    assert report.startswith(HEADER)
    if case in damaged:
        assert "自检异常" in boxes[-1] and assess(report)=="LAB_FAILED"
    else:
        assert "离线自检通过" in boxes[-1] and "未连接手机" in boxes[-1]
        verify_report(report)


if __name__=="__main__":
    samples = public_checks()
    cases = "normal existing wrongdir decline no_flush full denied short flush close corrupt bad_signature bad_sample bad_digest".split()
    if "--quick" in sys.argv:
        cases=cases[:1]
    for base in (0x10000,0x50000):
        for case in cases:
            try:
                run(case,base,samples)
            except Exception:
                print("FAILED",case,hex(base))
                raise
        print("PASS V1LAB59", hex(base),len(cases),"cases",flush=True)
