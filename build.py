"""Build small ARMv4 WinCE PE files using Zig's Clang and LLD."""
from pathlib import Path
import os, struct, subprocess
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parent
os.chdir(root)
zig = Path(".tools/ziglang/zig.exe").resolve()
work = Path(".build")
out = Path("release/CEProbe")
base = 0x10000
work.mkdir(exist_ok=True)
out.mkdir(parents=True, exist_ok=True)

def pack(fmt, *vals):
    return struct.pack("<"+fmt, *vals)

def align(n, step):
    return (n+step-1) & -step

_use_clang_fallback = False

def compile_arm(src, obj, *flags):
    global _use_clang_fallback
    common = ["-mcpu=arm7tdmi", "-marm", "-Oz", "-ffreestanding", "-fno-stack-protector",
              "-fshort-wchar", "-fno-builtin", "-Wall", "-Werror", *flags, "-c", src, "-o", obj]
    if not _use_clang_fallback:
        res = subprocess.run([zig, "cc", "-target", "arm-freestanding-eabi", *common],
                             stderr=subprocess.PIPE, text=True)
        if res.returncode == 0:
            return
        if "error: Unexpected" not in res.stderr:
            raise subprocess.CalledProcessError(res.returncode, res.args, stderr=res.stderr)
        _use_clang_fallback = True
    inc = zig.parent / "lib/include"
    clang_common = ["-mcpu=arm7tdmi", "-marm", "-Os", "-ffreestanding", "-fno-stack-protector",
                    "-fshort-wchar", "-fno-builtin", "-fno-signed-char", "-mstrict-align",
                    "-Wall", "-Werror", *flags, "-c", src, "-o", obj]
    subprocess.run([zig, "clang", "-target", "armv4t-unknown-unknown-eabi", "-mfloat-abi=soft",
                    "-DNDEBUG", "-isystem", inc, "-Wno-unused-command-line-argument",
                    *clang_common], check=True)

def imports(names,iat):
    size = 4*(len(names)+1)
    buf = bytearray(size*2+40)
    dll = len(buf)
    buf.extend(b"COREDLL.dll\0")
    for j, name in enumerate(names):
        if len(buf)%2: buf.append(0)
        for off in [0,size]:
            struct.pack_into("<I",buf,off+j*4,iat+len(buf))
        buf.extend(b"\0\0"+name.encode()+b"\0")
    struct.pack_into("<5I",buf,2*size,iat+size,0,0,iat+dll,iat)
    return bytes(buf),size

def export_table(module, symbols, rva):
    """PE32 export directory. All symbols are local functions, no forwarders."""
    pairs=sorted(symbols.items())
    n=len(pairs)
    buf=bytearray(40+10*n)
    def string(value):
        here=rva+len(buf)
        buf.extend(value.encode('ascii')+b'\0')
        return here
    struct.pack_into("<IIHHIIIIIII",buf,0,0,0,0,0,string(module),1,n,n,
                     rva+40,rva+40+4*n,rva+40+8*n)
    for i,(key,addr) in enumerate(pairs):
        struct.pack_into("<I",buf,40+4*i,addr)
        struct.pack_into("<I",buf,40+4*n+4*i,string(key))
        struct.pack_into("<H",buf,40+8*n+2*i,i)
    return bytes(buf)

def build(name, *flags, folder=out, src="probe/probe.c", exports=(), objects=(), writable=False):
    base=0x10000000 if exports else 0x10000
    folder.mkdir(parents=True,exist_ok=True)
    obj = work/(name+".o")
    if objects:
        main=work/(name+"_main.o")
        compile_arm(src,main,*flags)
        keeps=[arg for sym in ("entry",*exports) for arg in ("-u",sym)]
        subprocess.run([zig,"ld.lld","-r","--gc-sections",*keeps,main,*objects,"-o",obj],check=True)
    else:
        compile_arm(src, obj, *flags)
    with obj.open("rb") as f:
        symbols = ELFFile(f).get_section_by_name(".symtab")
        names = sorted(s.name for s in symbols.iter_symbols()
                       if s.name and s["st_shndx"]=="SHN_UNDEF")
    assert all(not s.startswith("_") for s in names),names
    # ARM -> ARM or Thumb. Resolve each API through its PE IAT slot.
    asm = ".syntax unified\n.arm\n.text\n"
    script = """
    ENTRY(entry)
    SECTIONS {
      .text 0x11000 : { *(.text*) *(.rodata*) }
      .bss ALIGN(4096) (NOLOAD) : { *(.bss*) }
      iat_addr = ALIGN(ADDR(.bss) + MAX(SIZEOF(.bss), 4), 4096);
      /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) }
    }
    """
    script=script.replace("0x11000",hex(base+4096))
    if writable:
        # One contiguous RW section: initial scalar data, then a zero-filled tail.
        script=script.replace('.bss ALIGN(4096) (NOLOAD) : { *(.bss*) }',
                              '.data ALIGN(4096) : { *(.data*) } .bss ALIGN(4096) (NOLOAD) : { *(.bss*) }')
        script=script.replace('ADDR(.bss) + MAX(SIZEOF(.bss), 4)', 'ADDR(.bss) + SIZEOF(.bss)')
    for idx, api in enumerate(names):
        asm += f".global {api}\n.type {api}, %function\n{api}:\n ldr ip, =slot{idx}\n ldr ip, [ip]\n bx ip\n"
        script += f"slot{idx} = iat_addr + {idx*4};\n"
    (work/"api.s").write_text(asm, encoding="ascii")
    (work/"arm.ld").write_text(script, encoding="ascii")
    compile_arm(work/"api.s",work/"api.o","-Qunused-arguments")
    elf = work/(name+".elf")
    subprocess.run([zig,"ld.lld","-T",work/"arm.ld","--emit-relocs",obj,
                    work/"api.o","-o",elf],check=True)
    with elf.open("rb") as f:
        e=ELFFile(f)
        # This PE converter emits code/const and zero-filled state, not .data.
        for section in e.iter_sections():
            if section["sh_flags"] & 2 and section["sh_size"] and section.name not in (".text",".bss"):
                if writable and section.name==".data": continue
                raise ValueError(f"Unsupported allocated section {section.name}")
        code=e.get_section_by_name(".text").data()
        bss=e.get_section_by_name(".bss")
        zeros=bss["sh_size"] if bss else 0
        initial=b""
        if writable:
            # Reject initialized pointers until PE relocations for them are implemented.
            assert not e.get_section_by_name(".rel.data") and not e.get_section_by_name(".rela.data")
            data=e.get_section_by_name(".data")
            if data is not None:
                initial=data.data()
                zeros+=bss["sh_addr"]-data["sh_addr"]
        iat=e.get_section_by_name(".symtab").get_symbol_by_name("iat_addr")[0]["st_value"]-base
        idata,size=imports(names,iat)
        assert iat==4096+align(len(code),4096)+align(max(4,zeros),4096)
        if exports:
            symtab=e.get_section_by_name(".symtab")
            exported={}
            for symbol in exports:
                sym,=symtab.get_symbol_by_name(symbol)
                offset=sym["st_value"]-base
                assert sym["st_info"].type=="STT_FUNC" and 4096<=offset<4096+len(code)
                exported[symbol]=offset
            idata+=bytes((-len(idata))%4)
            exp_rva=iat+len(idata)
            eat=export_table(name+".DLL",exported,exp_rva)
            idata+=eat
        start=e["e_entry"]-base
        fixups={}
        for r in e.get_section_by_name(".rel.text").iter_relocations():
            t=r["r_info_type"]
            if t==2: # R_ARM_ABS32 -> IMAGE_REL_BASED_HIGHLOW
                offset=r["r_offset"]-base-4096
                assert 0<=offset<len(code) and offset%4==0
                page=4096+(offset & ~4095)
                fixups.setdefault(page,[]).append(0x3000+(offset & 4095))
            else:
                assert t in (28,29), t # branch relative
    reloc=b""
    for page,entries in sorted(fixups.items()):
        if len(entries)%2: entries.append(0)
        reloc+=pack("II",page,8+2*len(entries))+b"".join(pack("H",v) for v in sorted(entries))
    assert len(idata)<=4096
    reloc_rva=iat+4096
    image_size=reloc_rva+align(len(reloc),4096)
    sections=[(b".text",code,len(code),0x60000020),(b".bss",b"",max(4,zeros),0xc0000080),
              (b".idata",idata,len(idata),0xc0000040),(b".reloc",reloc,len(reloc),0x42000040)]
    if writable:
        sections[1]=(b".data",initial,zeros,0xc0000040)
    header=bytearray(512)
    header[:2]=b"MZ"
    header[60:64]=pack("I",80)
    header[80:104]=b"PE\0\0"+pack("HHIIIHH",0x1c0,4,0,0,0,224,0x2102 if exports else 0x102)
    dirs=[(0,0)]*16
    if exports: dirs[0]=(exp_rva,len(eat))
    dirs[1]=(iat+2*size,40)
    dirs[5]=(reloc_rva,len(reloc))
    dirs[12]=(iat,size)
    opt=pack("HBB6I",0x10b,8,0,align(len(code),512),align(len(idata),512)+align(len(reloc),512)+align(len(initial),512),
             max(zeros-len(initial),4),start,4096,4096+align(len(code),4096) if writable else iat)
    opt+=pack("3I6H4I2H6I",base,4096,512,4,0,0,0,4,0,0,image_size,512,0,9,0,
              0x10000,4096,0x10000,4096,0,16)
    opt+=b"".join(pack("II",*d) for d in dirs)
    assert len(opt)==224
    header[104:328]=opt
    body=b""
    rva=4096
    for idx,(tag,data,vs,attrs) in enumerate(sections):
        assert 0<vs and len(data)<=vs
        raw=align(len(data),512)
        struct.pack_into("<8s6I2HI",header,328+40*idx,tag,vs,rva,raw,
                         512+len(body) if raw else 0,0,0,0,0,attrs)
        body+=data.ljust(raw,b"\0")
        rva+=align(vs,4096)
    assert rva==image_size
    dest=folder/(name+(".DLL" if exports else ".EXE"))
    dest.write_bytes(header+body)
    print(dest,len(header+body),"bytes",names)

def embed(filename, symbol):
    data=filename.read_bytes()
    with (work/(symbol+".h")).open("w",encoding="ascii") as header:
        print(f"static const unsigned char {symbol}[]={{",file=header)
        for i in range(0,len(data),48):
            print(",".join(map(str,data[i:i+48]))+",",file=header)
        print("};",file=header)

def build_swap():
    embed(out/"CP10.ID","drive_marker")
    build("CPUSB10","-DUSB_CHILD",folder=work,src="probe/swap.c")
    embed(work/"CPUSB10.EXE","temp_image")
    build("VIDEO",src="probe/swap.c")

def build_iphone():
    stage=Path("release/CEiPhone")
    build("IPUSB11",folder=stage,src="driver/iphone/client.c",
          exports=("USBDeviceAttach","IPDescribe","IPInspect"))
    build("IPCHECK",folder=stage,src="driver/iphone/check.c")
    build("IPUSB12",folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB12.DLL","observer12")
    build("IPRUN12","-DUSB_CHILD","-DLIVE12",folder=work,src="probe/swap.c")
    embed(work/"IPRUN12.EXE","helper12")
    build("IPLIVE","-DLIVE12",src="probe/swap.c")
    build("IPUSB13","-DCFG13",folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB13.DLL","observer13")
    build("IPRUN13","-DUSB_CHILD","-DLIVE12","-DCFG13",folder=work,src="probe/swap.c")
    embed(work/"IPRUN13.EXE","helper13")
    build("IPCFG","-DLIVE12","-DCFG13",src="probe/swap.c")
    flags=("-DCFG13","-DMATCH14")
    build("IPUSB14",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB14.DLL","observer14")
    build("IPRUN14","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN14.EXE","helper14")
    build("IPMATCH","-DLIVE12",*flags,src="probe/swap.c")
    flags=("-DCFG13","-DROUTE15")
    build("IPUSB15",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB15.DLL","observer15")
    build("IPRUN15","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN15.EXE","helper15")
    build("IPMUX","-DLIVE12",*flags,src="probe/swap.c")
    flags=("-DCFG13","-DROUTE15","-DHELLO16")
    build("IPUSB16",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB16.DLL","observer16")
    build("IPRUN16","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN16.EXE","helper16")
    build("IPHELLO","-DLIVE12",*flags,src="probe/swap.c")
    flags=("-DCFG13","-DROUTE15","-DHELLO16","-DLINK17")
    build("IPUSB17",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB17.DLL","observer17")
    build("IPRUN17","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN17.EXE","helper17")
    build("IPLINK","-DLIVE12",*flags,src="probe/swap.c")
    flags=("-DCFG13","-DROUTE15","-DHELLO16","-DLINK17","-DTYPE18")
    build("IPUSB18",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB18.DLL","observer18")
    build("IPRUN18","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN18.EXE","helper18")
    build("IPTYPE","-DLIVE12",*flags,src="probe/swap.c")
    flags=("-DCFG13","-DROUTE15","-DTYPE18","-DMODE19")
    build("IPUSB19",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB19.DLL","observer19")
    build("IPRUN19","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN19.EXE","helper19")
    build("IPMODE","-DLIVE12",*flags,src="probe/swap.c")
    flags=("-DCFG13","-DROUTE15","-DTYPE18","-DMODE19","-DSWITCH20")
    build("IPUSB20",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB20.DLL","observer20")
    build("IPRUN20","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN20.EXE","helper20")
    build("IPNCM","-DLIVE12",*flags,src="probe/swap.c")
    flags=("-DCFG13","-DROUTE15","-DTYPE18","-DMODE19","-DSWITCH20","-DNTB21")
    build("IPUSB21",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB21.DLL","observer21")
    build("IPRUN21","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN21.EXE","helper21")
    build("IPNTB","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*flags,"-DRX22")
    build("IPUSB22",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB22.DLL","observer22")
    build("IPRUN22","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN22.EXE","helper22")
    build("IPRX","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*flags,"-DWAIT23")
    build("IPUSB23",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB23.DLL","observer23")
    build("IPRUN23","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN23.EXE","helper23")
    build("IPWAIT","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*flags,"-DTRAFFIC24")
    build("IPUSB24",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB24.DLL","observer24")
    build("IPRUN24","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN24.EXE","helper24")
    build("IPV6","-DLIVE12",*flags,src="probe/swap.c")
    passive=flags
    flags=(*flags,"-DND25")
    build("IPUSB25",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB25.DLL","observer25")
    build("IPRUN25","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN25.EXE","helper25")
    build("IPND","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*passive,"-DDNS26")
    build("IPUSB26",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB26.DLL","observer26")
    build("IPRUN26","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN26.EXE","helper26")
    build("IPMDNS","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*flags,"-DRECORD27")
    build("IPUSB27",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB27.DLL","observer27")
    build("IPRUN27","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN27.EXE","helper27")
    build("IPREC","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*flags,"-DCOMBO28")
    build("IPUSB28",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB28.DLL","observer28")
    build("IPRUN28","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN28.EXE","helper28")
    build("IPBOTH","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*flags,"-DCOEX29")
    build("IPUSB29",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB29.DLL","observer29")
    build("IPRUN29","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN29.EXE","helper29")
    build("IPCOEX","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*passive,"-DND25","-DASK30")
    build("IPUSB30",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB30.DLL","observer30")
    build("IPRUN30","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN30.EXE","helper30")
    build("IPASK","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*passive,"-DND25","-DASK30","-DDIRECT31")
    build("IPUSB31",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB31.DLL","observer31")
    build("IPRUN31","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN31.EXE","helper31")
    build("IPDIRECT","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*passive,"-DND25","-DASK30","-DDIRECT31","-DDETAIL32")
    build("IPUSB32",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB32.DLL","observer32")
    build("IPRUN32","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN32.EXE","helper32")
    build("IPDETAIL","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*passive,"-DND25","-DASK30","-DDIRECT31","-DDETAIL32","-DSPLIT33")
    build("IPUSB33",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB33.DLL","observer33")
    build("IPRUN33","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN33.EXE","helper33")
    build("IPSPLIT","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*passive,"-DND25","-DASK30","-DDIRECT31","-DDETAIL32","-DSPLIT33","-DORDER34")
    build("IPUSB34",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB34.DLL","observer34")
    build("IPRUN34","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN34.EXE","helper34")
    build("IPORDER","-DLIVE12",*flags,src="probe/swap.c")
    flags=(*passive,"-DND25","-DASK30","-DDIRECT31","-DDETAIL32","-DSPLIT33","-DORDER34","-DRETRY38")
    build("IPUSB38",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB38.DLL","observer38")
    build("IPRUN38","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN38.EXE","helper38")
    build("IPRETRY","-DLIVE12",*flags,src="probe/swap.c")
    build_wired39()
    build_public40()
    build_flow44()


def build_wired39():
    # 3.9 uses the existing 2.3 receive path, plus 2.8 endpoint validation.
    flags=("-DCFG13","-DROUTE15","-DTYPE18","-DMODE19","-DSWITCH20","-DNTB21",
           "-DRX22","-DWAIT23","-DCOMBO28","-DCONTROL39")
    build("IPUSB39",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB39.DLL","observer39")
    build("IPRUN39","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN39.EXE","helper39")
    build("IPWIRED","-DLIVE12",*flags,src="probe/swap.c")


def build_public40():
    # 4.0 retains the 3.9 transport, with one fixed read-only request.
    flags=("-DCFG13","-DROUTE15","-DTYPE18","-DMODE19","-DSWITCH20","-DNTB21",
           "-DRX22","-DWAIT23","-DCOMBO28","-DCONTROL39","-DPUBLIC40")
    build("IPUSB40",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB40.DLL","observer40")
    build("IPRUN40","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN40.EXE","helper40")
    build("IPPUB","-DLIVE12",*flags,src="probe/swap.c")


def build_flow44():
    # 4.4 checks a bounded multi-message stream.
    flags=("-DCFG13","-DROUTE15","-DTYPE18","-DMODE19","-DSWITCH20","-DNTB21",
           "-DRX22","-DWAIT23","-DCOMBO28","-DCONTROL39","-DFLOW44")
    build("IPUSB44",*flags,folder=work,src="driver/iphone/live.c",exports=("USBDeviceAttach",))
    embed(work/"IPUSB44.DLL","observer44")
    build("IPRUN44","-DUSB_CHILD","-DLIVE12",*flags,folder=work,src="probe/swap.c")
    embed(work/"IPRUN44.EXE","helper44")
    build("IPFLOW","-DLIVE12",*flags,src="probe/swap.c")


if __name__=="__main__":
    build("HELLO","-DHELLO")
    build("PROBE")
    build("SCAN","-DSCAN")
    build("DECODE",src="probe/decode.c")
    build("CRYPT41",src="probe/crypto41.c")
    build("TLS42",src="probe/tls42.c")
    from build_tls43 import build_tls43
    build_tls43()
    build("DUMPDEC",src="probe/dumpdec.c")
    build("H264TEST",src="probe/h264test.c")
    build("TEST","-DUI")
    build("AUDIO","-DUI","-DAUDIO")
    build("VIDEO","-DUI","-DVIDEO",folder=Path("release/video07"))
    from make_frames import generate
    generate()
    build("VIDEO","-DUI","-DVIDEO","-DFRAME","-O2","-fwrapv",folder=Path("release/video08"))
    build("VIDEO","-DUI","-DVIDEO","-DNET",folder=Path("release/video09"))
    build_swap()
    build_iphone()
    build("VPLAY","-DUI","-DVIDEO","-DPLAYER")

