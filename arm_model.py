"""Run our ARM PE builds with a small in-memory CE API model, never host API passthrough."""
from pathlib import Path
from window_model import Window
from video_model import VideoWindow, Playback
from import_profile import hardware
import json
import struct
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

ROOT=Path(__file__).resolve().parent
DEVICE=json.loads((ROOT/"profiles/A4L.json").read_text(encoding="utf-8"))
OPTIONAL=("SystemParametersInfoW GetDC GetDeviceCaps ReleaseDC waveOutGetNumDevs waveInGetNumDevs "
          "waveOutGetDevCaps waveInGetDevCaps RegOpenKeyExW RegEnumKeyExW RegQueryValueExW RegCloseKey PlaySoundW "
          "waveOutOpen waveOutPrepareHeader waveOutWrite waveOutReset waveOutUnprepareHeader waveOutClose "
          "LoadLibraryW FreeLibrary PeekMessageW GetFileAttributesW CreateDIBSection GetIdleTime GetCommandLineW GetExitCodeProcess GetIfTable GetIpAddrTable WZCEnumInterfaces LocalFree GetCurrentProcessId OpenProcess GetWindowThreadProcessId DeleteFileW FlushFileBuffers CoInitializeEx CoCreateInstance CoUninitialize").split()

def execute(name,scenario="normal",base=0x10000,window=None):
    live=name in ("IPLIVE","IPRUN12","IPCFG","IPRUN13","IPMATCH","IPRUN14","IPMUX","IPRUN15","IPHELLO","IPRUN16","IPLINK","IPTYPE","IPMODE","IPNCM","IPNTB","IPRX","IPWAIT","IPV6","IPNCM30","IPNCM34","IPNCM35","IPNCM36","IPND","IPMDNS","IPREC","IPBOTH","IPCOEX","IPASK","IPDIRECT","IPDETAIL","IPSPLIT","IPORDER","IPRETRY","IPWIRED","IPPUB","IPFLOW","IPPAIR","IPKIT","IPKTLS","IPISYN","IPICSM","IPIDEN","IPDESC","IPINIT","IPPOST","IPMFI","IPDAUTH","IPNEXT","IPNEXT61","IPAVAIL","IPTRACE","IPSTART","IPNET65","IPMDNS","IPBONJ","IPSERV","IPANNOUN","IPPING","IPNAFIX","IPRESEND","IPTIMER","IPRTSP","IPNCM3","IPNCM16","IPNCM17","IPNCM18","IPNCM19","IPNCM20","IPNCM21","IPNCM22","IPNCM23","IPNCM24","IPNCM25","IPNCM26","IPNCM27","IPNCM28","IPNCM29","IPNCM37","IPNCM644","IPNCM645","IPNCM646","IPNCM647","IPNCM648","IPNCM649","IPNCM650","IPNCM651","IPNCM652","IPNCM653","IPNCM654","IPNCM655","IPNCM656","IPNCM657","IPNCM658","IPNCM659","IPNCM660","IPNCM661","IPNCM662","IPNCM663","IPNCM664","IPNCM665","IPNCM666","IPNCM667","IPNCM668","IPNCM643","IPNCM642","IPNCM641","IPNCM640","IPCAP","IPBATT","IPVONE","IPRUN17","IPRUN18","IPRUN19","IPRUN20","IPRUN21","IPRUN22","IPRUN23","IPRUN24","IPRUN25","IPRUN26","IPRUN27","IPRUN28","IPRUN29","IPRUN30","IPRUN31","IPRUN32","IPRUN33","IPRUN34","IPRUN38","IPRUN39","IPRUN40","IPRUN44","IPRUN46","IPRUN47","IPRUN48","IPRUN49","IPRUN50","IPRUN51","IPRUN52","IPRUN53","IPRUN54","IPRUN55","IPRUN56","IPRUN57","IPRUN58","IPRUN59","IPRUN60","IPRUN61","IPRUN62","IPRUN63","IPRUN64","IPRUN65","IPRUN66","IPRUN67","IPRUN68","IPRUN69","IPRUN610","IPRUN611","IPRUN612","IPRUN613","IPRUN614","IPRUN615","IPRUN616","IPRUN617","IPRUN618","IPRUN619","IPRUN620","IPRUN621","IPRUN622","IPRUN623","IPRUN624","IPRUN625","IPRUN626","IPRUN627","IPRUN628","IPRUN629","IPRUN630","IPRUN634","IPRUN635","IPRUN636","IPRUN637","IPRUN640","IPRUN641","IPRUN642","IPRUN643","IPRUN644","IPRUN645","IPRUN646","IPRUN647","IPRUN648","IPRUN649","IPRUN650","IPRUN651","IPRUN652","IPRUN653","IPRUN654","IPRUN655","IPRUN656","IPRUN657","IPRUN658","IPRUN659","IPRUN660","IPRUN661","IPRUN662","IPRUN663","IPRUN664","IPRUN665","IPRUN666","IPRUN667","IPRUN668")
    swap=live or name in ("START10","PHONE")
    if not swap and name not in ("HELLO","PROBE","SCAN","TEST","AUDIO","VIDEO","VPLAY","FRAME","NET"):
        raise ValueError(name)
    if name=="VIDEO": window=VideoWindow(scenario)
    if name=="VPLAY" and window is None: window=Playback(scenario,None)
    if name in ("TEST","AUDIO") and window is None: window=Window(scenario,None)
    if name=="FRAME" and window is None:
        from frame_model import FrameWindow
        window=FrameWindow(scenario)
    if name=="NET" and window is None:
        from network_model import NetworkWindow
        window=NetworkWindow(scenario)
    exe="VIDEO" if name in ("FRAME","NET","START10") else name
    folder_name={"VIDEO":"video07","FRAME":"video08","NET":"video09"}.get(name,"CEProbe")
    if live and window is None:
        raise ValueError("Live USB smoke tests require the isolated USB model")
    if swap and window is None:
        from swap_model import Swap
        window=Swap(scenario,name=="PHONE")
    image_path=ROOT/".build/CPUSB10.EXE" if name=="PHONE" else ROOT/"release"/folder_name/(exe+".EXE")
    if name in ("IPRUN12","IPRUN13","IPRUN14","IPRUN15","IPRUN16","IPRUN17","IPRUN18","IPRUN19","IPRUN20","IPRUN21","IPRUN22","IPRUN23","IPRUN24","IPRUN25","IPRUN26","IPRUN27","IPRUN28","IPRUN29","IPRUN30","IPRUN31","IPRUN32","IPRUN33","IPRUN34","IPRUN38","IPRUN39","IPRUN40","IPRUN44","IPRUN46","IPRUN47","IPRUN48","IPRUN49","IPRUN50","IPRUN51","IPRUN52","IPRUN53","IPRUN54","IPRUN55","IPRUN56","IPRUN57","IPRUN58","IPRUN59","IPRUN60","IPRUN61","IPRUN62","IPRUN63","IPRUN64","IPRUN65","IPRUN66","IPRUN67","IPRUN68","IPRUN69","IPRUN610","IPRUN611","IPRUN612","IPRUN613","IPRUN614","IPRUN615","IPRUN616","IPRUN617","IPRUN618","IPRUN619","IPRUN620","IPRUN621","IPRUN622","IPRUN623","IPRUN624","IPRUN625","IPRUN626","IPRUN627","IPRUN628","IPRUN629","IPRUN630","IPRUN634","IPRUN635","IPRUN636","IPRUN637","IPRUN640","IPRUN641","IPRUN642","IPRUN643","IPRUN644","IPRUN645","IPRUN646","IPRUN647","IPRUN648","IPRUN649","IPRUN650","IPRUN651","IPRUN652","IPRUN653","IPRUN654","IPRUN655","IPRUN656","IPRUN657","IPRUN658","IPRUN659","IPRUN660","IPRUN661","IPRUN662","IPRUN663","IPRUN664","IPRUN665","IPRUN666","IPRUN667","IPRUN668"): image_path=ROOT/".build"/(name+".EXE")
    if name=="IPNCM36": image_path=ROOT/".build/IPNCM36.EXE"
    elif name=="IPNCM35": image_path=ROOT/".build/IPNCM35.EXE"
    elif name=="IPNCM34": image_path=ROOT/".build/IPNCM34.EXE"
    # Avoid holding a Windows mapping on the EXE after the runner returns.
    image_path=getattr(window, "test_image_path", image_path)
    pe=pefile.PE(data=image_path.read_bytes())
    assert pe.FILE_HEADER.Machine==0x1c0 and pe.OPTIONAL_HEADER.Subsystem==9
    assert len(pe.DIRECTORY_ENTRY_IMPORT)==1
    dll=pe.DIRECTORY_ENTRY_IMPORT[0]
    assert dll.dll.lower()==b"coredll.dll"
    size=pe.OPTIONAL_HEADER.SizeOfImage
    stack_base={"IPNCM666":0xc00000,"IPNCM667":0xc00000,"IPNCM668":0xc00000,"IPNCM665":0xc00000,"IPNCM664":0xc00000,"IPNCM663":0xc00000,"IPNCM662":0xc00000,"IPNCM661":0xc00000,"IPNCM660":0xc00000,"IPNCM659":0xc00000,"IPNCM658":0xc00000,"IPNCM657":0xc00000,"IPNCM656":0xc00000,"IPNCM655":0xc00000,"IPNCM654":0xc00000,"IPNCM653":0xc00000,"IPNCM652":0xc00000,"IPNCM651":0xc00000,"IPNCM650":0xc00000,"IPNCM649":0xc00000,"IPNCM648":0xc00000,"IPNCM647":0xc00000,"IPNCM646":0xc00000,"IPNCM645":0xc00000,"IPNCM644":0xc00000,"IPNCM643":0xc00000,"IPNCM642":0xc00000,"IPNCM641":0xc00000,"IPNCM640":0xc00000,"IPNCM37":0xc00000,"IPNCM29":0xc00000,"IPNCM28":0xbc0000,"IPNCM27":0xb80000,"IPNCM26":0xb40000,"IPNCM25":0xb00000,"IPNCM24":0xb00000,"IPNCM23":0xb00000,"IPNCM22":0xb00000,"IPNCM21":0xb00000,"IPNCM20":0xb00000,"IPNCM19":0xb00000,"IPNCM18":0xb00000,"IPNCM17":0xb00000,"IPNCM16":0xac0000,"IPNCM3":0xa80000,"IPRTSP":0xa40000,"IPTIMER":0xa00000,"IPRESEND":0x9c0000,"IPNAFIX":0x940000,"IPPING":0x8c0000,"IPANNOUN":0x840000,"IPSERV":0x7c0000,"IPBONJ":0x780000,"IPMDNS":0x740000,"IPNET65":0x700000,"IPSTART":0x6a0000,"IPTRACE":0x660000,"IPAVAIL":0x620000,"IPNEXT61":0x580000,"IPNEXT":0x540000,"IPDAUTH":0x520000,"IPVONE":0x500000,"IPBATT":0x500000,"IPCAP":0x500000,"IPMFI":0x500000,"IPPOST":0x340000,"IPINIT":0x2e0000,"IPDESC":0x2b0000,"IPIDEN":0x280000,"IPISYN":0x260000,"IPICSM":0x260000}.get(name,0x200000)
    limit={"IPNCM666":0xb80000,"IPNCM667":0xb80000,"IPNCM668":0xb80000,"IPNCM665":0xb80000,"IPNCM664":0xb80000,"IPNCM663":0xb80000,"IPNCM662":0xb80000,"IPNCM661":0xb80000,"IPNCM660":0xb80000,"IPNCM659":0xb80000,"IPNCM658":0xb80000,"IPNCM657":0xb80000,"IPNCM656":0xb80000,"IPNCM655":0xb80000,"IPNCM654":0xb80000,"IPNCM653":0xb80000,"IPNCM652":0xb80000,"IPNCM651":0xb80000,"IPNCM650":0xb80000,"IPNCM649":0xb80000,"IPNCM648":0xb80000,"IPNCM647":0xb80000,"IPNCM646":0xb80000,"IPNCM645":0xb80000,"IPNCM644":0xb80000,"IPNCM643":0xb80000,"IPNCM642":0xb80000,"IPNCM641":0xb80000,"IPNCM640":0xb80000,"IPNCM37":0xb80000,"IPNCM29":0xb00000,"IPNCM28":0xac0000,"IPNCM27":0xa80000,"IPNCM26":0xa40000,"IPNCM25":0xa00000,"IPNCM24":0x9c0000,"IPNCM23":0x980000,"IPNCM22":0x980000,"IPNCM21":0x900000,"IPNCM20":0x900000,"IPNCM19":0x8c0000,"IPNCM18":0x8c0000,"IPNCM17":0x8c0000,"IPNCM16":0x840000,"IPNCM3":0x780000,"IPRTSP":0x780000,"IPTIMER":0x700000,"IPRESEND":0x700000,"IPNAFIX":0x700000,"IPPING":0x700000,"IPANNOUN":0x700000,"IPSERV":0x600000,"IPBONJ":0x600000,"IPMDNS":0x600000,"IPNET65":0x5f0000,"IPSTART":0x4f0000,"IPTRACE":0x4d0000,"IPAVAIL":0x4d0000,"IPNEXT61":0x4f0000,"IPNEXT":0x410000,"IPDAUTH":0x430000,"IPVONE":0x380000,"IPBATT":0x320000,"IPCAP":0x320000,"IPMFI":0x370000,"IPPOST":0x300000,"IPINIT":0x300000,"IPDESC":0x300000,"IPIDEN":0x300000,"IPISYN":0x300000,"IPICSM":0x300000}.get(name,0x180000)
    assert 0<size<=limit-base and size%4096==0
    if base!=pe.OPTIONAL_HEADER.ImageBase:
        pe.relocate_image(base)
    cpu=Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.mem_map(base,size)
    cpu.mem_write(base,pe.get_memory_mapped_image())
    api=0xb80000 if name in ("IPNCM29","IPNCM37","IPNCM640","IPNCM641","IPNCM642","IPNCM643","IPNCM644","IPNCM645","IPNCM646","IPNCM647","IPNCM648","IPNCM649","IPNCM650","IPNCM651","IPNCM652","IPNCM653","IPNCM654","IPNCM655","IPNCM656","IPNCM657","IPNCM658","IPNCM659","IPNCM660","IPNCM661","IPNCM662","IPNCM663","IPNCM664","IPNCM665","IPNCM666","IPNCM667","IPNCM668") else 0xb40000 if name=="IPNCM28" else 0xb00000 if name=="IPNCM27" else 0xac0000 if name=="IPNCM26" else 0xa80000 if name in ("IPNCM25","IPNCM26") else 0xa40000 if name=="IPNCM24" else 0xa00000 if name=="IPNCM23" else 0x980000 if name in ("IPNCM17","IPNCM18","IPNCM19","IPNCM20","IPNCM21","IPNCM22","IPNCM23","IPNCM24","IPNCM25") else 0x940000 if name=="IPNCM16" else 0x900000 if name in ("IPNCM3","IPRTSP") else 0x840000 if name in ("IPTIMER","IPRESEND") else 0x800000 if name in ("IPNAFIX","IPPING") else 0x780000 if name=="IPANNOUN" else 0x680000 if name in ("IPSERV","IPBONJ","IPMDNS","IPNET65") else 0x5a0000 if name in ("IPSTART","IPTRACE","IPAVAIL") else 0x540000 if name=="IPNEXT61" else 0x480000 if name=="IPNEXT" else 0x440000 if name=="IPDAUTH" else 0x380000 if name in ("IPMFI","IPCAP","IPBATT","IPVONE") else 0x300000
    end=api+0xff0
    cpu.mem_map(api,0x1000)
    cpu.mem_map(stack_base,0x10000)
    cpu.reg_write(UC_ARM_REG_SP,stack_base+0xfff0)
    cpu.reg_write(UC_ARM_REG_LR,end)
    calls={}
    def stub(symbol):
        addr=api+4*len(calls)
        calls[addr]=symbol
        cpu.mem_write(addr,struct.pack("<I",0xe12fff1e))
        return addr
    for s in dll.imports:
        cpu.mem_write(s.address,struct.pack("<I",stub(s.name.decode())))
    optional={symbol:stub(symbol) for symbol in OPTIONAL+(window.extra if live else [])}
    if name in ("VIDEO","VPLAY"):
        cpu.mem_map(0x320000,0x3000)
        window.base=base
    if name=="VPLAY": window.bind(cpu,stub)
    if swap: window.bind(cpu)
    hw=hardware(ROOT/"reports/A4L/HW01.TXT") if name=="SCAN" and scenario=="replay" else None
    p=hw["params"] if hw else DEVICE
    if name in ("PHONE","IPRUN12","IPRUN13","IPRUN14","IPRUN15","IPRUN16","IPRUN17","IPRUN18","IPRUN19","IPRUN20","IPRUN21","IPRUN22","IPRUN23","IPRUN24","IPRUN25","IPRUN26","IPRUN27","IPRUN28","IPRUN29","IPRUN30","IPRUN31","IPRUN32","IPRUN33","IPRUN34","IPRUN38","IPRUN39","IPRUN40","IPRUN44","IPRUN46","IPRUN47","IPRUN48","IPRUN49","IPRUN50","IPRUN51","IPRUN52","IPRUN53","IPRUN54","IPRUN55","IPRUN56","IPRUN57","IPRUN58","IPRUN59","IPRUN60","IPRUN61","IPRUN62","IPRUN63","IPRUN64","IPRUN65","IPRUN66","IPRUN67","IPRUN68","IPRUN69","IPRUN610","IPRUN611","IPRUN612","IPRUN613","IPRUN614","IPRUN615","IPRUN616","IPRUN617","IPRUN618","IPRUN619","IPRUN620","IPRUN621","IPRUN622","IPRUN623","IPRUN624","IPRUN625","IPRUN626","IPRUN627","IPRUN628","IPRUN629","IPRUN630","IPRUN634","IPRUN635","IPRUN636","IPRUN637","IPRUN640","IPRUN641","IPRUN642","IPRUN643","IPRUN644","IPRUN645","IPRUN646","IPRUN647","IPRUN648","IPRUN649","IPRUN650","IPRUN651","IPRUN652","IPRUN653","IPRUN654","IPRUN655","IPRUN656","IPRUN657","IPRUN658","IPRUN659","IPRUN660","IPRUN661","IPRUN662","IPRUN663","IPRUN664","IPRUN665","IPRUN666","IPRUN667","IPRUN668"): hw=window.hw
    folder=getattr(window, "test_media_root", p["folder"])
    if scenario=="wrongdir": folder="\\Windows\\"
    if scenario=="internal": folder="\\NandFlash\\CEProbe\\"
    if scenario=="unicode": folder="\\硬盘 USB\\CEProbe\\"
    path=folder+exe+".EXE"
    if name in ("PHONE","IPRUN12","IPRUN13","IPRUN14","IPRUN15","IPRUN16","IPRUN17","IPRUN18","IPRUN19","IPRUN20","IPRUN21","IPRUN22","IPRUN23","IPRUN24","IPRUN25","IPRUN26","IPRUN27","IPRUN28","IPRUN29","IPRUN30","IPRUN31","IPRUN32","IPRUN33","IPRUN34","IPRUN38","IPRUN39","IPRUN40","IPRUN44","IPRUN46","IPRUN47","IPRUN48","IPRUN49","IPRUN50","IPRUN51","IPRUN52","IPRUN53","IPRUN54","IPRUN55","IPRUN56","IPRUN57","IPRUN58","IPRUN59","IPRUN60","IPRUN61","IPRUN62","IPRUN63","IPRUN64","IPRUN65","IPRUN66","IPRUN67","IPRUN68","IPRUN69","IPRUN610","IPRUN611","IPRUN612","IPRUN613","IPRUN614","IPRUN615","IPRUN616","IPRUN617","IPRUN618","IPRUN619","IPRUN620","IPRUN621","IPRUN622","IPRUN623","IPRUN624","IPRUN625","IPRUN626","IPRUN627","IPRUN628","IPRUN629","IPRUN630","IPRUN634","IPRUN635","IPRUN636","IPRUN637","IPRUN640","IPRUN641","IPRUN642","IPRUN643","IPRUN644","IPRUN645","IPRUN646","IPRUN647","IPRUN648","IPRUN649","IPRUN650","IPRUN651","IPRUN652","IPRUN653","IPRUN654","IPRUN655","IPRUN656","IPRUN657","IPRUN658","IPRUN659","IPRUN660","IPRUN661","IPRUN662","IPRUN663","IPRUN664","IPRUN665","IPRUN666","IPRUN667","IPRUN668") and scenario!="wrongdir": path=window.temp
    boxes=[]; outputs=[]; attempts=[]
    state=dict(err=0,files=[],file_open=False,keys=set(),find=False,dc=False)
    def readstr(ptr):
        buf=bytearray()
        for i in range(1024):
            ch=cpu.mem_read(ptr+i*2,2)
            if ch==b"\0\0": return buf.decode("utf-16le")
            buf+=ch
        raise ValueError("unterminated string")
    def wstr(ptr,s):
        cpu.mem_write(ptr,(s+"\0").encode("utf-16le"))
    def uint(ptr,x):
        cpu.mem_write(ptr,struct.pack("<I",x))
    def hook(u,addr,size,data):
        call=calls[addr]
        a,b,c,d=(u.reg_read(UC_ARM_REG_R0+i) for i in range(4))
        sp=u.reg_read(UC_ARM_REG_SP)
        e,f,g=struct.unpack("<3I",u.mem_read(sp,12))
        ret=1
        if swap and window.intercepts(call):
            ret=window.run(call,u,(a,b,c,d,e,f,g),readstr,uint)
        elif call=="MessageBoxW": boxes.append(readstr(b))
        elif call=="GetModuleFileNameW":
            wstr(b,path)
            ret=len(path)
        elif call=="GetVersionExW":
            assert u.mem_read(a,4)==struct.pack("<I",276)
            u.mem_write(a,struct.pack("<5I",276,*p["os"],p["platform"]))
            if scenario=="noos": ret=0
        elif call=="GetSystemInfo":
            u.mem_write(a,struct.pack("<HH7IHH",p["arch"],0,p["page"],0,0,1,p["cores"],p["cpu"],65536,*p["level"]))
        elif call=="GlobalMemoryStatus":
            u.mem_write(a,struct.pack("<8I",32,0,p["ram"],p["free"],0,0,0,p["virtual"]))
        elif call=="GetSystemMetrics": ret=p["display"][a]
        elif call=="GetModuleHandleW":
            assert not a or readstr(a)=="coredll.dll"
            ret=123
        elif call=="GetProcAddressW":
            assert a==123 or (name in ("VPLAY","NET","PHONE","IPRUN15","IPRUN16","IPRUN17","IPRUN18","IPRUN19","IPRUN20","IPRUN21","IPRUN22","IPRUN23","IPRUN24","IPRUN25","IPRUN26","IPRUN27","IPRUN28","IPRUN29","IPRUN30","IPRUN31","IPRUN32","IPRUN33","IPRUN34","IPRUN38","IPRUN39","IPRUN40","IPRUN44","IPRUN46","IPRUN47","IPRUN48","IPRUN49","IPRUN50","IPRUN51","IPRUN52","IPRUN53","IPRUN54","IPRUN55","IPRUN56","IPRUN57","IPRUN58","IPRUN59","IPRUN60","IPRUN61","IPRUN62","IPRUN63","IPRUN64","IPRUN65","IPRUN66","IPRUN67","IPRUN68","IPRUN69","IPRUN610","IPRUN611","IPRUN612","IPRUN613","IPRUN614","IPRUN615","IPRUN616","IPRUN617","IPRUN618","IPRUN619","IPRUN620","IPRUN621","IPRUN622","IPRUN623","IPRUN624","IPRUN625","IPRUN626","IPRUN627","IPRUN628","IPRUN629","IPRUN630","IPRUN634","IPRUN635","IPRUN636","IPRUN637","IPRUN640","IPRUN641","IPRUN642","IPRUN643","IPRUN644","IPRUN645","IPRUN646","IPRUN647","IPRUN648","IPRUN649","IPRUN650","IPRUN651","IPRUN652","IPRUN653","IPRUN654","IPRUN655","IPRUN656","IPRUN657","IPRUN658","IPRUN659","IPRUN660","IPRUN661","IPRUN662","IPRUN663","IPRUN664","IPRUN665","IPRUN666","IPRUN667","IPRUN668") and a in window.libs)
            api_name=readstr(b)
            missing={"fallback_pid":"GetCurrentProcessId","no_open":"OpenProcess","no_peek":"PeekMessageW","no_attrs":"GetFileAttributesW","no_load":"LoadLibraryW","no_unload":"FreeLibrary"}
            ret=0 if scenario=="missing" or api_name==missing.get(scenario) else optional[api_name]
        elif call=="SystemParametersInfoW":
            val=hw["spi"][a] if hw else "Simulated"
            if val=="unavailable": ret=0
            else: wstr(c,val)
        elif call=="GetDC": state["dc"]=True
        elif call=="GetDeviceCaps": ret=hw["caps"][b] if hw else {12:16,14:1,88:96,90:96,38:0}[b]
        elif call=="ReleaseDC": state["dc"]=False
        elif call in ("waveInGetNumDevs","waveOutGetNumDevs"): ret=1
        elif call in ("waveInGetDevCaps","waveOutGetDevCaps"):
            assert c==(80 if "In" in call else 84)
            desc,channels,formats=hw["waves"]["WaveIn" if "In" in call else "WaveOut"] if hw else ("Mock audio",2,4095)
            wstr(b+8,desc)
            uint(b+72,formats); uint(b+76,channels)
            ret=0
        elif call=="RegOpenKeyExW":
            assert c==d==0
            if scenario=="denied": ret=5
            else:
                handle=10 if a==0x80000002 else 11
                if hw and handle==10:
                    state["keys_data"]=hw["registry"][readstr(b)]
                    if isinstance(state["keys_data"],int):
                        u.reg_write(UC_ARM_REG_R0,state["keys_data"])
                        return
                elif hw:
                    state["values"]=hw["active"][readstr(b)]
                assert handle not in state["keys"]
                state["keys"].add(handle)
                uint(e,handle); ret=0
        elif call=="RegEnumKeyExW":
            assert a==10
            keys=state["keys_data"] if hw else ["01"]
            if b>=len(keys): ret=259
            else:
                wstr(c,keys[b]); uint(d,len(keys[b])); ret=0
        elif call=="RegQueryValueExW":
            assert a==11
            val=state.get("values",{"Name":"DSK1:","Key":"Drivers\\Mock"}).get(readstr(b))
            if val is None: ret=2
            else:
                uint(d,1); wstr(e,val); uint(f,2*(len(val)+1)); ret=0
        elif call=="RegCloseKey": state["keys"].remove(a); ret=0
        elif call in ("FindFirstFileW","FindNextFileW"):
            if call=="FindFirstFileW":
                assert not state["find"]
                pattern=readstr(a)
                state["dirs"]=pattern=="\\*"
                files={"\\*":["Windows","USB Disk","Storage Card"],
                       "\\Windows\\*.dll":["coredll.dll","mock.dll"]}.get(pattern,[])
                if scenario=="missing": files=[]
                if scenario=="large" and pattern.endswith(".dll"): files=["a"*240+".dll"]*400
                err=2
                if hw:
                    result=hw["files"][pattern]
                    if isinstance(result,int): files=[]; err=result
                    else: files=result[::-1]
                state["files"]=files
                if not files: state["err"]=err; ret=0xffffffff
                else: state["find"]=True; ret=33
            elif not state["files"]: state["err"]=18; ret=0
            if state["files"]:
                uint(b,16 if state["dirs"] else 0)
                wstr(b+40,state["files"].pop())
        elif call=="FindClose":
            assert a==33 and state["find"]
            state["find"]=False
        elif name=="AUDIO" and call=="CreateFileW" and b==0x80000000:
            assert readstr(a)==p["folder"]+"STEREO.WAV" and (c,e)==(1,3)
            ret=0xffffffff if scenario=="nofile" else 43
        elif call=="ReadFile":
            assert name=="AUDIO" and a==43 and c==1234844
            data=(ROOT/"release/CEProbe/STEREO.WAV").read_bytes()
            assert len(data)==c
            u.mem_write(b,data)
            uint(d,c-int(scenario=="truncated"))
        elif call=="CloseHandle" and name=="AUDIO" and a in (43,66):
            ret=1
        elif call=="CreateFileW":
            assert b==0x40000000 and (e,f,g)==(1,128,0)
            attempts.append(readstr(a))
            prefix={"SCAN":"HW","TEST":"UI","AUDIO":"AU","VIDEO":"VD","VPLAY":"VP","FRAME":"FR","NET":"NT"}.get(name,"CE")
            assert attempts[-1]==folder+prefix+"%02d.TXT"%len(attempts)
            if scenario=="readonly" or (scenario=="trace_denied" and name=="VPLAY"): state["err"]=5; ret=0xffffffff
            elif scenario=="full" or (scenario=="existing" and len(attempts)==1):
                state["err"]=80; ret=0xffffffff
            else: ret=42; state["file_open"]=True
        elif call=="GetLastError" and name=="VPLAY": ret=state["err"] if window.data is None or scenario=="no183" else 183
        elif call=="GetLastError": ret=state["err"]
        elif call=="WriteFile":
            assert a==42 and state["file_open"]
            if name in ("VIDEO","VPLAY","FRAME","NET") and outputs:
                outputs[0]+=u.mem_read(b,c).decode("utf-16le")
            else: outputs.append(u.mem_read(b,c).decode("utf-16"))
            uint(d,c-int(scenario=="short"))
        elif call=="CloseHandle" and name in ("VIDEO","VPLAY","NET") and a!=42:
            ret=window.run(call,u,(a,b,c,d,e,f,g),readstr,uint)
        elif call=="CloseHandle":
            assert a==42 and state["file_open"]
            state["file_open"]=False
        elif window: ret=window.run(call,u,(a,b,c,d,e,f,g),readstr,uint)
        else: raise ValueError(call)
        u.reg_write(UC_ARM_REG_R0,ret)
    cpu.hook_add(UC_HOOK_CODE,hook,begin=api,end=max(calls))
    if name=="FRAME":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,timeout=30000000)
    elif name in ("IPRUN46","IPRUN47","IPRUN48","IPRUN49","IPRUN50","IPRUN51","IPRUN52","IPRUN53","IPRUN54","IPRUN55","IPRUN56","IPRUN57","IPRUN58","IPRUN59","IPRUN60","IPRUN61","IPRUN62","IPRUN63","IPRUN64","IPRUN65","IPRUN66","IPRUN67","IPRUN68","IPRUN69","IPRUN610","IPRUN611","IPRUN612","IPRUN613","IPRUN614","IPRUN615","IPRUN616","IPRUN617","IPRUN618","IPRUN619","IPRUN620","IPRUN621","IPRUN622","IPRUN623","IPRUN624","IPRUN625","IPRUN626","IPRUN627","IPRUN628","IPRUN629","IPRUN630","IPRUN634","IPRUN635","IPRUN636","IPRUN637","IPRUN640","IPRUN641","IPRUN642","IPRUN643","IPRUN644","IPRUN645","IPRUN646","IPRUN647","IPRUN648","IPRUN649","IPRUN650","IPRUN651","IPRUN652","IPRUN653","IPRUN654","IPRUN655","IPRUN656","IPRUN657","IPRUN658","IPRUN659","IPRUN660","IPRUN661","IPRUN662","IPRUN663","IPRUN664","IPRUN665","IPRUN666","IPRUN667","IPRUN668"):
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,timeout=120000000)
    elif name=="IPPOST":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=45000000)
    elif name in ("IPNCM21","IPNCM22","IPNCM23","IPNCM24","IPNCM25","IPNCM26","IPNCM27","IPNCM28","IPNCM29","IPNCM30","IPNCM34","IPNCM35","IPNCM36","IPNCM37","IPNCM640","IPNCM641","IPNCM642","IPNCM643","IPNCM644","IPNCM645","IPNCM646","IPNCM647","IPNCM648","IPNCM649","IPNCM650","IPNCM651","IPNCM652","IPNCM653","IPNCM654","IPNCM655","IPNCM656","IPNCM657","IPNCM658","IPNCM659","IPNCM660","IPNCM661","IPNCM662","IPNCM663","IPNCM664","IPNCM665","IPNCM666","IPNCM667","IPNCM668"):
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=420000000)
    elif name=="IPNCM20":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=400000000)
    elif name=="IPNCM19":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=380000000)
    elif name=="IPNCM18":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=360000000)
    elif name=="IPNCM17":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=340000000)
    elif name=="IPNCM16":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=320000000)
    elif name=="IPNCM3":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=300000000)
    elif name=="IPRTSP":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=280000000)
    elif name=="IPTIMER":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=250000000)
    elif name=="IPRESEND":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=240000000)
    elif name=="IPNAFIX":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=220000000)
    elif name=="IPPING":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=210000000)
    elif name=="IPANNOUN":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=200000000)
    elif name=="IPSERV":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=190000000)
    elif name=="IPBONJ":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=180000000)
    elif name=="IPMDNS":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=170000000)
    elif name=="IPNET65":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=155000000)
    elif name=="IPSTART":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=140000000)
    elif name=="IPTRACE":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=130000000)
    elif name=="IPAVAIL":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=125000000)
    elif name=="IPNEXT61":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=110000000)
    elif name=="IPNEXT":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=100000000)
    elif name=="IPDAUTH":
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=80000000)
    elif name in ("IPMFI","IPCAP","IPBATT","IPVONE"):
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=60000000)
    elif name in ("IPPAIR","IPKIT","IPKTLS","IPISYN","IPICSM","IPIDEN","IPDESC","IPINIT"):
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=30000000)
    else:
        cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=9000000 if live and scenario.startswith("old_") else 6000000)
    if swap:
        assert cpu.reg_read(UC_ARM_REG_PC)==end and not state["keys"] and not window.objects
        return window.result(cpu)
    if name=="VPLAY":
        assert not window.libs and not window.initialized and not window.running
        assert not window.event_pending and not any(window.refs.values()) and not window.handles
        assert cpu.reg_read(UC_ARM_REG_PC)==end and not boxes and not state["file_open"]
        window.trace=outputs[0] if outputs else ""
        window.exit_code=cpu.reg_read(UC_ARM_REG_R0)
        return bytes(cpu.mem_read(0x320000,9624))
    if window and window.manual and not window.closed and not boxes:
        assert not window.events and window.ops and not outputs
        return "",[],[]
    if name=="VIDEO":
        assert not window.timer and not window.handles
    if name=="NET":
        assert not (window.timer or window.worker or window.allocated or window.libs)
    if window: assert not window.objects
    assert cpu.reg_read(UC_ARM_REG_PC)==end and len(boxes)==(0 if scenario=="timeout" else 1)
    assert not any(state[k] for k in ("file_open","dc","keys","find"))
    return (boxes[0] if boxes else ""),outputs,attempts

