"""Execute the shipped PE against synthetic CE services. No hardware or real registry."""
import struct
from pathlib import Path
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0


def run(mode):
    pe = pefile.PE(str(Path(__file__).parent/'.build/HWProbe1/CEProbe/HWPROBE.EXE'))
    assert pe.FILE_HEADER.Machine==448 and pe.OPTIONAL_HEADER.Subsystem==9
    dll, = pe.DIRECTORY_ENTRY_IMPORT
    assert dll.dll.lower()==b'coredll.dll'
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    base=pe.OPTIONAL_HEADER.ImageBase
    cpu.mem_map(base,pe.OPTIONAL_HEADER.SizeOfImage)
    cpu.mem_write(base,pe.get_memory_mapped_image())
    cpu.mem_map(0x200000,65536);cpu.mem_map(0x300000,4096)
    end=0x300ff0
    cpu.reg_write(UC_ARM_REG_SP,0x20fff0);cpu.reg_write(UC_ARM_REG_LR,end)
    def word(p,n):cpu.mem_write(p,struct.pack('<I',n))
    def put(p,s):cpu.mem_write(p,(s+'\0').encode('utf-16le'))
    def read(p):
        b=bytes(cpu.mem_read(p,520)).decode('utf-16le','replace')
        return b.split('\0')[0]
    calls={}
    def stub(s):
        ptr=0x300000+4*len(calls);calls[ptr]=s;word(ptr,0xe12fff1e);return ptr
    for imp in dll.imports:word(imp.address,stub(imp.name.decode()))
    output=bytearray();clock=0;files=[];messages=[];err=0
    # A plausible failure sequence, not an assertion about the cause on device.
    rejected = mode in ('module87','late_write_failure')
    def hook(uc,addr,size,data):
        nonlocal clock,err
        name=calls[addr];ret=1
        a,b,c,d=[uc.reg_read(UC_ARM_REG_R0+i) for i in range(4)]
        e,f,g=struct.unpack('<III',uc.mem_read(uc.reg_read(UC_ARM_REG_SP),12))
        if name=='CreateFileW':
            files.append(read(a));assert files[-1]==fr'\Storage Card\CEProbe\HW{len(files)-1:02d}.TXT'
            assert b==0x40000000 and e==1
            if mode=='full' or len(files)==1:ret=0xffffffff;err=80
        elif name=='WriteFile':
            assert a==1
            if mode=='late_write_failure' and clock>44000:
                ret=0;word(d,0)
            else:
                output.extend(uc.mem_read(b,c));word(d,c-int(mode=='short'))
        elif name=='MessageBoxW':messages.append(read(b));ret=2 if mode=='cancel' else 1
        elif name=='GetLastError':ret=err
        elif name=='GetTickCount':ret=clock
        elif name=='GetIdleTime':ret=clock//2
        elif name=='Sleep':clock+=a
        elif name=='LoadLibraryW':assert read(a)=='toolhelp.dll';ret=int(mode!='missing')
        elif name=='GetProcAddressW':ret=0 if mode=='missing' else stub(read(b))
        elif name=='FindFirstFileW':
            path=read(a);assert 'Storage Card' not in path
            if path=='\\StaticStore\\*':word(b,16);put(b+40,'Filters');ret=9
            elif path=='\\StaticStore\\Filters\\*':word(b,0);word(b+32,76288);put(b+40,'H264Dec.DLL');ret=10
            else:ret=0xffffffff;err=3
        elif name=='FindNextFileW':ret=0;err=18
        elif name=='RegOpenKeyExW':assert c==d==0;word(e,77);ret=0
        elif name=='RegEnumKeyExW':
            if b:ret=259
            else:put(c,'Media');word(d,5);ret=0
        elif name=='RegQueryValueExW':put(e,'pvr_mved1.dll');word(d,1);word(f,28);ret=0
        elif name=='GetWindowThreadProcessId':word(b,0 if rejected and clock>=28000 else 42)
        elif name=='CreateToolhelp32Snapshot':assert (a,b) in [(2,0),(8,42)]
        elif name=='Process32First':word(b+8,42);put(b+36,'Player.exe')
        elif name=='Module32First':
            if rejected:ret=0;err=87
            elif struct.unpack('<I',uc.mem_read(b,4))[0]!=1064:ret=0
            else:put(b+32,'video.dll' if clock else 'base.dll')
        elif name in ('Process32Next','Module32Next'):ret=0;err=18
        elif name not in ('RegCloseKey','CloseHandle','FindClose','GetModuleHandleW','GetSystemInfo','GetForegroundWindow','FreeLibrary','CloseToolhelp32Snapshot'):
            raise AssertionError(name)
        uc.reg_write(UC_ARM_REG_R0,ret)
    cpu.hook_add(UC_HOOK_CODE,hook,begin=0x300000,end=end-4)
    cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=20000000)
    assert cpu.reg_read(UC_ARM_REG_PC)==end
    s=output.decode('utf-16')
    if mode=='full':assert len(files)==100 and not s and '无法' in messages[-1]
    elif mode=='short':assert '失败' in messages[-1] and not clock
    elif rejected:
        assert 'MOD_FIRST_ERROR 87' in s and 'FG 0' in s and 'video.dll' not in s
        if mode=='late_write_failure':
            assert '失败' in messages[-1] and 'END limits=' not in s and 'T_ms=44000 ' in s
            assert 'T_ms=48000 ' not in s and clock==48000
        else:
            assert 'END limits=0 moduleSize=0' in s and clock==180000
    else:
        assert 'HIT 76288' in s and 'Filters\\H264Dec.DLL' in s and 'END limits=0' in s
        assert messages[-1]==files[-1]
        if mode=='missing':assert 'MODULES_UNAVAILABLE' in s and 'REG_UNAVAILABLE' in s and 'idle_ms=NA' in s
        else:assert 'pvr_mved1.dll' in s and 'base.dll' in s
        if mode=='cancel':assert not clock and 'INVENTORY_ONLY' in s
        else:assert clock==180000 and s.count('T_ms=')==45
        if mode=='normal':assert 'video.dll' in s and 'idle_ms=2000' in s and 'moduleSize=1064' in s
    print(mode,'OK')


if __name__=='__main__':
    for scenario in ('normal','missing','cancel','short','full','module87','late_write_failure'):run(scenario)
