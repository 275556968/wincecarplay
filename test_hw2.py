"""Run the actual ARM PE against a strict, memory-only model of CE services."""
import re
import struct
from pathlib import Path
from uuid import UUID
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

ROOT = Path(__file__).resolve().parent
FILES = [r'\Windows\pvr_mved1.dll', r'\Windows\VideoProcessNew.dll',
         r'\StaticStore\I9\Filters\h264decdll.dll', r'\StaticStore\I9\Filters\voH264Dec.dll']
IDS = re.findall(r'\{[A-F0-9-]{36}\}', (ROOT/'probe/hw2_filters.inc').read_text())
assert len(set(map(UUID, IDS)))==len(IDS)==36


def fixture(bad=False):
    image=bytearray(1024)
    def w(o,x):struct.pack_into('<I',image,o,x)
    image[:2]=b'MZ';w(60,128);w(128,0x4550);w(132,0x101c0);w(148,224)
    w(152,0x10b);w(244,16);w(248,0x1000);w(252,40);w(256,0x1040);w(260,40)
    w(388,0x1000);w(392,512);w(396,512)
    w(532,1);w(536,1);w(544,0x1080);w(588,0x10a0)
    w(640,0xffffffff if bad else 0x10c0)
    image[672:681]=b'test.dll\0';image[704:715]=b'TestExport\0'
    return bytes(image)


def run(mode):
    pe=pefile.PE(str(ROOT/'.build/HWProbe2/HW2.EXE'))
    assert pe.FILE_HEADER.Machine==448 and pe.OPTIONAL_HEADER.Subsystem==9
    dll,=pe.DIRECTORY_ENTRY_IMPORT
    assert dll.dll.lower()==b'coredll.dll'
    assert {imp.name.decode() for imp in dll.imports}==set('CloseHandle CreateFileW GetFileSize GetLastError GetModuleHandleW GetProcAddressW MessageBoxW ReadFile SetFilePointer WriteFile'.split())
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    base=pe.OPTIONAL_HEADER.ImageBase
    if mode=='relocated':base=0x90000;pe.relocate_image(base)
    cpu.mem_map(base,pe.OPTIONAL_HEADER.SizeOfImage);cpu.mem_write(base,pe.get_memory_mapped_image())
    cpu.mem_map(0x200000,65536);cpu.mem_map(0x300000,4096)
    end=0x300ff0;cpu.reg_write(UC_ARM_REG_SP,0x20fff0);cpu.reg_write(UC_ARM_REG_LR,end)
    def word(p,n):cpu.mem_write(p,struct.pack('<I',n))
    def put(p,s):cpu.mem_write(p,(s+'\0').encode('utf-16le'))
    def read(p):return bytes(cpu.mem_read(p,520)).decode('utf-16le','replace').split('\0')[0]
    calls={}
    def stub(s):
        ptr=0x300000+4*len(calls);calls[ptr]=s;word(ptr,0xe12fff1e);return ptr
    for imp in dll.imports:word(imp.address,stub(imp.name.decode()))
    payload=fixture(mode=='malformed');output=bytearray();files=[];ids=[];messages=[];err=0;checkpoints=[];opened=set();creates=0
    def hook(uc,addr,size,data):
        nonlocal err,creates
        name=calls[addr];ret=1
        a,b,c,d=[uc.reg_read(UC_ARM_REG_R0+i) for i in range(4)]
        e,f,g=struct.unpack('<III',uc.mem_read(uc.reg_read(UC_ARM_REG_SP),12))
        if name=='CreateFileW':
            path=read(a)
            if b==0x40000000:
                if e==1:
                    assert path==fr'\Storage Card\HW2{creates:02d}.TXT';creates+=1
                    if mode=='full' or creates==1:ret=0xffffffff;err=80
                else:
                    assert e==3 and path==r'\Storage Card\HW201.TXT'
                    if mode=='removed':ret=0xffffffff;err=3
            else:
                assert b==0x80000000 and e==3 and path==FILES[len(files)] and not opened
                files.append(path);ret=2
                if mode=='rom' and len(files)<=2:ret=0xffffffff;err=5
            if ret!=0xffffffff:assert ret not in opened;opened.add(ret)
        elif name=='GetFileSize':
            assert a==2 and a in opened;word(b,0);ret=524289 if mode=='oversize' else len(payload)
        elif name=='ReadFile':
            assert a==2 and a in opened and c==len(payload)
            uc.mem_write(b,payload);word(d,c-int(mode=='shortread'))
        elif name=='SetFilePointer':
            assert a==1 and a in opened and b==c==0 and d==2
            ret=len(output)+int(mode=='length_change')
        elif name=='WriteFile':
            assert a==1 and a in opened
            n=c-int(mode=='shortwrite' and len(checkpoints)==2)
            output.extend(uc.mem_read(b,n));word(d,n)
        elif name=='CloseHandle':
            opened.remove(a)
            if a==1:checkpoints.append(len(output));ret=int(mode!='closefail')
        elif name=='MessageBoxW':messages.append((read(b),read(c)))
        elif name=='GetLastError':ret=err
        elif name=='GetModuleHandleW':assert read(a)=='coredll.dll'
        elif name=='GetProcAddressW':
            key=read(b);assert key in ('RegOpenKeyExW','RegQueryValueExW','RegCloseKey','SystemParametersInfoW')
            ret=0 if mode=='missing' else stub(key)
        elif name=='SystemParametersInfoW':assert a in (257,258,262) and b==128 and not d;put(c,'Mock board')
        elif name=='RegOpenKeyExW':
            assert c==d==0;key=read(b);ret=0
            if a==0x80000000:
                if key.startswith('Filter'):
                    assert key=='Filter\\'+IDS[len(ids)]
                else:
                    assert key=='CLSID\\'+IDS[len(ids)];ids.append(key)
                    if mode=='denied' and len(ids)==1:ret=5
            elif a==0x80000002:assert key in (r'Hardware\Description\System\CentralProcessor\0',r'System\Platform')
            else:assert a==77 and key=='InprocServer32'
            word(e,77)
        elif name=='RegQueryValueExW':
            assert read(b) in ('','FriendlyName','ProcessorNameString','Identifier','VendorIdentifier','Manufacturer','Name','Model')
            put(e,'OddName.dll');word(d,1);word(f,24);ret=0
        elif name=='RegCloseKey':ret=0
        else:raise AssertionError(name)
        uc.reg_write(UC_ARM_REG_R0,ret)
    cpu.hook_add(UC_HOOK_CODE,hook,begin=0x300000,end=end-4)
    cpu.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,count=16000000)
    assert cpu.reg_read(UC_ARM_REG_PC)==end and not opened and len(messages)==1
    s=output.decode('utf-16',errors='replace')
    if mode in ('shortwrite','full','removed','length_change','closefail'):
        assert '失败' in messages[0][1] and 'END ' not in s and not files
        if mode=='full':assert creates==100 and not output
        if mode=='shortwrite':assert len(checkpoints)==3 and 'FILTER 5 ' in s
    else:
        assert messages[0][0]==r'\Storage Card\HW201.TXT' and files==FILES
        assert s.startswith('HW2 STATIC') and s.endswith('files_attempted=4\r\n')
        if mode=='missing':assert 'REG_UNAVAILABLE' in s and 'SPI_UNAVAILABLE' in s and not ids
        else:assert len(ids)==36 and s.count('FILTER ')==36 and len(checkpoints)==12 and 'OddName.dll' in s
        if mode=='denied':assert 'rc=5' in s and s.count('Filter\\{')==36 and s.count('InprocServer32 rc=0')==35
        if mode=='rom':assert s.count('OPEN_ERROR 5')==2 and s.count('EXPORT TestExport')==2
        elif mode=='malformed':assert s.count('UNSUPPORTED_OR_INVALID_PE')==4
        elif mode=='oversize':assert s.count('SIZE_UNAVAILABLE_OR_LIMIT')==4
        elif mode=='shortread':assert s.count('SHORT_READ')==4
        else:assert s.count('EXPORT TestExport')==4 and s.count('IMPORT test.dll')==4
    print(mode,'OK')


if __name__=='__main__':
    for case in ('normal','relocated','rom','missing','denied','malformed','oversize','shortread','shortwrite','removed','length_change','closefail','full'):
        run(case)
