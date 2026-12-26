"""Unicorn harness for the launcher, helper and DLL. --cfg13, --match14, --route15 --hello16 --link17 --type18 --mode19 --switch20, --ntb21, --rx22, --wait23, --ipv6, --nd25 or --mdns26. RAM only."""
import struct
import sys
from pathlib import Path
import pefile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_SP
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from arm_model import execute
from swap_model import Swap,GATE,USB,ID
from driver.iphone.test_driver import Pair,rawdata,STACK,END,API,MAPPING,SCRATCH
from window_model import Window

V14=__name__=="__main__" and "--match14" in sys.argv
V29=__name__=="__main__" and "--coex29" in sys.argv
V28=V29 or (__name__=="__main__" and "--combo28" in sys.argv)
V27=V28 or (__name__=="__main__" and "--records27" in sys.argv)
V26=V27 or (__name__=="__main__" and "--mdns26" in sys.argv)
V40=__name__=="__main__" and "--public40" in sys.argv
V44=__name__=="__main__" and "--flow44" in sys.argv
V39=V44 or V40 or (__name__=="__main__" and "--wired39" in sys.argv)
V38=__name__=="__main__" and "--retry38" in sys.argv
V34=V38 or (__name__=="__main__" and "--order34" in sys.argv)
V33=V34 or (__name__=="__main__" and "--split33" in sys.argv)
V32=V33 or (__name__=="__main__" and "--detail32" in sys.argv)
V31=V32 or (__name__=="__main__" and "--direct31" in sys.argv)
V30=V31 or (__name__=="__main__" and "--ask30" in sys.argv)
V25=V30 or (__name__=="__main__" and "--nd25" in sys.argv)
V636=__name__=="__main__" and "--host636" in sys.argv
V635=__name__=="__main__" and ("--host635" in sys.argv or V636)
V634=__name__=="__main__" and ("--host634" in sys.argv or V635)
V630=V634 or __name__=="__main__" and "--passive630" in sys.argv
V24=V630 or V26 or V25 or (__name__=="__main__" and "--ipv6" in sys.argv)
V23=V39 or V24 or (__name__=="__main__" and "--wait23" in sys.argv)
V22=V23 or (__name__=="__main__" and "--rx22" in sys.argv)
V21=V22 or (__name__=="__main__" and "--ntb21" in sys.argv)
V20=V21 or (__name__=="__main__" and "--switch20" in sys.argv)
V19=V20 or (__name__=="__main__" and "--mode19" in sys.argv)
V18=V19 or (__name__=="__main__" and "--type18" in sys.argv)
V17=V18 or (__name__=="__main__" and "--link17" in sys.argv)
V16=(V17 and not V19) or (__name__=="__main__" and "--hello16" in sys.argv)
V15=V19 or V16 or (__name__=="__main__" and "--route15" in sys.argv)
V13=V15 or V14 or (__name__=="__main__" and "--cfg13" in sys.argv)
VERSION=44 if V44 else 40 if V40 else 39 if V39 else 38 if V38 else 34 if V34 else 33 if V33 else 32 if V32 else 31 if V31 else 30 if V30 else 29 if V29 else 28 if V28 else 27 if V27 else 26 if V26 else 25 if V25 else 24 if V24 else 23 if V23 else 22 if V22 else 21 if V21 else 20 if V20 else 19 if V19 else 18 if V18 else 17 if V17 else 16 if V16 else 15 if V15 else 14 if V14 else 13 if V13 else 12
SIZE=2024 if V44 else 2016 if V40 else 2008 if V39 else 2380 if V38 else 2372 if V34 else 2360 if V33 else 2304 if V32 else 2272 if V31 else 2260 if V30 else 2292 if V29 else 2276 if V28 else 2244 if V27 else 2220 if V26 else 2204 if V25 else 2156 if V24 else 1900 if V23 else 1884 if V22 else 1772 if V21 else 1408 if V20 else 564 if V19 else 504 if V18 else 472 if V17 else 440 if V16 else 388 if V15 else 288 if V14 else 268 if V13 else 48
LAUNCH="IPFLOW" if V44 else "IPPUB" if V40 else "IPWIRED" if V39 else "IPRETRY" if V38 else "IPORDER" if V34 else "IPSPLIT" if V33 else "IPDETAIL" if V32 else "IPDIRECT" if V31 else "IPASK" if V30 else "IPCOEX" if V29 else "IPBOTH" if V28 else "IPREC" if V27 else "IPMDNS" if V26 else "IPND" if V25 else "IPV6" if V24 else "IPWAIT" if V23 else "IPRX" if V22 else "IPNTB" if V21 else "IPNCM" if V20 else "IPMODE" if V19 else "IPTYPE" if V18 else "IPLINK" if V17 else "IPHELLO" if V16 else "IPMUX" if V15 else "IPMATCH" if V14 else "IPCFG" if V13 else "IPLIVE"
if V630: VERSION,SIZE,LAUNCH=630,2252,"IPNCM30"
if V636: VERSION,SIZE,LAUNCH=636,2372,"IPNCM36"
elif V635: VERSION,SIZE,LAUNCH=635,2356,"IPNCM35"
elif V634: VERSION,SIZE,LAUNCH=634,2340,"IPNCM34"
HELPER=f"IPRUN{VERSION}"
REPORT="FL" if V44 else "PK" if V40 else "WC" if V39 else "RT" if V38 else "OR" if V34 else "SP" if V33 else "DT" if V32 else "DQ" if V31 else "AQ" if V30 else "CX" if V29 else "CB" if V28 else "DR" if V27 else "DN" if V26 else "NN" if V25 else "NV" if V24 else "NS" if V23 else "NR" if V22 else "NB" if V21 else "NC" if V20 else "MD" if V19 else "QT" if V18 else "LK" if V17 else "HV" if V16 else "MX" if V15 else "IM" if V14 else "IC" if V13 else "IL"
if V630: REPORT="QL" if V636 else "QK" if V635 else "QJ" if V634 else "QH"
DLL=rf"\Temp\IPUSB{VERSION}.DLL"
DRIVER_IMAGE=None  # optional isolated SD test stage
PREF="bConfigurationValue"
LOAD=r"Drivers\USB\LoadClients"
TOP=LOAD+r"\1452_4776"
def keys_for(branch):
    path=TOP+"\\Default\\"+branch
    return [TOP,TOP+r"\Default",path,path+rf"\CEProbeIP{VERSION}"]
KEYS=keys_for("255_253_1" if V14 else "Default")
OWNER=f"CEProbe{VERSION}Owner"
STAMP=struct.pack("<4I",0x41344c31,0x9ad12651,0x5ca171a0,0x34313b44 if V44 else 0x34313b43 if V40 else 0x34313b42 if V39 else 0x34313b41 if V38 else 0x34313b40 if V34 else 0x34313b3f if V33 else 0x34313b3e if V32 else 0x34313b3d if V31 else 0x34313b3c if V30 else 0x34313b3b if V29 else 0x34313b3a if V28 else 0x34313b39 if V27 else 0x34313b38 if V26 else 0x34313b37 if V25 else 0x34313b36 if V24 else 0x34313b35 if V23 else 0x34313b34 if V22 else 0x34313b33 if V21 else 0x34313b32 if V20 else 0x34313b31 if V19 else 0x34313b30 if V18 else 0x34313b2f if V17 else 0x34313b2e if V16 else 0x34313b2d if V15 else 0x34313b29+VERSION-12)
STAMP_B=struct.pack("<4I",0x41344c31,0x9ad12651,0x5ca171a0,0x34313b2c)
PATHDATA=(DLL+"\0").encode('utf-16le')
NAME="CEProbe_A4L_44_flow" if V44 else "CEProbe_A4L_40_public" if V40 else "CEProbe_A4L_39_wired" if V39 else "CEProbe_A4L_38_nd" if V38 else "CEProbe_A4L_34_nd" if V34 else "CEProbe_A4L_33_nd" if V33 else "CEProbe_A4L_32_nd" if V32 else "CEProbe_A4L_31_nd" if V31 else "CEProbe_A4L_30_nd" if V30 else "CEProbe_A4L_29_coex" if V29 else "CEProbe_A4L_28_both" if V28 else "CEProbe_A4L_27_records" if V27 else "CEProbe_A4L_26_mdns" if V26 else "CEProbe_A4L_25_nd" if V25 else "CEProbe_A4L_24_ipv6" if V24 else "CEProbe_A4L_23_wait" if V23 else "CEProbe_A4L_22_rx" if V22 else "CEProbe_A4L_21_ntb" if V21 else "CEProbe_A4L_20_ncm" if V20 else "CEProbe_A4L_19_mode" if V19 else "CEProbe_A4L_18_type" if V18 else "CEProbe_A4L_17_link" if V17 else "CEProbe_A4L_16_version" if V16 else "CEProbe_A4L_15_mux" if V15 else "CEProbe_A4L_14_interface" if V14 else f"CEProbe_A4L_{VERSION}_cached_cfg"
SNAP=GATE+4096
OPEN=0x44554950 if V44 else 0x40554950 if V40 else 0x39554950 if V39 else 0x38554950 if V38 else 0x34554950 if V34 else 0x33554950 if V33 else 0x32554950 if V32 else 0x31554950 if V31 else 0x30554950 if V30 else 0x29554950 if V29 else 0x28554950 if V28 else 0x27554950 if V27 else 0x26554950 if V26 else 0x25554950 if V25 else 0x24554950 if V24 else 0x23554950 if V23 else 0x22554950 if V22 else 0x21554950 if V21 else 0x20554950 if V20 else 0x19554950 if V19 else 0x18554950 if V18 else 0x17554950 if V17 else 0x16554950 if V16 else 0x15554950 if V15 else 0x14554950 if V14 else 0x13554950 if V13 else 0x12554950
DONE=0x44444e45 if V44 else 0x40444e45 if V40 else 0x39444e45 if V39 else 0x38444e45 if V38 else 0x34444e45 if V34 else 0x33444e45 if V33 else 0x32444e45 if V32 else 0x31444e45 if V31 else 0x30444e45 if V30 else 0x29444e45 if V29 else 0x28444e45 if V28 else 0x27444e45 if V27 else 0x26444e45 if V26 else 0x25444e45 if V25 else 0x24444e45 if V24 else 0x23444e45 if V23 else 0x22444e45 if V22 else 0x21444e45 if V21 else 0x20444e45 if V20 else 0x19444e45 if V19 else 0x18444e45 if V18 else 0x17444e45 if V17 else 0x16444e45 if V16 else 0x15444e45 if V15 else 0x14444e45 if V14 else 0x13444e45 if V13 else 0x12444e45
if V630:
    NAME,OPEN,DONE="CEProbe_A4L_630_passive",0x7e554950,0x7e444e45
    STAMP=struct.pack("<4I",0x41344c31,0x9ad12651,0x5ca171a0,0x36333005)
if V636:
    NAME,OPEN,DONE="CEProbe_A4L_636_host",0x84554950,0x84444e45
    STAMP=struct.pack("<4I",0x41344c31,0x9ad12651,0x5ca171a0,0x36333605)
elif V635:
    NAME,OPEN,DONE="CEProbe_A4L_635_host",0x83554950,0x83444e45
    STAMP=struct.pack("<4I",0x41344c31,0x9ad12651,0x5ca171a0,0x36333505)
elif V634:
    NAME,OPEN,DONE="CEProbe_A4L_634_host",0x82554950,0x82444e45
    STAMP=struct.pack("<4I",0x41344c31,0x9ad12651,0x5ca171a0,0x36333405)
def words(*args): return struct.pack("<"+"I"*len(args),*args)
def output(s): return (s+"\0").encode("utf-16le")

class Callback(Pair):
    def __init__(self,case,base):
        self.case=case
        self.cpu=u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        self.calls={}
        self.active=set()
        self.visited=[]
        u.mem_map(API,4096)
        u.mem_map(STACK-65536,65536)
        u.mem_map(MAPPING,4096)
        u.mem_map(SCRATCH,65536)
        p=pefile.PE(str(DRIVER_IMAGE or ROOT/f".build/IPUSB{VERSION}.DLL"))
        # Tiny PE with four file-aligned sections. Only allow the zero-padding warning.
        assert all(w.startswith("Byte 0x00 makes up") for w in p.get_warnings())
        assert max(s.PointerToRawData+s.SizeOfRawData for s in p.sections)==len(p.__data__)
        assert p.is_dll() and p.OPTIONAL_HEADER.Subsystem==9
        if base!=p.OPTIONAL_HEADER.ImageBase: p.relocate_image(base)
        u.mem_map(base,p.OPTIONAL_HEADER.SizeOfImage)
        u.mem_write(base,p.get_memory_mapped_image())
        lib,=p.DIRECTORY_ENTRY_IMPORT
        assert lib.dll.lower()==b'coredll.dll'
        for s in lib.imports: self.write(s.address,self.stub(s.name.decode()))
        allowed={"CreateFileMappingW","MapViewOfFile","UnmapViewOfFile","CloseHandle"}
        if V16 or V19:
            from driver.iphone.mock16 import Bulk,SYSTEM
            allowed.update(SYSTEM)
        if V20: allowed.add("InterlockedCompareExchange")
        if V634: allowed.update(("memcpy","memcmp","memset"))
        assert set(self.calls.values())==allowed
        symbol,=p.DIRECTORY_ENTRY_EXPORT.symbols
        assert symbol.name==b"USBDeviceAttach"
        self.attach=base+symbol.address
        u.mem_write(SCRATCH,words(172)+bytes(24)+words(self.stub("lookup"))+bytes(20)+words(self.stub("info")))
        if V22:
            from driver.iphone.mock22 import Receive
            if V44:
                from driver.iphone.mock44 import Flow
                self.io=Flow(self)
            elif V40:
                from driver.iphone.mock40 import Public
                self.io=Public(self)
            elif V39:
                from driver.iphone.mock39 import Wired
                self.io=Wired(self)
            elif V26:
                from driver.iphone.mock26 import Mdns
                if V28:
                    from driver.iphone.mock28 import Combo
                    if V29:
                        class Coex(Combo):
                            size,opened,finished=SIZE,OPEN,DONE
                        self.io=Coex(self)
                    else: self.io=Combo(self)
                elif V27:
                    class Records(Mdns):
                        size,opened,finished=SIZE,OPEN,DONE
                    self.io=Records(self)
                else: self.io=Mdns(self)
            elif V25:
                from driver.iphone.mock25 import Neighbor
                if V30:
                    class Ask(Neighbor):
                        size,opened,finished=SIZE,OPEN,DONE
                    self.io=Ask(self)
                else: self.io=Neighbor(self)
            elif V634:
                if V636:
                    from driver.iphone.mock636 import Host
                elif V635:
                    from driver.iphone.mock635 import Host
                else:
                    from driver.iphone.mock634 import Host
                self.io=Host(self)
            elif V630:
                from driver.iphone.mock630 import Passive
                self.io=Passive(self)
            elif V24:
                from driver.iphone.mock24 import Traffic
                self.io=Traffic(self)
            elif V23:
                class Timed(Receive):
                    size,opened,finished=SIZE,OPEN,DONE
                self.io=Timed(self)
            else: self.io=Receive(self)
        elif V21:
            from driver.iphone.mock21 import Ncm
            self.io=Ncm(self)
        elif V20:
            from driver.iphone.mock20 import Trial
            self.io=Trial(self)
        elif V19:
            from driver.iphone.mock19 import Control
            self.io=Control(self)
        elif V18:
            from driver.iphone.mock18 import Query
            self.io=Query(self)
        elif V17:
            from driver.iphone.mock17 import Link
            self.io=Link(self)
        elif V16: self.io=Bulk(self)
        u.hook_add(UC_HOOK_CODE,self.hook,begin=API,end=max(self.calls))
        if V13:
            def only_prefix(cpu,access,addr,size,value,ctx):
                if V16 and addr==SCRATCH+788 and size==4: return
                if V14 and addr<SCRATCH+640:
                    assert (addr-SCRATCH)%32+size<=13
                else: assert (addr-SCRATCH)%256+size<=13, (hex(addr),size)
            u.hook_add(UC_HOOK_MEM_READ,only_prefix,begin=SCRATCH+512,end=SCRATCH+1023)
            if V14: u.hook_add(UC_HOOK_MEM_READ,only_prefix,begin=SCRATCH+1280,end=SCRATCH+1311)
        assert self.call(base+p.OPTIONAL_HEADER.AddressOfEntryPoint,base,1,0)
    def hook(self,u,pc,size,ctx):
        name=self.calls[pc]
        a,b,c,d=(u.reg_read(UC_ARM_REG_R0+i) for i in range(4))
        e,f=struct.unpack("<II",u.mem_read(u.reg_read(UC_ARM_REG_SP),8))
        ret=1
        self.visited.append(name)
        if name=="CreateFileMappingW":
            assert (a,b,c,d,e)==(0xffffffff,0,4,0,SIZE) and self.text(f)==NAME
            ret=0 if self.case=="no_map" else 73
            if ret: self.active.add(ret)
        elif name=="MapViewOfFile":
            assert (a,b,c,d,e)==(73,2,0,0,SIZE)
            ret=0 if self.case=="no_view" else MAPPING
            if ret: self.active.add(ret)
        elif name in ("UnmapViewOfFile","CloseHandle"): self.active.remove(a)
        elif name=="info":
            assert a==1234
            ret=0 if self.case=="no_info" else SCRATCH+256
        elif name=="lookup":
            assert a==SCRATCH+256 and (b,c) in self.interfaces
            if not V13: assert (b,c)==(2,0)
            self.queries.append((b,c))
            row=bytearray(self.interfaces[b,c])
            if self.case=="misnumber": row[2]=7
            if self.case=="wrong_class": row[6]=254
            if self.case=="no_eps" and c: row[4]=0
            if self.case=="bad_type": row[1]=5
            width={"if32":32,"bad_if":20,"legacy":24}.get(self.case,28 if V13 else 24)
            u.mem_write(SCRATCH+768,words(width)+bytes(row)+b"\xff"*19)
            if V16 and self.current==3 and b==1: self.io.interface(u)
            ret=0 if self.case=="no_if" or self.case=="no_alt1" and c==1 else SCRATCH+768
        elif name=="InterlockedCompareExchange" and V20:
            from driver.iphone.mock20 import exchange
            assert (a in (MAPPING+4,MAPPING+568) and (b,c)==(1,0)) or (V21 and a==MAPPING+1408 and (b,c)==(4,1))
            ret=exchange(u,a,b,c)
        elif V19:
            tail=struct.unpack("<III",u.mem_read(u.reg_read(UC_ARM_REG_SP)+8,12)) if name in ("desc","getmode","bulk","intr") else (0,0,0)
            ret=self.io.run(u,name,(a,b,c,d,e,f,*tail))
        elif V16:
            g=struct.unpack("<I",u.mem_read(u.reg_read(UC_ARM_REG_SP)+8,4))[0] if name=="bulk" else 0
            ret=self.io.run(u,name,(a,b,c,d,e,f,g))
        else: raise AssertionError(name)
        u.reg_write(UC_ARM_REG_R0,ret)
    def observe(self,blob):
        self.visited.clear()
        s=self.case
        u=self.cpu
        self.current=int(s[-1]) if s.startswith("cfg") else 3 if s.startswith("io_") else 4
        if V21 and self.io.active5: self.current=6 if VERSION in (644,645,646,647,648,649,650,651,652,653,654) else 5
        config=self.io.data[self.current-1] if self.current in (5,6) else rawdata()[self.current-1]
        self.interfaces={}
        self.queries=[]
        offset=9
        while offset<len(config):
            row=config[offset:offset+config[offset]]
            if row[1]==4: self.interfaces[row[2],row[3]]=row
            offset+=len(row)
        if s=="bad_table": self.write(SCRATCH,52)
        if s=="no_lookup": self.write(SCRATCH+28,0)
        dev=bytearray(words(32)+bytes(18)+bytes(2)+words(0,0 if s=="inactive" else SCRATCH+512))
        dev[4:6]=b"\x12\x01"; dev[12:16]=b"\xac\x05\xa8\x12"; dev[21]=4
        if V20: dev[21]=len(self.io.data)
        if s in ("wrong_phone","io_post_wrong"): dev[14]=0
        if s=="bad_device": dev[0]=31
        u.mem_write(SCRATCH+256,bytes(dev))
        width={"bad_config":24,"legacy":28,"car_size":32}.get(s,32 if V13 else 28)
        header=bytearray(config[:9])
        mutations={"bad_len":(0,8),"bad_kind":(1,4),"zero":(5,0),"small":(2,11),
                   "changed":(2,119),"wrong_attr":(7,0),"many":(4,255)}
        if s in mutations:
            index,v=mutations[s]
            header[index]=v
        if s=="new_ncm":
            # Synthetic variant, never treated as an observation on the actual phone.
            header[5]=7
            self.interfaces[2,0]=bytes([9,4,2,0,1,2,13,0,0])
        u.mem_write(SCRATCH+512,words(width)+bytes(header)+b"\xff"*19)
        bound=0
        if V14:
            active_addr=SCRATCH+512+32*(config[5]-1)
            for j,data in enumerate(rawdata()):
                u.mem_write(SCRATCH+512+32*j,words(32)+data[:9]+b"\xff"*19)
            u.mem_write(active_addr,words(width)+bytes(header))
            if s=="partial_cache": self.write(SCRATCH+576,28)
            self.write(SCRATCH+280,0 if s=="no_cache" else SCRATCH+512)
            if s!="inactive": self.write(SCRATCH+284,active_addr)
            if s!="unbound":
                bound=SCRATCH+1280
                u.mem_write(bound,words(28)+self.interfaces[2 if config[5]==4 else 0,0])
        u.mem_write(MAPPING,blob+b"end!")
        result=SCRATCH+1024
        self.write(result,1)
        rc=self.call(self.attach,1234,SCRATCH,bound,0,result,0,0)
        assert not self.active and bytes(u.mem_read(result,4))==bytes(4)
        assert bytes(u.mem_read(MAPPING+SIZE,4))==b"end!"
        out=bytes(u.mem_read(MAPPING,SIZE))
        gate,step,api,device,cfg,status,count,cls,active,interfaces,total,net=struct.unpack_from("<12I",out)
        if V20 and self.io.follow:
            self.io.next_result(blob,out,rc)
            # A duplicate callback after two reports must not touch USB again.
            self.visited.clear()
            assert not self.call(self.attach,1234,SCRATCH,bound,0,result,0,0)
            assert "info" not in self.visited and bytes(u.mem_read(MAPPING,SIZE))==out
            return out
        if s in ("no_map","no_view") or blob[:4]!=words(OPEN) or blob[4:8]!=bytes(4):
            assert out==blob and not rc and "info" not in self.visited
            assert not set(self.visited)&{"bulk","desc","getmode"}
        else:
            expected={"bad_table":2,"bad_device":3,"no_info":3,"wrong_phone":4,"inactive":5,"bad_config":6}.get(s,1)
            if s in ("bad_len","bad_kind","zero","small","wrong_attr","many") or s=="car_size" and not V13:
                expected=6
            assert gate==DONE and status==expected and rc==(expected==1)
            if s=="car_size":
                assert (api,device,cfg,count)==(172,32,32,4)
                if not V13: assert (step,active,interfaces,total)==(3,0,0,0)
            if rc:
                if V16 or V19: self.io.verify(out)
                if V14:
                    size,kind,num,alt,cached=struct.unpack_from("<5I",out,268)
                    assert cached=={"no_cache":0,"legacy":0,"partial_cache":3,"changed":7}.get(s,15)
                    if s=="unbound": assert not (size or kind or num or alt)
                    else:
                        assert (size,kind,num,alt)==(28,{1:2,2:3,3:2,4:1}[active],2 if active==4 else 0,0)
                assert (active,interfaces,total,count)==(header[5],header[4],header[2],4)
                unavailable=s=="no_lookup" or (s=="changed" and not V15)
                unconfirmed=s in ("no_if","bad_if","misnumber","wrong_class","bad_type")
                assert net==(0 if V15 or active!=4 or unavailable else 2 if unconfirmed else 1)
                if V13:
                    assert struct.unpack_from("<4I",out,48)==(9,2,int(s not in ("changed","new_ncm")),int(not unavailable))
                    expected_ids=[] if unavailable else [(j,0) for j in range(interfaces)]
                    if net==1: expected_ids.extend([(2,1),(2,2)])
                    recheck=[(1,0)] if V16 and active==3 and s!="io_api" else []
                    assert self.queries==expected_ids+recheck
                    mask=0 if net!=1 or s=="no_eps" else 4 if s=="no_alt1" else 6
                    assert struct.unpack_from("<I",out,64)==(mask,)
                    for idx,(num,alt) in enumerate(expected_ids):
                        fields=struct.unpack_from("<10I",out,68+40*idx)
                        if s=="no_if" or s=="no_alt1" and alt==1: assert fields[1]==2
                        elif s=="bad_if": assert fields[1]==3
                        elif s in ("bad_type","misnumber"): assert fields[1]==4
                        elif s not in ("wrong_class","no_eps","io_nomux"):
                            assert fields[1:]==(1,*self.interfaces[num,alt][:8])
            else:
                assert "lookup" not in self.visited and not (net or active or total or interfaces)
        return out

class LiveModel(Swap):
    extra="RegQueryInfoKeyW RegCreateKeyExW RegSetValueExW RegDeleteKeyW RegDeleteValueW".split()
    if V20: extra+=["InterlockedCompareExchange"]
    if V40: extra+="CryptAcquireContextW CryptReleaseContext CryptGenRandom CryptProtectData CryptUnprotectData".split()
    if V15: extra+="WSAStartup WSACleanup socket closesocket WSAGetLastError".split()
    temp=rf"\Temp\{HELPER}.EXE"
    def __init__(self,scenario,child):
        super().__init__(scenario,child)
        self.gate_size=20 if V18 else 12
        self.legacy={}
        if V17 and not child:
            for name in ["CPUSB10"]+[f"IPRUN{j}" for j in range(12,24 if V630 else min(VERSION,35))]+(["IPRUN38"] if V39 else [])+(["IPRUN39","IPRUN40"] if V44 else ["IPRUN39"] if V40 else []):
                path=rf"\Temp\{name}.EXE"
                self.legacy[path]=(ROOT/f".build/{name}.EXE").read_bytes()
            if scenario.startswith("old_"):
                self.files.update(self.legacy)
                if scenario in ("old_mixed","old_mixstart"):
                    self.files[r"\Temp\IPRUN13.EXE"]+=b"x"
                    self.files[r"\Temp\IPRUN14.EXE"]=b"other"
                self.files[r"\Temp\other.exe"]=b"unrelated"
        self.expected=KEYS
        self.stamp=STAMP
        self.second=False
        if scenario=="restore_b": self.expected,self.stamp=keys_for("6_1_1"),STAMP_B
        self.image=getattr(self, "test_helper_path", ROOT/".build"/(HELPER+".EXE")).read_bytes()
        self.dll=(DRIVER_IMAGE or ROOT/f".build/IPUSB{VERSION}.DLL").read_bytes()
        if child or scenario in ("reuse","cleanup","restore","restore5","restore_b","foreign","stale_other","restore_cancel","half"):
            self.files.update({self.temp:self.image,DLL:self.dll})
        if scenario=="wrong_dll": self.files[DLL]=b"foreign"
        if scenario=="existing": self.files[USB+REPORT+"01.TXT"]=b"old"
        self.keys={LOAD:{},LOAD+r"\Default":{}}
        self.wsa=self.sock=False
        if scenario=="ncm_rule": self.keys[LOAD+r"\Default\Default\2_13_0"]={}
        if scenario in ("foreign","late"): self.keys[TOP]={"Other":(1,b"value")}
        if scenario in ("restore","restore5","restore_b","stale_other","restore_cancel","half"):
            self.keys.update({key:{OWNER:(3,self.stamp)} for key in self.expected})
            if V15: self.keys[self.expected[2]][PREF]=(4,words((6 if VERSION in (644,645) else 5) if scenario=="restore5" else 3))
            if scenario!="half": self.keys[self.expected[-1]]["DLL"]=(1,PATHDATA if scenario!="stale_other" else b"foreign")
        self.regfiles={}
        self.tempfiles={}
        self.writes=[]
        self.activated=False
        self.snap_started=False
        self.clicked=False
    def bind(self,cpu):
        super().bind(cpu)
        cpu.mem_map(SNAP,4096)
        self.u=cpu
        if V18 and self.child: cpu.mem_write(GATE+12,words(3,1))
        if self.scenario=="busy_map": cpu.mem_write(SNAP,words(42))
        if self.child and self.scenario!="standalone": cpu.mem_write(GATE,words(0x4350365B if V636 else 0x4350365A if V635 else 0x43503659 if V634 else 0x43503655 if V630 else 0x43503434 if V44 else 0x43503430 if V40 else 0x43503339 if V39 else 0x43503338 if V38 else 0x43503334 if V34 else 0x43503333 if V33 else 0x43503332 if V32 else 0x43503331 if V31 else 0x43503330 if V30 else 0x43503239 if V29 else 0x43503238 if V28 else 0x43503237 if V27 else 0x43503236 if V26 else 0x43503235 if V25 else 0x43503234 if V24 else 0x43503233 if V23 else 0x43503232 if V22 else 0x43503231 if V21 else 0x43503230 if V20 else 0x43503132+VERSION-12))
    def result(self,cpu):
        if V18: self.cleanup_counts=struct.unpack("<II",cpu.mem_read(GATE+12,8))
        assert not self.tempfiles and not self.regfiles
        assert not self.wsa and not self.sock and not self.libs
        assert LOAD+r"\Default" in self.keys
        return super().result(cpu)
    def intercepts(self,call):
        if V15 and call in ("GetFileAttributesW","LoadLibraryW","FreeLibrary"): return True
        return super().intercepts(call) or call in self.extra or call in ("RegOpenKeyExW","RegEnumKeyExW","RegQueryValueExW","RegCloseKey")
    def schedule(self):
        self.steps+=1
        assert self.steps<50
        visible=[o[3] for o in self.ops if o[0]=="text"]
        self.views.append(" | ".join(visible))
        s=self.scenario
        sd=getattr(self, "sd_card", False)
        if ("保留 SD 卡，USB 口留空" if sd else "现在可拔 U 盘") in visible:
            assert self.detached and self.handles=={63,GATE} and not self.writes and not self.tempfiles
            if s=="cancel": self.tap(333,430); return
            if s=="early" and self.steps==1: self.tap(360,305); return
            self.where="empty"
            if sd:
                assert "56" not in self.reg and "41" in self.reg
                assert "USB 已空，开始准备" in visible and self.files[ID]==self.marker
            else:
                self.reg.remove("56")
            if s=="race": self.keys[TOP]={"Other":(1,b"value")}
        elif "现在接入已解锁的 iPhone" in visible:
            if V15:
                assert self.keys[KEYS[2]][PREF]==(4,words(3))
                if s=="pref_altered": self.keys[KEYS[2]][PREF]=(4,words(1))
            assert self.timer and self.keys[self.expected[-1]]=={OWNER:(3,self.stamp),"DLL":(1,PATHDATA)}
            assert self.files[DLL]==self.dll and self.keys[TOP][OWNER]==(3,self.stamp)
            self.where="phone"
            self.activated=True
            if s=="stop": self.tap(360,430); return
            if s=="close": self.events.append((16,0,0)); return
            if s=="force_destroy":
                self.timer=False; self.events.append((2,0,0)); return
            if s=="timeout" or (s.startswith("ab_") and not self.second):
                self.tick+=25001 if V14 else 45001
                if s=="ab_partial": self.u.mem_write(SNAP+4,words(1))
            else:
                self.tick+=1100
                if s=="extra_key": self.keys[self.expected[-1]+r"\Other"]={}
                driver=Callback("cfg1" if self.second else s,0x81000000)
                v=driver.observe(bytes(self.u.mem_read(SNAP,SIZE)))
                if V21 and driver.io.pref:
                    self.pending21=v
                    v=driver.io.pref
                self.u.mem_write(SNAP,v)
            self.events.append((0x113,2,0))
            return
        elif V21 and "正在检测，请保持连接" in visible:
            assert self.pending21 and self.timer
            pending=bytearray(self.pending21)
            self.pending21=None
            stage,error=struct.unpack("<II",self.u.mem_read(SNAP+1408,8))
            assert stage==(3 if s=="io_sw_preferr" else 2),(s,stage,error)
            assert self.keys[KEYS[2]][PREF]==(4,words(3 if error else (6 if VERSION in (644,645) else 5)))
            assert pending[1408:1412]==words(stage)
            pending[1412:1416]=words(error)
            self.u.mem_write(SNAP,bytes(pending))
            self.tick+=500
            self.events.append((0x113,2,0))
            return
        elif V22 and s.startswith("io_sw_time") and self.timer:
            from driver.iphone.mock23 import step
            step(self,Callback,SNAP,SIZE,V23)
            return
        elif V20 and "等待手机自动重连" in visible:
            assert self.activated and self.timer and not self.second
            self.second=True
            if s=="io_sw_stop": self.tap(360,430); return
            if s in ("io_sw_noattach","io_sw_wait","io_sw_fail","io_sw_short"):
                self.tick+=20500 if V23 else 12500
            else:
                kind={"io_sw_same":"io_post_same","io_sw_badunion":"io_post_badunion",
                      "io_sw_noid":"io_post_wrong"}.get(s,"io_post")
                if V21 and s.startswith(("io_sw_rx","io_sw_ntb","io_sw_badcfg","io_sw_nochange","io_sw_iad","io_sw_adj")):
                    kind=s.replace("io_sw_","io_post_")
                v=Callback(kind,0x81000000).observe(bytes(self.u.mem_read(SNAP,SIZE)))
                self.u.mem_write(SNAP,v)
            self.events.append((0x113,2,0))
            return
        elif "未收到网络回调，先拔手机" in visible:
            assert V14 and not self.second and not self.timer and not self.tempfiles
            assert TOP not in self.keys and DLL in self.files and self.handles=={GATE,63}
            assert s not in ("ab_partial","ab_cleanup")
            if s=="ab_skip": self.tap(330,430); return
            if s=="ab_fast" and not self.clicked:
                self.clicked=True; self.tap(350,305);return
            self.tick+=5100
            self.where="empty"
            self.second=True
            self.expected,self.stamp=keys_for("6_1_1"),STAMP_B
            self.u.mem_write(SNAP,bytes(SIZE))
            if s=="ab_busy": self.u.mem_write(SNAP,words(42))
        elif ("拔下手机，保留 SD 卡" if sd else "拔下手机，插回原 U 盘") in visible:
            if sd:
                assert "保存报告到 SD 卡" in visible and "41" in self.reg
            assert not self.timer
            if s not in ("delete_fail","delete_value_fail","extra_key","race","top_race","branch_race","info_fail","ab_cleanup","pref_altered","pref_delete","pref_conflict"):
                assert TOP not in self.keys, self.keys
            self.where="restored"
            self.retries+=1
            if not sd or s=="wrong_disk":
                self.files[ID]=b"other" if self.retries==1 and s=="wrong_disk" else self.marker
            else:
                assert self.files[ID]==self.marker
            if self.retries>1 and s in ("readonly","short","bad_readback","flush_error"):
                self.tap(350,430); return
        elif "报告已保存并核对" in visible:
            self.tap(380,430); return
        else: raise AssertionError(visible)
        self.tap(400,320)
    def registry(self,call,u,args,readstr,uint):
        a,b,c,d,e,f,g=args
        s=self.scenario
        stack=u.reg_read(UC_ARM_REG_SP)
        h,i=struct.unpack("<2I",u.mem_read(stack+12,8))
        base=None if a==0x80000002 else self.regfiles[a]
        if call in ("RegOpenKeyExW","RegCreateKeyExW"):
            key=readstr(b) if not base else base+"\\"+readstr(b)
            if call=="RegCreateKeyExW":
                assert self.child and self.timer and self.where=="empty"
                assert (c,d,e,f,g)==(0,0,1,0,0) and key in self.expected
                if s=="create"+str(self.expected.index(key)): return 5
                if s=="top_race" and key==TOP: self.keys[key]={"other":(1,b"other")}
                if s=="branch_race" and key==self.expected[2]: self.keys[key]={}
                uint(i,2 if key in self.keys else 1)
                self.keys.setdefault(key,{})
                self.writes.append(key)
                e=h
            elif key==r"Drivers\Active" or base==r"Drivers\Active": pass
            elif key not in self.keys: return 2
            fd=400
            while fd in self.regfiles: fd+=1
            self.regfiles[fd]=key
            uint(e,fd)
        elif call=="RegCloseKey": del self.regfiles[a]
        elif call=="RegEnumKeyExW":
            assert base==r"Drivers\Active"
            if b>=len(self.reg): return 259
            u.mem_write(c,output(self.reg[b]));uint(d,len(self.reg[b]))
        elif call=="RegQueryValueExW":
            name=readstr(b)
            if base.startswith("Drivers\\Active\\"):
                v=self.hw["active"][base.split("\\")[-1]].get(name)
                if v is None: return 2
                kind,val=1,output(v)
            elif name in self.keys[base]: kind,val=self.keys[base][name]
            else: return 2
            if len(val)>int.from_bytes(u.mem_read(f,4),"little"): return 234
            u.mem_write(e,val);uint(d,kind);uint(f,len(val))
        elif call=="RegSetValueExW":
            assert self.timer and self.child
            if V21 and self.where=="phone":
                pref_next=6 if VERSION in (644,645) else 5
                assert readstr(b)==PREF and base==KEYS[2] and d==4 and f==4 and bytes(u.mem_read(e,f))==words(pref_next)
                assert self.keys[base][PREF]==(4,words(3))
                assert self.keys[KEYS[3]]["DLL"]==(1,PATHDATA)
                if s=="io_sw_preferr": return 5
                self.keys[base][PREF]=(4,words(pref_next))
                return 0
            assert self.where=="empty"
            name=readstr(b)
            data=bytes(u.mem_read(e,f))
            assert name not in self.keys[base]
            if name==OWNER:
                assert base in self.expected and d==3 and data==self.stamp
                if s=="stamp_fail"+str(self.expected.index(base)): return 5
                if s=="pref_conflict" and base==KEYS[2]: self.keys[base][PREF]=(4,words(3))
            elif V15 and name==PREF:
                assert base==KEYS[2] and d==4 and data==words(3) and KEYS[3] not in self.keys
                if s=="pref_denied": return 5
            else:
                assert base==self.expected[-1] and name=="DLL" and d==1 and data==PATHDATA
                if s=="set_fail": return 5
            self.keys[base][name]=(d,data)
        elif call=="RegDeleteValueW":
            if V15 and readstr(b)==PREF:
                assert base==KEYS[2] and self.keys[base][PREF] in ([(4,words(3)),(4,words(6 if VERSION in (644,645) else 5))] if V21 else [(4,words(3))]) and s!="pref_conflict"
                if s=="pref_delete": return 5
                del self.keys[base][PREF]
                return 0
            assert readstr(b)=="DLL" and base==self.expected[-1] and self.keys[base]["DLL"]==(1,PATHDATA)
            if s=="delete_value_fail": return 5
            del self.keys[base]["DLL"]
        elif call=="RegQueryInfoKeyW":
            assert base in self.expected or base==LOAD
            if s=="info_fail" and base!=LOAD or s=="preflight_fail": return 5
            uint(e,sum(k.rpartition("\\")[0]==base for k in self.keys))
            uint(h,len(self.keys[base]))
        elif call=="RegDeleteKeyW":
            k=base+"\\"+readstr(b)
            assert k in self.expected and not any(v.startswith(k+"\\") for v in self.keys)
            assert self.keys[k]=={} and s.startswith("stamp_fail") or self.keys[k]=={OWNER:(3,self.stamp)}
            if s in ("delete_fail","ab_cleanup"): return 5
            del self.keys[k]
        else: raise AssertionError(call)
        return 0

    def run(self,call,u,args,readstr,uint):
        a,b,c,d,e,f,g=args
        s=self.scenario
        if call=="InterlockedCompareExchange" and V20:
            from driver.iphone.mock20 import exchange
            assert (a in (SNAP+4,SNAP+568) and (b,c)==(0xffffffff,0)) or (V21 and a==SNAP+1408 and c==1 and b in (2,3))
            if V23 and a==SNAP+568 and getattr(self,"just_claimed",None):
                u.mem_write(SNAP,self.just_claimed)
                self.just_claimed=None
            return exchange(u,a,b,c)
        if call.startswith("Reg") and call!="RegisterClassW":
            return self.registry(call,u,args,readstr,uint)
        if V15:
            if call=="GetFileAttributesW":
                assert self.where=="usb" and self.child
                path=readstr(a)
                assert path in (r"\Windows\usbcdcncm.dll",r"\Windows\UsbCdcDriver.dll",r"\Windows\tcpip6.dll") or V40 and path in (r"\Windows\crypt32.dll",r"\Windows\secur32.dll",r"\Windows\schannel.dll")
                if path.endswith("usbcdcncm.dll") and s!="ncm_rule": self.err=2; return 0xffffffff
                return 128
            if call=="LoadLibraryW":
                assert self.where=="usb" and readstr(a)==r"\Windows\ws2.dll"
                if s=="no_ws": self.err=126;return 0
                self.libs.add(430);return 430
            if call=="FreeLibrary":
                assert not self.wsa and not self.sock and a==430
                self.libs.remove(a);return 1
            if call=="WSAStartup":
                assert a==0x202 and not self.wsa
                if s=="wsa_fail": return 10091
                self.wsa=True;return 0
            if call=="socket":
                assert self.wsa and (a,b,c)==(23,2,17)
                if s=="ipv6_fail": return 0xffffffff
                self.sock=True;return 218
            if call=="WSAGetLastError": return 10047
            if call=="closesocket":
                assert a==218 and self.sock
                self.sock=False;return 0
            if call=="WSACleanup":
                assert self.wsa and not self.sock
                self.wsa=False;return 0
        if call=="MessageBoxW":
            self.messages.append(readstr(b))
            if V20 and d==0x40104:
                assert "一次 USB 模式 4" in readstr(b)
                if V630:
                    assert all(word in readstr(b) for word in ('接口 5', '30 秒', '不配对', '不启动 CarPlay'))
                if V39: assert ("设备公钥" if V40 else "QueryType") in readstr(b) and "不配对" in readstr(b)
                if V25: assert ("最多三条 IPv6 邻居请求" if V38 else "最多两条 IPv6 邻居请求") in readstr(b)
                return 7 if s=="old_nochange" else 6
            if d==0x40203: return 7 if s=="cleanup" or s in ("old_all","old_mixed") else 2 if s in ("decline","old_cancel") else 6
            return 2 if s=="restore_cancel" else 1
        if call=="CreateFileMappingW" and e==SIZE:
            assert readstr(f)==NAME and self.where=="empty"
            if s=="map_fail": return 0
            self.handles.add(65);return 65
        if call=="MapViewOfFile" and a==65:
            assert e==SIZE
            self.handles.add(SNAP);return SNAP
        if call=="SetTimer" and b==2 and s=="timer_fail": return 0
        if call=="DeleteFileW":
            path=readstr(a)
            if path in self.legacy:
                assert self.files[path]==self.legacy[path] and TOP not in self.keys
                if s in ("old_mixed","old_mixstart") and path==r"\Temp\IPRUN16.EXE": return 0
                del self.files[path]
                return 1
            assert path in (DLL,self.temp) and TOP not in self.keys
            assert self.files[path]==(self.dll if path==DLL else self.image)
            if s=="locked": return 0
            del self.files[path];return 1
        if call=="CreateFileW" and (readstr(a) in (DLL,self.temp) or readstr(a) in self.legacy):
            path=readstr(a)
            if e==1:
                assert not self.child and b==0x40000000 and c==0
                if path in self.files or s=="temp_denied": self.err=80; return 0xffffffff
                self.files[path]=b""
            else:
                assert (b,c,e)==(0x80000000,1,3)
                if path not in self.files: self.err=2;return 0xffffffff
            fd=96
            while fd in self.tempfiles: fd+=1
            self.tempfiles[fd]=(path,0)
            return fd
        if a in self.tempfiles:
            path,pos=self.tempfiles[a]
            if call=="ReadFile":
                v=self.files[path][pos:pos+c]
                if v: u.mem_write(b,v)
                self.tempfiles[a]=(path,pos+len(v));uint(d,len(v))
                return 1
            if call=="WriteFile":
                assert not self.child and self.files[path]==b""
                v=bytes(u.mem_read(b,c))
                assert v==(self.dll if path==DLL else self.image)
                self.files[path]=v; uint(d,c)
                return 1
            if call=="CloseHandle": del self.tempfiles[a];return 1
        if call=="CreateFileW" and e==1:
            path=readstr(a)
            assert self.where=="restored" and path.startswith(USB+REPORT) and self.files[ID]==self.marker
            if path in self.files: self.err=80; return 0xffffffff
            if s=="readonly": self.err=5;return 0xffffffff
            self.fd=path;self.pos=0;self.handles.add(42);self.saves.append(path);self.files[path]=b""
            return 42
        return super().run(call,u,args,readstr,uint)

def check(case,base,child):
    w=LiveModel(case,child)
    msg,out,names=execute(HELPER if child else LAUNCH,case,base,w)
    if not child:
        assert not w.writes and not names
        if case.startswith("old_"):
            assert w.files[r"\Temp\other.exe"]==b"unrelated"
            left=set(w.legacy)&set(w.files)
            n=len(w.legacy)
            if case=="old_all": assert not left and f"已删除 {n} 个，未确认 0 个" in msg
            if case=="old_mixed":
                assert left=={rf"\Temp\IPRUN{i}.EXE" for i in (13,14,16)}
                assert f"已删除 {n-3} 个，未确认 3 个" in msg
            if case=="old_mixstart":
                assert len(left)==3 and w.cleanup_counts==(n-3,3)
            if case in ("old_cancel","old_nochange"):
                assert len(left)==n and w.cleanup_counts==(0,0)
            if case=="old_yes":
                if V18: assert not left and w.cleanup_counts==(n,0)
                else: assert len(left)==6
        if V17 and case=="cleanup": assert "已删除 0 个，未确认 0 个" in msg
        assert w.started==(case in ("normal","old_yes","old_mixstart","reuse","fallback_pid","no_ack","crash"))
        if case in ("cleanup","restore","restore5","restore_b","half"): assert TOP not in w.keys and not (DLL in w.files or w.temp in w.files)
        if case in ("foreign","stale_other","restore_cancel"): assert TOP in w.keys and DLL in w.files
        if case=="wrong_dll": assert w.files[DLL]==b"foreign"
        if case=="occupied": assert w.files[w.temp]==b"unrelated"
        return
    if case in ("standalone","wrongdir","bad_ack","dead","parent_busy","cancel","late","bad_marker","force_destroy"):
        assert not names and (not w.writes or case=="force_destroy")
        if case=="force_destroy": assert TOP not in w.keys
        return
    if case in ("readonly","short","bad_readback","flush_error"):
        assert TOP not in w.keys and "报告已保存" not in msg
        return
    assert len(out)==1 and out[0].endswith("[END]\r\n") and "报告已保存并核对" in msg
    log=out[0]
    assert names==[USB+REPORT+("02.TXT" if case=="existing" else "01.TXT")]
    if case in ("delete_fail","extra_key","delete_value_fail","race","top_race","branch_race","info_fail","ab_cleanup","pref_conflict","pref_delete","pref_altered"):
        assert TOP in w.keys and "RuleAbsent=0" in log and "未确认撤销" in msg
        if case in ("delete_fail","extra_key","info_fail"): assert "DLL" not in w.keys[KEYS[-1]]
    else:
        assert TOP not in w.keys and "RuleAbsent=1" in log
        assert (DLL in w.files)==(case in ("locked","wrong_dll"))
        if case=="wrong_dll": assert w.files[DLL]==b"foreign"
    if V14:
        assert log.count("[A 255_253_1]")==1
        assert log.count("[B 6_1_1]")==int(w.second)
        if case in ("ab_match","ab_fast"):
            assert w.second and "active=1" in log and "照片接口对照成功" in msg
            assert log.count("RuleAbsent=1")==2 and "boundKind=2" in log and "cachedHeaderMask=15" in log
            assert w.writes==KEYS+keys_for("6_1_1")
            return
        if case=="ab_busy": assert w.second and w.writes==KEYS and "Finish=busy" in log; return
        if case in ("ab_skip","ab_partial","ab_cleanup"):
            assert not w.second and w.writes==KEYS
            return
        if case=="timeout": assert w.second and log.count("Finish=timeout")==2
        if case=="cfg4": assert "boundKind=1" in log and not w.second
    if case=="branch_race": assert w.keys[KEYS[2]]=={}
    if case=="preflight_fail": assert not w.writes
    if V15:
        assert ("CEProbe 4.4" if V44 else "CEProbe 4.0" if V40 else "CEProbe 3.9" if V39 else "CEProbe 3.8" if V38 else "CEProbe 3.4" if V34 else "CEProbe 3.3" if V33 else "CEProbe 3.2" if V32 else "CEProbe 3.1" if V31 else "CEProbe 3.0" if V30 else "CEProbe 2.9" if V29 else "CEProbe 2.8" if V28 else "CEProbe 2.7" if V27 else "CEProbe 2.6" if V26 else "CEProbe 2.5" if V25 else "CEProbe 2.4" if V24 else "CEProbe 2.3" if V23 else "CEProbe 2.2" if V22 else "CEProbe 2.1" if V21 else "CEProbe 2.0" if V20 else f"CEProbe 1.{VERSION-10}") in log
        assert {"no_ws":"ws2 load error=126","wsa_fail":"WSAStartup=10091",
                "ipv6_fail":"ipv6SocketError=10047"}.get(case,"ipv6Socket=1 close=0 cleanup=0") in log
        if case=="ncm_rule":
            assert "usbcdcncm.dll file=1" in log and "2_13_0 open=0" in log
        else: assert "usbcdcncm.dll error=2" in log
        if case in ("pref_conflict","pref_delete","pref_altered"):
            assert w.keys[KEYS[2]][PREF]==(4,words(1 if case=="pref_altered" else 3))
            assert KEYS[3] not in w.keys
            return
        if case=="pref_denied":
            assert not w.activated and "registrationStep=9 error=5" in log
            return
        if w.activated: assert "preferred=3 preferenceVerified=1" in log
        if case=="cfg1": assert "mux=0 ncm=0 ipheth=0" in log and ("条件不符" if V20 else "当前各配置均未见" if V19 else "条件不符" if V16 else "仍是配置 1") in msg
        if case=="cfg3": assert "mux=1 ncm=0 ipheth=0" in log and ("已确认手机公钥格式" if "CEProbe 4.0" in log else "手机控制查询成功" if V39 else "收到 USBMUX 版本" if V28 else "收到标有 IPv6" if V22 else "已读两组 NCM 参数" if V21 else "再次回调，发现 NCM" if V20 else "当前各配置均未见" if V19 else "已确认 iPhone 控制服务" if V18 else "控制端口已回应" if V17 else "收到 USBMUX v2" if V16 else "配置 3，发现 USBMUX") in msg
        if case=="cfg4": assert "mux=1 ncm=0 ipheth=1" in log
        if case=="new_ncm": assert "active=7" in log and "mux=1 ncm=1 ipheth=0" in log and ("发现 NCM 接口标识" if V19 else "条件不符" if V16 else "USBMUX 和 NCM") in msg
        if case=="no_if": assert "allDefaultIF=0" in log and "mux=0 ncm=0" in log
        if V19:
            assert "oldRemoved=3 oldUnconfirmed=1" in log
            assert ("QueryType" in log)==(V39 and not V40) and ("No forced USB reset" if V20 else "No USB mode switch") in log
            if V20:
                if case in ("cfg3","io_sw_overlap","io_sw_lost"):
                    assert "transition=1 " in log and "nextCallback=1 nextStatus=1 nextConfigs=6" in log
                    if V21:
                        assert "nextActive=5" in log and "wrote5=1" in log
                        assert ("已确认手机公钥格式" if "CEProbe 4.0" in log else "手机控制查询成功" if V39 else "收到 USBMUX 版本" if V28 else "收到标有 IPv6" if V22 else "已读两组 NCM 参数") in msg and "ntbIF=2 result=1 bytes=28" in log
                        if V22:
                            assert "rxIF=3 result=1 stage=5 before=0 active=1 opened=1" in log
                            assert log.count("restore=1 after=0")==2 and "ipv6=1" in log
                        assert "ntbIF=4 result=1 bytes=28" in log and ("outMaxBytes=32764" if V22 else "outMaxBytes=32768") in log
                    else:
                        assert "ctrlIF=3 notify=135 dataIF=4 alt=1 in=136 out=9" in log
                        assert "发现 NCM" in msg
                if V22 and case.startswith("io_sw_time"):
                    from driver.iphone.mock23 import verify
                    verify(case.removeprefix("io_sw_time"),log,msg,V23)
                if V26 and case.startswith("io_sw_rxdns"):
                    from driver.iphone.mock26 import check_dns
                    check_dns(case,log,msg)
                if V25 and case.startswith("io_sw_rxnd"):
                    from driver.iphone.mock25 import check_nd
                    check_nd(case,log,msg)
                if V24 and case.startswith("io_sw_rxip"):
                    from driver.iphone.mock24 import check_ip
                    check_ip(case,log,msg)
                if V39 and case.startswith("io_sw_rx"):
                    from driver.iphone.mock39 import check_wired
                    check_wired(case,log,msg)
                if V22 and case.startswith("io_sw_rx"):
                    from driver.iphone.mock22 import check_report
                    check_report(case,log,msg)
                if case=="io_sw_badunion": assert "unionIndex=" not in log and ("association=0" in log if V21 else "发现 NCM" in msg)
                if case in ("io_sw_preferr","io_sw_preftime"):
                    assert "偏好未确认" in msg and "transition=0" in log
                if case=="io_sw_nochange": assert "nextActive=3" in log and "ntbIF=2 result=0" in log
                if case=="io_sw_ntbfail": assert "已读一组" in msg and "ntbIF=4 result=7" in log
                if case in ("io_sw_ntbsize","io_sw_ntbshort","io_sw_ntbwait","io_sw_badcfg"):
                    assert "参数未确认" in msg
                if V23 and case=="io_sw_noattach": assert "stopSource=secondWait " in log
                if V23 and case=="io_sw_rxidle": assert log.count("inMs=1200 ")==2
                if V23 and case=="io_sw_rxstop": assert "secondStop=1" in log
                if V23 and case=="stop": assert "stopSource=button " in log
                if V23 and case=="close": assert "stopSource=close " in log
                if V23 and case=="timeout": assert "stopSource=firstWait " in log
                if case=="io_sw_noattach": assert "未收到再次回调" in msg and "nextCallback=0" in log
                if case=="io_sw_reject": assert "非零" in msg and "reply=1" in log
                if case=="io_sw_same": assert "仍未发现 NCM" in msg and "nextConfigs=4" in log
                if case in ("io_sw_changed","io_sw_nomode"): assert "transition=0" in log and "条件不符" in msg
            if case=="cfg3" and not V20:
                assert "scan=1 " in log and "modeReply=3,3,3,0" in log and log.count("cfgIndex=")==4
                assert "iphethBulk=1" in log and "ncmControl=1" not in log
            if case=="io_ncm": assert "ncmControl=1 cdcDataBulk=1" in log and "发现 NCM 接口标识" in msg
            if case=="io_getfail": assert "模式查询未完成" in msg and "modeReply=" not in log
            if case=="io_short": assert "配置读取未完成" in msg
            if case=="io_abort": assert "释放有异常" in msg
        if V16:
            assert "No USB transfers requested" not in log
            if V18:
                assert "oldRemoved=3 oldUnconfirmed=1" in log
                assert "No application requests" not in log and "com.apple.mobile.lockdown" not in log
                if case=="cfg3": assert "query=1 " in log and "closeSent=1" in log
                if case=="io_qerror": assert "query=6 " in log and "手机返回错误" in msg
                if case=="io_qtimeout": assert "query=3 " in log and "服务查询超时" in msg
            if V17:
                assert "No pairing, SETUP" not in log
                if case=="cfg3": assert f"link=1 stage=5 io=0 linkTx={89 if V18 else 125} linkRx=36" in log
                if case=="io_refused": assert "link=6" in log and "手机拒绝连接" in msg
                if case=="io_linktime": assert "link=3" in log and "控制连接超时" in msg
            if case=="cfg3": assert "tx=20 rx=20" in log and "hello=1 " in log and "major=2 minor=0" in log
            if case=="io_rxwait": assert "hello=15 " in log and "接收超时" in msg
            if case=="io_close": assert "ioCleanup=8" in log and "释放有异常" in msg
            if case=="io_pending": assert "ioCleanup=27" in log and "释放有异常" in msg
            if case=="io_unplug": assert "hello=16 " in log and "tx=20 rx=0" in log and "未确认版本回复" in msg
    if case.startswith(("create","stamp_fail")) or case in ("set_fail","preflight_fail","timer_fail","wrong_dll","map_fail","busy_map","race","top_race","branch_race"):
        assert not w.activated and " armed=0" in log
    elif case in ("stop","close","timeout"):
        assert "complete=0" in log and "未收到完整回调" in msg
    else:
        assert "complete=1" in log and w.activated and " armed=1" in log
        if case.startswith("cfg"): assert "active="+case[-1] in log
        if case=="cfg4" and not V15:
            assert "netCheck=1" in log and "已确认网络接口标识" in msg
            if V13:
                assert "configBytes=32" in log and "twoEndpointAltMask=6" in log
                assert log.count("queryIF=")==5 and log.count("class=255 sub=253 proto=1 endpoints=2")==2
        if V13 and case=="cfg1": assert "queryIF=0" in log and "class=6 sub=1 proto=1 endpoints=3" in log
        if case=="wrong_phone": assert "status=4" in log and "读取未完成" in msg

def tests():
    extra="legacy if32 bad_if no_lookup misnumber wrong_class bad_type no_eps no_alt1 bad_len bad_kind zero small changed wrong_attr many" if V13 else ""
    if V14: extra+=" unbound partial_cache no_cache"
    if V15: extra+=" new_ncm"
    if V16:
        from driver.iphone.mock16 import RESULTS
        extra+=" "+" ".join(x for x in RESULTS if x.startswith("io_"))
    if V17 and not V19:
        from driver.iphone.mock17 import CASES
        extra+=" "+" ".join(CASES)
    if V19:
        from driver.iphone.mock19 import CASES
        extra+=" "+" ".join(x for x in CASES if x.startswith("io_"))
    elif V18:
        from driver.iphone.mock18 import QCASES
        extra+=" "+" ".join(QCASES)
    if V20:
        from driver.iphone.mock20 import TRIALS
        if V21:
            from driver.iphone.mock21 import MORE
            TRIALS+=" "+MORE
        if V22:
            from driver.iphone.mock22 import TESTS
            TRIALS+=" "+TESTS
            if V39:
                from driver.iphone.mock39 import SCENARIOS
                TRIALS+=" "+SCENARIOS
                if V44:
                    from driver.iphone.mock44 import SPECIAL
                    TRIALS+=" "+" ".join("io_sw_rxwc"+k for k in SPECIAL)
                if V40:
                    from driver.iphone.mock40 import SPECIAL
                    TRIALS+=" "+" ".join("io_sw_rxwc"+k for k in SPECIAL)
        extra+=" "+TRIALS
    for base in (0x10000000,0x81000000):
        for s in ("cfg1 cfg2 cfg3 cfg4 bad_table bad_device bad_config wrong_phone inactive no_if no_info no_map no_view car_size "+extra).split():
            callback=Callback(s,base)
            callback.observe(words(OPEN)+bytes(SIZE-4))
            callback.observe(bytes(SIZE))
            callback.observe(words(OPEN,1)+bytes(SIZE-8))
        print("PASS DLL",hex(base))
    for base in (0x10000,0x50000):
        for child,cases in [(False,"normal decline reuse cleanup restore restore_cancel half stale_other foreign wrong_dll occupied temp_denied wrongdir bad_marker fallback_pid no_ack crash"),
            (True,"cfg1 cfg2 cfg3 cfg4 bad_config wrong_phone inactive no_if no_info locked wrong_disk existing timer_fail timeout stop close force_destroy early cancel map_fail busy_map wrong_dll wrongdir bad_ack standalone dead parent_busy bad_marker late race top_race branch_race create0 create1 create2 create3 stamp_fail0 stamp_fail1 stamp_fail2 stamp_fail3 set_fail delete_fail delete_value_fail info_fail preflight_fail extra_key readonly short bad_readback flush_error")]:
            if V14: cases+=(" ab_skip ab_partial ab_cleanup ab_busy ab_match ab_fast" if child else " restore_b")
            if V15 and child: cases+=" pref_denied pref_conflict pref_altered pref_delete new_ncm no_ws ipv6_fail ncm_rule wsa_fail"
            if V16 and child: cases+=" io_rxwait io_stop io_close io_v1 io_epaddr io_protocol io_txwait io_unplug io_pending"
            if V19 and child: cases+=" io_ncm io_getfail io_modewait io_cancel io_short io_abort io_changed io_mode5"
            elif V17: cases+=(" io_linktime io_refused io_split io_endfail io_linkstop" if child else " old_all old_mixed old_yes")
            if V18 and not child: cases+=" old_mixstart old_cancel"
            if V18 and child and not V19: cases+=" io_qerror io_qtimeout io_qsplit io_qbinary io_qwrong io_qstop"
            if V20: cases+=" "+TRIALS if child else " old_nochange"
            if V26 and child:
                from driver.iphone.mock26 import TESTS26
                cases+=" "+TESTS26
                if V28: cases+=" io_sw_rxcomboBad io_sw_rxcomboShort io_sw_rxcomboWait io_sw_rxcomboOut io_sw_rxcomboEP"
                if V27: cases+=" io_sw_rxdnsremote io_sw_rxdnsudp io_sw_rxdnsaddress io_sw_rxdnsunknown"
            if V25 and child:
                from driver.iphone.mock25 import TESTS25
                cases+=" "+TESTS25
                if V38: cases+=" io_sw_rxndretry io_sw_rxndslowctrl io_sw_rxndmismatch"
            if V24 and child:
                from driver.iphone.mock24 import TESTS24
                cases+=" "+TESTS24
            if V21 and not child: cases+=" restore5"
            if V22 and child: cases+=" io_sw_timelate"
            if V23 and child: cases+=" io_sw_timelimit io_sw_timeclaim io_sw_timetap io_sw_timeclose io_sw_timeesc io_sw_timestall"
            for s in cases.split():
                try: check(s,base,child)
                except Exception:
                    print("FAILED",s,hex(base),child,flush=True)
                    raise
            print("PASS","helper" if child else "launcher",hex(base),len(cases.split()),"cases")
if __name__=="__main__":
    if V636:
        from driver.iphone.mock636 import tests636
        tests636(sys.modules[__name__])
    elif V635:
        from driver.iphone.mock635 import tests635
        tests635(sys.modules[__name__])
    elif V634:
        from driver.iphone.mock634 import tests634
        tests634(sys.modules[__name__])
    elif V630:
        from driver.iphone.mock630 import tests630
        tests630(sys.modules[__name__])
    else: tests()

