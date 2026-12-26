"""Execute relocated WinCE PE and an in-memory Host19 mock. No hardware access."""
from pathlib import Path
import pefile
from struct import pack,unpack,unpack_from,pack_into
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
from net632.test_receiver import packet,tcp,ip,mac,local,remote,checksum
from driver.iphone.mock630 import block

REG=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
HOST=0x810000
END=0x800ff0

class Model:
    def __init__(self,base,*,image=None,station=mac,prime=True):
        # The timing fixture must observe boot before the first USB transfer.
        if image is None:
            image=Path(__file__).parent/'.build/net633/IPNET633.DLL'
        pe=pefile.PE(str(image))
        assert pe.OPTIONAL_HEADER.Subsystem==9 and pe.FILE_HEADER.Machine==0x1c0
        if base!=pe.OPTIONAL_HEADER.ImageBase:pe.relocate_image(base)
        self.exports={s.name.decode():base+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        u=self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        u.mem_map(base,pe.OPTIONAL_HEADER.SizeOfImage)
        u.mem_write(base,pe.get_memory_mapped_image())
        u.mem_map(0x800000,0x40000)
        self.apis={}
        for i,item in enumerate(pe.DIRECTORY_ENTRY_IMPORT[0].imports):
            stub=0x800100+4*i
            self.apis[stub]=item.name.decode()
            u.mem_write(item.address,pack('<I',stub))
        for i in (29,32,33,35,36):
            stub=0x800200+4*i
            self.apis[stub]=i
            u.mem_write(HOST+i*4,pack('<I',stub))
        u.hook_add(UC_HOOK_CODE,self.hook,begin=0x800100,end=0x800400)
        self.pending=None
        self.data=None
        self.sent=[]
        self.aborts=0
        self.released=0
        self.refuse=False
        self.short=False
        self.fail_release=False
        self.defer=False
        self.now=0xffffff00
        assert len(station)==6
        u.mem_write(HOST+256,station)
        assert self.call('boot',3,HOST+256)==4
        assert self.call('boot',5,HOST+256)==0
        if prime:
            self.step()
            self.drain()

    def hook(self,u,pc,size,user):
        name=self.apis[pc]
        a,b,c,d=[u.reg_read(r) for r in REG]
        ret=1
        if name=='memset':
            u.mem_write(a,bytes([b&255])*c);ret=a
        elif name=='memcmp':
            ret=int(u.mem_read(a,c)!=u.mem_read(b,c))
        elif name=='memcpy':
            u.mem_write(a,bytes(u.mem_read(b,c)));ret=a
        elif name==29:
            length,ptr,zero=unpack('<3I',u.mem_read(u.reg_read(UC_ARM_REG_SP),12))
            assert not self.pending and not (b or c or zero)
            assert (a,d) in ((5,0x380),(6,0x100))
            self.pending=(a,length,ptr)
            if a==6:
                self.data=bytes(u.mem_read(ptr,length))
                self.sent.append(self.data)
            ret=77
        else:
            assert a==77 and self.pending
            if name==32:ret=int(self.data is not None)
            elif name==33:
                port,n,ptr=self.pending
                assert len(self.data)<=n
                if port==5:u.mem_write(ptr,self.data)
                u.mem_write(b,pack('<I',len(self.data)-int(self.short and port==6)))
                u.mem_write(c,bytes(4))
            elif name==35:
                self.aborts+=1
                if self.refuse:ret=0
                elif not self.defer:self.data=b''
            elif name==36:
                assert self.data is not None
                if self.fail_release:ret=0
                else:
                    self.released+=1
                    self.pending=self.data=None
            else:raise AssertionError(name)
        u.reg_write(UC_ARM_REG_R0,ret)
        u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))

    def call(self,name,*args):
        u=self.u
        sp=0x83f000
        for r,v in zip(REG,args):u.reg_write(r,v)
        if len(args)>4:u.mem_write(sp,pack('<I',args[4]))
        u.reg_write(UC_ARM_REG_SP,sp)
        u.reg_write(UC_ARM_REG_LR,END)
        u.emu_start(self.exports[name],END,count=3000000)
        assert u.reg_read(UC_ARM_REG_PC)==END
        return unpack('<i',pack('<I',u.reg_read(UC_ARM_REG_R0)))[0]

    def step(self,dt=5,stop=0,want=0):
        self.now=(self.now+dt)&0xffffffff
        rc=self.call('pump633',HOST,5,6,self.now,stop)
        assert rc==want,(rc,want)

    def drain(self):
        for _ in range(12):
            if self.pending and self.pending[0]==5:break
            self.step()
        assert self.pending and self.pending[0]==5
        out,self.sent=self.sent,[]
        frames=[]
        for b in out:
            total=unpack_from('<H',b,8)[0]
            assert b[:4]==b'NCMH' and b[12:16]==b'NCM0'
            assert len(b)==total or (total%512==0 and len(b)==total+1 and b[-1]==0), (len(b),total)
            off,n=unpack_from('<HH',b,20)
            e=b[off:off+n]
            proto=e[20]
            pos=54
            if not proto:proto=e[54];pos+=8*(1+e[55])
            assert checksum(e[22:38],e[38:54],proto,e[pos:])==0
            frames.append((proto,e[pos:]))
        return frames

    def send(self,data):
        assert self.pending[0]==5
        self.data=data
        self.step()
        return self.drain()

    def stat(self,i):return self.call('stats633',i)

def run(base):
    m=Model(base)
    m.step(201,want=1)
    assert m.aborts==1 and not m.pending
    m.step(100)
    assert m.stat(8)>=301
    ns=packet(58,bytes([135])+bytes(7)+ip('fe80::ff:fe00:2')+bytes([1,1])+bytes.fromhex('020000000003'),
              ip('ff02::1:ff00:2'),bytes.fromhex('3333ff000002'))
    multi=block(ns[28:],tcp(100,0,2)[28:])
    bad=bytearray(multi)
    pack_into('<H',bad,24,len(bad))
    m.data=bytes(bad)
    m.step(want=-5)
    assert not m.stat(4) and not m.stat(5)
    m.step()
    assert m.stat(17)==0
    frames=m.send(bytes(multi))
    assert m.stat(17)==1
    assert any(t==58 and b[0]==136 for t,b in frames),frames
    syn,=[b for t,b in frames if t==6 and b[13]&18==18]
    seq,ack=unpack_from('>II',syn,4)
    assert ack==101 and m.stat(5) and not m.stat(0)
    m.send(tcp(101,seq+1,16))
    assert m.stat(0)==1
    data=tcp(101,seq+1,24,b'example')
    m.send(bytes(block(data[28:],data[28:])))
    assert m.stat(1)==7 and m.stat(17)==1
    fin,=[b for t,b in m.send(tcp(108,seq+1,17)) if t==6 and b[13]&1]
    assert unpack_from('>II',fin,4)==(seq+1,109)
    m.send(tcp(109,seq+2,16))
    assert m.stat(2)==1 and not m.stat(5)
    again=m.send(tcp(400,0,2))
    assert m.stat(17)==2
    seq2,=[unpack_from('>I',b,4)[0] for t,b in again if t==6 and b[13]&18==18]
    m.send(tcp(401,seq2+1,16))
    assert m.stat(5) and m.stat(0)==2
    m.refuse=True
    m.step(stop=1,want=-8)
    assert m.pending and m.stat(7)==1
    m.refuse=False
    m.step(stop=1,want=2)
    assert not m.pending and not any(m.stat(i) for i in (4,5,6)) and m.stat(7)==2
    d=Model(base)
    d.defer=True
    d.step(stop=1,want=-8)
    d.step(want=-8)
    assert d.aborts==1 and d.pending
    d.data=b''
    d.fail_release=True
    d.step(want=-9)
    assert d.pending and d.stat(7)==1
    d.fail_release=False
    d.step(want=2)
    assert not d.pending and d.stat(7)==2
    s=Model(base)
    s.short=True
    s.data=ns
    s.step()
    s.step(want=-4)
    assert not s.pending and s.stat(7)==2
    print(hex(base),'PASS: timer wrap, timeout, multi-frame NTB, NS/NA, handshake, duplicate, FIN, established unplug, deferred abort, release retry, short OUT')

def rules(base):
    m=Model(base)
    # A 512-byte NTB carries one pad byte on USB; a USB transfer may contain
    # more than one NTB. Non-IPv6 Ethernet frames are still valid NCM payloads.
    raw=bytes(484)
    blk=block(raw)
    assert len(blk)==512
    assert m.send(blk)==[] and m.stat(9)==1 and m.stat(10)==0
    assert m.send(blk+b'\0')==[] and m.stat(9)==2 and m.stat(10)==1 and m.stat(11)==0
    assert m.send(blk+blk)==[] and m.stat(9)==4 and m.stat(10)==1 and m.stat(11)==1
    before=m.stat(9)
    assert m.send(blk+bytes(120))==[] and m.stat(9)==before+1 and m.stat(10)==2 and m.stat(15)>=100 and m.stat(16)==0
    before=m.stat(9)
    assert m.send(blk+bytes(7)+blk)==[] and m.stat(9)==before+2 and m.stat(15)>=7
    m.data=b'X'+blk;m.step(want=-5)
    m.step();m.drain()
    m.data=bytes(block(bytes(13)));m.step(want=-5)
    m.step();m.drain()
    # Actual iPhone NCM blocks observed on 6.30 use a 2-byte aligned
    # datagram offset (30, with two bytes after the 28-byte header).
    raw2=bytes(100)
    gap=bytearray(30+len(raw2))
    pack_into('<4s4H4s6H',gap,0,b'NCMH',12,0,30+len(raw2),12,b'NCM0',16,0,30,len(raw2),0,0)
    gap[30:]=raw2
    before=m.stat(9);beforepad=m.stat(10)
    assert m.send(bytes(gap))==[] and m.stat(9)==before+1 and m.stat(10)==beforepad
    # A larger but bounded NCM frame is accepted for delivery.
    big=bytes(1800)
    before=m.stat(9)
    assert m.send(block(big))==[] and m.stat(9)==before+1
    bad=bytearray(blk)
    pack_into('<H',bad,10,13)
    m.data=bytes(bad);m.step(want=-5)
    m.step();m.drain()
    pack_into('<H',bad,10,12);pack_into('<H',bad,20,29)
    m.data=bytes(bad);m.step(want=-5)
    m.step();m.drain()
    pack_into('<H',bad,20,28);pack_into('<H',bad,22,2049)
    m.data=bytes(bad);m.step(want=-5)
    m.step();m.drain()
    # Prime lwIP's neighbor cache, then send an Echo request sized so the
    # Echo Reply fills a 512-byte NTB and must gain one pad byte.
    peer_ip=ip('fe80::3')
    import net632.test_receiver as tr
    saved_remote=tr.remote
    tr.remote=mac
    na=tr.packet(58,bytes([136,0,0,0,0x60,0,0,0])+peer_ip+bytes([2,1])+remote,to=local,link=remote)
    tr.remote=saved_remote
    echo=packet(58,bytes([128,0,0,0])+b'\x12\x34\x00\x01'+b'P'*420)
    first=m.send(echo)
    assert any(t==58 and b[0]==135 for t,b in first),first
    frames=list(first)+list(m.send(na))
    if not any(t==58 and b[0]==129 for t,b in frames):
        frames+=list(m.send(echo))
    assert any(t==58 and b[0]==129 for t,b in frames),frames
    assert m.stat(12)>=1
    print(hex(base),'PASS NCM 512 pad, multiple NTB, alignment/length rejection, outgoing pad')
    # A stopped module must release all session resources and accept a new boot.
    for i in range(3):
        m.step(stop=1,want=2)
        assert not m.pending and m.stat(7)==2 and not m.stat(4) and not m.stat(5) and not m.stat(6)
        assert m.call('boot',5,HOST+256)==0
        assert m.stat(7)==1 and not any(m.stat(k) for k in (0,1,2,3,5,6,9,10,11,12))
        m.step();m.drain()
    m.step(stop=1,want=2)
    # Stop while a connection is still active, then reboot the same DLL and
    # confirm the listener accepts a fresh SYN with no stale PCB/counters.
    ns=packet(58,bytes([135])+bytes(7)+ip('fe80::ff:fe00:2')+bytes([1,1])+bytes.fromhex('020000000003'),
              ip('ff02::1:ff00:2'),bytes.fromhex('3333ff000002'))
    combined=block(ns[28:],tcp(100,0,2)[28:])
    a=Model(base)
    assert a.call('boot',5,HOST+256)==4
    syns=a.send(bytes(combined))
    assert any(t==6 and b[13]&18==18 for t,b in syns) and a.stat(5) and not a.stat(0)
    a.step(stop=1,want=2)
    assert not a.pending and a.stat(7)==2 and not a.stat(5) and not a.stat(6)
    assert a.call('boot',5,HOST+256)==0
    a.step();a.drain()
    syns=a.send(bytes(combined))
    assert any(t==6 and b[13]&18==18 for t,b in syns) and a.stat(5) and not a.stat(0)
    a.step(stop=1,want=2)
    print(hex(base),'PASS repeated boot/stop lifecycle, active-connection stop, resource reset')

if __name__=='__main__':
    if not __debug__:raise RuntimeError('Assertions required')
    for base in (0x10000000,0x32000000):
        run(base);rules(base)
