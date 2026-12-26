"""Synthetic Ethernet only. No sockets or physical devices."""
from pathlib import Path
from struct import pack, unpack, unpack_from
from ipaddress import IPv6Address
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC

# Packet builders are also used by standalone PE tests. Importing them
# should not require a second, unrelated ELF build.
cpu=None
symbols={}

def _load_receiver():
    global cpu, symbols
    if cpu is not None:return
    machine=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    machine.mem_map(0x10000,0xf0000)
    with (Path(__file__).resolve().parents[1]/'.build/net632.elf').open('rb') as f:
        elf=ELFFile(f)
        assert elf['e_machine']=='EM_ARM'
        for seg in elf.iter_segments():
            if seg['p_type']=='PT_LOAD':
                machine.mem_write(seg['p_vaddr'],seg.data())
        symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    cpu=machine

def call(name,x=0,y=0):
    _load_receiver()
    for reg,val in [(UC_ARM_REG_SP,0xff000),(UC_ARM_REG_LR,0xf0000),
                    (UC_ARM_REG_R0,x),(UC_ARM_REG_R1,y)]:
        cpu.reg_write(reg,val)
    cpu.emu_start(symbols[name],0xf0000,count=2000000)
    assert cpu.reg_read(UC_ARM_REG_PC)==0xf0000
    return cpu.reg_read(UC_ARM_REG_R0)

def value(name):
    _load_receiver()
    return unpack('<I',cpu.mem_read(symbols[name],4))[0]

def ip(s):return IPv6Address(s).packed
local,peer=ip('fe80::ff:fe00:2'),ip('fe80::3')
mac=bytes.fromhex('020000000002')
remote=bytes.fromhex('020000000003')

def checksum(src,dst,proto,data):
    buf=src+dst+pack('>II',len(data),proto)+data
    if len(buf)%2:buf+=bytes(1)
    v=sum(unpack('>'+str(len(buf)//2)+'H',buf))
    while v>>16:v=(v&65535)+(v>>16)
    return 65535-v

padding=0

def packet(proto,body,to=local,link=mac):
    pos=2 if proto==58 else 16
    cs=checksum(peer,to,proto,body)
    eth=link+remote+b'\x86\xdd'+pack('>IHBB',6<<28,len(body),proto,255)+peer+to
    data=eth+body[:pos]+pack('>H',cs)+body[pos+2:]
    return pack('<4s4H4s6H',b'NCMH',12,0,28+padding+len(data),12,b'NCM0',16,0,28+padding,len(data),0,0)+bytes(padding)+data

def feed(data,idx=5):
    _load_receiver()
    cpu.mem_write(symbols['rx'],data)
    return call('feed',idx,len(data))

def output():
    _load_receiver()
    result=[]
    for i in range(value('ntx')):
        b=bytes(cpu.mem_read(symbols['tx']+2048*i,2048))
        at,n=unpack_from('<HH',b,20)
        assert b[:4]==b'NCMH' and b[12:16]==b'NCM0' and at+n==unpack_from('<H',b,8)[0]
        e=b[at:at+n]
        proto=e[20]
        offset=54
        if proto==0:
            proto=e[54]
            offset+=8*(1+e[55])
        assert checksum(e[22:38],e[38:54],proto,e[offset:])==0
        if e[38:54]==peer:
            assert e[:12]==remote+mac and e[22:38]==local
            result.append((proto,e[offset:]))
    cpu.mem_write(symbols['ntx'],bytes(4))
    return result

def tcp(seq,ack,flags,data=b'',port=7000):
    return packet(6,pack('>HHIIBBHHH',49152,port,seq,ack,80,flags,4096,0,0)+data)

def cycle(i):
    global padding
    padding=2*(i%2)
    output()
    ns=packet(58,bytes([135])+bytes(7)+local+bytes([1,1])+remote,
              ip('ff02::1:ff00:2'),bytes.fromhex('3333ff000002'))
    assert feed(ns,3)!=0 and feed(ns[:-1])!=0 and not output()
    assert feed(ns)==0
    replies=output()
    assert any(t==58 and b[0]==136 and b[4]&64 and b[8:24]==local for t,b in replies),replies
    if not i: print('PASS IF5 NCM16 NS -> solicited NA; IF3 and incomplete block rejected')
    assert feed(tcp(100,0,2,port=7001))==0
    assert value('accepted')==i and not value('tcp_active_pcbs')
    output()
    assert feed(tcp(100,0,2))==0
    [(t,syn)]=output()
    assert t==6 and syn[13]&18==18 and unpack_from('>HH',syn)==(7000,49152)
    seq,ack=unpack_from('>II',syn,4)
    assert ack==101 and value('accepted')==i and value('tcp_active_pcbs')
    assert feed(tcp(101,seq+1,16))==0 and value('accepted')==i+1
    output()
    if not i: print('PASS TCP 7000 SYN -> SYN-ACK -> ACK; accepted only after ACK')
    payload=b'CEProbe offline 632'
    data=tcp(101,seq+1,24,payload)
    assert feed(data)==0 and feed(data)==0
    assert value('received')==(i+1)*len(payload) and cpu.mem_read(symbols['first'],len(payload))==payload
    end=101+len(payload)
    call('tick')
    assert any(t==6 and unpack_from('>I',b,8)[0]==end for t,b in output())
    if not i: print('PASS first payload and cumulative ACK; duplicate delivered once')
    assert feed(tcp(end,seq+1,17))==0
    fin=[b for t,b in output() if t==6 and b[13]&1]
    assert len(fin)==1 and unpack_from('>II',fin[0],4)==(seq+1,end+1)
    assert feed(tcp(end+1,seq+2,16))==0
    assert value('closed')==i+1 and not any(value(k) for k in ['failed','tcp_active_pcbs','tcp_tw_pcbs'])
    if not i: print('PASS FIN -> FIN-ACK -> ACK; no active or TIME_WAIT PCB')
def run():
    if not __debug__: raise RuntimeError("Assertions required")
    assert call('boot')==0
    for i in range(16):
        cycle(i)
    print("PASS 16 consecutive connections, RX offsets 28/30, one listener")
if __name__=='__main__':run()
