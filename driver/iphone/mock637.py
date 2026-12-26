"""In-memory NCM peer for the ARM model. No USB, sockets, or identity files."""
from struct import pack, unpack_from
from ipaddress import IPv6Address
from .mock630 import block

LOCAL = IPv6Address('fe80::11:22ff:fe33:4488').packed
LOCAL647 = IPv6Address('fe80::2').packed
MAC = bytes.fromhex('021122334488')
PEER = IPv6Address('fe80::3').packed
REMOTE = bytes.fromhex('020000000003')
DATA = b'GET /info RTSP/1.0\r\nCSeq: 1\r\n\r\n'


def checksum(src, dst, proto, body):
    raw = src + dst + pack('>II', len(body), proto) + body + bytes(len(body)%2)
    n = sum(int.from_bytes(raw[i:i+2], 'big') for i in range(0,len(raw),2))
    while n >> 16:
        n = (n >> 16) + (n & 65535)
    return n ^ 65535


def frame(proto, body, dst=LOCAL, mac=MAC):
    off = 2 if proto == 58 else 16
    hdr = mac + REMOTE + b'\x86\xdd' + pack('>IHBB', 6<<28,len(body),proto,255)
    return hdr + PEER + dst + body[:off] + pack('>H', checksum(PEER,dst,proto,body)) + body[off+2:]


def tcp(seq, ack, flags, data=b'', dst=LOCAL):
    return frame(6, pack('>HHIIBBHHH', 50123,7000,seq,ack,80,flags,16384,0,0) + data, dst=dst)


def nonip_frames():
    arp = MAC + REMOTE + b'\x08\x06' + bytes(28)
    v4_dhcp = (MAC + REMOTE + b'\x08\x00'
               + bytes([0x45,0,0,28,0,0,0,0,64,17,0,0,169,254,1,2,255,255,255,255])
               + pack('>HHHH', 68, 67, 8, 0))
    v4_mdns = (MAC + REMOTE + b'\x08\x00'
               + bytes([0x45,0,0,28,0,0,0,0,64,17,0,0,169,254,1,2,224,0,0,251])
               + pack('>HHHH', 5353, 5353, 8, 0))
    v4_icmp = (MAC + REMOTE + b'\x08\x00'
               + bytes([0x45,0,0,28,0,0,0,0,64,1,0,0,169,254,1,2,169,254,1,1])
               + bytes(8))
    v4_syn7000 = (MAC + REMOTE + b'\x08\x00'
                  + bytes([0x45,0,0,40,0,0,0,0,64,6,0,0,169,254,1,2,169,254,1,1])
                  + pack('>HHIIBBHHH', 50123, 7000, 1, 0, 80, 2, 16384, 0, 0))
    other = MAC + REMOTE + b'\x88\xcc' + bytes(20)
    return (arp, v4_dhcp, v4_mdns, v4_icmp, v4_syn7000, other)


class Peer637:
    handle = 97

    def __init__(self, mode='normal', hold_syn=False, local_ip=LOCAL, inject_nonip=False):
        self.mode = mode
        self.hold_syn = hold_syn
        self.local_ip = local_ip
        self.syn_released = not hold_syn
        self.pending = None
        self.overlap = self.aborts = self.synacks = self.fins = 0
        self.answer_ns = 0
        sn_ip = IPv6Address('ff02::1:ff00:0').packed[:13] + local_ip[13:16]
        sn_mac = b'\x33\x33\xff' + local_ip[13:16]
        ns = frame(58, bytes([135])+bytes(7)+local_ip+b'\x01\x01'+REMOTE, sn_ip, sn_mac)
        if hold_syn and mode == 'late_na_retry':
            echo = frame(58, bytes([128]) + bytes(7) + b'probe', dst=local_ip)
            self.queue = [bytes(block(echo))]
        elif hold_syn and mode in ('normal', 'cold'):
            # Keep the peer network visible before 0x4301, but do not open TCP
            # until the start request has actually been written.
            self.queue = [bytes(block(ns))] if mode == 'normal' else []
        elif mode == 'cold':
            # No NS in the first block: peer sends SYN first, then answers its NS.
            self.queue = [bytes(block(tcp(100,0,2,dst=local_ip)))]
        else:
            self.queue = [bytes(block(ns,tcp(100,0,2,dst=local_ip)))]
        if inject_nonip and mode == 'normal':
            self.queue.insert(0, bytes(block(*nonip_frames())))
        if mode == 'idle': self.queue.clear()
        if mode == 'bad': self.queue = [b'invalid NTB']

    def release_syn(self):
        if self.syn_released or self.mode not in ('normal', 'cold', 'late_na_retry'):
            return
        self.syn_released = True
        if self.mode == 'late_na_retry':
            na = frame(58, bytes([136,0,0,0,0x60,0,0,0]) + PEER + bytes([2,1]) + REMOTE, dst=self.local_ip)
            self.queue.append(bytes(block(na)))
            return
        self.queue.append(bytes(block(tcp(100,0,2,dst=self.local_ip))))

    def outgoing(self, data):
        assert data[:4] == b'NCMH' and data[12:16] == b'NCM0'
        off, size = unpack_from('<HH', data,20)
        eth = data[off:off+size]
        assert len(eth) == size and eth[6:12] == MAC
        if eth[20] == 58:
            # ICMPv6 to us: 135=NS (answer a solicited NA), 136=NA (our own answer).
            if eth[54] != 135:
                return
            if self.mode == 'late_na_retry' and not self.syn_released:
                return
            na = frame(58, bytes([136,0,0,0,0x60,0,0,0])+PEER+bytes([2,1])+REMOTE, dst=self.local_ip)
            self.queue.append(bytes(block(na)))
            self.answer_ns += 1
            return
        if eth[20] != 6: return
        body = eth[54:]
        assert eth[22:54] == self.local_ip + PEER and checksum(self.local_ip, PEER,6,body) == 0
        src,dst,seq,ack = unpack_from('>HHII',body)
        assert (src,dst) == (7000,50123)
        flags = body[13]
        if flags & 2:
            assert flags & 16 and ack == 101
            if self.synacks:
                return
            self.synacks += 1
            nxt = (seq + 1) & 0xffffffff
            self.queue.extend(bytes(block(pkt)) for pkt in (tcp(101,nxt,16,dst=self.local_ip),tcp(101,nxt,24,DATA,dst=self.local_ip),tcp(101+len(DATA),nxt,17,dst=self.local_ip)))
        if flags & 1:
            assert ack == 102+len(DATA)
            self.fins += 1
            self.queue.append(bytes(block(tcp(ack,(seq+1)&0xffffffff,16,dst=self.local_ip))))

    def submit(self, u, args, now):
        ep,b,c,flags,n,ptr,g = args[:7]
        assert not self.pending and not (b or c or g)
        if ep == 6:
            assert flags == 0x100
            self.outgoing(bytes(u.mem_read(ptr,n)))
            data = b''
        else:
            assert ep == 0x88 and flags == 0x380
            data = self.queue.pop(0) if self.queue else None
            assert not data or len(data) <= n
            n = len(data or b'')
        self.pending = (ptr,data,n,now)
        return self.handle

    def event(self, driver, u, name, args):
        assert self.pending
        ptr,data,n,begin = self.pending
        if name == 'abort':
            assert data is None
            self.aborts += 1
            self.pending = (ptr,b'',0,begin-5)
        elif name == 'complete':
            return int(data is not None and driver.time-begin >= 5)
        elif name == 'status':
            assert data is not None
            if data: u.mem_write(ptr,data)
            driver.p.write(args[1],n)
            driver.p.write(args[2],0)
        else:
            assert name == 'release' and data is not None
            self.pending = None
        return 1
