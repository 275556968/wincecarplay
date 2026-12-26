"""Offline mDNS frames. No DNS queries or network sockets."""
import struct
from driver.iphone.mock24 import Traffic,fixture
from driver.iphone.mock22 import Receive
from driver.iphone.mock25 import ntb,PEER,MAC
from ipaddress import IPv6Address
CASES={
    "query":(1,0,0,4,0,0,0,0), "answer":(0,1,0,0,0,1,0,1),
    "known":(1,0,0,4,4,0,0,0), "bye":(0,1,0,0,0,0,8,0),
    "probe":(1,0,0,0,2,0,0,0), "ptr":(0,1,0,0,0,1,0,0),
    "other":(1,0,0,0,0,0,0,0), "double":(1,0,0,12,0,0,0,0)}
for name in ("loop","trunc","badtxt","badptr","malformed","overrun","huge"):
    CASES[name]=(0,0,1,0,0,0,0,0)
TESTS26=" ".join("io_sw_rxdns"+n for n in CASES)
def labels(name):
    return b"".join(bytes([len(s)])+s.encode() for s in name.split("."))+b"\0"
def packet(case):
    def hdr(q=0,r=0,auth=0):
        return struct.pack("!6H",0,0x8400 if r else 0,q,r,auth,0)
    def rr(owner,t,data,ttl=120):
        return owner+struct.pack("!HHIH",t,0x8001,ttl,len(data))+data
    air=labels("_AiRpLaY._TCP.local")
    ctrl=labels("_carplay-ctrl._tcp.local")
    q=air+bytes.fromhex("000c8001")
    ptr=b"\x06SECRET\xc0\x0c"
    data={
      "remote":hdr(0,1)+rr(labels("SECRET._remoted._tcp.local"),33,struct.pack("!3H",0,0,1234)+labels("SECRET.local")),
      "address":hdr(0,1)+rr(labels("SECRET.local"),28,bytes(16)),
      "udp":hdr(1)+labels("_example._udp.local")+b"\0\x0c\0\x01",
      "unknown":hdr(1)+labels("_example._tcp.local")+b"\0\xff\0\x01",
      "query":hdr(1)+q,
      "known":hdr(1,0,1)+q+rr(b"\xc0\x0c",12,ptr),
      "answer":hdr(0,2)+rr(ctrl,12,ptr)+rr(ptr,33,struct.pack("!3H",0,0,5000)+labels("SECRET.local")),
      "ptr":hdr(0,1)+rr(labels("_services._dns-sd._udp.local"),12,ctrl),
      "probe":hdr(0,0,1)+rr(labels("SECRET._carplay._tcp.local"),16,b"\x01x"),
      "bye":hdr(0,1)+rr(labels("SECRET._raop._tcp.local"),16,b"\x01x",0),
      "other":hdr(1)+labels("_airplay._tcp.local.other")+b"\0\x0c\0\x01",
      "double":hdr(2)+q+b"\x05_raop\xc0\x15\0\x0c\0\x01",
      "loop":hdr(1)+b"\xc0\x0c\0\x0c\0\x01",
      "trunc":hdr(1)+q[:-1],
      "badptr":hdr(0,1)+rr(ctrl,12,b"\xc0\xff"),
      "badtxt":hdr(0,1)+rr(ctrl,16,b"\x40X"),
      "malformed":hdr(2)+q+b"\xc0",
      "overrun":hdr(1)+q+b"\0",
      "huge":hdr(65535)+q
    }[case]
    dst=IPv6Address("ff02::fb").packed
    udp=struct.pack("!4H",5353,5353,len(data)+8,0)+data
    pseudo=PEER+dst+struct.pack("!II",len(udp),17)+udp
    total=sum(struct.unpack("!%dH"%((len(pseudo)+1)//2),pseudo+bytes(len(pseudo)%2)))
    while total>65535: total=(total&65535)+(total>>16)
    udp=udp[:6]+struct.pack("!H",65535-total)+data
    ip=struct.pack("!IHBB",6<<28,len(udp),17,255)+PEER+dst
    frame=bytes.fromhex("3333000000fb")+MAC+b"\x86\xdd"+ip+udp
    return (struct.pack("<4sHHHH",b"NCMH",12,0,30+len(frame),12)
            +struct.pack("<4sHHHH",b"NCM0",16,0,30,len(frame))+bytes(6)+frame)
class Mdns(Traffic):
    size,opened,finished=2220,0x26554950,0x26444e45
    def __init__(self,p):
        super().__init__(p)
        self.dns=self.case[3:] if self.case.startswith("dns") else ""
        if self.dns: self.case="silent"
    def run(self,u,name,args):
        if not self.dns: return super().run(u,name,args)
        ret=Receive.run(self,u,name,args)
        if name=="bulk" and self.iface==5:
            self.reads+=1
            if self.reads==1: self.dataIn=fixture("mld")
            elif self.reads==2: self.dataIn=packet(self.dns)
            else: self.wait=True
        return ret
    def next_result(self,before,out,rc):
        super().next_result(before,out,rc)
        if self.dns:
            if self.size in (2244,2276,2292):
                extra={"remote":(0,1,0,0,0,16,0,16,0,0,8),"address":(0,1,0,0,0,0,0,0,0,0,2),
                       "udp":(1,0,0,512,0,0,0,0,4,0,0),"unknown":(1,0,0,256,0,0,0,0,32,0,0)}
                fields=struct.unpack_from("<11I",out,2200)
                if self.dns in extra:
                    assert fields==extra[self.dns],fields
                    return
                if self.dns=="known": assert fields[8:]==(4,4,0)
                if self.dns=="answer": assert fields[10]==12
                if self.dns=="malformed": assert not any(fields[8:])
                actual=fields[:8]
            else: actual=struct.unpack_from("<8I",out,2188)
            assert actual==CASES[self.dns],(self.dns,actual)
            assert self.reads==3 and b"SECRET" not in out and MAC not in out and PEER not in out
def check_dns(case,log,msg):
    assert "SECRET" not in log and "dnsIF=5 " in log and log.count("restore=1 after=0")==2
    if ("CEProbe 2.8" in log or "CEProbe 2.9" in log):
        assert "muxResult=1" in log and ("IPv6 和 USBMUX" in msg or "查询前后均" in msg)
        return
    if case.endswith("remote"): assert "回应中有 iPhone" in msg and "replyTypes=8" in log
    if case.endswith("address"): assert "收到地址记录" in msg
    if case.endswith("answer"): assert "回应中有 CarPlay" in msg and "srv=1" in log
    if case.endswith("probe"): assert "查询中有 CarPlay" in msg
    if case.endswith("bye"): assert "goodbye=8" in log and "未见目标标识" in msg
