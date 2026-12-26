"""Synthetic IPv6 only. No device data or network sockets."""
import struct
from ipaddress import IPv6Address
from driver.iphone.mock22 import Receive,RX
from driver.iphone.test_driver import MAPPING
TESTS24=" ".join("io_sw_rxip"+s for s in (
    "burst","single","replay","cap","damage","ext","limit","layout","error","cancel","badudp","pair","other"))
def packet(kind):
    src=IPv6Address("::" if kind=="dad" else "fe80::4321").packed
    dst=IPv6Address("ff02::fb").packed
    proto=58
    if kind in ("dns","dhcp","badudp"):
        proto=17
        ports=(546,547) if kind=="dhcp" else (5353,5353)
        body=struct.pack("!4H",*ports,21,0)+b"SECRETpayload"
    elif kind=="tcp":
        proto=6
        body=bytes(12)+bytes([80])+bytes(7)
    else:
        byte={"rs":133,"ra":134,"ns":135,"na":136,"dad":135,"mld":143}.get(kind,133)
        body=bytes([byte])+bytes(23)
    pseudo=src+dst+struct.pack("!II",len(body),proto)
    check=pseudo+body+bytes(len(body)%2)
    n=sum(struct.unpack("!%dH"%(len(check)//2),check))
    while n>65535: n=(n&65535)+(n>>16)
    at={17:6,58:2,6:16}[proto]
    value=0 if kind=="badudp" else (65535-n or 65535)
    body=body[:at]+struct.pack("!H",value)+body[at+2:]
    if kind=="damage": body=body[:-1]+b"\x08"
    if kind in ("mld","ext","deep"):
        body=bytes([proto,6 if kind=="ext" else 0])+bytes(6)+body
        if kind=="deep": body=bytes(32)+body
        proto=0
    if kind=="frag": proto=44
    if kind=="other": proto=59
    length=600 if kind=="length" else len(body)
    ip=struct.pack("!IHBB",6<<28,length,proto,255)+src+dst+body
    return bytes(12)+b"\x86\xdd"+ip

def fixture(*kinds):
    # All offsets are relative to NTH16. The 260-byte transfer length
    # mirrors NS01 but these frames and addresses are entirely synthetic.
    p=bytearray(260)
    struct.pack_into("<4sHHHH",p,0,b"NCMH",12,1,len(p),12)
    struct.pack_into("<4sHH",p,12,b"NCM0",12+len(kinds)*4,0)
    cursor=38
    for i,kind in enumerate(kinds):
        data=packet(kind)
        p[cursor:cursor+len(data)]=data
        struct.pack_into("<HH",p,20+4*i,cursor,len(data))
        cursor+=(len(data)+3)&~3
    assert len(p)==260
    return bytes(p)

class Traffic(Receive):
    size,opened,finished=2156,0x24554950,0x24444e45
    def __init__(self,p):
        super().__init__(p)
        self.reads=0
        self.test=self.case.removeprefix("ip") if self.case.startswith("ip") else ""
        if self.test=="replay": self.case="silent"
    def run(self,u,name,args):
        test=self.test
        if self.op=="bulk" and self.iface==5 and self.reads==2:
            if name=="Sleep" and test=="cancel":
                self.time+=5
                self.p.write(MAPPING+564+416,1)
                return 0
            if name=="abort" and test=="cancel":
                assert args[:2]==(96,0)
                self.aborted=True
                return 1
            if name=="status" and test=="error":
                self.p.write(args[1],0)
                self.p.write(args[2],4)
                return 1
        result=super().run(u,name,args)
        if name=="bulk" and self.iface==5:
            self.reads+=1
            if not test:
                if self.reads>1: self.wait=True
            elif test=="cap":
                assert self.reads<=12
                self.dataIn=fixture("dns")
            else:
                kinds={"burst":["rs","ra","ns","na","dad","mld","dns","dhcp","tcp"],
                       "damage":["damage","length"],"ext":["mld","ext","deep","frag"],
                       "badudp":["badudp"],"other":["other"]}.get(test,["rs"])
                if self.reads<=len(kinds):
                    self.dataIn=fixture(kinds[self.reads-1])
                    if test=="pair": self.dataIn=fixture("rs","dns")
                elif test=="layout":
                    self.dataIn=b"invalid"
                elif test in ("limit","error"):
                    self.dataIn=fixture("rs")
                    if test=="limit": self.time+=850
                else: self.wait=True
        return result
    def next_result(self,before,out,rc):
        super().next_result(before,out,rc)
        if not self.test: return
        stats=struct.unpack_from("<32I",out,2072 if self.size in (2244,2276,2292) else 2060 if self.size==2220 else 2028)
        blocks,amount,frames,last,tail,usb,os,layout,valid,short,zero,ll,multi,ext,frag,other,ok,bad,body,link,icmp,udp,tcp,dns,rs,ra,ns,na,dad,mld,dhcp,first=stats
        assert amount==260*blocks and first<=last and frames==blocks+(self.test=="pair"),stats
        assert tail=={"limit":13,"cap":14,"layout":10,"error":7,"cancel":9}.get(self.test,6),stats
        assert b"SECRET" not in out and IPv6Address("fe80::4321").packed not in out
        if self.test=="burst":
            assert (blocks,ok,link,icmp,udp,tcp,dns,rs,ra,ns,na,dad,mld,dhcp)==(9,9,8,6,2,1,1,1,1,2,1,1,1,1),stats
        if self.test=="damage": assert not ok and bad==short==1
        if self.test=="badudp": assert bad==1 and not ok
        if self.test=="ext": assert (ok,ext,body,frag,mld)==(1,2,2,1,1)
        if self.test=="cap": assert self.reads==blocks==ok==12
        if self.test=="pair": assert frames==ok==2 and blocks==1
        if self.test=="limit": assert 4<=blocks<12
        if self.test=="layout": assert layout==2 and blocks==1
        if self.test=="other": assert other==1 and not ok
        if self.test=="error": assert usb==4 and blocks==1

def check_ip(case,log,msg):
    assert "trafficIF=5 blocks=" in log and "SECRET" not in log
    if case=="io_sw_rxipreplay":
        assert "rxIF=3 result=6" in log and "rxIF=5 result=1" in log
        assert "trafficIF=5 blocks=1 bytes=260 frames=1" in log and "checked=1 " in log and "tail=6 " in log
    if ("CEProbe 2.8" in log or "CEProbe 2.9" in log):
        if case=="io_sw_rxipreplay": assert "muxResult=1" in log and ("IPv6 和 USBMUX" in msg or "查询前后均" in msg)
        if case=="io_sw_rxipcancel": assert ("muxResult=1" if "CEProbe 2.9" in log else "muxResult=0") in log
        return
    nd="CEProbe 2.5" in log or "CEProbe 3.0" in log or "CEProbe 3.1" in log or "CEProbe 3.2" in log or "CEProbe 3.3" in log or "CEProbe 3.4" in log or "CEProbe 3.8" in log
    if nd: assert "ndPeer=0 outOpened=0" in log and "dadBytes=0 nsBytes=0" in log
    if case=="io_sw_rxipburst":
        assert "checked=9 badSum=0 badBody=0 linkOK=8" in log
        assert ("未找到符合条件的来源" if nd else "收到多组") in msg
    if case=="io_sw_rxipsingle": assert "blocks=1 bytes=260 frames=1" in log and ("未找到符合条件的来源" if nd else "校验通过") in msg
    if case=="io_sw_rxipcancel": assert "tail=9" in log and "secondStop=1" in log
    assert log.count("restore=1 after=0")==2
