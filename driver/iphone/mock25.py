"""USB-only synthetic neighbor tests. Independent frame and checksum builder."""
import struct
from ipaddress import IPv6Address
from driver.iphone.mock24 import Traffic,fixture
from driver.iphone.mock22 import Receive,RX
from driver.iphone.test_driver import MAPPING
TESTS25=" ".join("io_sw_rxnd"+s for s in (
    "ok","late","missing","corrupt","badmac","badttl","noout","short","collision","silent",
    "wrong","unsolicited","checksum","ttl","option","dest","cancel","noise","stalled"))
PEER=IPv6Address("fe80::4321").packed
MAC=bytes.fromhex("0211aabbccdd")
def announcement():
    p=bytearray(fixture("dns"))
    p[38:50]=bytes.fromhex("3333000000fb")+MAC
    return bytes(p)
def solicited(target):
    return bytes.fromhex("ff0200000000000000000001ff")+target[-3:]
def icmp(src,dst,data):
    pseudo=src+dst+struct.pack("!II",len(data),58)+data
    total=sum(struct.unpack("!%dH"%(len(pseudo)//2),pseudo))
    while total>65535: total=(total&65535)+(total>>16)
    return data[:2]+struct.pack("!H",65535-total)+data[4:]
def ntb(src,dst,smac,dmac,body,seq=0,ttl=255):
    payload=icmp(src,dst,body)
    ip=struct.pack("!IHBB",6<<28,len(payload),58,ttl)+src+dst
    frame=dmac+smac+b"\x86\xdd"+ip+payload
    return (struct.pack("<4sHHHH",b"NCMH",12,seq,30+len(frame),12)
            +struct.pack("<4sHHHH",b"NCM0",16,0,30,len(frame))+bytes(6)+frame)
def request(mac,local,phase):
    target=PEER if phase else local
    dst=solicited(target)
    data=b"\x87"+bytes(7)+target+(b"\x01\x01"+mac if phase else b"")
    return ntb(local if phase else bytes(16),dst,mac,b"\x33\x33"+dst[-4:],data,phase)
def reply(mac,local,case):
    target=local if case=="collision" else PEER
    flags=0 if case=="unsolicited" else 0x60
    body=bytes([136,0,0,0,flags,0,0,0])+target
    body+=bytes([2,0 if case=="option" else 1])+(bytes(6) if case=="wrong" else MAC)
    result=ntb(PEER,bytes(16) if case=="dest" else local,MAC,mac,body,ttl=64 if case=="ttl" else 255)
    return result if case!="checksum" else result[:-1]+b"\x00"

class Neighbor(Traffic):
    size,opened,finished=2204,0x25554950,0x25444e45
    def __init__(self,p):
        super().__init__(p)
        self.nd=self.case[2:] if self.case.startswith("nd") else ""
        if self.nd: self.case="silent"
        self.out=self.tx=False
        self.sent=self.before=self.during=0
        self.ns_count=self.mdns_sent=self.ctrl_waits=self.tgt_waits=0

    def run(self,u,name,args):
        if not self.nd: return super().run(u,name,args)
        a,b,c,d,e,f,g,h,i=args
        case=self.nd
        if name=="open" and self.pipe:
            assert a==1234 and self.iface==5 and not self.out and not self.op
            assert bytes(u.mem_read(b,7))==bytes([7,5,6,2,0,2,0])
            if case=="noout": return 0
            self.out=True
            return 97
        if name=="close" and a==97:
            assert self.out and self.pipe and not self.op and not self.tx
            self.out=False
            return 1
        if name=="bulk" and a==97:
            assert self.out and self.pipe and not self.tx and not self.op and self.sent<(5 if self.size==2380 else 4 if self.size in (2360,2372) else 3 if self.size in (2260,2272,2304) else 2)
            assert (b,c,d,f,g)==(0,0,0x100,RX,0)
            frame=bytes(u.mem_read(f,e))
            if not self.sent:
                self.mac=frame[36:42]
                self.local=frame[92:108]
                assert self.mac[0]==2 and self.local[:8]==bytes.fromhex("fe80000000000000")
            elif self.sent==1: assert self.time-self.dad>=1000
            if self.size==2380 and self.sent>=1 and not self.mdns_sent and len(frame)==116 and frame[50]==58:
                assert self.ns_count<2 and (self.ns_count==0 or case in ("retry","silent","wrong","unsolicited","checksum","ttl","option","dest"))
                exp=bytearray(request(self.mac,self.local,1))
                exp[6]=self.sent
                assert frame==bytes(exp)
                self.ns_count+=1
            elif self.sent>=2:
                from driver.iphone.mock26 import labels
                data=struct.pack("!6H",0,0,4,0,0,0)+b"".join(labels("_"+k+"._tcp.local")+bytes.fromhex("000c0001") for k in ("carplay-ctrl","carplay","airplay","remoted"))
                if self.size in (2360,2372,2380):
                    if self.size==2380:
                        self.mdns_sent+=1
                        label="_remoted" if self.mdns_sent==1 else "_carplay-ctrl"
                    else:
                        label="_remoted" if self.sent==(2 if self.size==2372 else 3) else "_carplay-ctrl"
                    data=struct.pack("!6H",0,0,1,0,0,0)+labels(label+"._tcp.local")+bytes.fromhex("000c0001")
                assert frame[:12]==struct.pack("<4sHHHH",b"NCMH",12,self.sent,len(frame),12)
                assert frame[30:44]==bytes.fromhex("3333000000fb")+self.mac+b"\x86\xdd"
                assert frame[44:84]==struct.pack("!IHBB",6<<28,len(data)+8,17,255)+self.local+IPv6Address("ff02::fb").packed
                port=5353
                if self.size in (2272,2304,2360,2372,2380):
                    port=0xc031
                    data=bytes([self.mac[4]|1,self.mac[5]])+data[2:]
                    if self.size in (2360,2372,2380):
                        if (self.size==2380 and self.mdns_sent==1) or (self.size!=2380 and self.sent==2): self.target=data
                        else: data=data[:1]+bytes([data[1]^1])+data[2:]
                    self.query=data
                    self.after=0
                assert frame[84:90]==struct.pack("!3H",port,5353,len(data)+8) and frame[92:]==data
                pseudo=frame[52:84]+struct.pack("!II",len(data)+8,17)+frame[84:]
                assert sum(int.from_bytes(pair,"big") for pair in zip(*[iter(pseudo+b"\0")]*2))%65535==0
            else: assert frame==request(self.mac,self.local,self.sent)
            self.sent+=1
            self.tx=True
            self.n=e
            self.dad=self.time
            return 98
        if self.tx:
            if name=="GetTickCount": return self.time&0xffffffff
            assert a==98
            if name=="complete": return 1
            if name=="status":
                self.p.write(b,self.n-int(case=="short"))
                self.p.write(c,4 if case=="stalled" else 0)
                return 1
            assert name=="release"
            self.tx=False
            return 1
        if self.out and case=="cancel" and self.op=="bulk" and name=="Sleep":
            self.p.write(MAPPING+980,1)
            self.time+=5
            return 0
        if self.out and name=="abort" and case=="cancel":
            self.aborted=True
            return 1
        ret=Receive.run(self,u,name,args)
        if name=="bulk" and self.iface==5:
            if not self.sent:
                self.before+=1
                self.dataIn=announcement()
                if case=="late" and self.before==1: self.dataIn=fixture("mld")
                if case=="missing": self.dataIn=fixture("dns")
                if case=="corrupt": self.dataIn=self.dataIn[:108]+b"\x01"+self.dataIn[109:]
                if case=="badmac": self.dataIn=self.dataIn[:44]+b"\x03"+self.dataIn[45:]
                if case=="badttl": self.dataIn=self.dataIn[:59]+b"\x40"+self.dataIn[60:]
                if self.before>2: self.wait=True
            elif self.size==2380 and self.mdns_sent>=1:
                from driver.iphone.mock26 import packet
                def make_mdns_pkt(body):
                    udp=struct.pack("!4H",5353,0xc031,8+len(body),0)+body
                    pseudo=PEER+self.local+struct.pack("!II",len(udp),17)+udp
                    total=sum(int.from_bytes(z,"big") for z in zip(*[iter(pseudo+b"\0")]*2))
                    udp=udp[:6]+struct.pack("!H",65535-total%65535)+body
                    ip=struct.pack("!IHBB",6<<28,len(udp),17,255)+PEER+self.local
                    return struct.pack("<4sHHHH4sHHHH",b"NCMH",12,0,len(udp)+84,12,b"NCM0",16,0,30,len(udp)+54)+bytes(6)+self.mac+MAC+b"\x86\xdd"+ip+udp
                if self.mdns_sent==1:
                    self.ctrl_waits+=1
                    if case=="late":
                        self.wait=True
                    elif case=="slowctrl":
                        self.wait=self.ctrl_waits==1
                        if self.ctrl_waits==2:
                            q=self.query; t=q[12:-4]
                            self.dataIn=make_mdns_pkt(q[:2]+bytes.fromhex("84000001000100000000")+q[12:]+t+struct.pack("!HHIH",12,1,10,len(t)+7)+b"\x06SECRET"+t)
                    elif case=="mismatch":
                        self.wait=self.ctrl_waits>1
                        if self.ctrl_waits==1:
                            q=self.query
                            self.dataIn=make_mdns_pkt(q[:2]+bytes.fromhex("84000001000000000000")+q[12:])
                    else:
                        self.wait=self.ctrl_waits>2
                        if self.ctrl_waits==1: self.dataIn=packet("ptr" if case=="ok" else "remote")
                        elif self.ctrl_waits==2:
                            q=self.query; t=q[12:-4]
                            self.dataIn=make_mdns_pkt(q[:2]+bytes.fromhex("84000001000100000000")+q[12:]+t+struct.pack("!HHIH",12,1,10,len(t)+7)+b"\x06SECRET"+t)
                else:
                    self.tgt_waits+=1
                    if case=="noise":
                        self.wait=self.tgt_waits>1
                        if self.tgt_waits==1:
                            q=self.query; t=self.target[12:-4]
                            self.dataIn=make_mdns_pkt(q[:2]+bytes.fromhex("84000001000100000000")+self.target[12:]+t+struct.pack("!HHIH",12,1,10,len(t)+7)+b"\x06SECRET"+t)
                    else:
                        self.wait=self.tgt_waits>2
                        if self.tgt_waits==1: self.dataIn=packet("ptr" if case in ("ok","retry","slowctrl") else "remote")
                        elif self.tgt_waits==2:
                            q=self.query; t=q[12:-4]
                            self.dataIn=make_mdns_pkt(q[:2]+bytes.fromhex("84000001000100000000")+q[12:]+t+struct.pack("!HHIH",12,1,10,len(t)+7)+b"\x06SECRET"+t)
                self.during+=1
            elif self.sent>=3 and self.size!=2380:
                from driver.iphone.mock26 import packet
                self.dataIn=packet("ptr" if case=="ok" else "remote")
                self.wait=self.during>2 or case=="late"
                if self.size in (2272,2304,2360,2372):
                    self.after+=1
                    self.wait=case=="late" or self.after>3
                    if self.size==2372:
                        self.wait=case=="late" or self.after>2 or (case=="noise" and self.sent==4)
                    if self.after>1:
                        from driver.iphone.mock26 import labels
                        t=labels("_carplay-ctrl._tcp.local" if case=="ok" else "_remoted._tcp.local")
                        body=self.query[:2]+bytes.fromhex("84000004000100000000")+self.query[12:]+t+struct.pack("!HHIH",12,1,10,len(t)+7)+b"\x06SECRET"+t
                        if self.size in (2360,2372):
                            q=self.target if self.after==3 else self.query
                            if self.size==2372: q=self.query
                            t=q[12:-4]
                            body=q[:2]+bytes.fromhex("84000001000100000000")+q[12:]+t+struct.pack("!HHIH",12,1,10,len(t)+7)+b"\x06SECRET"+t
                            if case=="noise" and self.after==3: body=self.query[:2]+body[2:]
                        elif self.after==2:
                            if self.size==2304 and case=="noise":
                                body=body[:4]+bytes(2)+body[6:12]+body[len(self.query):]
                            else: body=bytes([body[0]^1])+body[1:]
                        udp=struct.pack("!4H",5353,0xc031,8+len(body),0)+body
                        pseudo=PEER+self.local+struct.pack("!II",len(udp),17)+udp
                        total=sum(int.from_bytes(z,"big") for z in zip(*[iter(pseudo+b"\0")]*2))
                        udp=udp[:6]+struct.pack("!H",65535-total%65535)+body
                        ip=struct.pack("!IHBB",6<<28,len(udp),17,255)+PEER+self.local
                        self.dataIn=struct.pack("<4sHHHH4sHHHH",b"NCMH",12,0,len(udp)+84,12,b"NCM0",16,0,30,len(udp)+54)+bytes(6)+self.mac+MAC+b"\x86\xdd"+ip+udp
                self.during+=1
            elif self.sent==1:
                self.dataIn=reply(self.mac,self.local,case)
                self.wait=case!="collision"
            elif self.size==2380:
                self.during+=1
                if self.ns_count==1:
                    if case in ("retry","silent"):
                        self.wait=True
                    else:
                        self.dataIn=reply(self.mac,self.local,case)
                        if self.during>1 or case=="silent": self.wait=True
                elif self.ns_count==2:
                    self.dataIn=reply(self.mac,self.local,"ok" if case=="retry" else case)
                    self.wait=case=="silent" or self.during>2
            else:
                self.during+=1
                self.dataIn=reply(self.mac,self.local,case)
                if case=="noise" and self.during==1: self.dataIn=announcement()
                elif self.during>1 and case!="noise" or case=="silent": self.wait=True
        return ret

    def next_result(self,before,out,rc):
        super().next_result(before,out,rc)
        if not self.nd:
            assert not any(out[2156:])
            return
        assert not self.out and not self.tx and MAC not in out and PEER not in out
        peer,opened,stage,result,dad,ns,blocks,na,match,usb,os,ms=struct.unpack_from("<12I",out,2156)
        ok=self.nd in ("ok","late","noise","retry","slowctrl","mismatch")
        assert match==int(ok),(self.nd,result,stage,match)
        if self.size==2380:
            exp_res={"missing":0,"corrupt":0,"badmac":0,"badttl":0,"noout":12,"short":8,"collision":15,"cancel":9,"stalled":7}.get(self.nd,1 if ok else 6)
            assert result==exp_res,(self.nd,result)
            if ok:
                ctrl_ok=self.nd not in ("late","mismatch")
                tgt_ok=self.nd in ("ok","retry","slowctrl")
                exp_ns=2 if self.nd=="retry" else 1
                exp_sent=1+exp_ns+1+int(ctrl_ok)
                assert self.sent==exp_sent,(self.nd,self.sent,exp_sent)
                assert struct.unpack_from("<2I",out,2372)==(exp_ns,1)
                assert struct.unpack_from("<3I",out,2204)==(134*int(ctrl_ok),0 if tgt_ok else 6,2 if tgt_ok else int(ctrl_ok))
                assert struct.unpack_from("<3I",out,2304)==(129,0,int(self.nd in ("mismatch","noise")))
                assert struct.unpack_from("<I",out,2320)[0]==int(ctrl_ok)
                assert struct.unpack_from("<I",out,2336)[0]==16*int(ctrl_ok)
                assert struct.unpack_from("<I",out,2236)[0]==int(tgt_ok) and b"SECRET" not in out
                assert struct.unpack_from("<I",out,2368)[0]==int(ctrl_ok)
                if self.nd=="ok":
                    assert struct.unpack_from("<I",out,2292)[0]==1
                if self.nd=="slowctrl":
                    assert struct.unpack_from("<I",out,2364)[0]>=1200
                if self.nd=="late":
                    assert struct.unpack_from("<I",out,2364)[0]>=2400
                if self.nd=="mismatch":
                    assert struct.unpack_from("<8I",out,2272)==(64,1,0,16,0,0,0,0)
                if self.nd=="noise":
                    assert struct.unpack_from("<8I",out,2272)==(256,1,1,16,1,16,16,0)
                return
            exp_sent=0 if self.nd in ("missing","corrupt","badmac","badttl","noout") else 1 if self.nd in ("short","collision","cancel","stalled") else 3
            assert self.sent==exp_sent,(self.nd,self.sent,exp_sent)
            assert struct.unpack_from("<2I",out,2372)==((2,0 if self.nd=="silent" else 1) if exp_sent==3 else (0,0))
            if self.sent>=2:
                assert dad==108 and ns==116 and stage==5
                assert self.local not in out and self.mac not in out
            return
        assert result=={"missing":0,"corrupt":0,"badmac":0,"badttl":0,"noout":12,"short":8,"collision":15,"cancel":9,
            "stalled":7}.get(self.nd,1 if ok else 6),(self.nd,result)
        if self.size==2372 and ok:
            valid=int(self.nd!="late")
            target=int(self.nd=="ok")
            assert self.sent==3+valid
            assert struct.unpack_from("<3I",out,2204)==(134*valid,6,2*target)
            assert struct.unpack_from("<3I",out,2304)==(129,0,0)
            assert struct.unpack_from("<I",out,2320)[0]==valid
            assert struct.unpack_from("<I",out,2336)[0]==16*valid
            assert struct.unpack_from("<I",out,2236)[0]==target and b"SECRET" not in out
            assert struct.unpack_from("<I",out,2360)[0]==2*valid
            assert struct.unpack_from("<I",out,2368)[0]==valid
            return
        if self.size==2360 and ok:
            valid=int(self.nd!="late")
            target=int(self.nd=="ok")
            assert self.sent==4 and struct.unpack_from("<3I",out,2204)==(134,6,3*valid)
            assert struct.unpack_from("<3I",out,2304)==(129,0,valid-target)
            assert struct.unpack_from("<I",out,2320)[0]==valid
            assert struct.unpack_from("<I",out,2336)[0]==16*valid
            assert struct.unpack_from("<I",out,2236)[0]==target and b"SECRET" not in out
            return
        if self.size in (2260,2272,2304) and ok:
            assert self.sent==3
            asked,tail,count=struct.unpack_from("<3I",out,2204)
            if self.size in (2272,2304,2360,2372):
                valid=int(self.nd!="late")
                assert (asked,tail,count)==(209,6,3*valid),(asked,tail,count)
                assert struct.unpack_from("<3I",out,2260)==(valid,valid,0)
                assert struct.unpack_from("<I",out,2220)[0]==valid
                if self.size==2304:
                    detail=struct.unpack_from("<8I",out,2272)
                    assert detail==dict(ok=(8,4,1,23,0,0,0,0),noise=(288,0,1,0,1,16,0,0),late=(0,)*8)[self.nd],detail
            else: assert asked>180 and tail==6 and count==dict(ok=2,noise=1,late=0)[self.nd],(asked,tail,count)
            assert struct.unpack_from("<I",out,2236)[0]==dict(ok=1,noise=16,late=0)[self.nd]
            assert b"SECRET" not in out
            return
        assert self.sent==(0 if self.nd in ("missing","corrupt","badmac","badttl","noout") else 1 if self.nd in
            ("short","collision","cancel","stalled") else 2)
        if self.sent==2:
            assert dad==108 and ns==116 and stage==5
            assert self.local not in out and self.mac not in out

def check_nd(case,log,msg):
    assert "saved addresses" in log and log.count("restore=1 after=0")==2
    if case.endswith(("ndok","ndlate","ndnoise","ndretry","ndslowctrl","ndmismatch")):
        assert "matched=1 " in log and "已验证手机" in msg
        if case.endswith("ndretry"): assert "nsSent=2 " in log
        if case.endswith("ndmismatch"): assert "firstMismatch=64 qd=1 an=0 echoMask=16" in log
    else: assert "matched=0 " in log and "已验证手机" not in msg
