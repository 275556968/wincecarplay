"""WinCE host callback integration; synthetic USB table, no real hardware."""
import struct
from driver.iphone.mock22 import Receive,RX
from driver.iphone.mock21 import Ncm
from driver.iphone.mock630 import block
from net632.test_receiver import packet as _packet, ip, remote, checksum

MAC = bytes.fromhex('020000000004')
MAC_TEXT = b'02:00:00:00:00:04'
LOCAL = ip('fe80::ff:fe00:4')

def packet(proto, body, to=LOCAL, link=MAC):
    return _packet(proto, body, to=to, link=link)

def tcp(seq, ack, flags, data=b'', port=7000):
    return packet(6, struct.pack('>HHIIBBHHH', 49152, port, seq, ack, 80, flags, 4096, 0, 0) + data)

class Host(Receive):
    size,opened,finished=2340,0x82554950,0x82444e45
    def __init__(self,p):
        super().__init__(p)
        self.out=False
        self.saw_fin=False
        self.desc_live=False
        self.desc_reply=b''
        if len(self.data)>4:
            c5=self.data[4]
            for i in range(len(c5)-3):
                if c5[i]==0x24 and c5[i+1]==0x0f:
                    c5[i+2]=0 if self.case=='nomac' else 4
        ns=packet(58,bytes([135])+bytes(7)+LOCAL+bytes([1,1])+remote,
                  ip('ff02::1:ff00:4'),bytes.fromhex('3333ff000004'))
        self.queue=[bytes(block(ns[28:],tcp(100,0,2)[28:]))] if self.case=='connected' else []
    def run(self,u,name,args):
        a,b,c,d,e,f,g,h,i=args[:9]
        if name=='memset':
            u.mem_write(a,bytes([b&255])*c)
            return a
        if name=='memcmp':return int(u.mem_read(a,c)!=u.mem_read(b,c))
        if name=='memcpy':
            u.mem_write(a,bytes(u.mem_read(b,c)))
            return a
        if name=='desc' and not (e==2 and len(self.calls)<2*len(self.data)):
            assert self.owned and not self.live and not self.op
            self.calls.append('desc')
            self.desc_live=True
            self.desc_begin=self.time
            self.desc_buf=i
            self.desc_reply=b''
            if e==2:
                if f<len(self.data):
                    row=self.data[f]
                    self.desc_reply=bytes(row[:h]) if h<=len(row) else bytes(row)
            elif e==3:
                if f==4 and self.case!='nomac':
                    s=MAC_TEXT
                    desc=bytes([2+2*len(s),3])+b''.join(bytes([x,0]) for x in s)
                    self.desc_reply=desc[:h] if h<len(desc) else desc
            return 82
        if getattr(self,'desc_live',False):
            if name=='GetTickCount':return self.time&0xffffffff
            if name=='Sleep':
                self.time+=a
                return 0
            assert a==82,(name,a)
            if name=='complete':return int(self.time-self.desc_begin>=10)
            if name=='abort':self.desc_aborted=True;return 1
            if name=='release':self.desc_live=False;return 1
            assert name=='status'
            self.p.write(b,len(self.desc_reply))
            self.p.write(c,0)
            u.mem_write(self.desc_buf,self.desc_reply)
            return 1
        if name in ('getAlt','setAlt'):
            assert e==5 and not self.out
        if name=='open' and self.pipe:
            assert not self.out and bytes(u.mem_read(b,7))==bytes([7,5,6,2,0,2,0])
            if self.case=='noout':return 0
            self.out=True
            return 97
        if name=='close' and a==97:
            assert self.out and not self.op
            self.out=False
            return 1
        if name=='Sleep' and self.out and not self.op:
            self.time+=a
            return 0
        if name=='bulk':
            assert self.pipe and self.out and not self.op and f==RX and not (b or c or g)
            self.op='wire'
            self.aborted=False
            if a==97:
                assert d==0x100 and 0<e<=2048
                self.buf=bytes(u.mem_read(f,e))
                at,n=struct.unpack_from('<HH',self.buf,20)
                frame=self.buf[at:at+n]
                if frame[20]==6:
                    body=frame[54:]
                    assert checksum(frame[22:38],frame[38:54],6,body)==0
                    seq,ack=struct.unpack_from('>II',body,4)
                    if body[13]&2:
                        assert ack==101
                        self.queue.extend([tcp(101,seq+1,16),tcp(101,seq+1,24,b'SECRET'),tcp(107,seq+1,17)])
                    if body[13]&1:
                        self.saw_fin=True
                        self.queue.append(tcp(108,seq+1,16))
            else:
                assert (a,d,e)==(95,0x380,32768)
                self.buf=self.queue.pop(0) if self.queue else None
            return 98
        if name=='LocalFree' and self.op=='wire':
            from driver.iphone.mock19 import Control
            assert a!=RX
            return Control.run(self,u,name,args)
        if self.op=='wire':
            if name=='Sleep':
                self.time+=a if self.buf else 100
                return 0
            if name=='GetTickCount':return self.time&0xffffffff
            assert a==98,(name,a)
            if name=='complete':return int(self.buf is not None or self.aborted)
            if name=='abort':
                if self.case=='stuck':return 0
                self.aborted=True
                return 1
            if name=='release':
                assert self.buf is not None or self.aborted
                self.op=None
                return 1
            assert name=='status'
            self.p.write(b,len(self.buf))
            self.p.write(c,0)
            u.mem_write(RX,self.buf)
            return 1
        return super().run(u,name,args)
    def next_result(self,before,out,rc):
        Ncm.next_result(self,before,out,rc)
        if self.case=='stuck':
            assert self.op=='wire' and self.pipe and self.out and self.allocated
            assert self.alt=={3:0,5:1} and struct.unpack_from('<I',out,564+388+24)[0]&32
            return
        assert not self.op and not self.pipe and not self.out and self.alt=={3:0,5:0}
        assert b'SECRET' not in out
        if self.case=='connected':assert self.saw_fin

def tests634(t):
    for base in (0x10000000,0x81000000):
        for case in ('connected','idle','noout','stuck','nomac'):
            first=t.Callback('io_sw_rx'+case,base).observe(t.words(t.OPEN)+bytes(t.SIZE-4))
            t.Callback('io_post_rx'+case,base).observe(first)
        print('PASS USB host',hex(base))
    for base in (0x10000,0x50000):
        for case in ('normal','cleanup','decline','wrongdir','occupied','foreign'):
            t.check(case,base,False)
        for case in ('connected','idle','noout','stuck','nomac'):
            w=t.LiveModel('io_sw_rx'+case,True)
            msg,logs,names=t.execute(t.HELPER,'io_sw_rx'+case,base,w)
            assert names==[t.USB+'QJ01.TXT'],names
            log,=logs
            assert 'SECRET' not in log and 'RuleAbsent=1 cleanupCode=0' in log
            from driver.iphone.pair_check import assess,summary
            if case=='stuck':
                assert assess(log)=='CLEANUP' and 'lwRetries=100' in log
                continue
            assert 'restore=1 after=0' in log and 'dllRemoved=1' in log and 'CEProbe 6.34' in log
            want={'connected':'HOST634_DATA','idle':'HOST634_NO_SYN','noout':'HOST634_INTERRUPTED','nomac':'HOST634_MAC_FAILED'}[case]
            assert assess(log)==want,(case,assess(log))
            assert 'lwBytes=' in summary(log,details=True)
            assert assess(log.replace('[END]',''))=='HOST634_INCOMPLETE'
            assert assess(log.replace('restore=1 after=0','restore=0 after=1'))=='CLEANUP'
            if case=='connected':
                assert 'lwMac=1' in log and 'lwRxBlocks=' in log and 'lwTxPad=' in log
                assert assess(log.replace('lwAccepted=1','lwAccepted=0'))=='HOST634_INCOMPLETE'
                assert 'lwAccepted=1 lwBytes=6 lwFin=1' in log
                assert 'lwSyn7000=1' in log and 'trafficIF=5 blocks=5' in log
                assert 'lwTx=0 ' not in log
            elif case=='nomac':
                assert 'lwMac=4' in log
            else:assert 'lwAccepted=0 lwBytes=0' in log
        print('PASS launcher/helper',hex(base))
