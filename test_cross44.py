"""Run a real ARM BearSSL client against OpenSSL over in-memory USBMUX frames."""
from datetime import datetime,timezone
from collections import deque
import struct
import pefile
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_LR,UC_ARM_REG_SP,UC_ARM_REG_PC
from driver.iphone.tls_memory import SSL,crypto
from driver.iphone.mock17 import header,tcp
from make_fixture43 import fixtures
from build_tls43 import build,prepare,out,flags


def payload(n):
    return struct.pack(">I",n)+bytes((n+j*29)&255 for j in range(4,n+4))


def context(ca,issuer,peers):
    cert=(x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
          .public_key(ca.public_key()).serial_number(42)
          .not_valid_before(datetime(2020,1,1,tzinfo=timezone.utc))
          .not_valid_after(datetime(2040,1,1,tzinfo=timezone.utc))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .sign(ca,hashes.SHA256()))
    ctx=SSL.Context(SSL.TLS_SERVER_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_2_VERSION)
    ctx.use_certificate(peers["server"][1])
    ctx.use_privatekey(peers["server"][0])
    ctx.check_privatekey()
    ctx.get_cert_store().add_cert(crypto.X509.from_cryptography(cert))
    ctx.set_verify(SSL.VERIFY_PEER|SSL.VERIFY_FAIL_IF_NO_PEER_CERT,lambda c,x,e,d,ok: ok)
    return ctx


def run(ctx,peers,case):
    srv=SSL.Connection(ctx,None)
    srv.set_accept_state()
    pe=pefile.PE(str(out/"CROSS44.EXE"))
    assert [i.name for i in pe.DIRECTORY_ENTRY_IMPORT[0].imports]==[b"Peer44"]
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    base=pe.OPTIONAL_HEADER.ImageBase
    u.mem_map(base,pe.OPTIONAL_HEADER.SizeOfImage)
    u.mem_write(base,pe.get_memory_mapped_image())
    u.mem_map(0x200000,0x10000)
    u.mem_map(0x300000,0x1000)
    u.mem_write(0x300000,struct.pack("<I",0xe12fff1e))
    u.mem_write(pe.DIRECTORY_ENTRY_IMPORT[0].imports[0].address,struct.pack("<I",0x300000))
    u.reg_write(UC_ARM_REG_SP,0x20fff0)
    end=0x300100
    u.reg_write(UC_ARM_REG_LR,end)
    incoming=deque()
    seq,ack,mux,remote=0xffffff00,1,3,12
    active=done=closed=False

    def queue(data):
        nonlocal remote,seq
        start=seq
        seq=(seq+len(data))&0xffffffff
        p=header(6,36+len(data),remote,mux-1,0xfaceface)+tcp(62078,1,start,ack,16)+data
        remote+=1
        # Each test uses different USB boundaries, including a split header.
        width=19 if case=="tiny" else 512
        for pos in range(0,len(p),width): incoming.append(p[pos:pos+width])

    def hook(cpu,addr,size,user):
        nonlocal mux,ack,active,done,closed
        write,ptr,n=(u.reg_read(UC_ARM_REG_R0+j) for j in range(3))
        if not write:
            assert n==512 and incoming
            packet=incoming.popleft()
            cpu.mem_write(ptr,packet)
            cpu.reg_write(UC_ARM_REG_R0,len(packet))
            return
        raw=bytes(cpu.mem_read(ptr,n))
        assert 36<=n<=484
        assert raw[:14]==header(6,n,mux,0)[:14] and raw[16:24]==tcp(1,62078,ack,0,16)[:8]
        assert raw[28:36]==tcp(1,62078,ack,0,16)[12:]
        mux+=1
        if n>36:
            ack+=n-36
            queue(b"")
            assert srv.bio_write(raw[36:])==n-36
            try:
                if not active:
                    srv.do_handshake()
                    assert srv.get_peer_certificate(as_cryptography=True)==peers["client"][1]
                    assert srv.get_cipher_name()=="ECDHE-RSA-AES128-GCM-SHA256"
                    active=True
                elif not done:
                    assert srv.recv(1024)==payload(914)
                    assert srv.send(payload(4092))==4096
                    done=True
                else:
                    try: srv.recv(64)
                    except SSL.ZeroReturnError:
                        closed=srv.shutdown()
            except SSL.WantReadError:
                pass
            while True:
                try: data=srv.bio_read(383)
                except SSL.WantReadError: break
                queue(data)
        cpu.reg_write(UC_ARM_REG_R0,n)
    u.hook_add(UC_HOOK_CODE,hook,begin=0x300000,end=0x300000)
    u.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,end,timeout=30000000)
    code=u.reg_read(UC_ARM_REG_R0)
    assert u.reg_read(UC_ARM_REG_PC)==end and code==0 and active and done and closed and not incoming,(case,code,active,done,closed,len(incoming))
    print("PASS ARM BearSSL / OpenSSL mutual TLS 1.2",case,"frames",mux-3,remote-12)


if __name__=="__main__":
    objects=prepare()
    ca,issuer,peers=fixtures(out/"fixture43.h")
    ctx=context(ca,issuer,peers)
    build("CROSS44",*flags,objects=objects,folder=out,src="probe/cross44.c")
    for case in ("normal","tiny"): run(ctx,peers,case)
