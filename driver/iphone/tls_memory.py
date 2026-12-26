"""Offline, ephemeral mutual TLS in memory. No sockets, phone data or key files."""
from pathlib import Path
import sys
from datetime import datetime, timedelta, timezone
import struct

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".tools/tls42"))
from OpenSSL import SSL, crypto
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

VERSIONS=(SSL.TLS1_2_VERSION,SSL.TLS1_3_VERSION)


def identity(name, purpose):
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    subject=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,name)])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=10)).not_valid_after(now+timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(x509.ExtendedKeyUsage([purpose]),critical=False)
          .sign(key,hashes.SHA256()))
    return key,cert


def endpoint(version,client,own,peer):
    ctx=SSL.Context(SSL.TLS_CLIENT_METHOD if client else SSL.TLS_SERVER_METHOD)
    ctx.set_min_proto_version(version)
    ctx.set_max_proto_version(version)
    ctx.use_certificate(own[1])
    ctx.use_privatekey(own[0])
    ctx.check_privatekey()
    if peer:
        ctx.get_cert_store().add_cert(crypto.X509.from_cryptography(peer[1]))
    ctx.set_verify(SSL.VERIFY_PEER|SSL.VERIFY_FAIL_IF_NO_PEER_CERT,
                   lambda conn,cert,err,depth,ok: ok)
    conn=SSL.Connection(ctx,None)
    if client:
        conn.set_connect_state()
        conn.set_tlsext_host_name(b"offline.invalid")
    else:
        conn.set_accept_state()
    return conn


def drain(src,dst):
    out=bytearray()
    while True:
        try: part=src.bio_read(16384)
        except SSL.WantReadError: break
        out.extend(part)
        # Exercise split records at USB-sized and smaller boundaries.
        at=0
        for limit in (1,3,17,511):
            if at>=len(part): break
            at+=dst.bio_write(part[at:at+limit])
        while at<len(part):
            at+=dst.bio_write(part[at:at+512])
    return bytes(out)


def transfer(src,dst,n):
    sample=bytes((i&255 for i in range(n)))
    frame=struct.pack(">I",n)+sample
    for j in range(0,len(frame),473):
        block=frame[j:j+473]
        assert src.send(block)==len(block)
        assert drain(src,dst)
    received=bytearray()
    while len(received)<len(frame):
        received+=dst.recv(211)
    assert received==frame


def exchange(version,client,server,untrusted=""):
    a=endpoint(version,True,client,server if untrusted!="server" else None)
    b=endpoint(version,False,server,client if untrusted!="client" else None)
    ready=[False,False]
    hello=b""
    for _ in range(24):
        for j,(src,dst) in enumerate(((a,b),(b,a))):
            if not ready[j]:
                try:
                    src.do_handshake()
                    ready[j]=True
                except SSL.WantReadError:
                    pass
            part=drain(src,dst)
            if j==0 and not hello: hello=part
        if all(ready): break
    assert all(ready) and hello and not untrusted
    for session,peer in ((a,server),(b,client)):
        assert session.get_protocol_version()==version
        assert session.get_peer_certificate(as_cryptography=True)==peer[1]
    transfer(a,b,914)
    transfer(b,a,4092)
    for src,dst in ((a,b),(b,a),(a,b)):
        src.shutdown()
        drain(src,dst)
    return hello


def samples(negative=False):
    client=identity("local.test",x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
    server=identity("offline.invalid",x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)
    result={}
    for version in VERSIONS:
        result[version]=exchange(version,client,server)
        if negative:
            for side in ("server","client"):
                try: exchange(version,client,server,side)
                except SSL.Error as exc:
                    if "certificate verify failed" not in str(exc).lower(): raise
                else: raise AssertionError("untrusted peer accepted")
    return result


if __name__=="__main__":
    for version in samples(negative=True):
        print("PASS PC memory-only",hex(version),"mutual TLS, both trust failures and 914/4092-byte frames")
