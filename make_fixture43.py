"""PUBLIC deterministic test identities, never for a real connection."""
from datetime import datetime,timezone
import hashlib
from Crypto.PublicKey import RSA
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization

def fixtures(path):
    def key(label):
        i=0
        def public_bytes(n):
            nonlocal i
            i+=1
            return hashlib.shake_256(b"PUBLIC CEProbe offline sample "+label+i.to_bytes(8,"big")).digest(n)
        k=RSA.generate(2048,randfunc=public_bytes)
        return serialization.load_der_private_key(k.export_key("DER"),None)
    def name(label):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,label)])
    def emit(label,b):
        if isinstance(b,int): b=b.to_bytes((b.bit_length()+7)//8,'big')
        lines=[','.join(str(x) for x in b[i:i+20]) for i in range(0,len(b),20)]
        return 'static const B '+label+'[]={\n'+',\n'.join(lines)+'\n};\n'
    ca=key(b"root")
    issuer=name("Offline test only")
    out="// PUBLIC, NOT FOR REAL CONNECTIONS\n"+emit("issuer",issuer.public_bytes())
    out+=emit("rootN",ca.public_key().public_numbers().n)+emit("rootE",65537)
    peers={}
    for serial,role in enumerate(("client","server"),43):
        k=key(role.encode())
        pub=k.public_key()
        cn=role+".invalid"
        cert=(x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer)
              .public_key(pub).serial_number(serial)
              .not_valid_before(datetime(2020,1,1,tzinfo=timezone.utc))
              .not_valid_after(datetime(2040,1,1,tzinfo=timezone.utc))
              .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
              .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]),critical=False)
              .sign(ca,hashes.SHA256()))
        out+=emit(role+'Der',cert.public_bytes(serialization.Encoding.DER))
        peers[role]=(k,cert)
        numbers=k.private_numbers()
        for item in ('p','q','dmp1','dmq1','iqmp'):
            out+=emit(role+item,getattr(numbers,item))
    path.write_text(out,encoding="ascii")
    return ca,issuer,peers
