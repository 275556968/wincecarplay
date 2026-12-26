"""Synthetic shapes only. No real phone response or usable key material."""
import base64
import plistlib
import struct

from driver.iphone.mock22 import RX
from driver.iphone.mock39 import Wired, QUERY

SPECIAL={"spki":1,"tiny":1,"echo":1,"max":1,"nul":1,"badpem":5,"badbase":5,
         "badpad":5,"badder":5,"badoid":5,"bade":5,"badbits":5,"badkey":4,
         "other":4,"noanswer":4,"badrequest":4,"extra":5}

def shape(k):
    return (2 if k in ("spki","badoid") else 1,
            {"tiny":1024,"max":4096,"echo":3072,"badbits":512}.get(k,2048))

def item(tag,payload):
    n=len(payload)
    size=bytes([n]) if n<128 else bytes([129,n]) if n<256 else b"\x82"+n.to_bytes(2,"big")
    return bytes([tag])+size+payload

def public_body(s):
    k=s.removeprefix("io_")
    fmt,bits=shape(k)
    modulus=b"\x00"+b"\xb5"*(bits//8)
    der=item(48,item(2,modulus)+item(2,b"\x02" if k=="bade" else b"\x01\x00\x01"))
    if k=="badder": der=der[:-1]
    label=b"RSA PUBLIC KEY"
    if fmt==2:
        algorithm=bytes.fromhex("300d06092a864886f70d0101010500")
        if k=="badoid": algorithm=algorithm[:-1]+b"x"
        der=item(48,algorithm+item(3,b"\x00"+der))
        label=b"PUBLIC KEY"
    payload=base64.encodebytes(der)
    if k=="badpad": payload+=b"==="
    pem=b"-----BEGIN "+label+b"-----\n"+payload+b"-----END "+label+b"-----\n"
    if k=="nul": pem+=b"\0"
    if k=="extra": pem+=b"X"
    if k=="badpem": pem=pem[:-5]
    info={"Request":"GetValue","Value":pem}
    if k=="qerror": info={"Request":"GetValue","Error":"Denied"}
    if k=="qwrong": info["Value"]="not data"
    if k=="qreverse": info=dict(reversed(info.items()))
    if k in ("echo","badkey"): info["Key"]="Other" if k=="badkey" else "DevicePublicKey"
    if k=="other": info["Extra"]=1
    if k=="badrequest": info["Request"]="QueryType"
    if k=="noanswer": del info["Value"]
    body=plistlib.dumps(info,sort_keys=False,fmt=plistlib.FMT_BINARY if k=="qbinary" else plistlib.FMT_XML)
    if k=="qbig": body=b" "*1000+body
    if k=="qfake": body=b"garbage"+body
    if k=="badbase": body=body.replace(b"<data>",b"<data>!")
    if k=="qduplicate": body=body.replace(b"</dict>",b"<key>Value</key><data>AA==</data></dict>")
    return body

class Public(Wired):
    size,opened,finished=2016,0x40554950,0x40444e45
    public=True
    expected={**QUERY,**SPECIAL}

    def run(self,u,name,args):
        if name=="close" and args[0] in self.handles and self.completed:
            assert not any(u.mem_read(RX,9216))
        return super().run(u,name,args)

    def next_result(self,before,out,rc):
        assert b"PUBLIC KEY" not in out and b"\xb5"*12 not in out
        query=struct.unpack_from("<I",out,1964)[0]
        assert struct.unpack_from("<2I",out,2008)==(shape(self.kind) if query==1 or self.kind=="qclose" and query==2 else (0,0))
        super().next_result(before,out,rc)
