"""Generate known, deterministic compressed frames for the 0.8 test. No external media."""
from pathlib import Path
import struct
import cv2
import numpy as np
from math import cos,pi

def jpg(i):
    im=np.full((352,640,3),(47,33,22),np.uint8)
    aa=cv2.LINE_AA
    def road(points,color,l):
        cv2.polylines(im,[np.array(points,np.int32)],False,color,l,aa)
    for x in range(-150,801,85):
        road([(x,0),(x+90,352)],(70,53,38),6)
    for y in range(-40,440,70):
        road([(0,y),(640,y-84)],(70,53,38),5)
    road([(436,-20),(476,101),(603,244),(615,360)],(117,85,36),37)
    road([(-20,141),(249,172),(420,60),(660,70)],(91,74,54),12)
    road([(-8,242),(655,242)],(102,89,69),23)
    road([(58,242),(582,242)],(210,208,60),9)
    cv2.rectangle(im,(20,18),(272,100),(36,74,33),-1)
    road([(47,76),(47,47),(76,47)],(245,254,250),5)
    road([(66,37),(77,47),(66,57)],(245,254,250),5)
    cv2.putText(im,"350 m",(100,60),0,1,(250,250,248),2,aa)
    cv2.putText(im,"East Avenue",(100,84),0,.54,(187,225,200),1,aa)
    cv2.putText(im,"RIVERSIDE",(394,146),0,.58,(183,167,142),1,aa)
    cv2.putText(im,"A4L    /    JPEG    %02d"%(i+1),(26,326),0,.58,(223,217,197),1,aa)
    for j,col in enumerate([(50,67,249),(110,226,35),(255,140,24)]):
        cv2.rectangle(im,(487+j*44,302),(523+j*44,325),col,-1)
    x=56+i*23
    cv2.circle(im,(x,242),24,(255,255,255),-1,aa)
    cv2.circle(im,(x,242),21,(124,69,13),-1,aa)
    cv2.fillPoly(im,[np.array([(x-10,228),(x+16,242),(x-10,256),(x-4,242)])],(252,253,255),aa)
    ok,data=cv2.imencode('.jpg',im,[cv2.IMWRITE_JPEG_QUALITY,82])
    assert ok
    return data.tobytes()

def patch(i):
    a=np.full((96,320),0x1126,np.uint16)
    a[45:51,16:304]=0x39eb
    x=22+round(137*(1-cos(i*pi/16)))
    a[45:51,16:x]=0x4657
    cv2.circle(a,(x,48),18,0xffff,-1)
    cv2.circle(a,(x,48),14,0x0657,-1)
    a[80:83,12:308]=0x2189
    return a

def encode(a):
    f=a.ravel()
    edges=np.r_[0,np.flatnonzero(f[:-1]!=f[1:])+1,len(f)]
    buf=bytearray()
    for p,q in zip(edges,edges[1:]):
        while p<q:
            n=min(128,q-p)
            buf.extend(struct.pack("<BH",0x80|(n-1),f[p]))
            p+=n
    return bytes(buf)

def generate():
    dest=Path('.build/frames.h')
    dest.parent.mkdir(exist_ok=True)
    with dest.open("w",encoding="ascii") as out:
        for name,items in (("jpeg",[jpg(i) for i in range(24)]),("tile",[encode(patch(i)) for i in range(32)])):
            for idx,data in enumerate(items):
                print(f"static const unsigned char {name}{idx}[]={{",file=out)
                for n in range(0,len(data),48):
                    print(",".join(map(str,data[n:n+48]))+",",file=out)
                print("};",file=out)
            print(f"static const Sample {name}_samples[]={{",file=out)
            for i in range(len(items)):
                print(f"{{{name}{i},sizeof({name}{i})}},",file=out)
            print("};",file=out)
if __name__=="__main__": generate()
