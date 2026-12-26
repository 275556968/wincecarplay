"""Produce silent local playback samples. The AVI is a different codec/container control."""
import subprocess as sp
from pathlib import Path
import cv2
import numpy as np
from imageio_ffmpeg import get_ffmpeg_exe

OUT=Path(__file__).resolve().parent/"release"/"CEVIDEO"
OUT.mkdir(parents=True,exist_ok=True)
FPS=25
N=250

def sample(name,w,h,codec):
    mp4=codec=="libx264"
    opts=["-profile:v","baseline","-level:v","3.1","-preset","veryfast","-bf","0","-refs","1",
          "-crf","19","-maxrate","1200k","-bufsize","1800k","-movflags","+faststart"] if mp4 else ["-q:v","4","-vtag","XVID"]
    file=OUT/name
    cmd=[get_ffmpeg_exe(),"-loglevel","error","-y","-f","rawvideo","-pix_fmt","bgr24",
         "-s",f"{w}x{h}","-r",str(FPS),"-i","-","-an","-c:v",codec,"-pix_fmt","yuv420p","-g","25",*opts,str(file)]
    base=np.full((h,w,3),(32,22,14),np.uint8)
    scale=w/800
    mint=(189,229,91)
    light=(251,246,239)
    amber=(119,201,255)
    def label(im,msg,x,y,size,color):
        cv2.putText(im,msg,(round(x*scale),round(y*h/480)),cv2.FONT_HERSHEY_SIMPLEX,
                    size*scale,color,max(1,round(size*scale*1.8)),cv2.LINE_AA)
    label(base,"CEProbe   /   "+("H.264   MP4" if mp4 else "MPEG-4   AVI"),40,60,0.83,mint)
    label(base,f"{w} x {h}   /   25 FPS",472,60,0.75,light)
    for i,color in enumerate([(220,220,220),(20,210,220),(220,210,20),(30,210,40),(220,30,210),(35,35,218),(220,70,40),(60,55,50)]):
        base[round(.2*h):round(.37*h),round((40+90*i)*scale):round((128+90*i)*scale)]=color
    label(base,"TIME",40,240,.7,amber)
    label(base,"FRAME",470,240,.7,amber)
    base[round(.82*h):round(.90*h),round(40*scale):round(760*scale)]=(61,45,30)
    with sp.Popen(cmd,stdin=sp.PIPE) as proc:
        for i in range(N):
            img=base.copy()
            label(img,f"{i//25:02d}.{i%25*4:02d} s",40,340,2.45,light)
            label(img,f"{i+1:03d}",470,340,2.45,mint)
            label(img,"/ 250",644,340,1,light)
            cx=round((55+690*(1-abs(i%100-50)/50))*scale)
            cv2.circle(img,(cx,round(.86*h)),round(14*scale),mint,-1,cv2.LINE_AA)
            proc.stdin.write(img.tobytes())
        proc.stdin.close()
        assert proc.wait()==0
    cap=cv2.VideoCapture(str(file))
    count=0
    assert cap.get(cv2.CAP_PROP_FPS)==FPS
    while True:
        ok,im=cap.read()
        if not ok: break
        assert im.shape[:2]==(h,w)
        count+=1
    cap.release()
    assert count==N
    print(name,file.stat().st_size,count,"frames OK")

if __name__=="__main__":
    sample("H264LOW.MP4",480,272,"libx264")
    sample("H264FULL.MP4",800,480,"libx264")
    sample("CHECK.AVI",480,272,"mpeg4")
