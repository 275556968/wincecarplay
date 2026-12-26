"""Build paired A/V sync tests using the existing stereo WAV. No audio output on the PC."""
from pathlib import Path
import subprocess as sp
from imageio_ffmpeg import get_ffmpeg_exe
import numpy as np
import cv2
from tempfile import TemporaryDirectory
from wave import open as wave_open

ROOT=Path(__file__).resolve().parent/"release"
ff=get_ffmpeg_exe()
def build_av():
    audio=ROOT/"CEProbe/STEREO.WAV"
    with wave_open(str(audio)) as w:
        assert w.getframerate()==44100 and w.getnchannels()==2 and w.getnframes()==308700
        data=np.frombuffer(w.readframes(308700),dtype="<i2").reshape(175,1764,2)
    with TemporaryDirectory() as tmp:
        raw=Path(tmp)/"sync.bgr"
        with raw.open("wb") as f:
            for i,samples in enumerate(data):
                frame=np.full((272,480,3),(32,22,14),np.uint8)
                def text(s,x,y,scale,color=(250,247,234)):
                    cv2.putText(frame,s,(x,y),cv2.FONT_HERSHEY_SIMPLEX,scale,color,2,cv2.LINE_AA)
                text("CEProbe     /     A/V SYNC",22,36,.7)
                for j,name in enumerate(("LEFT","RIGHT")):
                    amp=int(np.abs(samples[:,j]).max())
                    x=22+224*j
                    frame[62:194,x:x+212]=(60,44,29)
                    text(name,x+44,128,1.15,(191,228,91) if amp>100 else (156,127,100))
                    frame[161:176,x+12:x+12+min(188,amp//22)]=(125,199,255)
                text(f"{i/25:04.2f} s",22,242,.8)
                text(f"{i+1:03d} / 175",312,242,.8)
                f.write(frame.tobytes())
        for name,opts in [
            ("AVSYNC.MP4",["-c:v","libx264","-profile:v","baseline","-level:v","3.0","-refs","1","-bf","0","-crf","19","-movflags","+faststart","-c:a","aac","-b:a","128k"]),
            ("AVSYNC.WMV",["-c:v","wmv2","-b:v","600k","-c:a","wmav2","-b:a","128k"])]:
            dest=ROOT/"CEVIDEO"/name
            sp.run([ff,"-v","error","-y","-f","rawvideo","-pixel_format","bgr24","-video_size","480x272","-framerate","25","-i",str(raw),"-i",str(audio),"-pix_fmt","yuv420p","-g","25",*opts,str(dest)],check=True)
            def decode(*args):
                return sp.check_output([ff,"-v","error","-xerror","-i",str(dest),*args,"-"])
            assert len(decode("-map","0:v","-pix_fmt","gray","-fps_mode","passthrough","-f","rawvideo"))==175*480*272
            pcm=np.frombuffer(decode("-map","0:a","-f","s16le"),dtype="<i2").reshape(-1,2)
            assert abs(len(pcm)-308700)<4410
            for start,ch in [(2,0),(4,1)]:
                peak=np.abs(pcm[start*44100:(start+1)*44100]).max(axis=0)
                assert peak[ch]>1500 and peak[1-ch]<200
            print(name,dest.stat().st_size,len(pcm),"samples OK")
if __name__=="__main__":
    build_av()
