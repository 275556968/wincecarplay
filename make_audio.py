"""Create a quiet spoken stereo comparison, no external media."""
from pathlib import Path
import subprocess
import wave
import numpy as np
import imageio_ffmpeg

rate=44100
out=Path("release/CEProbe")
ffmpeg=imageio_ffmpeg.get_ffmpeg_exe()
track=np.zeros((7*rate,2),dtype="<i2")
for i,when in enumerate([0.35,1.95,3.65,5.25]):
    source=Path(".build")/f"voice{i}.wav"
    pcm=subprocess.check_output([ffmpeg,"-v","error","-i",str(source),"-ar",str(rate),"-ac","1","-f","s16le","-"])
    v=np.frombuffer(pcm,dtype="<i2").astype(float)
    voiced=np.flatnonzero(abs(v)>60)
    v=v[max(0,voiced[0]-1500):voiced[-1]+1600]
    assert len(v)<1.48*rate
    v*=4200/np.max(abs(v))
    k=int(rate*when)
    for channel in ([0,1],[0],[1],[0,1])[i]:
        track[k:k+len(v),channel]=np.rint(v)
# A short soft lead-in before the first spoken cue.
t=np.arange(11025)/rate
track[:len(t),:]=(1100*np.sin(t*2*np.pi*523.25)*np.sin(t*4*np.pi)**2)[:,None]
assert not np.any(track[rate*2:rate*3,1]) and not np.any(track[rate*4:rate*5,0])
file=out/"STEREO.WAV"
with wave.open(str(file),"wb") as wav:
    wav.setparams((2,2,rate,0,"NONE","not compressed"))
    wav.writeframes(track.tobytes())
assert file.stat().st_size==1234844
subprocess.run([ffmpeg,"-loglevel","error","-y","-i",str(file),"-codec:a","libmp3lame","-b:a","160k","-joint_stereo","0",str(out/"STEREO.MP3")],check=True)
print("OK",file)
