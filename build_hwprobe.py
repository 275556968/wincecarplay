"""Build, exercise and package the standalone WinCE probe, without drive access."""
import hashlib
import re
import subprocess
import sys
import zipfile
from pathlib import Path
import build
from build_sd687 import check_armv5te_only

stage = build.root / '.build/HWProbe1'
card = stage / 'CEProbe'
exe = card / 'HWPROBE.EXE'


def compile_probe():
    stage.mkdir(exist_ok=True)
    build.work = stage
    build.build('HWPROBE', folder=card, src='probe/hwprobe.c', writable=True)
    check_armv5te_only(stage / 'HWPROBE.o')


def clips():
    import imageio_ffmpeg
    ff = imageio_ffmpeg.get_ffmpeg_exe()
    folder = stage / 'HWVIDEO'
    folder.mkdir(exist_ok=True)
    for label, profile, pid, cabac, width, height in [
        ('A','baseline',66,0,800,480), ('B','main',77,1,800,480),
        ('C','high',100,0,800,480), ('D','high',100,1,800,480), ('E','high',100,1,480,288)]:
        path = folder / f'{label}.mp4'
        mode = int(pid == 100)
        subprocess.run([ff,'-v','error','-y','-f','lavfi','-i',f'testsrc2=size={width}x{height}:rate=30',
                        '-frames:v','600','-an','-c:v','libx264','-threads','4','-preset','veryfast',
                        '-profile:v',profile,'-level:v','3.1','-pix_fmt','yuv420p','-b:v','900k',
                        '-x264-params',f'cabac={cabac}:8x8dct={mode}:bframes=0:ref=1:keyint=30:scenecut=0',
                        '-movflags','+faststart',path],check=True)
        info = subprocess.run([ff,'-hide_banner','-i',path,'-frames:v','1','-c:v','copy','-bsf:v','trace_headers',
                               '-f','null','-'],check=True,stderr=subprocess.PIPE).stderr.decode(errors='replace')
        for name, expected in [('profile_idc',pid),('level_idc',31),('entropy_coding_mode_flag',cabac),
                               ('pic_width_in_mbs_minus1',width//16-1),('pic_height_in_map_units_minus1',height//16-1),
                               ('transform_8x8_mode_flag',mode)]:
            values = re.findall(r'\b'+name+r'\s+[01]+\s+= (\d+)',info)
            if not values and name=='transform_8x8_mode_flag' and not mode:
                continue
            assert set(values)=={str(expected)}, (name,values,info[:1500])
        result = subprocess.check_output([ff,'-v','error','-xerror','-i',path,'-fps_mode','passthrough','-f','framemd5','-'])
        assert sum(line.startswith(b'0,') for line in result.splitlines())==600 and b'1/30' in result
        print(label,profile,cabac,width,height,'600 frames OK',flush=True)
        yield path


def publish(videos):
    dest = build.root/'release/HWProbe1'
    dest.mkdir(exist_ok=True)
    archive = dest/'HWProbe1.zip'
    files = {p.relative_to(stage).as_posix():p.read_bytes() for p in [exe,*videos]}
    files['HWProbe1.txt'] = (build.root/'docs/HWProbe1.md').read_text(encoding='utf8').encode('utf-8-sig')
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
        for key,data in files.items():
            z.writestr(key,data)
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None and {k:z.read(k) for k in z.namelist()}==files
    for p in (exe,archive):
        print(p,p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest())


if __name__=='__main__':
    compile_probe()
    if '--compile' not in sys.argv:
        subprocess.run([sys.executable,'test_hwprobe.py'],check=True)
        publish(list(clips()))
