"""Build HW2 in isolation. Publish only the tested executable for the SD root."""
from pathlib import Path
import hashlib
import subprocess
import sys
import zipfile
import build
from build_sd687 import check_armv5te_only

stage = build.root / '.build/HWProbe2'
exe = stage / 'HW2.EXE'


def make():
    stage.mkdir(exist_ok=True)
    build.work = stage
    build.build('HW2', folder=stage, src='probe/hw2.c', writable=True)
    check_armv5te_only(stage/'HW2.o')


def publish():
    subprocess.run([sys.executable, 'test_hw2.py'],check=True)
    folder = build.root / 'release/HWProbe2'
    folder.mkdir(exist_ok=True)
    data = exe.read_bytes()
    target = folder / exe.name
    target.write_bytes(data)
    archive = folder / 'HWProbe2.zip'
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
        z.write(target, target.name)
    with zipfile.ZipFile(archive) as z:
        assert z.namelist()==[target.name] and z.read(target.name)==data==target.read_bytes()
    for p in (target,archive):
        print(p.name,p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest())


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Build requires assertions')
    make()
    if '--compile' not in sys.argv:
        publish()
