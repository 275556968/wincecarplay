"""Build SD media for the 6.39 cable comparison; never write to the USB release.

Run after the regular 6.39 build. Only the already-built driver, compiler
objects and media marker are needed. No device I/O or local identities.
"""
from pathlib import Path
import hashlib
import shutil
import tempfile
import build

ROOT = build.root
USB = ROOT / 'release/CEProbe'
BASE = ROOT / '.build'
DRIVER = BASE / 'IPUSB637.DLL'
MARKER = USB / 'CP10.ID'
DRIVER_SHA = '6fb2473c579e26b33b9b23066f38ef3c3aa2a1f8a9b8dbb1b94d3d7fb066eda9'
USB_SHA = 'dc6972fe47de212c97c5dd39b43b99d456780f4a486c5fabec622d84a367d4e7'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(folder):
    helper = (folder / 'IPSD639.EXE').read_bytes()
    card = folder / 'CEProbe'
    launcher = (card / 'IPNCM37.EXE').read_bytes()
    if digest(DRIVER) != DRIVER_SHA or helper.count(DRIVER.read_bytes()) != 1:
        raise ValueError('Expected the original 6.39 USB network driver, unmodified')
    if launcher.count(helper) != 1:
        raise ValueError('Launcher/helper mismatch')
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / 'CP10.ID').read_bytes() != marker:
        raise ValueError('Wrong media marker')
    # Older helper images inside the cleanup table intentionally retain their
    # original strings. Only the current helper may be used for SD execution.
    sd = '\\Storage Card\\CEProbe\\'
    for data, required in ((launcher, [sd+'IPNCM37.EXE', sd+'CP10.ID', 'CEProbe 6.39 SD']),
                           (helper, [sd+'CP10.ID', sd+'QH00.TXT', 'lwIP / SD',
                                     '保留 SD 卡，USB 口留空', '保存报告到 SD 卡'])):
        for string in required:
            if string.encode('utf-16le') not in data:
                raise ValueError('Missing SD media string: ' + string)
    for stale in ['\\USB Disk\\', '拔 U 盘', '插回', '换盘提示']:
        if stale.encode('utf-16le') in helper:
            raise ValueError('USB-only helper path or instruction: '+stale)


def make():
    if digest(DRIVER) != DRIVER_SHA or digest(USB/'IPNCM37.EXE') != USB_SHA:
        raise ValueError('Use this comparison build only with the verified 6.39 baseline')
    if not (BASE/'lwip632.tar.gz').is_file():
        raise FileNotFoundError('Prepare the regular 6.39 build first')
    from build_pair46 import flags637, inc_flags
    flags = flags637()
    objs = sorted((BASE/'bear46').glob('*.o'))
    if not objs:
        raise FileNotFoundError('Missing 6.39 compiler objects')
    folder = Path(tempfile.mkdtemp(dir=BASE, prefix='card639_'))
    saved = build.work
    try:
        # Reject mismatched objects or flags, and exercise the no-SD build.
        usb_check = folder/'usb_check'
        usb_check.mkdir()
        build.work = usb_check
        build.build('IPRUN637', '-DUSB_CHILD', '-DLIVE12', *flags, *inc_flags,
                    folder=usb_check, src='probe/swap.c', objects=objs)
        if (usb_check/'IPRUN637.EXE').read_bytes() != (BASE/'IPRUN637.EXE').read_bytes():
            raise ValueError('USB helper changed: rebuild the pinned USB baseline first')
        build.build('IPNCM37','-DLIVE12',*flags,folder=usb_check,src='probe/swap.c')
        if digest(usb_check/'IPNCM37.EXE') != USB_SHA:
            raise ValueError('Original USB launcher is not reproducible')
        print('PASS: original USB helper and launcher reproduced byte-for-byte', flush=True)
        build.work = folder
        card = folder/'CEProbe'
        card.mkdir()
        build.build('IPSD639', '-DSD639', '-DUSB_CHILD', '-DLIVE12', *flags, *inc_flags,
                    folder=folder, src='probe/swap.c', objects=objs)
        build.embed(folder/'IPSD639.EXE', 'helper637')
        (folder/'helper637.h').rename(folder/'sd_helper639.h')
        build.build('IPNCM37','-DSD639','-DLIVE12',*flags,'-I',str(folder),
                    folder=card,src='probe/swap.c')
        shutil.copyfile(MARKER, card/'CP10.ID')
        (card/'mfi-identity').mkdir()
        verify(folder)
        print('SD SHA256:',digest(card/'IPNCM37.EXE'))
        print('SD_STAGE:',folder)
        return folder
    finally:
        build.work = saved


if __name__=='__main__':
    make()
