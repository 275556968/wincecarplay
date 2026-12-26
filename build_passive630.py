"""Build the standalone CEProbe 6.30 receiver. No pairing or accessory identity inputs."""
from build import build, embed, work


def build_next630():
    flags = tuple('-D' + name for name in (
        'CFG13', 'ROUTE15', 'TYPE18', 'MODE19', 'SWITCH20', 'NTB21',
        'RX22', 'WAIT23', 'TRAFFIC24', 'PASSIVE630'))
    build('IPUSB630', *flags, folder=work, src='driver/iphone/live.c',
          exports=('USBDeviceAttach',))
    embed(work / 'IPUSB630.DLL', 'observer630')
    build('IPRUN630', '-DUSB_CHILD', '-DLIVE12', *flags, folder=work, src='probe/swap.c')
    embed(work / 'IPRUN630.EXE', 'helper630')
    build('IPNCM30', '-DLIVE12', *flags, src='probe/swap.c')


if __name__ == '__main__':
    build_next630()
