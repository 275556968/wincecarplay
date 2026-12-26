import build, sys
sys.path.append(str(build.root/'net632'))
from deps import src, units
import shutil
work=build.work/'host634'
work.mkdir(exist_ok=True)

flags=['-ffunction-sections','-fdata-sections','-I','net633','-I','net632','-I',str(src/'include')]
shutil.copyfile(src.parent/'COPYING',work/'lwIP-COPYING.txt')
objs=[]
for unit in [src/'netif/ethernet.c',*[src/'core'/(x+'.c') for x in units]]:
    obj=work/(unit.stem+'.o')
    build.compile_arm(unit,obj,*flags)
    objs.append(obj)
port=work/'port.o'
build.compile_arm('net633/port.c',port,*flags,'-DNET634','-Dentry=unused633')
opts=tuple('-D'+x for x in 'CFG13 ROUTE15 TYPE18 MODE19 SWITCH20 NTB21 RX22 WAIT23 TRAFFIC24 PASSIVE630 NET634'.split())
build.build('IPUSB634',*opts,'-ffunction-sections','-fdata-sections','-Wno-unused-function',folder=build.work,src='driver/iphone/live.c',exports=('USBDeviceAttach',),objects=objs+[port],writable=True)
build.embed(build.work/'IPUSB634.DLL','observer634')
build.build('IPRUN634','-DUSB_CHILD','-DLIVE12',*opts,folder=build.work,src='probe/swap.c')
build.embed(build.work/'IPRUN634.EXE','helper634')
build.build('IPNCM34','-DLIVE12',*opts,folder=build.work,src='probe/swap.c')
