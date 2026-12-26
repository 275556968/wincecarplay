import build, sys
sys.path.append(str(build.root/'net632'))
from deps import src, units
import shutil
work=build.work/'net633'
work.mkdir(exist_ok=True)
build.work=work
flags=['-ffunction-sections','-fdata-sections','-I','net633','-I','net632','-I',str(src/'include')]
shutil.copyfile(src.parent/'COPYING',work/'lwIP-COPYING.txt')
objs=[]
for unit in [src/'netif/ethernet.c',*[src/'core'/(x+'.c') for x in units]]:
    obj=work/(unit.stem+'.o')
    build.compile_arm(unit,obj,*flags)
    objs.append(obj)
build.build('IPNET633',*flags,folder=work,src='net633/port.c',exports=('boot','stats633','pump633'),objects=objs,writable=True)
