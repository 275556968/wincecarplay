from deps import *
elf=out/'net632.elf'
subprocess.run([root/'.tools/ziglang/zig.exe','cc','-target','arm-linux-musleabi','-mcpu=arm926ej_s','-Os','-g','-fno-stack-protector','-static','-Wno-unused-command-line-argument','-nostartfiles','-Wl,-e,boot','-Wl,--gc-sections','-ffunction-sections','-fdata-sections','-I',here,'-I',src/'include',here/'receiver.c',src/'netif/ethernet.c',*[src/'core'/(x+'.c') for x in units],*['-Wl,-u,'+x for x in 'feed tick first failed accepted received closed ntx tx rx tcp_active_pcbs tcp_tw_pcbs'.split()],'-o',elf],check=True)
print(elf,elf.stat().st_size)
