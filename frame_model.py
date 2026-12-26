"""Host-only GDI fixture. Decode and blit arguments come from the actual ARM executable."""
from window_model import Window
from unicorn.arm_const import UC_ARM_REG_SP
import struct

BITS=0x400000

class FrameWindow(Window):
    def __init__(self,scenario):
        super().__init__(scenario,[])
        self.manual=False
        self.timer=False
        self.started=False
        self.ticks=0
        self.ratings=0
        self.frames=[]
        self.patches=[]
        self.mapped=False
    def tap(self,x,y):
        self.events.extend([(0x201,1,x+y*65536),(0x202,0,x+y*65536)])
    def schedule(self):
        if self.scenario=="timeout": self.events.append((0x113,1,0))
        elif not self.started:
            self.started=True
            self.tap(300,324)
        elif self.timer:
            if self.scenario=="stop" and self.ticks: self.tap(360,430)
            else:
                self.tick+=(195 if not self.ratings else 150) if self.scenario=="all" else 1667
                self.ticks+=1
                assert self.ticks<70
                self.events.append((0x113,2,0))
        elif self.ratings<2 and any(op[0]=="text" and op[3]=="流畅" for op in self.ops):
            self.tap(100+182*self.ratings,310)
            self.ratings+=1
        else: self.tap(340,433)
    def run(self,call,u,args,readstr,uint):
        a,b,c,d,e,f,g=args
        if call=="GetMessageW" and not self.closed and not self.events: self.schedule()
        if call=="FlushFileBuffers":
            assert a==42
            return 1
        if call=="CreateDIBSection":
            assert (a,c,e,f)==(2,0,0,0)
            assert struct.unpack("<IiiHH9I",u.mem_read(b,52))==(40,640,-352,1,16,3,0,0,0,0,0,0xf800,0x7e0,31)
            if self.scenario=="no_dib": return 0
            assert not self.mapped
            u.mem_map(BITS,640*352*2)
            self.mapped=True
            uint(d,BITS)
            self.objects[400]="dib"
            return 400
        if call=="SetTimer" and b==2:
            assert c==33 and not self.timer
            self.timer=self.scenario!="no_anim_timer"
            return 2 if self.timer else 0
        if call=="KillTimer" and b==2: self.timer=False
        if call=="BitBlt":
            sy,rop=struct.unpack("<2I",u.mem_read(u.reg_read(UC_ARM_REG_SP)+12,8))
            assert a==1 and f==2 and rop==0xcc0020 and self.chosen[2]==400
            data=bytes(u.mem_read(BITS,640*352*2))
            if d==320:
                assert (b,c,e,g,sy)==(240,176,96,160,128)
                self.patches.append(data)
            else:
                assert (b,c,d,e,g,sy)==(80,48,640,352,0,0)
                if self.ticks and not self.ratings: self.frames.append(data)
            self.tick+=2
            if self.scenario=="blit_error" and self.ticks: return 0
            return 1
        return super().run(call,u,args,readstr,uint)

