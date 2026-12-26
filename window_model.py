"""Deterministic in-memory window messages and GDI for the TEST ARM executable."""
from collections import deque
import struct
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR

class Window:
    def __init__(self,scenario,clicks):
        self.events=deque([(15,0,0)])
        self.ops=[]
        self.objects={}
        self.chosen={1:100,2:100}
        self.tick=1000
        self.closed=False
        self.copies=self.sounds=0
        self.scenario=scenario
        self.manual=clicks is not None
        if clicks is None:
            clicks=[(180,146),(510,130),(170,300),(400,400)]
            if scenario=="silent": clicks[2]=(530,300)
            if scenario=="timeout": clicks=[]
            if scenario=="drag": clicks=[(530,150,200,120),(400,400)]
        for pt in clicks:
            x,y=pt[:2]
            x2,y2=pt[-2:]
            self.events.extend([(0x201,1,x+y*65536),(0x202,0,x2+y2*65536)])
        if not self.manual:
            self.events.append((0x113,1,0))
    def run(self,call,u,args,readstr,uint):
        a,b,c,d,e,f,g=args
        def words(ptr,n=1):
            return struct.unpack("<"+"I"*n,u.mem_read(ptr,n*4))
        def obj(value):
            key=200+len(self.objects)
            while key in self.objects: key+=1
            self.objects[key]=value
            return key
        if call=="RegisterClassW":
            self.proc=words(a+4)[0]
            assert 0x10000<=self.proc<0x90000
        elif call=="CreateWindowExW":
            assert (g,d)==(800,0x80000000)
            if self.scenario=="no_window": return 0
            return 77
        elif call=="CreateFontIndirectW":
            return obj(-struct.unpack("<i",u.mem_read(a,4))[0])
        elif call=="CreateSolidBrush": return obj(a)
        elif call=="CreateCompatibleBitmap":
            assert (b,c)==(800,480)
            if self.scenario=="low_memory": return 0
            return obj("bitmap")
        elif call=="SelectObject":
            old=self.chosen[a]
            self.chosen[a]=b
            return old
        elif call=="DeleteObject":
            assert a not in self.chosen.values()
            del self.objects[a]
        elif call=="SetTextColor": self.color=b
        elif call=="FillRect":
            if a==1: self.ops.append(("rect",words(b,4),self.objects[c]))
        elif call=="DrawTextW":
            if a==1: self.ops.append(("text",words(d,4),self.color,readstr(b),self.objects.get(self.chosen[a],16)))
        elif call=="BeginPaint": self.ops.clear()
        elif call=="GetMessageW":
            if self.closed: return 0
            if not self.events and self.manual:
                u.emu_stop()
                return 0
            msg,w,l=self.events.popleft()
            u.mem_write(a,struct.pack("<4I",77,msg,w,l))
        elif call=="DispatchMessageW":
            # Jump to the app's real ARM WndProc, returning to the original caller.
            for i,x in enumerate(words(a,4)): u.reg_write(UC_ARM_REG_R0+i,x)
            u.reg_write(UC_ARM_REG_PC,self.proc)
            return words(a)[0]
        elif call=="InvalidateRect": self.events.appendleft((15,0,0))
        elif call=="DestroyWindow":
            self.events.clear()
            self.events.append((2,0,0))
        elif call=="PostQuitMessage": self.closed=True
        elif call=="SetTimer":
            assert (b,c) in [(1,90000),(2,100)]
            if self.scenario=="notimer": return 0
        elif call=="CreateCompatibleDC": return 2
        elif call=="BitBlt":
            assert (a,b,c,d,e,f)==(1,0,0,800,480,2)
            self.tick+=20 if self.scenario=="slow" else 10
            self.copies+=1
            if self.scenario=="blit_error": return 0
        elif call=="GetTickCount": return self.tick
        elif call=="CreateThread":
            if self.scenario=="threadfail": return 0
            # Execute the ARM worker inline and return a synthetic thread handle.
            self.events.appendleft((0x113,2,0))
            stub=0x300e00
            u.mem_write(stub,struct.pack("<3I",0xe3a00042,0xe51ff004,u.reg_read(UC_ARM_REG_LR)))
            u.reg_write(UC_ARM_REG_LR,stub)
            u.reg_write(UC_ARM_REG_PC,c)
            return d
        elif call=="WaitForSingleObject":
            assert (a,b)==(66,0)
            return 0
        elif call=="Sleep":
            self.tick+=a
            if self.scenario!="stuck" and self.tick>=self.done:
                uint(self.buffer+16,3)
        elif call=="waveOutOpen":
            assert (b,d,e,f)==(0,0,0,0)
            assert words(c,5)==(0x20001,44100,176400,0x100004,0)
            uint(a,81)
            return 4 if self.scenario=="busy" else 0
        elif call.startswith("waveOut"):
            assert a==81
            if call=="waveOutPrepareHeader":
                assert c==32 and words(b,2)[1]==1234800
                uint(b+16,2)
            elif call=="waveOutWrite":
                self.buffer=b
                self.done=self.tick+7000
                if self.scenario=="writefail": return 34
                self.sounds+=1
            elif call=="waveOutReset": uint(self.buffer+16,3)
            elif call=="waveOutUnprepareHeader": uint(b+16,0)
            elif call!="waveOutClose": raise ValueError(call)
            return 0
        elif call=="PlaySoundW":
            if words(a+40)[0]==1234800:
                assert b==0 and c==0x16
                self.tick+=7000
                self.sounds+=1
                return int(self.scenario!="audio_error")
            assert b==0 and c==0x16
            assert u.mem_read(a,4)==b"RIFF" and words(a+40)[0]==13230
            pcm=struct.unpack("<6615h",u.mem_read(a+44,13230))
            assert 1000<=max(pcm)<=1024 and min(pcm)>=-1024 and pcm[0]==pcm[-1]==0
            self.sounds+=1
            return int(self.scenario!="audio_error")
        elif call not in ("SetBkMode","EndPaint","DeleteDC","KillTimer","ShowWindow","UpdateWindow","DefWindowProcW"):
            raise ValueError(call)
        return 1

