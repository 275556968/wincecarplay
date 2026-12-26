"""CE process supervision and independent ARM playback simulation. No host process is started."""
from collections import Counter
from window_model import Window
from unicorn.arm_const import UC_ARM_REG_SP
import struct
from uuid import UUID

CHANNEL=0x320000

class Session(Window):
    def __init__(self,scenario):
        super().__init__(scenario,[])
        self.handles=set()
        self.manual=False

    def ipc(self,call,u,args,readstr):
        a,b,c,d,e,f,g=args
        if call=="CreateFileMappingW":
            assert (a,b,c,d,e)==(0xffffffff,0,4,0,9624)
            assert readstr(f)=="CEProbe_Video_07_Single"
            if self.scenario=="map_error" or (isinstance(self,Playback) and self.scenario=="worker_map"): return 0
            self.handles.add(63)
            return 63
        if call=="MapViewOfFile":
            assert (a,b,c,d,e)==(63,2,0,0,9624)
            if self.scenario=="view_error" or (isinstance(self,Playback) and self.scenario=="worker_view"): return 0
            self.handles.add(CHANNEL)
            return CHANNEL
        if call=="UnmapViewOfFile" or call=="CloseHandle":
            self.handles.remove(a)
            return 1
        return None

class VideoWindow(Session):
    def __init__(self,scenario):
        super().__init__(scenario)
        self.started=self.timer=self.running=self.stopped=False
        self.answers=self.steps=self.calls=0
        self.terminated=False

    def schedule(self):
        def tap(x,y):
            for event in [0x201,0x202]: self.events.append((event,1,x+(y<<16)))
        if not self.started:
            self.started=True
            tap(300,320)
        elif not self.timer:
            tap(330,430)
        elif self.scenario in ("stop","stop_hung","isolated_stop") and self.running and not self.stopped:
            self.stopped=True
            tap(660,435)
        elif self.scenario!="skip" and any(op[0]=="text" and op[3]=="基本同步" for op in self.ops):
            tap(100,320)
        elif self.scenario!="skip" and any(op[0]=="text" and op[3]=="流畅" for op in self.ops):
            tap(100+(self.answers%4)*182,320)
            self.answers+=1
        else:
            self.events.append((0x113,2,0))
            self.tick+=1000
        self.steps+=1
        assert self.steps<360

    def run(self,call,u,args,readstr,uint):
        a,b,c,d,e,f,g=args
        s=self.scenario
        val=self.ipc(call,u,args,readstr)
        if val is not None: return val
        if call=="GetMessageW" and not self.events and not self.closed: self.schedule()
        if call=="SetTimer" and b==2:
            assert c==200
            if s=="video_timer_fail": return 0
            self.timer=True
            return 2
        if call=="KillTimer" and b==2: self.timer=False
        if call=="FlushFileBuffers":
            assert a==42
            return 1
        if call=="CreateProcessW":
            from arm_model import execute
            assert readstr(a)==r"\USB Disk\CEProbe\VPLAY.EXE"
            assert readstr(b)==f"CE07_{self.calls}" and not any(args[2:])
            sp=u.reg_read(UC_ARM_REG_SP)
            x,y,process=struct.unpack("<3I",u.mem_read(sp+12,12))
            assert not x and not y and process and not self.running
            if s=="launch_error": return 0
            u.mem_write(process,struct.pack("<4I",88,89,101,102))
            self.handles.update((88,89))
            self.running=True
            self.calls+=1
            self.terminated=False
            isolated=s in ("isolated","no_exit","bad_arg","isolated_stop","worker_map","worker_view","map_error","view_error")
            self.worker=Playback(s,None if isolated else bytes(u.mem_read(CHANNEL,9624)))
            self.worker.command=readstr(b)
            if s=="isolated": self.worker.command='"'+readstr(a)+'" '+readstr(b)
            if s=="bad_arg": self.worker.command="CE07_9"
            if s=="no_arg": self.worker.command=""
            if s=="mismatch": self.worker.command="CE07_4"
            self.polls=0
            self.data=execute("VPLAY",s,self.base,self.worker)
            if s=="trace_denied": assert not self.worker.trace
            else:
                assert self.worker.trace.startswith("VPLAY 0.7 entry")
                if s in ("bad_arg","mismatch"): assert not self.worker.opened
                elif isolated:
                    assert "Command line fallback" in self.worker.trace
                    assert ["H264LOW.MP4","H264FULL.MP4","CHECK.AVI","AVSYNC.MP4","AVSYNC.WMV"][self.calls-1] in self.worker.trace
                    assert "Worker result: 1" in self.worker.trace
                else: assert "Shared session" in self.worker.trace
            if s in ("freeze_open","stop_hung","freeze_run","freeze_cleanup","kill_failed","stop"):
                step={"freeze_open":5,"freeze_run":9,"freeze_cleanup":10}.get(s,3)
                uint(CHANNEL+12,step)
            return 1
        if call=="GetExitCodeProcess":
            assert a==88 and not self.running and a in self.handles
            if s=="no_exit": return 0
            uint(b,0xc0000005 if s=="crash" else 1460 if self.terminated else self.worker.exit_code)
            return 1
        if call=="WaitForSingleObject":
            assert a==88 and b==0 and 88 in self.handles
            if s=="wait_error": return 0xffffffff
            self.polls+=1
            if s=="isolated" and self.polls<=14: return 258
            if s=="isolated_stop" and not self.terminated: return 258
            if s.startswith("freeze") or s in ("stop_hung","kill_failed","stop"):
                cancel=struct.unpack("<I",u.mem_read(CHANNEL+8,4))[0]
                if not self.terminated and not (s=="stop" and cancel): return 258
            elif s!="crash" and self.worker.data is not None: u.mem_write(CHANNEL,self.data)
            self.running=False
            return 0
        if call=="TerminateProcess":
            assert a==88 and b==1460 and self.running and 88 in self.handles
            assert s.startswith("freeze") or s in ("stop_hung","kill_failed","isolated_stop")
            assert u.mem_read(CHANNEL+8,4)==struct.pack("<I",1)
            self.terminated=s!="kill_failed"
            return int(self.terminated)
        return super().run(call,u,args,readstr,uint)

class Playback(Session):
    def __init__(self,scenario,data):
        super().__init__(scenario)
        self.data=data
        self.command=""
        self.started_at=None
        self.refs=Counter()
        self.libs=set()
        self.initialized=False
        self.running=False
        self.event_pending=False
        self.opened=0
    def bind(self,cpu,stub):
        if self.data is not None: cpu.mem_write(CHANNEL,self.data)
        cpu.mem_map(0x310000,0x4000)
        self.address={}
        slots={"graph":[0,5,13],"list":[3],
               "filter":[0,3,12],"quality":range(3,9),"ctl":[7,9],
               "event":[8,12],"video":[9,19,29,39]}
        for i,(obj,methods) in enumerate(slots.items()):
            addr=0x310000+i*0x200
            self.address[obj]=addr
            cpu.mem_write(addr,struct.pack("<I",addr+4))
            for slot in [2,*methods]:
                cpu.mem_write(addr+4+slot*4,struct.pack("<I",stub(f"com/{obj}/{slot}")))
    def run(self,call,u,args,readstr,uint):
        a,b,c,d,e,f,g=args
        s=self.scenario
        def obj(name,ptr):
            self.refs[name]+=1
            uint(ptr,self.address[name])
            return 0
        def guid(ptr):
            return str(UUID(bytes_le=bytes(u.mem_read(ptr,16))))
        val=self.ipc(call,u,args,readstr)
        if val is not None: return val
        if call=="GetCommandLineW":
            u.mem_write(CHANNEL+0x2800,(self.command+"\0").encode("utf-16le"))
            return CHANNEL+0x2800
        if call=="FlushFileBuffers":
            assert a==42
            return 1
        if call=="Sleep":
            assert a==100
            self.tick+=a
            if s=="stop": uint(CHANNEL+8,1)
            return 0
        if call=="PeekMessageW": return 0
        if call=="LoadLibraryW":
            assert readstr(a)==r"\Windows\ole32.dll"
            if s=="no_ole": return 0
            self.libs.add(410)
            return 410
        if call=="FreeLibrary":
            self.libs.remove(a)
            return 1
        if call=="GetFileAttributesW":
            assert readstr(a).startswith("\\USB Disk\\CEVIDEO\\")
            return 0xffffffff if s=="nofile" else 32
        if call=="GetIdleTime": return self.tick//4
        if call=="CoInitializeEx":
            if s=="co_err": return 0x80004005
            self.initialized=True
            return 0
        if call=="CoUninitialize":
            assert self.initialized and not any(self.refs.values())
            self.initialized=False
            return 0
        if call=="CoCreateInstance":
            assert self.initialized and not any(self.refs.values())
            assert guid(a)=="e436ebb3-524f-11ce-9f53-0020af0ba770"
            assert guid(d)=="56a868a9-0ad4-11ce-b03a-0020af0ba770" and (b,c)==(0,1)
            self.opened+=1
            return obj("graph",e) if s!="unregistered" else 0x80040154
        if not call.startswith("com/"): return super().run(call,u,args,readstr,uint)
        _,name,slot=call.split("/")
        slot=int(slot)
        assert a==self.address[name] and self.refs[name]>0
        if slot==2:
            self.refs[name]-=1
            return self.refs[name]
        if slot==0:
            q=guid(b)
            if name=="filter":
                assert q=="1bd0ecb0-f8e2-11ce-aac6-0020af0b99a3"
                return obj("quality",c) if s!="no_quality" else 0x80004002
            assert q.endswith("-0ad4-11ce-b03a-0020af0ba770")
            part={"56a868b1":"ctl","56a868b4":"video","56a868b6":"event"}[q[:8]]
            return obj(part,c) if s!="no_"+part else 0x80004002
        if name=="graph":
            if slot==13:
                file=readstr(b)
                assert file.startswith("\\USB Disk\\CEVIDEO\\") and c==0
                self.duration=7000 if "AVSYNC" in file else 10000
                if s=="unsupported" or (s=="no_mp4" and file.endswith(".MP4")): return 0x80040218
            else:
                self.enumerated=False
                return obj("list",b)
        if name=="list":
            if self.enumerated: return 1
            self.enumerated=True
            uint(d,1)
            return obj("filter",c)
        if name=="filter":
            if slot==12:
                u.mem_write(b,"Simulated renderer\0".encode("utf-16le"))
                return obj("graph",b+256)
            uint(b,0x98765432)
        if name=="video":
            if slot==39: assert (b,c,d,e)==(80,8,640,384)
            if slot==29: assert b in (77,0)
        if name=="ctl":
            if slot==7:
                if s=="run_err": return 0x80004005
                self.started_at=self.tick
                self.running=True
            else:
                assert self.running
                self.running=False
        if name=="event":
            if slot==12:
                assert self.event_pending
                self.event_pending=False
            else:
                assert self.running and e==0 and not self.event_pending
                if self.tick-self.started_at<self.duration or s=="stall": return 0x80004004
                self.event_pending=True
                uint(b,3 if s=="stream_error" else 1)
                uint(c,0x80004005 if s=="stream_error" else 0)
                uint(d,0)
        if name=="quality": uint(b,[0,self.duration//40,2500,0,0,0][slot-3])
        return 0
