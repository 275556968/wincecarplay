"""Test the actual PE binaries at both preferred and relocated bases."""
from arm_model import execute, DEVICE as p, ROOT
from import_profile import parse

def run(name,scenario,base):
    msg,outputs,attempts=execute(name,scenario,base)
    if name=="HELLO": assert "HELLO OK" in msg and not attempts
    else:
        assert "800 x 480" in msg and "62/92" in msg
        if scenario in ("wrongdir","internal"): assert "Path error" in msg and not attempts
        elif scenario=="readonly": assert "Create error 5" in msg and not outputs
        elif scenario=="full": assert "Create error 80" in msg and len(attempts)==99
        elif scenario=="short": assert "Write error 29" in msg
        else:
            prefix="HW" if name=="SCAN" else "CE"
            expected=prefix+("02" if scenario=="existing" else "01")+".TXT"
            assert "Saved: "+expected in msg
            text=outputs[0]
            assert "CPU architecture: 5" in text and str(p["virtual"]) in text
            assert ("OS unknown" if scenario=="noos" else "OS 6.0 build 3122") in msg
            if name=="SCAN":
                assert p["folder"]+"SCAN.EXE" in text
                if scenario=="large": assert "[TRUNCATED]" in text and "partial" in msg
                else: assert text.endswith("[END]\r\n")
                if scenario=="missing": assert "unavailable" in text and "error 2" in text
                elif scenario=="denied": assert "error 5" in text
                else:
                    assert "Mock audio channels=2" in text and "Name=DSK1:" in text
                    assert "USB Disk" in text and "BitsPixel: 16" in text
                    if scenario!="large": assert "mock.dll" in text
            elif scenario=="unicode": assert "硬盘 USB" in text
            elif scenario=="normal":
                report=ROOT/"reports/A4L/CE01.TXT"
                if report.exists():
                    assert parse(report)==p
                    assert report.read_bytes()==text.encode("utf-16")
    print("PASS",hex(base),name,scenario)

for addr in [0x10000,0x50000]:
    run("HELLO","normal",addr)
    for app in ("PROBE","SCAN"):
        cases="normal readonly existing full wrongdir short noos".split()
        cases+=["missing","denied","large","internal"] if app=="SCAN" else ["unicode"]
        for case in cases:
            run(app,case,addr)

from window_model import Window
def test_ui(scenario,base):
    w=Window(scenario,None)
    msg,outputs,attempts=execute("TEST",scenario,base,window=w)
    if scenario in ("internal","wrongdir"):
        assert not attempts and not outputs and "Path error" in msg
    elif scenario in ("readonly","full"):
        assert not outputs and "Create error" in msg
    elif scenario=="short":
        assert "Write error 29" in msg
    else:
        assert len(outputs)==1
        text=outputs[0]
        if scenario=="timeout":
            assert msg=="" and "Timeout: 1" in text and not w.sounds
        else:
            assert ("UI02.TXT" if scenario=="existing" else "UI01.TXT") in msg
        if scenario=="no_window": assert "Window error" in text
        elif scenario=="notimer": assert "No timer" in text
        elif scenario in ("timeout","drag"):
            assert "PlaySound: skipped" in text and w.copies==w.sounds==0
        else:
            assert "Pointer releases: 4" in text and "xy 180,146" in text and text.endswith("[END]\r\n")
            assert ("Heard: no" if scenario=="silent" else "Heard: yes") in text
            assert ("PlaySound: failed" if scenario in ("missing","audio_error") else "PlaySound: ok") in text
            if scenario in ("blit_error","low_memory"): assert "GDI BitBlt: failed" in text
            elif scenario=="slow": assert "Copies: 43" in text and "Elapsed ms: 860" in text
            else: assert "Copies: 48" in text and "Elapsed ms: 480" in text
    print("PASS",hex(base),"TEST",scenario)
for addr in [0x10000,0x50000]:
    for case in "normal readonly existing full internal wrongdir short missing blit_error silent audio_error timeout drag slow no_window notimer low_memory".split():
        test_ui(case,addr)

scan_report=ROOT/"reports/A4L/HW01.TXT"
if scan_report.exists():
    for addr in [0x10000,0x50000]:
        _,outputs,_=execute("SCAN","replay",addr)
        assert outputs[0].encode("utf-16")==scan_report.read_bytes()
        print("PASS",hex(addr),"SCAN replay")

def test_audio(case,addr):
    taps=[(130,80),(120,182),(120,310),(600,170),(465,310),
          (520,80),(120,182),(290,340),(600,170),(650,310),(420,425)]
    w=Window(case,taps)
    msg,files,names=execute("AUDIO",case,addr,w)
    if case=="internal": assert not names and not w.sounds
    elif case=="readonly": assert not files and "Create error 5" in msg
    elif case in ("nofile","truncated"):
        assert "Check STEREO.WAV" in msg and not w.sounds
    else:
        text=files[0]
        assert ("AU02.TXT" if case=="existing" else "AU01.TXT") in msg
        assert all(s in text for s in ("[AUX / PlaySound]","[CD / waveOut 0]","Heard: 无声","Heard: 左右分明","Heard: 仅主驾","Heard: 其他"))
        error={"busy":"open","stuck":"timeout","missing":"missing API","writefail":"write","threadfail":"worker","audio_error":"PlaySound"}
        if case in error: assert "Stage: "+error[case] in text
        else: assert w.sounds==4 and text.count("Elapsed ms: 7000")==4
    print("PASS",hex(addr),"AUDIO",case)

for addr in [0x10000,0x50000]:
    for case in "normal existing internal readonly nofile truncated missing busy stuck audio_error threadfail writefail".split():
        test_audio(case,addr)

def test_video(case,addr):
    msg,outputs,names=execute("VIDEO",case,addr)
    if case in ("wrongdir","internal"):
        assert "Path error" in msg and not names
    elif case in ("readonly","full"):
        assert "Create error" in msg and not outputs
    elif case=="short":
        assert "Write error" in msg
    else:
        assert ("VD02.TXT" if case=="existing" else "VD01.TXT") in msg
        text=outputs[0]
        assert text.endswith("[END]\r\n")
        if case=="normal":
            assert text.count("Event: 1 status=0x00000000")==5
            assert text.count("System busy percent estimate: 75")==5
            assert text.count("AV sync: 基本同步")==2
            assert "DirectDraw" not in text and text.count("Controller launch:")==5
            assert "H264FULL.MP4 result=1 observed=卡顿" in text
            assert "CHECK.AVI result=1 observed=无画面" in text
        if case in ("missing","no_ole","co_err","video_timer_fail"):
            assert "CoCreateInstance" not in text
        if case in ("no_video","no_quality"):
            assert text.count("result=1")==5
        if case=="no_quality": assert text.count("IQualProp unavailable")==5
        if case=="skip": assert text.count("Rating skipped")==5
        if case in ("stop","stop_hung"):
            assert "Stopped by user" in text and "result=4" in text
            assert ("Worker termination requested" in text)==(case=="stop_hung")
        if case in ("freeze_open","freeze_run","freeze_cleanup","kill_failed","wait_error","crash","stop","stop_hung"):
            assert text.count("Controller launch:")==1
            assert "result=4" in text
        if case.startswith("freeze"):
            step={"freeze_open":5,"freeze_run":9,"freeze_cleanup":10}[case]
            assert "Stage timeout" in text and "Worker termination requested" in text
            assert f"Controller: stop at stage {step}" in text
        if case in ("kill_failed","wait_error"): assert "Worker still busy" in text
        if case in ("bad_arg","mismatch","no_exit","crash"):
            assert "Worker exited unexpectedly" in text and text.count("Controller launch:")==1
        if case=="crash": assert "Worker exit code: 3221225477 stage: 0" in text
        if case=="isolated_stop": assert "Worker termination requested" in text and "result=4" in text
        if case in ("map_error","view_error","isolated","worker_map","worker_view"):
            assert text.count("Result via exit code")==5 and text.count("result=1")==5
        if case in ("no183","no_arg","trace_denied"):
            assert text.count("Shared session")==5 and text.count("result=1")==5
        if case in ("no_peek","no_load","no_unload"):
            assert text.count("Missing ")==5 and text.count("result=2")==5 and "CoInitializeEx" not in text
        if case=="no_attrs": assert text.count("result=1")==5 and "skip file precheck" in text
        if case=="no183": assert "mapping last error: 0" in text
        if case in ("view_error","map_error"): assert "Shared session unavailable" in text
        if case=="launch_error": assert "Worker launch error" in text
        if case=="no_mp4": assert text.count("0x80040218")==3 and text.count("result=1")==2
        if case in ("no_event","stall"): assert text.count("No completion in 14s")==5
        if case in ("unsupported","no_ctl","nofile","stream_error","unregistered","run_err"):
            assert text.count("result=2")==5
        if case=="unregistered": assert text.count("0x80040154")==5
        if case=="stream_error": assert text.count("Event: 3 status=0x80004005")==5
    print("PASS",hex(addr),"VIDEO",case)

for addr in [0x10000,0x50000]:
    for case in ("normal existing wrongdir internal readonly full short missing no_ole co_err freeze_open freeze_run freeze_cleanup stop_hung crash wait_error kill_failed launch_error view_error map_error "
                 "no_peek no_attrs no_load no_unload no183 no_arg trace_denied isolated worker_map worker_view bad_arg no_exit mismatch isolated_stop "
                 "no_video no_quality skip stop no_mp4 no_event stall unsupported no_ctl nofile stream_error "
                 "unregistered run_err video_timer_fail").split():
        test_video(case,addr)

for base in (0x10000,0x50000):
    assert not any(execute("VPLAY","normal",base))
    print("PASS",hex(base),"VPLAY direct launch ignored")

# 0.8 uses the real ARM decoder even in the host model. Only the clock and OS are mocked.
def test_frame(case,addr):
    from frame_model import FrameWindow
    w=FrameWindow(case)
    msg,outputs,names=execute("FRAME",case,addr,w)
    assert not w.timer
    if case in ("wrongdir","internal"):
        assert "Path error" in msg and not names
    elif case in ("readonly","full"):
        assert "Create error" in msg and not outputs
    elif case=="short":
        assert "Write error" in msg
    else:
        text=outputs[0]
        assert "CEProbe 0.8 ARM" in text and text.endswith("[END]\r\n")
        if case!="timeout": assert ("FR02.TXT" if case=="existing" else "FR01.TXT") in msg
        expected={"stop":"Stopped by user","timeout":"Timeout: 1","missing":"CreateDIBSection unavailable",
                  "no_dib":"RGB565 DIB failed","blit_error":"BitBlt failed","no_anim_timer":"Timer failed"}
        if case in expected: assert expected[case] in text
        else:
            import numpy as np,cv2
            from make_frames import jpg,patch
            assert w.ratings==2 and len(w.frames)>=2 and len(w.patches)>=2
            assert "observed=流畅" in text and "observed=卡顿" in text
            if case=="all": assert len(w.frames)>24 and len(w.patches)>=32
            for i,data in enumerate(w.frames):
                pos=i if i<24 else 46-i
                im=cv2.cvtColor(np.frombuffer(data,np.uint8).reshape(352,640,2),cv2.COLOR_BGR5652BGR)
                expected=cv2.imdecode(np.frombuffer(jpg(pos),np.uint8),1)
                assert cv2.absdiff(im,expected).mean()<5
                x=56+pos*23
                assert np.all(im[240:245,x:x+6].mean(axis=(0,1))>235)
            for i,data in enumerate(w.patches):
                im=np.frombuffer(data,'<u2').reshape(352,640)
                expected=np.full((352,640),0x1a2a,np.uint16)
                expected[128:224,160:480]=patch(i%32)
                assert np.array_equal(im,expected)
    print("PASS",hex(addr),"FRAME",case)

for base in (0x10000,0x50000):
    for case in "all existing wrongdir internal readonly full short missing no_dib no_anim_timer blit_error stop timeout".split():
        test_frame(case,base)

def test_network(case,base):
    from network_model import NetworkWindow
    nw=NetworkWindow(case)
    msg,out,attempts=execute("NET",case,base,nw)
    if case in ("wrongdir","internal"): assert "Path error" in msg and not attempts
    elif case in ("readonly","full"): assert "Create error" in msg and not out
    elif case=="short": assert "Write error" in msg
    else:
        txt=out[0]
        assert "CEProbe 0.9 ARM" in txt and txt.endswith("[END]\r\n")
        assert all(ip not in txt for ip in ("192.168.1.15","172.20.10.33","169.254.2.55","127.0.0.1"))
        if case!="timeout": assert ("NT02.TXT" if case=="existing" else "NT01.TXT") in msg
        if case in ("normal","existing","repeat"):
            checks=3 if case=="repeat" else 1
            assert txt.count("WLAN IPv4=1")==checks and txt.count("WZCEnumInterfaces status=0 count=1")==checks
            assert "无线接口有地址" in nw.results and "系统报告有无线接口" in nw.results
        if case=="lan": assert "未枚举到无线接口" in nw.results and "检测到网络地址" in nw.results
        if case=="wzc_only": assert "系统报告有无线接口" in nw.results and "检测到网络地址" in nw.results
        if case=="loopback": assert "未枚举到无线接口" in nw.results and "未检测到可用地址" in nw.results
        if case=="link": assert "仅链路本地地址" in nw.results and "IPv4 candidates=0" in txt
        if case=="down": assert "WLAN IPv4=0" in txt and "未检测到可用地址" in nw.results
        if case in ("denied","missing","no_lib","malformed"):
            assert "无法确认" in nw.results and "无法读取" in nw.results
        if case=="short_table": assert "无法读取" in nw.results
        why={"timeout":"Timeout: 1","timer_fail":"检测计时器失败","threadfail":"无法启动检测线程",
             "stop":"用户停止检测","stuck":"检测超时","wait_error":"无法确认检测状态"}
        if case in why: assert why[case] in txt
    print("PASS",hex(base),"NET",case)

for base in (0x10000,0x50000):
    for case in ("normal repeat existing lan wzc_only loopback link down missing no_lib denied malformed short_table "
                 "wrongdir internal readonly full short timeout timer_fail threadfail stop stuck wait_error").split():
        test_network(case,base)

def test_usb_side(case,base):
    from swap_model import Swap
    w=Swap(case,False)
    old=w.files.get(w.temp)
    msg,out,names=execute("START10",case,base,w)
    assert not names and not out
    if case in ("normal","reuse","fallback_pid"):
        assert w.started and w.gate[2]==3 and w.files[w.temp]==w.image
    elif case=="cleanup":
        assert not w.started and w.temp not in w.files and "已清理" in msg
    else:
        assert w.gate[2]!=3
        if case in ("crash","no_ack"): assert w.started and "请勿拔盘" in msg
        else: assert not w.started
        if case not in ("crash","no_ack","launch_error","bad_readback","short"):
            assert w.files.get(w.temp)==old
    print("PASS",hex(base),"START10",case)

def test_temp_side(case,base):
    from swap_model import Swap
    w=Swap(case,True)
    msg,out,names=execute("PHONE",case,base,w)
    if case in ("standalone","wrongdir","dead","no_open","bad_ack","parent_busy","map_error","bad_marker","denied"):
        assert not w.views and not names and "请勿拔盘" in msg
    elif case in ("cancel","timeout","readonly","short","full","flush_error","bad_readback"):
        assert "报告已保存并核对" not in msg
        if case not in ("short","flush_error","bad_readback"): assert not names
    else:
        assert w.detached and len(out)==1 and "报告已保存并核对" in msg
        assert ("US02.TXT" if case=="existing" else "US01.TXT") in names[0]
        assert out[0].endswith("[END]\r\n") and out[0].count("[Phone ms=")==4
        assert "SECRET" not in out[0] and "172.20.10.8" not in out[0]
        assert "Initial active=67 mass=1" in out[0] and "Active=66 mass=0" in out[0]
        if case=="uip_only":
            assert "Observed: 仅充电" in out[0]
            assert out[0].count("Other UIP1:")==4 and out[0].count("Added active entries=1")==4
            assert "Samples=4 newUSB=0 newInterface=0 newIPv4=0 incomplete=0" in out[0]
        else: assert "Observed: 信任提示" in out[0]
        assert ("newUSB=1" in out[0])==(case in ("usb","network","ip","existing"))
        assert ("newInterface=1" in out[0])==(case in ("network","ip"))
        assert ("newIPv4=1" in out[0])==(case=="ip")
        if case=="early": assert "请先拔盘" in w.views[1]
        if case=="wrong_disk": assert w.retries==2 and "没读到原 U 盘" in w.views[-2]
        if case=="no_ip": assert "incomplete=1" in out[0] and "检测不完整" in msg
    print("PASS",hex(base),"PHONE",case)

for base in (0x10000,0x50000):
    for case in ("normal fallback_pid reuse cancel_cleanup cleanup decline wrongdir occupied temp_denied "
                 "bad_marker short bad_readback map_error busy launch_error crash no_ack").split():
        test_usb_side(case,base)
    for case in ("normal uip_only existing usb network ip early wrong_disk standalone wrongdir dead no_open bad_ack "
                 "parent_busy zero_access map_error bad_marker denied cancel timeout readonly short full "
                 "flush_error bad_readback no_ip").split():
        test_temp_side(case,base)
