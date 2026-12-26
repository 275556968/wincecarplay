"""Exercise the helper and driver on opposite sides of the reattach deadline."""
from struct import unpack_from

def step(w,callback,addr,size,new):
    # Capture the real DLL mapping at the first bulk IN. Deliver a timer tick
    # to the helper before completing the simulated transfer. Replay the
    # matching DLL branch (stop or silence) on the original RAM-only fixture.
    name=w.scenario.removeprefix("io_sw_time")
    turn=getattr(w,"timer_turn",0)
    w.timer_turn=turn+1
    if not turn:
        assert w.activated and w.timer and not w.second
        w.second=True
        w.before_wait=bytes(w.u.mem_read(addr,size))
        driver=callback("io_post_rxidle",0x81000000)
        w.idle_result=driver.observe(w.before_wait)
        p=driver.io.first_bulk
        assert unpack_from("<I",p,568)==(12,) and unpack_from("<I",p,1776)==(5,)
        if name=="claim":
            # A callback wins the claim between the timer's last step read
            # and its attempt to atomically retire the idle slot.
            w.just_claimed=p
            w.tick+=20100
        else:
            w.u.mem_write(addr,p)
            w.tick+=19500 if name=="limit" else 11500
    elif turn==1:
        if name=="claim": assert w.just_claimed is None
        assert w.timer and unpack_from("<I",w.u.mem_read(addr,size),980)==(0,)
        if name=="tap": w.tap(320,430); return
        if name=="close": w.events.append((16,0,0)); return
        if name=="esc": w.events.append((0x100,27,0)); return
        w.tick+=15500 if name=="stall" else 600
    else:
        assert turn==2 and w.timer
        flag=unpack_from("<I",w.u.mem_read(addr,size),980)[0]
        assert flag==int(not new or name in ("tap","close","esc","stall")),(name,flag)
        finished=callback("io_post_rxstop",0x81000000).observe(w.before_wait) if flag else w.idle_result
        w.u.mem_write(addr,finished)
        w.tick+=100 if flag else 1900
    w.events.append((0x113,2,0))

def verify(name,log,msg,new):
    assert "Finish=secondCallback" in log and "nextCleanup=0" in log
    if not new or name in ("tap","close","esc","stall"):
        assert "rxIF=3 result=9 stage=5" in log and "rxIF=5 result=0 stage=0" in log
        assert log.count("restore=1 after=0")==1
    else:
        assert "rxIF=3 result=6 stage=5" in log and "rxIF=5 result=6 stage=5" in log
        assert log.count("restore=1 after=0")==2 and ("已确认手机公钥格式" if "CEProbe 4.0" in log else "手机控制查询成功" if ("CEProbe 3.9" in log or "CEProbe 4.4" in log) else "两路已打开") in msg
    if new:
        source={"tap":"button","close":"close","esc":"esc","stall":"secondWork"}.get(name,"none")
        assert "stopSource="+source+" " in log,(name,log)
        assert "reconnectMs="+{"limit":"19500","claim":"20100"}.get(name,"11500") in log
    if name=="late":
        print("PASS reattach at 11500 ms, timer at 12100 ms:", "both ports completed" if new else "2.2 stopped at port 3")
