# 6.75 R1 执行工单｜只修观测与离线验收
你是执行子代理。先读根 HANDOFF.md、AGENTS.md、docs/NEXT_AI_675.md，复核 release/SD674_R1/CEProbe/QH65.TXT、QH66.TXT 及本地 DiPlay ScreenStreamEndReasonTest、#249/#975 关联测试和 nbt cp_screen.c。只改 675 统计、判读、离线测试及必要字段，不改协议、认证、配对、调度、stats633(92)、首启、解码器或旧包。不落盘载荷或身份信息。备份后原子写入并验证。

1. USB：net633/port.c:1598–1619、1745 和 stop633:1505。正常停止时 IN 已释放清零，当前 pending 是清理后状态。只在首次进入停止请求时、取消/释放前锁存 inPending673!=0，重复泵或 stop633 不得覆盖；异常直停另标有效性。明确最后完成与成功非空的计数范围，区分正常、空、失败、停止取消；正常传输恰在首个 stop 已完成时明确纳入或标注边界，取消不算有效数据。不要新增 USB 调用或改变原顺序。用实际 pump633 相关分支和模拟 USB 函数对拍，覆盖挂起后取消、无挂起、重复 stop、完成恰逢 stop、零长、失败、非空，证明 pending 可分别为 1/0；不能只向 stop 桩手填 pending。

2. PC 反例：test_timeline675.ArmTimelineRunner 依次 reset(500)、scr_accept(1,1000)、ctrl_end(2,1300)、scr_segment(1,make_msg(0,40),1400)、usb_in_done(1,1400)、usb_in_done(0,1450)、stop(0,2000)。用 synth_675_report 且 setup1=record=setup2=0，原样应通过，结束 800、末收 900、结束后 168 B、USB 完成/非空 2/1。分别仅改 CtrlEndMs=1200、ScrMaxRxGapMs=50000、ScrPostCtrlEndBytes=0 并同步清对应标志，当前三份都错误通过，修后应拒绝。单连接严格早晚须一致，等毫秒允许按事件先后有/无后续字节；多连接不要强套单连接时长。加合法同毫秒与跨时钟原点回归。

3. 容量：22228 仅为 QH65 加宽字段估算。按实际标题差值，移除原 trace 及旧屏幕字段再按最大格式化宽度回填 trace666、trace668、674、675，保留清理与唯一 [END]，明确普通字段仍为样本基线。回归 QH65/QH66 和原42项，补实际回调到报告的离线验证。旧日志时钟原点未经证实不得直接相减。

回传反例前后表、USB 调用序和锁存实测、容量分项、测试命令与数量、备份路径。更新一条交接。仅在现有不依赖真实身份材料的离线构建条件可用时暂存独立候选并核对包内文件和 SHA-256；否则说明无包。不得写卡、实车或自行放行。