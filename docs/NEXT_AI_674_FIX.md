# 6.74 R1 执行提示词｜只修屏幕观测，不上线

你是执行子代理。主模型已复核首包：**暂不放行，不写卡，不开 6.75**。在 `<WORKDIR>` 先读 [HANDOFF](../HANDOFF.md)、[分工](../AGENTS.md#L25) 和 [原工单](NEXT_AI_674.md)，再按以下反例做最小修订。不要转派、清库、改实车报告、覆盖首包或改动用户的其他工作。若已有不同修订，先对比以下证据，勿直接套改。

## 一、先复现这三类问题

最新实车仍是 [6.73 QH64](../release/SD673/CEProbe/QH64.TXT)：1 次屏幕连接，16,800 B；控制通道 5,244 B 另计。6.74 没有回盘。首包 [EXE](../release/SD674/CEProbe/IPNCM674.EXE) SHA-256 `1bcfc1fef82108500b2c189e40b7ca157880589138a1f51201de5d9edcd9d70c`，只读保留。下列数值全部是**主模型离线复验**，不是手机实测。

1. **连接已结束还在计时**。[计时检查](../net633/screen674.h#L47)只看首次接受标志；[EOF / 错误](../net633/screen674.h#L213)解除连接后，[tick](../net633/port.c#L227) 和 [全局停止](../net633/screen674.h#L243)仍能让它达到 10 秒。1000 ms 接受，1400 收一条保活，2000 EOF，11000 tick，60000 停：实际只有 1000 ms，现报 `PEER_EOF_CLEAN / REACHED / KEEPALIVE_ONLY / stopRelMs=59000`。改为错误回调同样误报满窗。PC 端无法从最后一次收包时间还原真实 EOF 时刻，必须修 C 端。
2. **重连被当成同一窗口**。上例断开后 55000 ms 重连，55100 收到第一条完整候选，60000 停。两段分别 1 秒和 5 秒，第二段 100 ms 已收到候选，却报 `firstCandRelMs=54100 lateCandidate=1`。相反，单连接从 1000 持续到 60000，11100 有第一条候选，才应该报晚到。
3. **矛盾元数据能通过 PC 校验**。[校验器](../driver/iphone/report674.py#L110)只算了每条 128 B 的最低头长。下列 128 B 假候选竟通过且判 `COMPLETE_VIDEO_CANDIDATE`；另两种矛盾也通过了。这是**离线构造的错误报告**，不是说当前 C 收到了假视频。

在项目根运行，先留下修改前输出，再把用例固化为回归。只使用合成流：

```powershell
@'
from test_screen674 import Screen674Tests as S, make_msg as m, build_synth_report as rep, pair_check as pc
S.setUpClass()
t = S()
def show(d):
    print(*pc._assess(rep(d), details673=True).splitlines()[:5], sep="\n")
for mode in ("eof", "err", "reconnect"):
    t.h_reset(); t.h_accept(1,1000); t.h_seg(1,m(2,0),1400)
    (t.h_err if mode=="err" else t.h_eof)(1,2000)
    t.h_tick(11000)
    if mode=="reconnect":
        t.h_accept(2,55000); t.h_seg(2,m(0,64),55100)
    t.h_stop(60000); show(t.snap())
d = t.run_stream(m(2,0), [128])
show(d | dict(KeepaliveMsgs=0, VideoCandMsgs=1, TimeFlags=d["TimeFlags"]|16,
              FirstCandRelMs=d["FirstRxRelMs"], StateAt10s=4))
show(d | dict(StateAt10s=4))
show(d | dict(StopRelMs=1, TimeFlags=d["TimeFlags"]&~64, StateAt10s=0))
'@ | python -B -X utf8 -
```

## 二、修订口径与验收

- **单连接**：以接受时刻为零点。第一次真实 EOF / TCP 错误 / 仍活动时测试结束，先按事件时刻判窗，再冻结结束时间与原因；后续 tick、stop 不覆写。上面前两例都应为 `stopRelMs=1000 window10s=SHORT_WINDOW at10s=NOT_REACHED`，原因分别为 EOF、TCP_ERR。补验半头、半正文 EOF 与窗口停止，不丢超限原因。无连接与时间为 0 ms 的事件要能区分。
- **10 秒定义**：沿用先判窗再处理当前分段，即快照覆盖 [0,10000) ms；连续连接达到 10000 ms 才有快照。测 9999 / 10000 / 10001 ms，快照、首次候选完成时刻及晚到标记必须一致。已收完整候选后静止、或尾部另有半条，保留“见过候选”和结束原因两项；不把静止判为从无候选。
- **多连接保守处理**：不把两条连接拼起来。保留全程字节守恒、分类总数、断连及重连计数；半条不可续到下一连接，并发副连接的字节仍归未分类。只要重连或并发，报告明确 `window10s=MULTI_CONNECTION at10s=NA lateCandidate=NA`，不把跨连接时间差当作单连接延迟；原始 10 秒快照和标志同步置为不可用。总计有候选仍可保留，但不做单连接归因。优先沿用现有 29 字段和四行。
- **PC 校验**：上面三份矛盾报告必须返回 `SD674_INCONSISTENT`。完整线长至少为 `128 × 全部完整消息数 + VideoCandMsgs + NonEmptyKeepaliveMsgs`。核对事件计数与时间标志双向一致；单连接的首末接收、配置、候选、停止时间和快照自洽；零连接不能有消息，EOF/错误须有对应计数。别误拒多连接中早期遗留的未完成字节。保留清理、擦除、截断、混版与旧版回归，始终区分候选、解码和显示。
- **真实接入与容量**：主模型已将 [旧](../backup/local-674-20261221/net633/port.c#L65) / [新](../net633/port.c#L75) 接收回调原文分别放入 ARM 离线桩。A–D 加一条纯保活各用 4 组三节点分片，20 组中旧接受数、字节数、确认量以及原有回调顺序一致，早退计时问题也能复现。这不是完整 lwIP。请保留能覆盖真实回调或其共享实现的回归，勿只用手写等价桩。原 [容量测试](../test_screen674.py#L512) 的 28,282 基数含 [16,383 个填充字符](../test_trace666.py#L31)，不是整份 6.74 报告。QH64 去 BOM 为 20,886 个 UTF-16 单位，扣除 trace666、P66/S66、trace668、A68/N68 行仍为 17,020。请用与实物一致的格式化路径或逐段保守上界，覆盖普通字段、两组 trace、四行新字段、清理/擦除和唯一 [END]；检查 [40,959 上限](../probe/swap.c#L1578)。如无法证明，明确缺口，不把 29,169 当整报告上界。不得擅自改 trace、增加缓冲或删字段。

## 三、每轮对照与交付

1. 局部重读 [DiPlay 开关流时撤销旧定时器](../ref_repos/DiPlay/common/src/main/java/com/shilapi/xcertplay/CarPlayHostActivity.kt#L6914)、[迟到与断流测试](../ref_repos/DiPlay/common/src/test/java/com/shilapi/xcertplay/CarPlayNoPictureTest.kt#L89)、[EOF 边界](../ref_repos/DiPlay/shared/src/test/java/com/shilapi/xcertplay/airplay/ScreenStreamEndReasonTest.kt#L30)、[保活和配置反例](../ref_repos/DiPlay/shared/src/test/java/com/shilapi/xcertplay/airplay/CarPlayMediaEngineSessionProofTest.kt#L123)、[nbt 静止说明](../ref_repos/nbt-android-auto/src/carplay/cp_screen.c#L11)。本地 Issue 审计没有这两帖原文；[DiPlay #249](https://github.com/shihabal3amri/DiPlay/issues/249)、[#975](https://github.com/shihabal3amri/DiPlay/issues/975) 是无线黑屏案例，#975 重启手机后恢复；[PR #1097](https://github.com/shihabal3amri/DiPlay/pull/1097) 只在流活动时判窗，流关停即撤销。借鉴时间口径，不能把本车判成同一故障。
2. 仅改被动统计、PC 判读、离线测试及必要的修订标记。禁改配对、认证、密码处理、USB 调度、首启、统计项 92、trace666、屏幕参数及解码器；不读写真实身份材料，不导出正文，不触碰物理介质。旧包、旧日志原样保留，改前独立备份，原子写入并复核。
3. 重跑原工单 A–D × 5 分段、上述新用例及下列命令；旧样本仍须是 `SD673_METADATA_ONLY / BYTES_ONLY`。若有不依赖真实身份材料的既有离线构建条件，可在独立目录暂存能与首包清楚区分的 R1 候选；否则只交源码和离线证据，列出未完成项。不要替主模型放行。

```powershell
python -B -X utf8 -m unittest test_screen674 test_report673 test_link666 test_trace666
python -B -X utf8 driver/iphone/pair_check.py --details release/SD673/CEProbe/QH64.TXT
```

按项目约定更新根交接且只加一条北京时日志。回传：**改动与备份路径、反例修前/修后表、回归实数、容量的实证范围、产物路径与 SHA-256 或无新包原因**。到此停止。
