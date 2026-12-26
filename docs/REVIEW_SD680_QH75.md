# 6.80 实车复核｜QH75：首画面、触摸与返回测试页

2026-12-21 · 主模型复核。适用于本次 6.80 SD 样本，非 6.81 验收。下一轮见 [6.81 执行工单](NEXT_AI_681.md)。

**结论：首画面实车成立；触摸仍在操作测试程序。** 这次退出由本机“按钮停止”路径发起，不是检测窗走满。没有证据说明用户有意按了停止，也没有报告记录能还原点了哪个图标。退出原因与画面为何更新慢必须分开验证。

## 1. 样本和实物

- [QH75](../release/SD680/CEProbe/QH75.TXT) → [QM89](../reports/A4L/QM89.TXT) 新建归档，逐字节相同。46,400 B，SHA-256 `c951aa7d09c7a04ab9e75a277f77e695d4bd5477b1cbc5afb37a6c4eff5ecb0e`。两份用 `python -B -X utf8 driver/iphone/pair_check.py --details <路径>` 得到完全相同的 17 行，`SD680_HWVID_RECOVER_120S`，清理和擦除通过，唯一尾部 `[END]`。本样本占 23,199 / 40,959 个 UTF-16 码元；还剩 17,760，不是最坏容量保证。上限和静默截断见 [swap.c](../probe/swap.c#L1662)。
- [本地 ZIP](../release/SD680/CEProbe-SD680.zip) 只有 `IPNCM680.EXE`、`CP10.ID` 两项，均与发布目录逐字节一致；ZIP SHA-256 `53ac18cc597b630b0fbbef9d7c4f14849363e04906e6ba15ec19ab4b4fbd8eed`。报告版本吻合，未独立读取实车 SD 卡校验。
- 用户肉眼确认首画面。`lwV680Flags=383` 含 SW_MODE=256、RENDERED=8；输入 High@L3.1、800×480，1 个 IDR、4 个非 IDR。5 个完整视频候选 → 入环 5 → 解码输出 5 → 渲染成功 5，解码/渲染报错、环满和超长丢弃均为 0。是 **edge264 软解 + BHVidRenderer 叠加显示**。`hwInit=1` 在软解路径也会置位；旧 `screen` 行的 `NOT_MEASURED` 仅指外层统计。见 [vid680.h 初始化](../driver/iphone/vid680.h#L383)、[输出](../driver/iphone/vid680.h#L619)、[报告展示](../driver/iphone/report676.py#L259)。渲染调用成功不等于确认 5 个不同画面都被人看到，更不等于 5 FPS。

## 2. 返回测试页：报告能确定什么

| 时钟 | 观测 | 结论 |
|---|---|---|
| 测试窗口，从 started 起算 | `stopSource=button`，45,052 ms，slot=2，step=25，两个 stop 均为 1 | 首次停止来源为本机按钮分支，不是关闭、ESC 或看门狗。 |
| 同一窗口 | `Finish=secondCallback`，45,753 ms | 停止锁存到写 Finish 相差 701 ms；不是手指落下到响应的延迟。 |
| 网络时间线 | RECORD 6,366，SETUP2 9,170，屏幕接入 9,512，首个完整候选 18,481，最后完整候选 24,089 ms | 5 个候选首尾相距 5,608 ms，四个间隔平均 1,402 ms。是候选到达间隔，不能当作渲染耗时或稳定帧率。 |
| 同一网络时间线 | 末条 VIDEO 从 24,534 开始，末屏幕字节 24,766，末 USB IN 非空完成 30,093，屏幕停止 30,554 ms | 停前 5,788 ms 没有新屏幕字节，但之后仍有 USB 数据；最后一次非空输入距停止 461 ms。不能认定 USB 全断，也不能认定屏幕流正常。 |

- `63,141 = 45,859 完整 + 17,282 部分 + 0 未分类`。最后一条只有 128 B 头 + 17,154 / 22,103 B 正文，差 4,949 B。`WINDOW_STOP_PARTIAL_BODY` 是停下时的状态，不是停下的原因。`ctrlEnd=NONE`，未记录 TEARDOWN、屏幕 EOF、屏幕错误或控制重置。两个时钟起点不同，不能拿 45,052 减 24,766 当屏幕停顿。
- [probe/ui.h:149–193](../probe/ui.h#L149) 视频激活只抑制测试页重绘；按下、抬起仍走旧的 `hit` 和 `video_click`。本构建选择 [screen12.h:1061–1126](../driver/iphone/screen12.h#L1061) 的按键表。**x=40…759、y=402…468（含边界）** 内按下且在此区域抬起 → key 9 → `video_cancel → tick20(h,1)`，中间移出再回来也会命中。没有实际触点坐标或首帧显示时刻，不能断言哪一次触摸触发，或证明停止手势的按下也发生在首帧之后。
- [watch23.h:25–42、55–59、92](../driver/iphone/watch23.h#L25) 锁存首次来源；[finish12](../driver/iphone/screen12.h#L631) 关定时器并拆掉叠加层，因而看到测试页。即使不误触，6.80 仍是限时探针：[网络窗 120 s](../driver/iphone/host637.h#L476)，[第二阶段工作保护 145 s](../driver/iphone/watch23.h#L5)。它们都不是本次 button 的来源。

## 3. 点不动和画面慢不是同一件事

1. **没有贯通交互。** [静态显示声明](../net633/info669_bplist.h) 经 plistlib 校验有 1 个显示、1 个 109 B HID 描述符，标称 X/Y 最大值为 800/480；声明设备不等于实际发送输入。6.80 没有找到窗口单指 DOWN/MOVE/UP → 手机输入的完整工作路径。`lwN680EvRxReply=1` 也不是触控回执：[普通回复计数](../net633/port.c#L194) 和 [主动请求关键帧](../net633/port.c#L2312) 共用它，而本样本 `lwN680Flags=31` 已含 FKF_SENT=16。因此这 1 次计数已可由主动请求解释。
2. **窗口线程有长耗时工作。** [16 ms 定时器](../driver/iphone/screen12.h#L781) 在 [窗口过程](../probe/ui.h#L192) 同步调 [vid680_poll](../driver/iphone/vid680.h#L761)。[软解计时](../driver/iphone/vid680.h#L595) 最大 1,718 ms，渲染最大 23 ms；前者不是平均时间、总窗口阻塞上界或实测点击延迟。首次进入 poll 时还未选择软解，单次最多可处理 4 个槽，后续软解才是 1 个。输入即使接通也可能延迟。
3. **到帧也不连续。** 屏幕最后是不完整的大消息，不是已完成后纯静止。`lwN680ReasmBlocks=117 / Resyncs=233 / SplitWaits=0` 需要细分，不能换算成丢包率。[feed680](../net633/port.c#L1091) 找不到头保留 11 B、下轮跳到新头，两处可分别加一。实测 `lwTail=15,213` 是最大单段、`lwTailNZ=51,636` 是累计非零字节；不能据此确定具体尾部来源。优先量到帧、字节、队列和耗时，暂不改收发策略。

## 4. 本轮独立离线复核

均为临时测试，未改产品或重打包。源文件 SHA-256 前 12 位：`ui.h 8d86cfcf43c3`、`screen12.h 328bdec4e14d`、`watch23.h a98899b7b25c`、`vid680.h 1112fee327e7`、`port.c 5abefd4d1863`。

| 验证 | 输入与输出 | 边界 |
|---|---|---|
| ARMv4T/Unicorn 窗口分支 | 用 [ArmUnit](../test_timeline675.py#L399) 抽取 6.80 实际按键分支、hit、key9、video_cancel、取消分发和 stop23。WAIT_PHONE、playing=1，active=0/1 各 10 例，20/20 符合；穷举 800×480，48,240 像素命中 key9，约 12.56%。 | OS、网络和不相关分支为桩；注入固定时钟和 slot/step，不是实车触点回放。 |
| 软解冷启动积压 | 用 [6.80 视频桩](../test_sd680.py#L558) 与新生成的 5 帧 800×480 High@L3.1。逐帧推送得到每次 poll 解码数 `1,1,1,1,1`；初始 5 帧一起入环则 `4,1`。两组解码和渲染均 5/5，各次 poll 末帧与 PyAV YUV 逐字节相同，退出后非活动且无未释放堆。 | 合成片源、模拟显示，不代表车上发生 4 帧积压；不能将模拟指令换算为实际耗时。 |
| NCM 计数反例 | 真实 feed680，交付端只校验顺序。117 次各一个 88 B 合成合法块：整齐输入 resync=0；每次后接 30 B 非头部测试填充，resync=233、splitWaits=0、结尾保留 11 B。两组均按序交付 117/117。 | 仅反证“233 次必定丢 233 包”。填充并非实车原始尾部，不能推断实车零丢包。 |

触点用例每组均在按下和抬起之间插入一次移至 (1,1)。同点按下抬起：(400,430)、(40,402)、(759,468) 停止；(400,240)、(400,401)、(760,468)、(400,469) 不停。跨点：(400,250) ↔ (400,430) 两方向均不停；(40,402) → (759,468) 停止。这里只验证旧故障，6.81 应把视频内的旧停止命中数变为 0。

## 5. 与本地源码和公开 Issue 逐项对照

- **最接近的 WinCE 实现**：[WinXPlay 窗口](../ref_repos/WinXPlay/carplay/platform/wince/main.cpp#L229) 取实际显示矩形并检查前台，处理后就返回；[鼠标与取消](../ref_repos/WinXPlay/carplay/platform/common/window_input.h#L131) 先排 UP 再释放捕获；[有界队列](../ref_repos/WinXPlay/carplay/core/input.cpp#L78) 不丢释放边沿；[Windows 集成测试](../ref_repos/WinXPlay/carplay/tests/windows/input_integration.py#L59) 覆盖黑边、中心、失去捕获。不是本车验证，不能照搬 MRN 的硬件输入驱动。查 [WinXPlay 公开 Issues](https://github.com/Peterinor/WinXPlay/issues) 时开放列表无匹配；本地未见对应原帖。
- **看似相同的反例**：[DiPlay #536 原帖及补报](https://github.com/shihabal3amri/DiPlay/issues/536) 附带首次导航操作重启；[PR #663](https://github.com/shihabal3amri/DiPlay/pull/663) 将问题定位到仪表副屏抢焦点，首次触摸令 1920×942 变为 1920×990；关闭副屏时不再发生。[本地发行说明](../ref_repos/DiPlay/docs/RELEASE-NOTES-0.2.19.md#L40) 仍注明待上车验收。QH75 有明确本地按钮停止，不能照搬 Android 焦点延迟。
- **交互所有权**：[DiPlay 主窗口](../ref_repos/DiPlay/common/src/main/java/com/shilapi/xcertplay/CarPlayHostActivity.kt#L6754)、[触点映射](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/media/CarPlayTouchMapper.kt#L14)、[慢写单测](../ref_repos/DiPlay/shared/src/test/java/com/shilapi/xcertplay/orchestration/CarPlayControllerTouchQueueTest.kt#L106)，结合 [PR #922](https://github.com/shihabal3amri/DiPlay/pull/922) 和 [PR #1134](https://github.com/shihabal3amri/DiPlay/pull/1134)：前者是相反方向的手势穿透，后者只合并过期移动。应借用“一笔手势只有一个接收者”，不要抄三指手势、Android 延时或多指逻辑。[Issue #444](https://github.com/shihabal3amri/DiPlay/issues/444) 与 [PR #912](https://github.com/shihabal3amri/DiPlay/pull/912) 是多指释放，不是本车单指失效。
- **性能**：[DiPlay #1108 及贡献者回复](https://github.com/shihabal3amri/DiPlay/issues/1108) 指出画面变化时帧变大，到达帧率可能先降；该案未证明具体瓶颈。参照 [VideoStats](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/media/VideoStats.kt#L35)、[WinXPlay 视频队列](../ref_repos/WinXPlay/carplay/platform/common/video_queue.h#L7) 和 [CE 等待计时](../ref_repos/WinXPlay/carplay/platform/wince/video_dshow.cpp#L89) 分开看字节速率、到达、排队年龄、解码和显示。DiPlay [NcmUsbBridge](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/transport/NcmUsbBridge.kt#L299) 把一次重同步过程与跳过的字节数分开统计，次数不能和本项目逐分支累加横比。
- [nbt-android-auto](../ref_repos/nbt-android-auto/src/carplay/cp_airplay.c#L875) 是旋钮而非触控；其 [静态画面间隔记录](../ref_repos/nbt-android-auto/src/carplay/cp_screen.c#L11) 提醒不能以无新画面直接判掉线，但也不能解释本次半条消息。未找到同一 WinCE 车机、同一旧按钮误触的公开原帖。

## 6. 到日常可用的验收顺序

1. **防误退与单指交互**：6.81 在保留限时保护的前提下证明点击、拖动能改变实际画面，旧按钮不再拦截，能主动退出。未发布，不重跑 6.80。
2. **响应和连续画面**：比较静止与真实拖动两个场景。若完整帧持续到达但输入排队，先处理同步软解；若先无完整帧，优先分析半帧进度、有效字节速率和接收间隔。两者可并存。用有界异步任务和可验证的停止顺序，不能仅增加队列。
3. **常驻和恢复**：单独引入正常使用模式，保留诊断模式；移除正常模式的固定检测结束条件，保留明确退出和故障保护。分别验证 10 分钟、30 分钟、拔插重连、前后台切换和退出清理。
4. **完整功能**：导航播报、音乐、麦克风、Siri/通话、音源切换、倒车时让出显示、返回和冷启动恢复逐项验收。仅完成首画面，不能把后面这些列为已通过。
