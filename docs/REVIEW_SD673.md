# 6.73 SD 复核：收到 16,800 字节，能证明哪一步？

2026-12-21，北京时间。依据当前目录的 [QH64](../release/SD673/CEProbe/QH64.TXT)（[QM78](../reports/A4L/QM78.TXT) 是逐字节相同的归档，**共一份样本**），不把此前版本的截图、离线解码或同一报告的副本算作本次实测。

## 结论与证据

| 观察 | 对照本项目源码 | 本轮判定 |
|---|---|---|
| `Setup1Seen=1`、`Setup2Seen=1`、`RecordSeen=1`；屏幕通道接受 1 次，累计 16,800 B。 | [请求计数](../net633/pair649.c#L1674)、[屏幕接收回调](../net633/port.c#L65)、[写出字段](../driver/iphone/watch20.h#L481) | 这三个控制计数分别来自不同分支，不能据此恢复时序。屏幕回调只累加长度、向 TCP 确认消费并释放缓冲区，不组帧、不送解码。帧数、解码输出与上屏都是**未测**，不是“测得 0 帧”，也不能把 16,800 B 当成一张图。 |
| `lwTPoll=1109`，全为超时；明细 240 条，最后一条时间戳 13,849 ms；`trace666Lost=869`。 | [50 ms 轮询门限](../driver/iphone/host637.h#L593)、[汇总计数](../driver/iphone/host637.h#L120)、[明细表上限](../driver/iphone/trace666.h#L7) | 旧表只容纳 240 次轮询。溢出计数由轮询和发送共享；本例只记录 1 次发送，启动快照也为 1，无发送溢出。故 1,109 − 240 = 869 次轮询未存明细，**不是 USB 或视频丢包**。总数可用，不能重建后段逐次时间线。 |
| `lwTInSubmits=89`、`lwRxBlocks=88`，但 `lwS645InMs=0`、`lwS645MaxNoIn=59997`。 | [双工接收](../net633/port.c#L1536)使用 `inPending673`；[旧统计项 92](../net633/port.c#L1357)仍读取 `pending && !writing`，由[时长统计](../driver/iphone/host637.h#L97)消费。 | 现有源码的统计口径不匹配。将旧 IN 时长标为不可靠，不能推断 USB 断收近 60 秒；提交次数和接收块数也不是同一种单位，不能相减求丢包。 |
| `lwTReadyMs=889`、`lwTStartAtMs=1891`，首启原因 5，快照与发送记录一致。 | [启动条件](../driver/iphone/host637.h#L494)也读取统计项 92；[原因定义](../driver/iphone/trace666.h#L8)。 | 本轮就绪到尝试相隔 1,002 ms，走 **1 秒兜底**。直接替换 92 可能同时改变启动时机，不能当成纯统计修正；单个样本不能证明兜底带来此次进展。 |

## 这次重读了哪些实现和 Issue

参考本地 DiPlay `bf1238e`、nbt-android-auto `084faf4`。DiPlay 的本地 [Issue 审计](../ref_repos/DiPlay/docs/ISSUE-AUDIT-2026-10-03.md) 是 10 月 3 日的摘要，不是所有原帖及后续讨论。以下另核对了对应公开原帖及回复，仅记结论，不保存附件、报文、凭据或设备标识。

- **接收与显示是不同事件。** DiPlay 把[帧和配置](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/airplay/ScreenStream.kt#L154)、[解码器输出后的渲染标记](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/media/AndroidMediaSink.kt#L1703)、[当前主屏会话确认](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/airplay/CarPlayMediaEngine.kt#L170)分开。nbt 的 [first frame](../ref_repos/nbt-android-auto/src/carplay/cp_screen.c#L275) 记在尝试写 FIFO 之后，不能单凭该日志证明屏幕可见。这里只借用证据分层，不复制载荷日志。
- **有流量不等于有首帧。** [#52 原帖和维护者回复](https://github.com/shihabal3amri/DiPlay/issues/52)与[本地审计](../ref_repos/DiPlay/docs/ISSUE-AUDIT-2026-10-03.md#L82)给出先有渲染、随后发生无线超时的证据；[#72 原帖](https://github.com/shihabal3amri/DiPlay/issues/72)的节选不能证明相同的渲染前提。[10 月 3 日审计](../ref_repos/DiPlay/docs/ISSUE-AUDIT-2026-10-03.md#L90)当时列为未关闭，原帖随后于 10 月 4 日关闭。关闭不等于相同根因已复测。两者均非本车有线会话的故障复现。
- **统计要跟着真实事件。** [#1177 原帖和跟进](https://github.com/shihabal3amri/DiPlay/issues/1177)讨论全景影像切换后的卡顿，维护者用实际报告纠正了连接方式。对应 [NcmLinkStats](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/transport/NcmLinkStats.kt#L69) 分开统计读取、字节、网络帧和间隔；[链路测试](../ref_repos/DiPlay/shared/src/test/java/com/shilapi/xcertplay/transport/NcmLinkStatsTest.kt#L72)覆盖跨窗口停顿，[视频测试](../ref_repos/DiPlay/shared/src/test/java/com/shilapi/xcertplay/media/VideoStatsTest.kt#L49)区分稀疏与迟到。可借用观测方法，不能推断本车也有同类卡顿。

## 本轮落地与复核命令

[原判读入口](../driver/iphone/pair_check.py#L700)此前最高识别到 6.68，6.73 被误判为 `MIXED_REPORT`。现在由[专用分支](../driver/iphone/report673.py)核对选定的数字字段、时间和计数关系；`SD673_METADATA_ONLY` 是局部元数据判读，**不代表全报告校验通过、实车成功或首帧已显示**。有结束标记不等于内部明细未截断。未改变旧版校验或设备行为。

```powershell
python -B -X utf8 driver/iphone/pair_check.py --details release/SD673/CEProbe/QH64.TXT
python -B -X utf8 -m unittest test_report673 test_link666 test_trace666
```

[判读用例](../test_report673.py)、旧版纯合成回归及 [ARM 计数用例](../test_trace666.py#L137)共 26 项通过。ARM 在两个加载地址上以合成的 50 ms 等间隔输入 1,109 次超时，均复现 240 条保留、869 条溢出；只验证计数和格式化，不重放实车时间线、不证明网络状态。未重建或部署车机包。

## 下一步验收（未实施）

1. **把观测与调度隔开**：保持首启触发条件和时序不变，独立记录实际 IN 挂起/完成次数及窗口最大间隔。以同一合成输入核对修改前后的首次启动原因与时间，不用旧字段推算真实空窗。
2. **避免长窗口只剩前半段**：总数保持独立，按时间窗汇总超时，把有限明细留给状态变化和异常；同时记录窗口范围、覆盖数、溢出数。覆盖 0、240、241、1,109 次轮询以及窗口末端事件，验证报告尾和清理字段仍在。
3. **给首帧单独证据**：分别统计屏幕首/末次收字节、完整帧、解码器输出、显示提交和可见确认，标明时间基准。只有字节或显示提交时，不报“首帧可见”。缺少测点写“未测”，不要用零代替。
