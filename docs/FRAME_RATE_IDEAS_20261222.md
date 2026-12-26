# 6.93 之后帧率优化剩余思路（只读分析，2026-12-22 20:12）

说明：本轮无新实车报告，最新有效实车样本仍是 6.89 的 QH89/QH90；6.90–6.93 只有离线结果，下面的推算不能当作 6.93 实测。

## 0. 先把账算清（QH89/QH90，`lwI681Cost` 重算）

| 报告 | 分辨率 | DecN / DecSum → 均 | RenN / RenSum → 均 | 窗口(CloseAt−FrameAt) | 实显(RenN/窗口) | (Dec+Ren)/窗口 |
|---|---:|---:|---:|---:|---:|---:|
| QH89 | 800×480 | 557 / 59,787 ms → 107.3 ms | 482 / 8,311 ms → 17.2 ms | 70.69 s | 6.82 FPS | 96.3% |
| QH90 | 480×288 | 3,027 / 145,375 ms → 48.0 ms | 2,872 / 17,700 ms → 6.16 ms | 189.15 s | 15.18 FPS | 86.2% |

结论：单核的时间预算已被 `edge264` 软解吃满（800×480 96.3%），6.90 之后可用的调调度/背压空间只剩百分之十几；想再提主要得**减少单帧的像素量或指令数**。

## 1. 先做、几乎不用改结构

1. **6.93 已内置的 `400×240（极速）` 档**：96,000 px = 480×288 的 69.4%。按像素线性外推：解码 48.0×0.694≈33.3 ms + 渲染 6.16×0.694≈4.3 ms = 37.6 ms → 26.6 FPS 上限（按 QH90 的 86.2% 利用率约 22 FPS）。这是 6.93 最直接的验收项，先看 `lwV680Width=400, lwV680Height=240` 和 `lwI681Cost` 的 DecSum/DecN。
2. **再下一档：同 5:3 的 `384×216`（60% 像素）或 `320×192`（44.4% 像素）**。384×216 → 约 28.8+3.7=32.5 ms → 30.8 FPS 上限；320×192 → 约 21.3+2.7=24 ms → 41.7 FPS 上限（会被 30 封顶）。照 `info693_bplist.h` 的 400×240 生成方式做一份 `/info` bplist 即可，待实车确认 iPhone 接受和文字清晰度。像素线性外推只用于排序，不能当实测。
3. **`/info` 的 `maxFPS` 由 30 降到 15 / 20**：已用 plistlib 解 `info693_400_p0_bplist`，`displays[0].maxFPS=30`。改一个数字即可试：若 iPhone 照做，`videoCand/s` 会跟着下降、解码不再追不上，帧间隔从「先积压后追赶」变成均匀。本地 `ref_repos/WinXPlay/carplay/docs/configuration.md:19-21` 明确说 1–60 只是程序输入范围、低于 30 是否被 iPhone 接受**未验证**，只能实车看日志（`videoCand` 速率 + `lwI681Cost`）。这是零编译风险的“稳帧率”试验，不是提峰。

## 2. 下一层：给 edge264 再挤指令（要改代码）

2.1 **ARMv6 SIMD（ARM1176，待 I9PROBE 确认）**。`probe/i9probe.c:221-251` 的 `cpuArmV6Simd` 会读 `IsProcessorFeaturePresent(PF_ARM_V6)`（`PF_ARM_V6=18`）或 `wProcessorLevel>=6`。**先看 6.93 带回的 `I9PROBE.TXT` 的 `cpuArmV6Simd=`**：为 1 才做；为 0 直接放弃。当前 `build_sd693.py:42-46` 对 `edge264.o`/`edge264_rt.o` 调 `check_armv5te_only`（`build_sd687.py:52-68`）硬拒一切 ARMv6/VFP 指令，需要新宏隔离一版 ARMv6 函数集 + 运行时分发，保留 ARMv5 回退。
    靶点（10:37 在 6.90 优化**前**的 Unicorn 逐函数剖析，800×480 db=1 4 帧）：`decode_inter` 37.7%、`add_idct8x8` 10.0%、`transform_dc2x2` 6.9%、CABAC 合计 26.1%、`memcpy/memset` 5.9%。ARMv6 可用 `SADD16/SSUB16/SMUAD/USAD8/PKHBT` 等打包 16 位算子（不是 NEON，不要按 NEON 假设）。
2.2 **先重做逐函数剖析**：6.90/6.92 的 SWAR 改完，旧百分比已失效；用既有 Unicorn 指令计数工具在 6.93 源码上重排热点再挑函数，不要按旧榜盲改。
2.3 **去掉一层全帧拷贝**：`driver/iphone/vid683_async.h:150` 先把压缩帧整块拷进 `vid683WorkFrame`，`:238-243` 又把 `fr.samples` 逐行拷到 stage，`vid680_copy_planes_to_cvr` 再拷一份。看能否少一份（如直接解析 slot，或 double-buffer 直接读 edge 帧）——单个量级几 ms，收益小于分辨率档，但改动小。
2.4 **CABAC 26.1% 是剩余最大块**：状态转移查表、消除逐 bit 函数调用、合并 range/offset 归一化循环；预期从这块扣 10–20% 即总 2–5%。难度高。
2.5 **非参考帧（nal_ref_idc==0）跳过**：先加计数确认 iPhone 场景里有没有这种帧、比例多少；有的话丢它不影响后续参考链，可白省。无则放弃。
2.6 **复核 6.93 的 `Sleep(1)` 让步成本**：看 `lwI681Cost` 的 LagMax/IdleMax 与实显是否倒退；若 Sleep 实际睡 10–15 ms，可改 `Sleep(0)`/Yield。

## 3. 已排除，不要回头

- MVED1 混合硬解（10:37 探针已判：无 8×8 硬件电路、无文档、CABAC 仍要 CPU，风险极高）。
- 靠调 TCP/背压/队列再拿大提升：QH89 96.3% busy、QH90 86.2% busy，余量只有十几%。
- 外置 Linux/SoC 转码桥接：能冲 30 FPS 的路线，但属于加硬件，不是当前纯软解优化。

## 4. 验收口径

每次只改一个变量，回 `QHxx.TXT` 后按现有字段算：`平均解码 = DecSum/DecN`、`平均渲染 = RenSum/RenN`、`实显 = RenN/(CloseAt−FrameAt)`（`lwI681Ms[5]−lwI681Ms[0]`）、`busy = (DecSum+RenSum)/(CloseAt−FrameAt)`；同时看 `lwV680Width/Height`、`lwN687InfoResMode`、`lwV680DropFull`、`lwI681Cost`。目标仍按 NEXT_AI_685 的 60 s 动态片段口径（每秒不同源帧数、P95 间隔、最长冻结）；静止补帧不算。

## 5. 参考与证据

- 实车数字：`release/SD689/CEProbe/QH89.TXT`、`release/SD690/CEProbe/QH90.TXT`（6.89 原件，未改）；字段名见 `driver/iphone/report681.py:31`。
- 代码：`driver/iphone/vid683_async.h:146-153,209-259`；`build_sd693.py:42-46`；`build_sd687.py:52-68`；`probe/i9probe.c:221-251`；`net633/info693_bplist.h`（plistlib 解出 `displays[0].maxFPS=30`，width 400 height 240）。
- 本地参考：`ref_repos/WinXPlay/carplay/docs/configuration.md:19-21`（maxFPS 1–60 输入校验，<30 iPhone 未验证）。`ref_repos/DiPlay/docs/ISSUE-AUDIT-2026-10-03.md` 的 #126（低帧率只报无诊断）/#148（视频颜色/帧率元数据）只是**仓库内 Issue 审计摘要、非原帖**，无可直接采用根因。本轮未拉新 GitHub 原帖。
- 本轮只做只读复算（上述两表为 python 对报告字段重算）；未改业务代码、未构建、未写盘。

## 6. 注册表能不能把帧率抬到 30（20:20 补，只读判断）

结论：不能。按 QH89/QH90 的实测账，480×288 单帧 48.0 ms 解码 + 6.16 ms 渲染 = 54.16 ms，要 33.3 ms 才够 30 FPS；即使把其它系统开销全部按 0 算，单核跑满也只有 1/0.05416 = 18.46 FPS 的理论上限，800×480 只有 8.0 FPS。差 1.63×（480×288）到 3.7×（800×480），注册表不会减少每帧的指令数或像素数。

注册表可能碰到的只有边角，单独都到不了 30：
- **电源/调频**：若 OEM 有性能档或 CPU 频率子键且当前降频，锁最高频只能按同幅度线性提升（如 +33% 也只到约 20 FPS）；先只读枚举确认（`HKLM\System\CurrentControlSet\Control\Power`、`HKLM\Drivers\BuiltIn` 下 OEM 子键，键名随机型）。目前 I9PROBE 未采集 CPU 频率，无实测依据，不能先写。
- **线程调度**：代码已用 `CeSetThreadPriority` 设音频 249、解码 252（`aud683_wave.h:505`、`vid683_async.h:308`）；WinCE 没有通用的“注册表调线程优先”项。把 QH90 剩余 13.8% 空转全拿回也只到 18.5 FPS（(DecSum+RenSum)/窗口 = 86.2%）。
- **图形设置**：GWE 的字体平滑/动画之类只影响 UI 重绘，不碰 BHVidRenderer 叠加路径；480×288 渲染总平均 6.16 ms，全免也不到 30。
- **清自启常驻**：最多回收几个百分点，先看 I9PROBE 的进程清单。

建议的验证：只读遍历上述注册表子树、读 CPU 频率/性能档（不写）→ 有候选才做单变量 A/B，回 QHxx 比较 `DecSum/DecN`、`RenSum/RenN`、`RenN/(lwI681Ms[5]−lwI681Ms[0])`。注册表不是达 30 的路线；能到 30 的仍是降像素（400×240 已内置、384×216/320×192 待做）和 ARMv6 SIMD 等减指令路径。

## 7. ARMv6 SIMD 能大幅提高帧率吗（20:22 补，只读判断）

结论：前提未确认，而且就算成立也只是十几个到几十个百分点的量级，谈不上“大幅”，单独也到不了 30 FPS。

- **能不能用**：看 6.93 的 `I9PROBE.TXT` 的 `cpuArmV6Simd=`（`probe/i9probe.c:238`：`PF_ARM_V6` 或 `wProcessorLevel>=6` 才置 1）。`profiles/A4L.json` 只报 `arch=5, level=[4,2]`，不能当支持证据。若为 0 直接放弃；若为 1，还要过 `build_sd693.py:42,46` 的 `check_armv5te_only`（`build_sd687.py:44-68`，会拒绝 `pkhbt`/`sadd8` 等全部 ARMv6 指令），需新宏隔离 + 运行时分发，保留 ARMv5 回退。
- **它是什么**：ARM1176/ARMv6 只有打包 16/8 位的 SIMD/DSP 指令（`SADD16/SSUB16/SMUAD/USAD8/PKHBT` 等），没有 NEON；一个 32 位寄存器只做 2×16 或 4×8 位，还要处理打包/拆包与 H.264 的舍入、饱和逐字节一致。
- **上限算术（Amdahl）**：10:37 在 6.90 优化**前**的 Unicorn 逐函数剖析里可向量化候选约 54.6%（`decode_inter` 37.7% + `add_idct8x8` 10.0% + `transform_dc2x2` 6.9%），CABAC 26.1% 与 memcpy 5.9% 难向量化。若候选部分快 2× → 整体 1/(0.454+0.546/2)=1.37×，480×288 15.18 → ~20.8 FPS；快 3× → 1.58× → ~24 FPS；快 1.5× → 1.22× → ~18.5 FPS。30 FPS 需整体 1.63×（480×288）或 3.7×（800×480），单靠这一项不够；与 400×240 档（约 22 FPS 外推）叠加才可能摸到 30 附近，需实测。
- **下一步**：先读 I9PROBE 的 `cpuArmV6Simd=`；若为 1，在 6.93 源码上重做逐函数剖析（6.90 的 SWAR 已改过一轮，旧占比会变），挑 2–3 个热点写 ARMv6 打包 SIMD，Unicorn 指令数要降且 Y/U/V 对 FFmpeg 0 字节误差；实车回 QHxx 看 `DecSum/DecN`。目标可定为总指令 -20% 以上，达不到就不进包。

## 8. 硬解这条路还有没有（20:24 补，只读复核）

结论：**本机自带的 PowerVR MVED1 直接硬解 iPhone 流走不通；“半硬解”理论上存在但已判死；唯一能跑满 800×480@30 的硬解路线是外置 Linux/SoC 桥接小板。** 不是“完全没办法”，只是本机不走纯硬解。

- **本机硬件的能力**：`h264decdll.dll` 只导入 `pvr_mved1.dll` 20 个 PVRVDA 接口（`PVRVDADecodeBegin/ProcessCmds/End`、`PVRVDAWriteBlock`、`PVRVDASetReferenceFrame`、`PVRVDADeblockBegin/ProcessCmds/End`、`PVREnableSurfMgr` 等）。MVED1 是**宏块级命令缓冲加速器**，不是整帧解码器：原厂 Baseline 30 FPS（H201：800×480 30.0 FPS、CPU 忙 57%）也是 CPU 做 CAVLC 熵解码后拼命令让它做 MC/IDCT/去块/叠加。真机测试：`h264decdll.dll` 的 `0x106a38` 漏 High Profile SPS、`0x1064cc..0x1064dc` 硬拒 CABAC 返 `0x11`，`voH264Dec.dll` 只有 Baseline 字符串；iPhone 实测永远 `profile=100 level=31`（High@L3.1 CABAC）。本地全部参考仓库的 `/info`/`SETUP` 没有请求 Baseline 的字段（[BASELINE_PROBE_685.md](BASELINE_PROBE_685.md)）。
- **“半硬解”（CPU 解 CABAC + MVED1 干 MC/IDCT）：已判死**。10:37 反汇编：`h264decdll.dll` 仅 32 个函数（65,012 B），`0x10e7b8` 向 `PVRVDADecodeProcessCmds` 打包 32 位私有宏块命令，`0x1015f4–0x101758` 经 `PVRVDAWriteBlock` 写 16×16 Y+8×8 U/V 原始 I_PCM。三座门槛：① High 实测重度用 8×8 变换（`add_idct8x8` 10.0%、`Intra 8×8` 1.7%），MVED1 无 8×8 硬件电路；② `pvr_mved1.dll` 命令格式无公开文档，要逆向 76 KB 的 `h264decdll.dll` 并重写 DPB；③ 即使成功，CPU 仍要 CABAC ~28 ms + 8×8 IDCT ~11 ms = 39 ms，已超过 33.3 ms 的 30 FPS 预算，还要加命令同步。不要投。
- **唯一可行的大硬解路线**：外置低成本 Linux/SoC 桥接小板（接 iPhone，实时转码为 Baseline@L3.1 再喂本机 MVED1）；这是加硬件，不属于本机纯软件优化。除此之外，本机只有软解提速三件套（`400×240` 等降像素、ARMv6 SIMD、CABAC 优化）。

## 9. 能不能用中间程序把手机流转成硬解格式（20:25 补，只读判断）

结论：**同机中间程序做软件转码只会更慢；能成立的形式就是外置桥接板。** 这条路等价于“多花一份 CPU 做转码”，而本机单核没有这份余量。

- **算力账**：转码必须先把 High@L3.1 完整解出来（QH90 480×288 单纯解码已 48.0 ms/帧，30 FPS 的总预算才 33.3 ms），再做语法/系数重写和重编码；Baseline 还只支持 4×4 变换，8×8 的 High 残差不能直接灌。成本只会高于直接 `edge264` 解码，FPS 反而更低。码流仅约 4.3 KB/帧、网络不瓶颈，瓶颈是单核 CPU。
- **只改 SPS/PPS 的 profile_idc 冒充 Baseline：不行。** `h264decdll.dll` 在 `0x1064cc..0x1064dc` 校验 CABAC 返 0x11，`0x106a38` 读不全 High SPS；CABAC 语法和 8×8 变换本身就不符合 Baseline。
- **“只做熵转码 CABAC→CAVLC / 8×8→4×4、不做像素重建”的中间件**：也绕不开完整 CABAC 解析（6.90 前占比 26.1%，约 28 ms@800×480）与 8×8 变换改写，不可无损、无成熟实现，仍超过 33.3 ms 预算，不投。
- 把中间程序放到另一颗 Linux/SoC 板上 = 上面说的外置桥接板（唯一 30 硬解路）；放本机同一颗单核上 = 与当前解码抢同一份算力，净负收益。

## 10. 声音单独走蓝牙会不会提高帧率（20:29 补，只读核算）

结论：**会提高约 1/4，但到不了 30。** 同版本同分辨率的唯一 A/B 是 6.88 的 QH87（方案 A 有线 PCM）对 QH88（无 USB 音频）。

- `QH87` 640×384：`lwN688InfoAudioProfile=0`、`SetupStreamMask=7`、`AudRxPkts=10733`，`lwI681Cost` 807/78,946→97.8 ms 解码、742/6,686→9.0 ms 渲染，88.08 s，**8.42 FPS**，busy 97.2%。
- `QH88` 640×384 同版：`InfoAudioProfile=1`、`SetupStreamMask=1`、`AudRxPkts=0`，219/15,756→71.9 ms、200/1,263→6.3 ms，19.18 s，**10.43 FPS**，busy 88.7%。
- 差：平均解码 −26.5%、渲染 −29.9%、实显 **+23.8%**（8.42→10.43）。音频 USB 管线（RTP/解密/环/waveOut 线程）约吃掉每帧 25 ms 的单核预算。把 +23.8% 套到 QH90 的 480×288 15.18 → ~18.8 FPS，仍离 30 的 2× 差得远。
- 要真走蓝牙：用 6.89+ 设置里的「蓝牙音频（高帧率）」（[info689_bplist.h](net633/info689_bplist.h) 去掉 audioFormats/audioLatencies，`SetupStreamMask=1`），让 iPhone 把声音走蓝牙；只连手机蓝牙但 CarPlay 仍声明 USB 音频不算。QH87/QH88 只有两次、时长 88 s vs 19 s，不是严格控制变量，+23.8% 只能当估计；6.89 后方案 B 无新 QH 报告。

## 11. USB 2.0 有没有可能拖慢帧率（20:31 补，只读核算）

结论：**不是瓶颈，带宽差三个数量级，也没有丢包/重排的迹象。** 主因仍是单核 CPU 软解。

- **带宽账**：QH89 `lwD676PlainBytes=4,556,903` / 70.69 s = 64.5 KB/s（0.52 Mbit/s）；QH90 `12,962,184` / 189.15 s = 68.5 KB/s（0.55 Mbit/s）。即使每帧都是最大 `lwD676MaxFrameBytes=51,332` 且 30 FPS，也仅 1.54 MB/s（12.3 Mbit/s），USB 2.0 理论 480 Mbit/s 的 2.6%。平均只占约 0.1%。
- **无链路异常**：QH89/QH90 的 `lwN682NcmDropNoNcmh/Found/BadNtb/Overflow/BadHdr` 全 0，`lwN682ScrInOrderDrop=0`、`ScrInputErr=0`、`ScrOoseqHit=0`；`ScrSegTotal=3509/10732`、`ScrSegBehind=4/2`、`ScrSegNoPcb=0/1`（可忽略）；`lwV680Pushed=DecOk`（562/562、3027/3027）、`lwV680DropFull=0`。USB 读块 8/16/32 KB 也调过（6.91–6.92），没出现随块大小的帧率跃升。
- **不是说不占 CPU**：USB 驱动/lwIP 的轮询会占单核一点时间，但 QH90 `lwI681Cost` 的 dec+ren 已占 86.2% 的窗口时间，剩下 13.8% 即使全归 USB，把全部空转拿回也只有 18.5 FPS 上限；抬到 30 仍需单帧解码从 48.0 ms 降到 33.3 ms 以下。`lwN687BpPauses=507` 是应用主动压 TCP 窗口（环满），反证等待在解码端。
- 若要再验证：看 `lwN682NcmMaxUsbBytes`（QH90 8186，远低于 16 KB 读块）、`ScrSegBehind` 与 `NcmDrop` 是否仍为零即可；它们为 0 就无 USB 瓶颈。不要把 USB 2.0 当成优化主线。

## 12. USB 读块 8 KB 和 16 KB 有什么区别（2026-12-24 13:28 补，只读核算）

指设置页的 `usbReadSize`（「USB 传输块」）：每次 Bulk IN 读请求的最大长度，也决定对手机发的 `SET_NTB_INPUT_SIZE`。

- **实现**：`port.c:3107-3108` 用 `usb_read_size683()` 作为 `f->bulk(..., 0x380, inLen683, rx, 0)` 的读长（值域 8192/16384/32768，`port.c:342-351`）；`host637.h:230-243` 发送 `SET_NTB_INPUT_SIZE`：8 KB→8192，16 KB→16384（其余按16384）。共享 `rx` 缓冲固定 32768，不变。6.92/6.93 默认 16 KB（`ui684.h:102,105` 的 settings683），UI 只给 16 KB（推荐）/8 KB；旧 32 KB 被钳成 16 KB（`cfg688_store.h:69` 注释称 WinCE EHCI tail-drop bug）。
- **实测块长**：QH90 8 KB：`lwN683UsbReadSz=8192`，`lwN682NcmMaxUsbBytes=8186`；QH84 16 KB：`16384`，max `16381`；QH89 8 KB 为 `8119`，QH85 8 KB 为 `8156`。都能把各自的读长填满 → 块大小真的按设置生效。
- **trade-off**：8 KB 单次短、首包时延略低、更不易碰到大块上限，但同一流量要多约 2 倍完成次数/轮询（单核多开销）；16 KB 次数少、开销小，是 6.92 起默认。两者都不改变解码量。
- **对帧率**：没有同版同条件 A/B。现行视频报告 QH89/QH90 都是 8 KB；6.91 用户说的“8 KB+异步卡顿→兼容+32 KB 丝滑”同时换了 `asyncDecode` 和块大小，不能归因给 8/16。`lwI681Cost` 的 dec+ren 已占 86–96% 窗口，读写块这点差异引不起 FPS 跳变。建议保持 16 KB 默认；若 `lwN682NcmDrop*`/`ScrInputErr` 变非零或 `lwN682NcmMaxUsbBytes` 卡在 8186 才试 8 KB。
- **直接回答“会不会影响帧率”**：正常 8↔16 不会。它只改每读块长和完成次数（总字节 0.55 Mbit/s 不变），不改 `lwI681Cost` 的 48.0 ms 解码+6.16 ms 渲染；`lwT675UsbInDoneCount` 8KB 为 33,983/189.2 s≈180/s，16KB 预计近半。只有 32 KB 的 EHCI tail-drop 或 `lwN682NcmDrop*` 非零才掉帧——8/16 报告都是 0。
