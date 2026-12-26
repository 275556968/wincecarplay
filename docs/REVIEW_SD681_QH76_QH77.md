# 6.81 实车复核｜QH76 / QH77：为什么从 6.80 首帧“倒退”了

2026-12-21 · 主模型独立复核。对应归档：[QM90](../reports/A4L/QM90.TXT)（原件 [QH76](../release/SD681/CEProbe/QH76.TXT)）、[QM91](../reports/A4L/QM91.TXT)（原件 [QH77](../release/SD681/CEProbe/QH77.TXT)）。下一轮执行工单见 [6.82 工单](NEXT_AI_682.md)。

**结论：6.81 未破坏视频链路，真正卡死首帧的是 6.76–6.80 遗留的底层屏幕流 TCP/NCM 卡死；6.81 自身仅新增了 1 处 `cleanupCode=2` 报告假报错。** `QH77` 抓到了迄今最硬的证据：首帧 IDR 仅差 812 B 即完成，随后 53.2 秒内仍有 10 个带载荷 TCP 段通过 `feed680` 进入 lwIP，但 `scr_recv670` 零字节推进。

## 1. 样本归档与完整性

- **QH76 → QM90**：`47,394 B`，SHA-256 `1dc8aa00127bf81d38a62382f4820f487d9afafd11c95d21ab8f4fe25fa180a1`，逐字节一致，唯一 `[END]`，`wipe46=1`/`dllWiped=1`/`preWiped=1`/`RuleAbsent=1`/`dllRemoved=1`。
- **QH77 → QM91**：`47,056 B`，SHA-256 `6896537f45b2eac82ddc21ea43e068ff6215d79515e93193f30c76d8304ce402`，逐字节一致，唯一 `[END]`，`wipe46=1`/`dllWiped=1`/`preWiped=1`/`RuleAbsent=1`/`dllRemoved=1`。
- **判读器现状**：两份跑 `python -B -X utf8 driver/iphone/pair_check.py --details` 均仅输出 `CLEANUP`，原因见第 2 节。

## 2. 6.81 唯一自引退步：`cleanupCode=2` 假报错

- 6.80 及更早版本在 [screen12.h:518–524](../driver/iphone/screen12.h#L518) 中先执行 `clean=state12()==ABSENT12; if(clean) regcode=0;`，紧接着打印 `RuleAbsent=1 cleanupCode=0`，最后才调用 `release_dll()`。
- 6.81（`#ifdef NEXT681`）将 `RuleAbsent=`/`cleanupCode=` 的输出延后到 `RETURN_DISK` 写盘分支（[screen12.h:1205](../driver/iphone/screen12.h#L1205)），落在了 `release_dll()` 之后。
- 而 [release_dll()](../driver/iphone/screen12.h#L510) 会再次调用 `state12()==ABSENT12`，注册表项已删除时 `ropen()` 返回 `ERROR_FILE_NOT_FOUND (2)`，把 `regcode` 重新覆盖为 `2`。
- 因此两轮虽然清理完全成功（`RuleAbsent=1`、`dllRemoved=1`），报告仍写出 `cleanupCode=2`，触发 [pair_check.py:833](../driver/iphone/pair_check.py#L833) 直接拒判 `CLEANUP`。
- 6.81 新增触控链路在两轮均未发送任何报文（`lwI681Ui=0`、`lwI681In=0`、`lwI681Tx=0`），未干扰网络收发。

## 3. 核心老病根：四轮实车横向对账

| 样本（版本） | 协议与屏幕进展 | 屏幕流收包与缺口 | `lwN652OtherPay` / 最晚时刻 | `lwTail` / `lwTailNZ` / `Resyncs` |
|---|---|---|---|---|
| `QM87` (6.78 R4) | 6 帧全解，干净 EOF | `56,730 B`（6 帧完整，`partial=0`） | `50` / `79,169 ms` | `6,104` / `57,951` / 旧解析 |
| `QH75` / `QM89` (6.80) | **首帧上屏（5/5 渲染）**，第 6 帧卡死 | `63,141 B`（5 帧后缺 `4,949 B`） | `65` / `24,766 ms` | `15,213` / `51,636` / `233`（`117` 块） |
| `QH76` / `QM90` (6.81 R1) | `SETUP #1` 后 `42,810 ms` 收到 `RST` | `0 B`（`ScrAccept=0`） | `0` / `42,573 ms` | `1,006` / `11,351` / `215`（`108` 块） |
| `QH77` / `QM91` (6.81 R2) | **距首帧差 `812 B` 卡死 69 秒** | `21,600 B`（`15×1,440`，缺 `812 B`） | **`26` / `104,218 ms`** | `11,465` / `60,263` / `301`（`151` 块） |

**`QH77` 的硬证据链：**

1. 协议握手与加密全通：`Setup1=31,736 ms` → `Record=42,480 ms` → `Setup2=49,753 ms` → `ScrAccept=50,765 ms`；`keyReady=1`、`connIdOk=1`、`avccOk=1`（`High@L3.1`，`SPS=20 B`，`PPS=4 B`）；控制口 `7000` 全程 120 s 零断连（`feedback=16`，`lwN652LastRecvMs=118,791 ms`，`ctrlEnd=NONE`）。
2. 首帧 IDR（预期正文 `22,117 B`）在 **99 ms 内**（`50,886 → 50,985 ms`）收满 **`21,600 B = 15 × 1,440 B`（`TCP_MSS`）**，仅差最后 `812 B`，随后 **69.0 秒**（`50,985 → 119,999 ms`）内 `scr_recv670` 零收包。
3. 但 [first652.h:68](../net633/first652.h#L68) 在 [port.c:972](../net633/port.c#L972)（`feed680` 解析后、进入 `iface.input` 之前）记录到 `lwN652OtherPay=26`、`lwN652LastOtherMs=104,218 ms`。扣除事件口 `7001` 的 1 包（`93 B`）与屏幕口已交付的 15 包，**在 `50,985 → 104,218 ms`（53.2 s，吻合 iOS TCP 指数退避 RTO 重传窗口）内，仍有 10 个带载荷 TCP 段进入 lwIP 却零字节交付给 `scr_recv670`**。
4. 同时，`QH75`/`QH76`/`QH77` 三轮均出现 `lwN680Resyncs == 2 × ReasmBlocks - 1`（`233/117`、`215/108`、`301/151`），且进入视频流后单次 `lwTail` 达 `11,465–15,213 B`（非零累计 `51,636–60,263 B`），对应 [host637.h:225](../driver/iphone/host637.h#L225) 下发的 `SET_NTB_INPUT_SIZE = 16,384` 与 [port.c:1090](../net633/port.c#L1090) `feed680` 的非 `"NCMH"` 尾部丢弃路径。

## 4. 本地参考源码对照与当前缺口

- **NCM 边界与参数**：[nbt-android-auto cp_usb.c:445–462](../ref_repos/nbt-android-auto/src/carplay/cp_usb.c#L445) 与 [cp_ncm.c:248–308](../ref_repos/nbt-android-auto/src/carplay/cp_ncm.c#L248) 同样下发 `SET_NTB_FORMAT(16-bit)` + `SET_NTB_INPUT_SIZE`，并按 `wBlockLength` 流式消费；[DiPlay NcmUsbBridge.kt:260–352](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/transport/NcmUsbBridge.kt#L260) 将单次 resync 与跳过字节数分开统计。两者均未出现“每笔 USB Bulk IN 必有数千至上万非零尾部”的现象。
- **lwIP 配置**：[lwipopts.h:18–26](../net632/lwipopts.h#L18) 已设 `MEM_SIZE=262144`、`PBUF_POOL_SIZE=96`、`TCP_WND=49152`；lwIP 2.2.1 `opt.h` 默认 `TCP_QUEUE_OOSEQ=1`、`TCP_OOSEQ_MAX_BYTES=0`（不限）。
- **本轮仍缺少的两项直接证据**：
  1. `7003` 端口那 10 个未交付 TCP 段的 `seq` 与 `scrPcb680->rcv_nxt` 的关系（是 `seq > rcv_nxt` 乱序等待缺口、还是 `seq < rcv_nxt` 重复旧段因 ACK 未达、还是校验和/窗口被 lwIP 丢弃）。
  2. 单次 `11,465–15,213 B` 的 `lwTail` 究竟是 `feed680` 的哪条分支产生（`noNcmh`/`foundNcmh`/`badNtb`/`overflow`），以及它对应的 USB 实收字节数与前一 NTB `wBlockLength`、头部类型特征（非隐私结构枚举）。

因此下一轮（6.82）不盲目改协议、也不拿 6.81 现包重复跑车：先修 `cleanupCode=2`，并补齐上述两项轻量观测，一轮实车即可锁定根因。
