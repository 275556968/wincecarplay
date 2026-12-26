# 6.82 实车与 6.80 复测复核｜QH78 / QH79

2026-12-21 · 主模型独立复核（本轮未改业务代码、未编译新包、未写物理 SD 卡）。对应归档：[QM92](../reports/A4L/QM92.TXT)（原件 [QH78](../release/SD682/CEProbe/QH78.TXT)，6.82 SD）、[QM93](../reports/A4L/QM93.TXT)（原件 [QH79](../release/SD682/CEProbe/QH79.TXT)，6.80 SD 复测）。

**结论：6.81/6.82 无画面的直接原因是 6.81 为退出条把 `CVR_SetDstRect` 从全屏 `1.0f` 改为 `0.9f`（`720×432`），被车机原厂 `BHVidRenderer.dll` 硬性拒绝（返回 `2` → `initErr=681 / rectErr=1`）；6.82 自身已成功修复 `cleanupCode=2` 假报错并软解出首帧 IDR（`decOk=1`）。同时，6.82 遥测一锤定音排除了 lwIP 丢弃顺序包（`inDrop=0, inErr=0`），锁定 6.76–6.82 共同的乱序卡死与断流老病根发生在进入 lwIP 之前的 USB Bulk IN / `feed680` 路径（117/117 笔 Bulk IN 全部拖带非零尾部，单笔最大 `15,328 B` 仅消费 `104 B`、丢弃 `15,213 B`）。**

## 1. 样本归档与完整性

| 项目 | `QH78 → QM92`（6.82 SD） | `QH79 → QM93`（6.80 SD 复测） |
|---|---|---|
| 字节数 / UTF-16 码元 | `49,232 B` / `24,616` | `46,576 B` / `23,288` |
| SHA-256（原件与归档逐字节一致） | `274baf1a9cd0c945b0236cd731fb1e5ef429a499f543da5c5da84063581a1625` | `4c951929304a1647153aab6dcb7e173c0d95d3412890ffc0dbc361b90ff92247` |
| 结束标记与清理 | 唯一 `[END]`；`RuleAbsent=1 cleanupCode=0 dllRemoved=1`；`cleanupFlags=OK wipeFlags=OK` | 唯一 `[END]`；`RuleAbsent=1 cleanupCode=0 dllRemoved=1`；`cleanupFlags=OK wipeFlags=OK` |
| `pair_check.py --details` | `SD682_STALL_DIAG_120S` / `COMPLETE_VIDEO_CANDIDATE` | `SD680_HWVID_RECOVER_120S` / `COMPLETE_VIDEO_CANDIDATE` |

- `QH78` 证实 6.82 对 [screen12.h](../driver/iphone/screen12.h) 的修复生效，6.81 引入的 `cleanupCode=2` 假报错已消除。

## 2. 6.81 / 6.82 无画面的直接根因（反汇编铁证）

- **实测证据（`QM92`）**：`decrypt676` 成功解密首帧 IDR（`High@L3.1`、`22,085 B`、`decOk=1 decFail=0`），`vid680` 成功软解（`decOk=1 decErr=0 maxDecMs=1679`），但紧接着渲染初始化被硬拒：`hwInit=1 initErr=681 hdrOk=0 size=0x0 renOk=0`，`video681 path=SW_EDGE264_CVR rendered=0 rectErr=1`。
- **本项目源码位置**：[vid680.h:498–511](../driver/iphone/vid680.h#L498-L511)。
  - 6.80 调用 `CVR_SetDstRect(vr, 0u, 0u, 0x3F800000u, 0x3F800000u)`（即 `(0.0f, 0.0f, 1.0f, 1.0f)` 全屏 `800×480`）。
  - 6.81（`#ifdef NEXT681`，6.82 继承）改为 `CVR_SetDstRect(vr, 0u, 0u, 0x3f666666u, 0x3f666666u)`（即 `(0.0f, 0.0f, 0.9f, 0.9f)` 缩至 `720×432` 给退出条让位），并在返回值非 0 时置 `rectErr++`、`initErr=681u`、`hwFailed=1u`，彻底停止渲染。
- **车机原厂二进制反汇编铁证**：[BHVidRenderer.dll](../reports/A4L/dec_bin/BHVidRenderer.dll)（基址 `0x100000`）：
  - `CVR_SetDstRect`（`0x1088dc`）调用虚表 `+0x14`（`0x1014d0`）；
  - `CVR_SetDisplayMode`（`0x10887c` → `0x102894`）在 `0x1029c8` 将第 4 参数写入 `[this+0xc]`（本项目传 `0, 0, 0`）；
  - 在 `0x101600–0x1016fc` 处：当 `[this+0xc] == 0` 且 `[this+0xd0] == 0`（默认全屏叠加态）时，DLL 将 4 个浮点参数转 `double`（`COREDLL` 软浮点助手）严格校验必须等于 **`(0.0, 0.0, 1.0, 1.0)`**；传入 `0.9f` 直接跳转至 `0x101e3c–0x101e48` 解锁并返回错误码 **`2`**（`INVALID_PARAM`）。
- **离线测试漏检原因**：`test_sd681.py` / `test_sd682.py` 中的 Unicorn 桩函数 `cvrSetDst` 恒返回 `0`，未模拟真机 `BHVidRenderer.dll` 对 `(0, 0, 1, 1)` 的硬性约束。
- **结论**：下一版必须回归 6.80 验证过的原生 `800×480` 全屏 `(0.0f, 0.0f, 1.0f, 1.0f)`，不应再通过 `CVR_SetDstRect(0.9f)` 缩放视频层让位。

## 3. 6.76–6.82 共同底层老病根：7 轮实车横向对账

| 样本（版本） | 屏幕进展 / 渲染 | `lwRxBlocks` | `lwMaxFrame` | `lwTail`（最大单段） | `lwTailNZ` | `lwN680Resyncs` | 关键异常 |
|---|---|---:|---:|---:|---:|---:|---|
| `QM87` (6.78 R4) | 6 帧全解，干净 EOF | 92 | 1,514 | 6,104 | 57,951 | 旧 `feed()` | `56,730 B` 完整收完 |
| `QM88` (6.79 R1) | 止于 M4→M5 | 46 | 801 | 831（`=801+30`） | 9,109 | 旧 `feed()` | 未进视频流 |
| `QM89` (6.80 R1) | 首帧上屏，`5/5` 渲染 | 117 | 1,274 | **15,213** | 51,636 | 233（`2×117-1`） | 第 6 帧差 `4,949 B` 卡死 |
| `QM90` (6.81 R1) | `SETUP #1` 后 `RST` | 108 | 987 | 1,006（`+11=987+30`） | 11,351 | 215（`2×108-1`） | `cleanupCode=2` 假报错 |
| `QM91` (6.81 R2) | 距首帧差 `812 B` 卡死 69 s | 151 | 1,514 | 11,465 | 60,263 | 301（`2×151-1`） | 后续 10 包入 lwIP 零交付 |
| **`QM92` / `QH78` (6.82)** | `decOk=1`，`renOk=0`（`initErr=681`） | 117 | 1,514 | **15,213** | 29,354 | 233（`2×117-1`） | 6 段乱序卡 `ooseq` 16 s 后 EOF |
| **`QM93` / `QH79` (6.80 R2)** | 正常显示 `11/11` 帧 | 179 | 1,274 | **15,213** | 88,006 | 357（`2×179-1`） | `59.35 s` `PEER_EOF_CLEAN` |

**6.82 新增遥测（`QM92`）一锤定音：**

1. **排除 lwIP 丢弃顺序包**：`stall682 segs(tot/in/beh/ahd/nopcb)=19/10/2/6/1 inDrop=0 inErr=0 ooseqHit=10 stallMs=93719/109718 lastDir=NO_PCB lastDelta=0 lastFlags=0x10 lastPay=1440`。`scrInOrderDrop=0` 且 `scrInputErr=0`；期间有 6 个端口 `7003` 视频载荷段乱序超前（`ooseqHit=10`），停滞约 16 秒（`93,719 → 109,718 ms`）等待缺口重传，随后 `109,718 ms` 收到 `PEER_EOF_CLEAN`。
2. **锁定入栈前 USB/NCM 100% 拖尾丢弃**：`ncm682 drop(noNcmh/found/badNtb/ovf/badHdr)=117/116/0/0/0 badMask=0x00 maxUsb=15328 maxTail(usb=15328,prev=104,kind=NZ_OTHER)`。
   - `badNtb=0`、`ovf=0`、`badHdr=0`、`badMask=0x00`，说明不是 NTB 结构校验拒绝。
   - `dropNoNcmh=117`、`dropFound=116`（等于 `lwRxBlocks=117` 与 `resyncs=233=117+116`），说明 **117 笔 USB Bulk IN 传输 100% 全部拖带非零尾部且尾部未找到第二个 `NCMH`**。
   - 最大一笔 USB 完成 `maxUsb=15,328 B` 中，首块有效 NTB `wBlockLength=104 B`，其余 `15,224 B`（`lwTail=15,213` + 保留的 `11 B`，结构分类 `NZ_OTHER`）被 [feed680](../net633/port.c#L1166-L1371) 丢弃。
   - `QM89`、`QM92`、`QM93` 三轮 `lwTail` 均精确命中 `15,213 B`；`QM88`（`831 = 801+30`）与 `QM90`（`1,006+11 = 1,017 = 987+30`）呈现同类非零拖尾特征。

## 4. 本地参考源码与 Issue 对照

- **DiPlay**（本地源码与测试 + 网页检索摘要）：
  - [NcmUsbBridge.kt:260–352,461–569](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/transport/NcmUsbBridge.kt#L260-L352)：`READ_CHUNK_BYTES = 32 * 1024`，`MAX_RESYNCS_PER_WINDOW = 16 / 10 s`，未下发 `SET_NTB_FORMAT`/`SET_NTB_INPUT_SIZE`；若像本车 100% 拖尾，DiPlay 会直接触发 resync 上限断链。
  - [NcmUsbBridgeFramingTest.kt:82–94](../ref_repos/DiPlay/shared/src/test/java/com/shilapi/xcertplay/transport/NcmUsbBridgeFramingTest.kt#L82-L94)（关联测试标注 `#1378`）、[CHANGELOG.md:58,70](../ref_repos/DiPlay/CHANGELOG.md#L58)（提及 `#575`/`#478`/`#495`）。
  - 经网页搜索核对 DiPlay `#575`（单块损坏后重同步保活）、`#1338`（Android 8.1 长时间后大量 NCM resync 断链）、`#478`（热点/恢复）摘要（**证据类型：网页检索摘要 + 本地源码/关联测试；未完整拉取原帖全部评论，不冒充原帖原文**）。
- **nbt-android-auto**（本地源码）：
  - [cp_usb.c:439–462,530](../ref_repos/nbt-android-auto/src/carplay/cp_usb.c#L439-L462) 与 [cp_ncm.c:248–308](../ref_repos/nbt-android-auto/src/carplay/cp_ncm.c#L248-L308)：同样下发 `SET_NTB_FORMAT(16-bit)` + `SET_NTB_INPUT_SIZE(16384)`，按 `wBlockLength` 流式消费，无 100% 拖尾现象。
- **当前边界与未解点**：已铁证锁定 TCP 视频段是在**进入 lwIP 之前**（WinCE USB Bulk IN / `feed680` 边界）丢失；但 `15,224 B` 的 `NZ_OTHER` 尾部具体成因（例如 WinCE USB 主机控制器驱动 `GetTransferStatus` 返回长度、多包拼接或缓冲区偏移/未清零/残余数据特征）仍需下一步最小化验证或针对性对照确认，不凭推断盲改协议。

## 5. 6.80 复测 `QH79 → QM93` 现象还原

- `Setup1=7,411 ms` → `Record=14,747 ms` → `Setup2=16,186 ms` → `ScrAccept=16,506 ms`；
- `28,434 ms → 59,352 ms` 正常收完、解密并渲染 **`11/11` 帧**（`idr=2 nonIdr=9 maxDecMs=1705 maxRenMs=21`）；
- **`59,352 ms` 手机端 `PEER_EOF_CLEAN` 关闭屏幕流**（`stopReason=4`；控制口最后 `feedback` 停在 `31,437 ms`，`42,940 ms` 见 `FIN`），之后屏幕停在静帧，直到 `111,796 ms` 误触 6.80 遗留的旧测试页底部停止区（`stopSource=button`）；
- 因此“上手没反应”是因为 6.80 未接入 HID 触控回传，“手机开导航屏幕上没反应”是因为屏幕流已在 `59.35 s` 断流（叠加 6.80 仍为 120 s 探针、1.7 s 同步软解及 NCM 丢尾）。
