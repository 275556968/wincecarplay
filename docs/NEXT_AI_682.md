# 可转交执行 AI｜6.82：修复 `cleanupCode=2` 假报错 + 锁定 `7003` 屏幕流卡死根因

你是本轮实现与测试负责人。只在 `<WORKDIR>` 工作。先读根 `HANDOFF.md`、[QH76/QH77 复核](REVIEW_SD681_QH76_QH77.md)，再自己复核 [QM90](../reports/A4L/QM90.TXT)（`QH76`）、[QM91](../reports/A4L/QM91.TXT)（`QH77`）、[QM89](../reports/A4L/QM89.TXT)（`QH75`）及下文涉及源码。若基线已变，先列差异，不直接覆盖。**本轮目标是做出最小、低风险的 6.82 SD 诊断修复版：修掉 6.81 的 `cleanupCode=2`，并在不改变协议/触控主逻辑的前提下，一针见血量清 `7003` 端口 10 个未交付 TCP 段与 `11 KB–15 KB` NCM 尾部的真实去向。**

## 先复核现场

1. 核对 `python -B -X utf8 driver/iphone/pair_check.py --details reports/A4L/QM90.TXT` 与 `QM91.TXT` 当前均输出 `CLEANUP`；核对 `QM91` 关键值：`lwS674RxBytes=21600`（`15×1440`）、`lwT675ScrLastRxMs=50985`、`lwT675PartialExpected=22117`、`lwT675PartialReceived=21305`（缺 `812 B`）、`lwN652OtherPay=26`、`lwN652LastOtherMs=104218`、`lwTail=11465`、`lwTailNZ=60263`、`lwN680ReasmBlocks=151`、`lwN680Resyncs=301`、`RuleAbsent=1 cleanupCode=2`。
2. 核对本项目源码：[screen12.h:505–525,1200–1210](../driver/iphone/screen12.h#L505)、[port.c:970–1228](../net633/port.c#L970)、[first652.h:54–91](../net633/first652.h#L54)、[host637.h:219–240](../driver/iphone/host637.h#L219)、[lwipopts.h:18–26](../net632/lwipopts.h#L18)。
3. 对照本地参考源码：[nbt-android-auto cp_ncm.c:248–308](../ref_repos/nbt-android-auto/src/carplay/cp_ncm.c#L248)、[cp_usb.c:445–462](../ref_repos/nbt-android-auto/src/carplay/cp_usb.c#L445) 与 [DiPlay NcmUsbBridge.kt:260–352](../ref_repos/DiPlay/shared/src/main/java/com/shilapi/xcertplay/transport/NcmUsbBridge.kt#L260)。

## 按顺序实现（严格 `NET682 / NEXT682 / SD682` 宏隔离）

**A．修复 `cleanupCode=2` 假报错（必修）**

- 根因：[screen12.h:519](../driver/iphone/screen12.h#L519) 在 `restore()` 清零 `regcode` 后，[screen12.h:524](../driver/iphone/screen12.h#L524) 调用 `release_dll()`，后者在 [screen12.h:510](../driver/iphone/screen12.h#L510) 再次调用 `state12()` 把 `regcode` 改回 `2`（`ERROR_FILE_NOT_FOUND`）；而 6.81 把 `RuleAbsent=/cleanupCode=` 挪到了 `RETURN_DISK` 写盘分支（[screen12.h:1205](../driver/iphone/screen12.h#L1205)），打印出了被覆盖后的 `2`。
- 修复：在 `NEXT682` 下确保 `restore()` 完成后若 `clean==1` 则记录/保持 `cleanupCode=0`（不能让 `release_dll()` 复调 `state12()` 污染最终写出的 `cleanupCode`，同时保留真正清理失败时的非零 `regcode`）。
- 保留 6.81 已验证的可见退出、二次确认、单指触控与无损紧凑报告机制，不删减、不改交互协议。

**B．补齐 `7003` 端口 TCP 未交付段定向观测（零协议改动）**

在 [net633/port.c](../net633/port.c) 进入 `iface.input()` 前后（仅当 IPv6 TCP 目标端口 `== 7003` 且 `pay > 0`），增加一组轻量纯数字统计（新增 `net682_fields.h`，不写任何原始载荷）：
1. **入栈前相对 `scrPcb680->rcv_nxt` 分类**：
   - `scrSegTotal`（端口 7003 总载荷段数）、`scrSegInOrder`（`seq == rcv_nxt` 或覆盖 `rcv_nxt`）、`scrSegBehind`（`seq + pay <= rcv_nxt`，即已收过的旧段重传）、`scrSegAhead`（`seq > rcv_nxt`，即乱序超前段）、`scrSegNoPcb`（`scrPcb680 == NULL` 或非 `ESTABLISHED`）。
2. **入栈后交付判定**：
   - 在 `iface.input()` 前后对比 `st670[P670_ScrRxBytes]`：若该段原本覆盖 `rcv_nxt`（`inOrder`）但 `ScrRxBytes` 未增加，计入 `scrInOrderDrop`（直接暴露校验和/窗口/pbuf 丢弃）；记录 `scrInputErr`（`iface.input != ERR_OK`）。
3. **关键现场快照（仅纯整数）**：
   - 首个未交付段的相对时刻 `scrFirstStallMs`、最晚未交付段时刻 `scrLastStallMs`、未交付段里最后一次的 `seq - rcv_nxt`（有符号差值拆为方向+绝对值或无符号差值）、`pay` 长度、TCP `flags`、`scrPcb680->rcv_wnd`、`scrPcb680->ooseq != NULL` 命中次数 `scrOoseqHit`。

**C．补齐 `feed680` NCM 尾部来源与结构特征观测（零原始报文）**

在 [net633/port.c:1090–1228](../net633/port.c#L1090) 增加纯数字统计，拆分 `lwTail=11,465–15,213 B` 与 `Resyncs=2N-1` 的来源：
1. 按分支分别计数：`ncmDropNoNcmh`（行 1130 尾部无 `"NCMH"`）、`ncmDropFound`（行 1139 找到下一 `"NCMH"` 前跳过）、`ncmDropBadNtb`（行 1197 `bad==1` 整块丢弃）、`ncmDropOverflow`（行 1094 缓冲满清空）、`ncmDropBadHdr`（行 1147 假 `"NCMH"`）。
2. 记录 `ncmBadReasonMask`（位图区分 `hops`/`sig`/`ndpLen`/`overlap`/`dgRange`/`count64`/`nextPtr` 哪条触发 `bad==1`）。
3. 记录 `ncmMaxUsbCount`（单次 USB Bulk IN 最大实收字节）、以及**产生最大单次尾部（`rxTailMax`）那一次**对应的 `maxTailUsbCount`、`maxTailPrevNtbLen`（前一块有效 NTB 的 `wBlockLength`）、以及该尾部首部结构分类枚举 `maxTailKind`（仅区分：`0=无`、`1=全零`、`2=非零无已知头`、`3=含 NCMH 但校验失败`、`4=含 NCM0/NCM1`、`5=首4字节为0但后有非零` — **严禁记录原始字节内容或载荷**）。

**D．PC 判读器与兼容**

- 在 `report682.py` / `pair_check.py` 接入 `SD682_STALL_DIAG_120S`（或沿用 6.81 报告结构扩展 `net682` 摘要行），突出展示 `7003` 端口 `inOrder/behind/ahead/inOrderDrop/ooseqHit` 与 `feed680` 各分支丢弃计数。
- 严格保留 `QH75/QM89`、`QM90/QM91` 既有判读行为不变（不破坏旧单测）。

## 交付前硬门槛

1. 改前留独立备份至 `backup/local-682-<YYYYMMDD-HHMM>/`（含 `sha256.json`）；严格以 `NET682 / NEXT682 / SD682` 隔离，不改旧包 `release/SD680/`、`release/SD681/` 与已归档报告 `reports/A4L/QM89–QM91.TXT`；不写桌面或物理 SD/U 盘。
2. **离线 ARMv4T 实测（`test_sd682.py`）**：
   - 复现 6.81 `release_dll()` 复调 `state12()` 导致 `cleanupCode=2`，验证 6.82 清理后输出 `RuleAbsent=1 cleanupCode=0`（且真实清理失败时仍输出非零码）。
   - 用真实 lwIP 2.2.1 + `port.c` 构造 4 组 `7003` 场景并验证计数精确匹配：（1）正常顺序 16 段交付；（2）缺失第 16 段后到达 5 个超前段（验证 `scrSegAhead=5`、`scrOoseqHit>0`）；（3）已收旧段重传（验证 `scrSegBehind>0`）；（4）篡改第 16 段 TCP 校验和（验证 `scrInOrderDrop=1`）。
   - 用真实 `feed680` 构造 4 组尾部场景（整块合法 + 尾部非零无头 / 坏 NTB `bad==1` / 跨包分片 / 溢出），验证 5 个 `ncmDrop*` 计数与 `maxTailUsbCount`/`maxTailPrevNtbLen`/`maxTailKind` 精确吻合。
3. **满载报告长度与安全核验**：真实 ARM 满载最坏报告仍 `≤ 40,959` UTF-16 码元、唯一 `[END]`、零 `FORBIDDEN` 词、零原始载荷；`IPUSB682.DLL` 严格仅 10 个 `COREDLL.DLL` 导入；全量旧回归全部通过。
4. 通过 `build_sd682.py --release` 生成 `release/SD682/CEProbe/IPNCM682.EXE`、`CP10.ID`、`CEProbe-SD682.zip` 并校验逐字节 SHA-256。更新 `HANDOFF.md` 顶部和一条北京时间日志，交回主模型复核。

## 实车验收判定标准（待主模型复核放行后执行）

停车上车跑 1 轮 `IPNCM682.EXE` 带回 `QHxx.TXT`：
- **必过**：`pair_check.py --details` 不再报 `CLEANUP`（`RuleAbsent=1 cleanupCode=0 dllRemoved=1`）。
- **一锤定音判读**：
  - 若 `scrSegAhead > 0` 且 `ncmDropBadNtb > 0` 或 `maxTailKind` 指向被丢弃的 NTB/datagram → 根因在 **NCM `feed680` / USB 接收边界**，下一版直接修 NCM 接收；
  - 若 `scrInOrderDrop > 0` → 根因在 **lwIP 入栈校验和/窗口/pbuf**，直接修 lwIP 对应路径；
  - 若 `scrSegBehind > 0` 且无 `ahead` → 根因在 **屏幕口 ACK 未达手机**，直接查 TX/NCM OUT 调度。
