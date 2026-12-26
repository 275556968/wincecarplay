# HWProbe 2 纯静态根目录探针说明

> [!IMPORTANT]
> **采集任务已于 2026-12-25 一次完结（回盘报告 [HW200.TXT](../release/HWProbe2/HW200.TXT)），无需再次上车运行 `HW2.EXE`。** 详细结论见文末第五节。

> 本工具仅用于补齐 `HW00.TXT` 之后仍缺失的静态证据，**不加载任何候选 DLL、不枚举进程或模块、不修改车机文件或注册表、不需要测试视频或手机**。旧版 [HWProbe 1](HWProbe1.md) 及其 A–E 测试片已停用，请勿继续运行。

## 一、与 HWProbe 1 的区别

| 项目 | HWProbe 1（已停用） | HWProbe 2（当前待测） |
|---|---|---|
| 放置位置 | `\Storage Card\CEProbe\HWPROBE.EXE` | **SD 卡根目录 `\Storage Card\HW2.EXE`** |
| 并发与运行方式 | 后台 180 秒采样 + 原厂电影模块播 A–E | **纯静态一次性采集，数秒完成并弹窗退出** |
| 外部依赖 | 需要测试视频、`toolhelp.dll`、播放器 | 无视频、无需开播放器、无需连 iPhone |
| 导入接口 | 含 `LoadLibraryW`、`toolhelp` 快照、定时器 | 仅 10 个 `coredll.dll` 基础文件/弹窗/查询接口 |
| 报告落盘 | 持续句柄写入 `\Storage Card\CEProbe\HW00.TXT` | **每阶段写完立即 `CloseHandle` 落盘**至 `\Storage Card\HW200.TXT`（自动递增至 `HW299.TXT`，绝不覆盖旧文件） |

## 二、一次采集的四项静态证据

1. **平台与芯片标识**：调用 `SystemParametersInfoW`（257 平台类型、258 OEM 信息、262 厂商信息，不读取设备唯一 ID），并读取 `HKLM\Hardware\Description\System\CentralProcessor\0` 与 `HKLM\System\Platform`。
2. **全部 36 个 DirectShow Filter 精确反查**：前 11 项为 `HW00.TXT` 中未识别的 `UNKNOWN` GUID，后 25 项为对照；同时读取 `HKCR\Filter\{GUID}` 与 `HKCR\CLSID\{GUID}` 下的默认值、`FriendlyName` 及 `InprocServer32` 默认路径。
3. **四个关键 DLL 的只读 PE32 导入/导出解析**：
   - `\Windows\pvr_mved1.dll`
   - `\Windows\VideoProcessNew.dll`
   - `\StaticStore\I9\Filters\h264decdll.dll`
   - `\StaticStore\I9\Filters\voH264Dec.dll`

   仅以普通文件字节方式做有界解析（单文件上限 `512 KB`、导入上限 `64` 个模块、命名导出上限 `160` 个），**绝不调用 `LoadLibraryW` 执行目标代码**。若 `\Windows\` 下为 XIP ROM 模块无法按普通文件打开或读取，会如实记录 `OPEN_ERROR`、`SIZE_UNAVAILABLE_OR_LIMIT`、`READ_ERROR`、`SHORT_READ` 或 `UNSUPPORTED_OR_INVALID_PE` 并安全跳过，不影响其余项落盘。
4. **阶段性完整度标记**：正常结束时末尾包含 `END filters_attempted=... files_attempted=4`。缺少 `END` 行说明写入中途受阻。

## 三、停车操作步骤（3 步）

1. 将 [HWProbe2.zip](../release/HWProbe2/HWProbe2.zip) 解压得到的 `HW2.EXE` 直接复制到 SD 卡根目录（即车机路径 `\Storage Card\HW2.EXE`）。也可直接复制 [HW2.EXE](../release/HWProbe2/HW2.EXE)。无需删改原有 `CEProbe` 目录或 6.93 主程序。
2. 停车状态下，**不连接 iPhone、不打开原厂电影模块、不播放任何视频**，通过车机文件管理器单次点击运行 `HW2.EXE`，等待数秒直至弹出报告保存路径提示框。
3. 确认弹窗显示 `\Storage Card\HW200.TXT`（若已有旧报告则编号顺延）后关机取卡，将该报告带回电脑。报告为 UTF-16LE，不含手机标识或凭据。

> [!NOTE]
> 若弹窗提示“报告未完成”，请保留 SD 卡上已生成的文件并检查卡空间与写保护状态，不要反复运行覆盖观察现场。

## 四、产物与离线复验

- `release/HWProbe2/HW2.EXE`：`14,336` B，SHA-256 `f7ca633c7faa70f3a6bbfc4a14388cc0f78a4821ebff199ab93e949d3dd168b6`
- `release/HWProbe2/HWProbe2.zip`：`6,375` B，SHA-256 `3a3382d9dc1e6c66cd976ad104a840d17fecb0ee3b1403b2000e7dd9ba79bc69`

在项目根目录可执行以下离线复验命令（无物理卡访问）：

```powershell
python test_hw2.py
python hw2_budget.py --self-test
python build_hw2.py
```

其中 `build_hw2.py` 会重新编译 `HW2.EXE`、检查 ARMv5TE 指令集、运行全部 13 个 Unicorn 模拟场景并回读校验 `HWProbe2.zip`。

## 五、实车回盘结论（2026-12-25，`HW200.TXT`）

- **报告完整性**：[HW200.TXT](../release/HWProbe2/HW200.TXT)（`23,056` B，SHA-256 `f3a599fce1a66f611de99d42b98e3813deda6a86b918e893ae8e54c185ab226a`，共 `360` 行），末尾含 `END filters_attempted=36 files_attempted=4`，无崩溃或截断。
- **平台与 BSP 确切身份**：
  - `SPI 257 TT4X0A`（第一代 SiRFprima 平台，`TT440/TT442` 系列 ARM1136JF-S，并非 SiRFprimaII 或 AtlasVI）。
  - `SPI 258 BSP Version: PrimaCE6EVB_Rel9.04.5.10`（SiRFprima WinCE 6.0 BSP）。
  - `SPI 262 err=1439`；`Hardware\Description\System\CentralProcessor\0 rc=2`；`System\Platform rc=2`。
- **36 个 DirectShow Filter 100% 查清（0 个未知、0 个 H.264 解码器）**：
  - 原 `HW00.TXT` 未识别的前 11 项（`FILTER 0`–`FILTER 10`）全部为微软 `quartz.dll` 内置组件：`ASF Writer`、`ASXv2 Playlist`、`NSC file Parser`、`M3U/ASXv1 Playlist`、`ASF ACM Handler`、`ASF ICM Handler`、`ASF URL Handler`、`ASF embedded stuff Handler`、`Wave Parser`、`Multi-File Reader`、`ASXv3 Playlist`。
  - 全部 36 项 `InprocServer32` 仅指向 `quartz.dll`（32 项）与 `msdmo.dll`（4 项 WMV/WMA/WMSpeech DMO），**无任何第三方或 OEM H.264 硬解 Filter**。
- **四个关键 DLL 文件级 PE 取证**：
  - `\StaticStore\I9\Filters\h264decdll.dll`（`76,288` B，`machine=450`，`timestamp=1240296607` / 2009-04-21）：导入 `COREDLL.dll` + **`pvr_mved1.dll`**，导出 6 个函数（`h264_dec_close/header/open/process/surface_lock/surface_unlock`），为唯一调用硬件加速的 H.264 库（仅支持 Baseline+CAVLC 宏块命令提交）。
  - `\StaticStore\I9\Filters\voH264Dec.dll`（`81,408` B，`machine=448`，`timestamp=1216197578` / 2008-07-16）：**仅导入 `COREDLL.dll`**，导出 6 个函数（`vo`、`voH264DecGetParameter/Init/Process/SetParameter/Uninit`），确认系纯 CPU 软解库。
  - `\Windows\pvr_mved1.dll`（`411,136` B）与 `\Windows\VideoProcessNew.dll`（`19,968` B）：可获取文件大小，但 `ReadFile` 返回 `READ_ERROR 5`（WinCE 6 XIP `ROMMODULE` 限制普通文件字节读取，已按设计安全跳过）。其中 `VideoProcessNew.dll` 仅 `19.5 KB` 且不被任何 H.264 库或 DirectShow Filter 引用，已从体量与依赖关系排除为 High/CABAC 解码器。
- **结案与后续**：HWProbe 2 采集任务已一次完结，无需再跑 `HW2.EXE` 或冒 `LoadLibraryW` 风险开发第三版探针；可运行 `python inspect_hw_filters.py --self-test` 离线复核 `HW00.TXT` + `HW200.TXT` 交叉结果。
