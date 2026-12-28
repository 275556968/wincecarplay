# CEProbe · 奥迪 A4L 副厂 WinCE 6 导航有线 CarPlay

CEProbe 是一个面向 2012 款奥迪 A4L 副厂 WinCE 6 ARM 导航主机的自研有线 CarPlay 接收端。项目不依赖外接盒子：车机上的 WinCE 程序直接通过 USB 连接 iPhone，完成 CarPlay 的配对、认证、会话建立以及音视频与触控传输。

## 目标设备

- 2012 款奥迪 A4L 副厂 WinCE 6 ARM 导航（800×480，单 USB 口）
- 测试 SD 卡目录：`\Storage Card\CEProbe\`
- 目标手机：有线直连 iPhone（测试环境 iOS 27.2.1）
- 操作约定：保留原车导航卡与原路径，不刷机；停车并保持供电测试

## 工作原理

1. **USB 与 CDC-NCM 网络**：在 WinCE 6 上匹配 iPhone 的 USB 配置，用 CDC-NCM 接口对建立点对点 IPv6 链路，并移植 lwIP 提供 IPv6/TCP 与 TCP 7000 监听。
2. **配对与认证**：实现 Lockdown / iAP2 识别、MFi-SAP 认证以及 AirPlay 的 pair-setup / pair-verify，并完成 CarPlay 会话启动（0x4300 / 0x4301）。
3. **AirPlay 会话**：处理 RTSP 的 /info、SETUP、RECORD、/command、/feedback 等请求以及事件、时钟、屏幕流。
4. **视频**：接收 H.264 码流，由自研的 ARM 解码器 edge264 在单核 WinCE 上纯软件解码并送显。
5. **音频与触控**：接收音频 RTP 并输出到车机音频设备；通过 HID 触摸报告把车机屏幕的触摸回传给手机。
6. **诊断**：程序在测试时把计数、耗时与阶段结果写入 QHxx.TXT 报告，电脑上用 pair_check.py 判读。

## 目录结构

| 路径 | 说明 |
|---|---|
| `driver/iphone/` | WinCE USB/NCM 驱动、iAP2 控制面、界面与报告判读（`pair_check.py` 等） |
| `net633/` | WinCE ARM 原生 lwIP 移植、IPv6/TCP 与 HAP/RTSP 协议栈、音视频环 |
| `probe/` | SD 卡启动器、助手与只读探针（`swap.c`、`ui.h`、`prep46.h` 等） |
| `build_sd*.py` / `test_sd*.py` | 各版本的构建脚本与离线测试 |
| `test_pair46.py` / `arm_model.py` | Unicorn ARM 双基址离线模拟与回归 |
| `docs/` | 设计分析、验证记录与历史归档 |
| `HANDOFF.md` | 当前状态、待测项与每轮交接日志 |

## 构建与离线验证

- 构建入口为根目录的 `build_sd*.py` 脚本，构建产物放在对应 `release` 目录。
- 离线验证使用 Unicorn 对 ARM 双基址做端到端模拟（`test_pair46.py`、`test_sd*.py`、`arm_model.py` 等），无需实车。
- 实车报告用 `python -B -X utf8 driver/iphone/pair_check.py --details <QHxx.TXT>` 判读。

## 发布与使用

最新测试包见 GitHub 的 Releases 页面。**v6.99-generic 通用版**：把 `IPNCM698.EXE`、`CP10.ID`（ID 文件）和 `mfi-identity` 文件夹（认证文件文件夹，内含 `identity.pk8`、`certificate.p7b`）放在同一个文件夹里即可，任意目录层级都能运行。其他版本按随包说明运行。完整操作步骤、当前状态与历史记录见 [HANDOFF.md](HANDOFF.md)。

## 说明

- 本仓库是源码快照，不包含本地构建目录、实车报告与个人配置。
- 本地密钥文件（`driver/iphone/airplay_key637.h`）已由 `.gitignore` 排除，不进入仓库；`net633/pair649.c` 的 `pair649_ed_priv` 在仓库中以全 0 占位，本地构建前需自行填回。
- 参考的开源项目与协议资料见 `docs/`。
