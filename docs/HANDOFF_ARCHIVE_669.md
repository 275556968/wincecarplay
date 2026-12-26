# 交接续档 · 6.69

本节保留原交接文字，所述结论与下一步均为当时记录；当前状态见 [根交接](../HANDOFF.md)。

### 6.69 SD · 两轮实车已回盘（QM71 历史性突破：打通 HAP 加密通道并收到实车 `POST /auth-setup`！）

- **归档**：
  - [QH56](../release/SD669/CEProbe/QH56.TXT) → [QM70](../reports/A4L/QM70.TXT)（`35,732` B，SHA-256 `bb58bdd74ff4b0a103b26cd61310dfb783f08c0f162726eec2d045b5908851d9`，末行 `[END]` 完整）。先忽略此车、弹窗点不动，止于 M1→M2 ACK（`M3Seen=0`）。
  - [QH57](../release/SD669/CEProbe/QH57.TXT) → [QM71](../reports/A4L/QM71.TXT)（`35,692` B，SHA-256 `d8d90df15acdebd81a5ce9bce68a1f629e29721269329c71e3006d9abd5597d1`，末行 `[END]` 完整，`trace666Lost=0`、`trace668Lost=0`、`trace668NdLost=0`）。
- **QM71（6.69 #2，不忽略此车，历史性新里程碑）**：
  - `lwStartRetry=0`（首条 `0x4301` @ `889 ms`）；SYN @ `949 ms`（+60 ms）→ accept @ `961 ms`（12 ms 建链）。
  - **`/pair-setup` M1–M6 全通过**（`M3Ok=1`、`M5DecOk=1`、`M6Acked=1` @ `2,452 ms`）。
  - **`/pair-verify` M1–M4 全通过**（`PvM3DecOk=1`、`PvM3HasSig=1`、`PvM4Acked=1` @ `9,829 ms`）。
  - **项目首次实车打通 HAP 加密通道并解密首条加密请求**：`lwN655HapActive=1`、`lwN655HapDecFrames=1`（`162 B`，`HapDecErr=0`），首次收到 iPhone 发来的 **`POST /auth-setup`**（`mode=1`，`33 B`）！
  - 我方回发了 `751 B` HAP 加密 `/auth-setup` 响应（`HapEncFrames=1`、`AuthSetupResp=1` @ `16,105 ms`），1.2 秒后（`17,298 ms`）iPhone 主动发 `FIN` 关闭连接（`PeerClose=1`，`EncInfoSent=0`）。
- **根因已通过 6 个本地开源仓库交叉坐实**：对照 `WinXPlay`、`xcertplay`、`DiPlay`、`RustCarPlay`、`steelbrain_carplay`、`nbt-android-auto`，所有成熟实现在 `/auth-setup` MFi-SAP 响应中都必须**原样发送完整的 PKCS#7 `.p7b` 证书包**；而我方 `driver/iphone/mfi55.h`（161–169 行）在读取 `certificate.p7b` 时把外层 PKCS#7 壳剥掉了，只传了内层 558 B 裸 X.509 证书给 `pair649.c`，导致 iPhone 校验证书失败并断开。
- **已克隆用户 GitHub Star 开源仓库（`ref_repos/` 共 13 个）**：新增 `nbt-android-auto`（纯 C + lwIP + NCM + iAP2 + AirPlay 实车跑通参考）、`xcertplay`、`showcase`、`ZCarlink`、`RustCarPlay`、`ZeePlay`、`playport`、`LIVI`、`CarWithin`（连同既有 `WinXPlay`、`DiPlay`、`steelbrain_carplay`、`lvalen91_carplayd`）。
- **交付**：[单个 EXE](../release/SD669/CEProbe/IPNCM669.EXE)（`11,619,840` B，SHA-256 `f5e41f34be39a496c7cfe9e43a6d2192300d5a2503f138bbc104c99b1abcce17`）/ [完整 ZIP](../release/SD669/CEProbe-SD669.zip) / [6.69 说明](../release/SD669/SD卡6.69_协议对齐与MFiSAP说明.txt)。配套嵌入 `IPSD669.EXE`（`414,208` B，SHA-256 `a5a7636fcae32cd09b0261e8645e6d53711061e72f7d36165135782945100efb`）、`IPUSB669.DLL`（`265,728` B，SHA-256 `932336b186f95b379487bbeeca8a005fac462a0054b0c8b3a70e27a45719341d`）。
- **核心改动（`NET669`/`NEXT669`/`SD669` 严格隔离，对照 `WinXPlay` / `DiPlay` 源码）**：
  - `pair649.c`：`Content-Type: application/pairing+tlv8`，去掉 `Server: AirPlay/950.7.1`；保证 SRP `B[0] != 0` 且 `M2_calc` 对 `A` 做 `PAD(A)`；HAP 帧缓冲扩至 `16384 B`；补齐完整 MFi-SAP v1 `POST /auth-setup`（X25519 + SHA1 `AES-KEY`/`AES-IV` + 128-bit BE AES-128-CTR + MFi P-256 ECDSA）；接入 1668 B 完整 Apple bplist `GET /info`（`net633/info669_bplist.h`，对齐 `WinXPlay/airinfo.cpp`）。
  - `lwipopts.h` / `port.c` / `delivery653.h`：`TCP_SND_BUF = 8*TCP_MSS`、`TCP_SND_QUEUELEN = 32`、`MEMP_NUM_TCP_SEG = 32`、`n649OutBuf[4096]`、`LIMIT653 = 4096u`，重启用 `ns639_send()`；`post60.h` 对齐 `sourceVersion = "320.17"`。
- **离线验证（不代表实车结果）**：`python build_sd669.py` 0 错 0 警；`python test_proto669.py` ARM Unicorn 全通过（含 `A[0]==0` / `B[0]!=0` 的 M1–M6、PV-M1–M4、1858 B > 1024 B HAP 帧、MFi-SAP、1668 B `/info`）；`python test_pair665.py` 回归全通过。
- **下一步**：收取本次 6.69 实车 `QHxx.TXT` 报告并判读；同步拉取用户提供的 GitHub 账号 Star 项目源码与 Issues 至本地 `ref_repos/`。
