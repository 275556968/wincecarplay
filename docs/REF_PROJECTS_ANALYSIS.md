# 开源 CarPlay 接收端源码与 Issue 调研分析（对标 wincecarplay）

生成时间：2026-12-20
适用目标：`<WORKDIR>`（2012 Audi A4L WinCE 6 ARM 车机，iPhone iOS 27.2.1）

## 1. 已下载并研读的参考项目与 Issues

| 项目 | 仓库地址 | 技术栈与定位 | 重点研读文件 / Issues |
|---|---|---|---|
| **WinXPlay** | `https://github.com/Peterinor/WinXPlay` | **C++03 WinCE ARM + Windows 有线 CarPlay 接收端**（与本项目硬件和系统最接近） | `carplay/core/pairing.cpp`, `receiver.cpp`, `protocol.cpp`, `airinfo.cpp`, `identification.cpp`, `auth.cpp`, `platform/common/lockdown.cpp`, `platform/wince/usbmux.cpp`, `docs/decisions.md` |
| **DiPlay** | `https://github.com/shihabal3amri/DiPlay` | Kotlin/Java/C 有线+无线 CarPlay 接收端（已实测 iOS 27） | `PairSetup.kt`, `PairVerify.kt`, `Srp6a.kt`, `AirPlaySession.kt`, `RtspMessage.kt`, `ControlCipher.kt`, `MfiSapAuthSetup.kt`, `Iap2WiredControlClient.kt`, `docs/CONNECTION_RELIABILITY.md`；Issues `#100`, `#249`, `#509`, `#723`, `#907`, `#1220`, `#1270`, `#1425` |
| **steelbrain/carplay** | `https://github.com/steelbrain/carplay` | Rust 模块化 CarPlay 接收端（含 iOS 27 专项适配） | `crates/carplay-hap/src/{pair_setup.rs, pair_verify.rs, channel.rs, srp.rs}`, `crates/carplay-airplay/src/{rtsp.rs, pairing.rs, session/admission.rs}`, `docs/troubleshooting.md` |
| **lvalen91/carplayd** | `https://github.com/lvalen91/carplayd` | Rust/C CarPlay 接收端（含 Xcode 27 `CarPlaySimulator` 抓包规范文档） | `docs/23_APPLE_AUTHORITATIVE_SPEC.md`, `docs/11_DECLARE_WIRED_ROOT_CAUSE_AND_FIX.md` |
| **wangxso/mcarplay** | `https://github.com/wangxso/mcarplay/issues/62` | 车机端连接与黑屏排错参考 | Issue `#62` |

---

## 2. 实车日志回溯：为什么 6.55/6.56 能过 M1–M6 + PV-M1–M4，6.58–6.65 反而退回 M4？

| 报告 | 版本 | `lwTSynMs` | `ReqCount` | `/pair-setup` 进度 | `/pair-verify` 进度 | HAP 加密帧 | 关键差异 |
|---|---|---|---|---|---|---|---|
| `QM40` | 6.55 | `331 ms` | `5` | M1→M6 全部通过 | PV-M1→PV-M4 全部通过 | `HapActive=1, HapDecFrames=0` | 启用了 `ns639_send()`，建链极快 |
| `QM41` | 6.56 | `361 ms` | `5` | M1→M6 全部通过 | PV-M1→PV-M4 全部通过 (`PvM4Acked=1`) | `HapActive=1, HapDecFrames=0` | `PvM4AckMs=5002`，之后 iPhone 零数据 |
| `QM46` | 6.58 | `1297 ms` | `2` | M1→M4 (`M5Seen=0`, `Unack=0`) | 未到达 | 0 | iPhone ACK 了 M4 但未发 M5 |
| `QM60` | 6.64 | `2033 ms` | `2` | M1→M4 (`M5Seen=0`, `Unack=182`) | 未到达 | 0 | `NET660` 禁用了 `ns639_send()` (`lwTNsMs=0`) |
| `QM62` | 6.65 | `2087 ms` | `2` | M1→M4 (`M5Seen=0`, `Unack=0`) | 未到达 | 0 | `NET660` 禁用 `ns639_send()` + 手机处于未完成配对/弹窗门控状态 |

### 退化原因定位
1. **`NET660` 禁用 `ns639_send()` 拖慢建链**：`net633/port.c:361,656` 跳过首包主动 NS 探测后，TCP SYN 到达时间从 `331–361 ms` 暴增到 `1297–2087 ms`。
2. **iOS 27 锁屏权限弹窗与半配对残留（DiPlay `#100` / `#509` / `#723` / `#1220`）**：在 `QM61` 点「忽略此车」后，iPhone 进入未配对状态并弹出「锁定时是否允许使用 CarPlay」，在用户确认/完成一次完整 M1–M6 前会卡在 M4→M5；`QM61` 未完成 M5–M6，因此 `QM62` 即使没再点「忽略此车」也依然处于未配对门控状态。
3. **SRP-6a `M2_calc` 存在 1/256 前导零隐患**：`pair649.c:946` 使用去前导零的 `A_pad + A_off`，未固定 384 字节 `PAD(A)`，也未像 `steelbrain/srp.rs` 那样重抽 `b` 保证 `B[0] != 0`。

---

## 3. 核心卡点：为什么 6.55/6.56 过了 PV-M4 后 `HapDecFrames=0`？（逐项代码对标）

对比 **WinXPlay / DiPlay / steelbrain** 三个已跑通真实画面的接收端，我们当前代码存在 **5 个协议硬伤**：

### 硬伤 1：RTSP 响应头 `Content-Type` 与 `Server` 错误
- **参考实现**：
  - `WinXPlay/carplay/core/receiver.cpp:324,328` & `protocol.cpp:385-399`
  - `DiPlay/.../AirPlaySession.kt:628,632` & `RtspMessage.kt:129-144`
  - `steelbrain/crates/carplay-airplay/src/rtsp.rs:20,149-190`
  - 全部对 `/pair-setup` 和 `/pair-verify` 返回 **`Content-Type: application/pairing+tlv8`**，原样回显请求协议版本和 `CSeq`，且**不加 `Server:` 头**。
- **我方现状（`net633/pair649.c:557-559`）**：
  - 硬编码 `Content-Type: application/octet-stream` 和 `Server: AirPlay/950.7.1`。

### 硬伤 2：HAP 加密帧上限 1024 字节过小（iOS 27 必炸）
- **参考实现**：
  - `WinXPlay/carplay/core/protocol.cpp:436` 与 `DiPlay/.../ControlCipher.kt:53` 支持单块最大 **`16384` (0x4000)** 字节。
  - `steelbrain/crates/carplay-hap/src/channel.rs:80-83` 明确备注：**iOS 27 会发送大于 1024 字节的 HAP 加密帧**。
- **我方现状（`net633/pair649.c:1395`）**：
  - 硬拒绝 `blen > 1024`。

### 硬伤 3：`POST /auth-setup`（MFi-SAP）空实现
- **参考实现**：
  - `WinXPlay/carplay/core/pairing.cpp:187-200`、`DiPlay/.../MfiSapAuthSetup.kt:25-81`：
  - HAP 通道建立后，iPhone 发 `POST /auth-setup`（33 字节：`[0x01][32B peer X25519 pub]`）。
  - 车机必须生成临时 X25519 密钥对，算出 `shared`，派生 `key = SHA1("AES-KEY" || shared)[0..16]`、`iv = SHA1("AES-IV" || shared)[0..16]`，用 MFi 协处理器/证书对 `SHA256(acc_pub || peer_pub)` 签名并做 AES-128-CTR 加密，按 `[32B acc_pub][4B BE certLen][cert][4B BE sigLen][enc_sig]` 以 `application/octet-stream` 返回。
- **我方现状（`net633/pair649.c:1494-1499`）**：
  - 直接返回空 `200 OK`，未返回任何 MFi-SAP 证明。

### 硬伤 4：`GET /info` bplist 极度残缺
- **参考实现（`WinXPlay/carplay/core/airinfo.cpp:4-124`）**：
  - 完整返回：`name`, `model`, `manufacturer`, `sourceVersion` (`"320.17"`), `deviceID`, `bluetoothIDs`, `features` (`0x615653aee2`), `statusFlags` (`4`), `rightHandDrive`, `keepAliveLowPower`, `keepAliveSendStatsAsBody`, `modes` (`resources` + `appStates`), `audioFormats`, `audioLatencies`, `extendedFeatures`, `displays`（含 `viewAreas`/`safeArea`/`initialViewArea`/`type=110`）, `hidDevices`。
- **我方现状（`net633/pair649.c:1082-1110`）**：
  - 仅 426 B 极简字段，缺失 `modes`、`audioFormats`、`audioLatencies`、`hidDevices`、`viewAreas`、`bluetoothIDs`、`extendedFeatures`。

### 硬伤 5：iAP2 `0x4301` 的 `sourceVersion` 与控制重试策略
- **参考实现**：
  - `WinXPlay/carplay/platform/common/lockdown.cpp:445-470` 与 `DiPlay/.../Iap2WiredControlClient.kt:178-185` 均发 `sourceVersion="320.17"`。
  - DiPlay `#907` / `#1270`：对 `0x4300` 泛洪限制 `0x4301` 最多发 3 次；无 AirPlay TCP 时最多补发 1 次。
- **我方现状（`driver/iphone/post60.h:347`）**：
  - 发 `sourceVersion="950.7.1"`。

---

## 4. `6.69` 一次性修复清单（严格宏隔离，不动旧版本）

1. **恢复快速建链**：在 `NET669` 下恢复 `ns639_send()`（回到 `QM40`/`QM41` 级别 ~350 ms 建链速度）。
2. **修齐 RTSP 响应头**：`/pair-setup` 和 `/pair-verify` 改为 `Content-Type: application/pairing+tlv8`，去掉 `Server: AirPlay/950.7.1`，按请求回显协议与 `CSeq`。
3. **修齐 SRP-6a**：`M2_calc` 改用 384 B `PAD(A)`，并确保 `B[0] != 0`。
4. **放开 HAP 解密帧上限**：将 `pair649.c:1395` 的 `1024` 提升到 `16384`（按 iOS 27 与 WinXPlay/DiPlay/steelbrain 对齐）。
5. **补齐 `/auth-setup`（MFi-SAP）与完整 `/info` bplist**：按 `WinXPlay/pairing.cpp:187-200` 与 `airinfo.cpp:4-124` 对齐响应体，并将 `0x4301` 的 `sourceVersion` 对齐为 `"320.17"`。
6. **后续实车验证**：先确保 iPhone 解锁并清掉半配对状态，直接验证 `M1–M6 -> PV-M1–M4 -> /auth-setup -> /info -> SETUP`。
