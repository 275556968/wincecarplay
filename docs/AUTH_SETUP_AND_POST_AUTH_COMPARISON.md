# 全部 13 个本地开源 CarPlay 仓库逐一对照分析（针对 `QM71` `/auth-setup` 卡点与后续 `SETUP`/`RECORD` 跑通）

更新于 2026-12-20。本表基于 `<WORKDIR>\ref_repos\` 中全部 13 个已克隆本地仓库的真实源码逐一核对，直接对照我们 6.69 实车 `QM71.TXT` 在 `POST /auth-setup` 后 1.2s 遭遇 `PeerClose=1` 的卡点，以及紧随其后的 `GET /info` → `SETUP` → `RECORD` → H.264 屏幕流阶段。

---

## 一、13 个本地开源仓库逐一横向对比

| # | 仓库（语言） | 架构相关性 | `POST /auth-setup` 证书格式 | 签名摘要 / 加密方式 | `/info` → `SETUP` → `RECORD` 处理 | 对解决当前卡点的直接作用 |
|---|---|---|---|---|---|---|
| 1 | **`nbt-android-auto`** (C, 679★) | **最高（架构与我们几乎 1:1 一致）**：USB Host `0x52` → usbmux/lockdown → `0x4301` → NCM + **lwIP** (`cp_net_lwip.c`) → AirPlay 7000 (`cp_airplay.c`) → H.264 (`cp_screen.c`)，实车已跑通 | `cp_airplay.c:1138,1173`：`acp_cert()` 返回 MFi 芯片**原始 PKCS#7 证书块** | MFi v3: `SHA-256(acc_pub \|\| peer_pub)` + 64B raw `r\|\|s` + AES-128-CTR (`SHA1("AES-KEY"/"AES-IV" \|\| shared)[..16]`) | `cp_airplay.c:1769–2054`：`/info` bplist → `SETUP` Phase 1 返回 `eventPort`/`timingPort`/`enabledFeatures:["viewAreas"]` + 独立 Event TCP & NTP UDP (210→211) → `RECORD` 200 OK → `SETUP` Phase 2 返回 `type:110 dataPort` | **核心移植蓝本**：直接证实 `/auth-setup` 必须发原始 PKCS#7，并提供了最精简的 `SETUP` #1/#2、NTP 210→211 和 Event/Screen 端口协议 |
| 2 | **`WinXPlay`** (C++, 6★) | **极高（目标平台含 WinCE）**：独立 C++ CarPlay 接收端 + 集成测试 | `identity_wolfssl.cpp:42,102–104`：直接读取并原样返回 **`certificate.p7b` 原始字节**，不剥离 PKCS#7 外壳 | `pairing.cpp:187–200`：与上完全一致 (`SHA-256` + `AES-128-CTR` + `application/octet-stream`) | `receiver.cpp:195–385`：`SETUP` Phase 1 返回 `eventPort`/`timingPort`/`keepAlivePort`/`enabledFeatures`；Phase 2 返回 `streams:[{type:110, dataPort}]`；`RECORD`/`/command`/`/feedback` 返回 200 OK | **直接证实根因**：同样使用本地 `identity.pk8` + `certificate.p7b`，其原样发送 `.p7b` 与我们 6.69 剥离成 558B 裸 X.509 形成鲜明对照 |
| 3 | **`xcertplay`** (Kotlin, 1,655★) | **极高**：DiPlay/ZeePlay/playport/CarWithin 的上游协议核心 | `LocalMfiAuthenticationClient.kt:19,46`：逐字节原样返回 `.p7b` | `MfiSapAuthSetup.kt`：完全一致 (`SHA-256` + 64B `r\|\|s` + `AES-128-CTR`) | 完整 AirPlay 会话状态机（`/info`、双阶段 `SETUP`、`RECORD`、Event/NTP/Screen/Audio） | 证实 `xcertplay` 生态四兄弟统一采用原始 `.p7b` + 标准 MFi-SAP v1 |
| 4 | **`DiPlay`** (Kotlin, 14,816★) | **极高**：海量实车验证的 Android 有线/无线 CarPlay 接收端 | 复用 `com.shilapi.xcertplay.airplay.MfiSapAuthSetup.kt` + 原始 `.p7b` | 与 `xcertplay` 完全一致 | `AirPlaySession.kt:635` 路由与 `xcertplay` 一致 | 实车规模背书：证明本地 `.p7b` + `.pk8` 方案在 iOS 新版本上可稳定通过 `/auth-setup` |
| 5 | **`ZeePlay`** (Kotlin, 50★) | 高（基于 DiPlay/xcertplay 车机定制版） | 复用 `MfiSapAuthSetup.kt` + 原始 `.p7b` | 与 `xcertplay` 完全一致 | `AirPlaySession.kt:776` 路由与 `xcertplay` 一致 | 进一步确认车机有线 CarPlay 侧无额外特殊头或字段差异 |
| 6 | **`playport`** (Kotlin, 332★) | 高（服务端化 CarPlay 协议栈） | 复用 `MfiSapAuthSetup.kt` + 原始 `.p7b` | 与 `xcertplay` 完全一致 | `AirPlaySession.kt:371` 路由与 `xcertplay` 一致 | 交叉验证协议一致性 |
| 7 | **`RustCarPlay`** (Rust, 7★) | 高（基于 DiPlay 重写的独立 Rust 接收端） | `crates/carplay-auth/src/mfi.rs:96,122`：明确保留 `certificate_der_or_pkcs7.to_vec()` **原始 `.p7b` 字节**（解析内部 X.509 仅用于启动自检私钥匹配） | `mfi.rs:125–134,181+`：`SHA-256` 预哈希 64B 大端 `r\|\|s` + `AES-128-CTR` | `server.rs:603` 完整处理 `/auth-setup`、`/info`、`SETUP`、`RECORD`、`/command` | **设计模式完全印证 6.70**：解析内部 X.509 仅做自检/iAP2，但 `/auth-setup` 输出必须保留原始 `.p7b` 字节 |
| 8 | **`steelbrain_carplay`** (Rust) | 高（极清晰的模块化 HAP/AirPlay 实现） | `crates/carplay-hap/src/mfi_sap.rs:12,108`：明确注释 `The certificate is the coprocessor's PKCS#7 blob, verbatim.` | `mfi_sap.rs:52–116`：`SHA-256(AccPub \|\| SenderPub)` + `Ctr128BE<Aes128>` | `carplay-airplay` 完整处理 `SETUP`、Event、Timing、Screen | 再次独立确认 128-bit BE AES-CTR 与原样 PKCS#7 规范 |
| 9 | **`CarWithin`** (Swift, 1,860★) | 中高（原生 Swift CarPlay 接收端） | `Sources/TDSCarKitCore/MFiSAP.swift:25`：发送 `identity.certificateChain`（完整证书链/PKCS#7） | 适配 PlayPort/DiPlay/xcertplay 的 `MFiSAP.respond` | `App/NativeReceiver.swift:1146–1192`：`/auth-setup` → `/info` → `SETUP` → `/command` → `/feedback` → `TEARDOWN` | 交叉验证 `/command` (`modesChanged`, `requestUI`) 与 `TEARDOWN` 处理逻辑 |
| 10 | **`showcase`** (C, 286★) | 中（纯 C AirPlay/CarPlay 接收端，但认证走 Apple BAA/DeviceIdentity） | `source/carplay_services.m:1615–1886`：使用 Apple BAA OPACK `baIC` 证书链（非外部 `.p7b`） | 同样支持 33 字节 raw MFi-SAP v1 (`0x01 + 32B X25519`) | 完整 RTSP + Event + Timing + Screen | 说明 MFi-SAP 协议层一致，但 BAA 依赖苹果设备本体，不适用于 WinCE 车机 |
| 11 | **`lvalen91_carplayd`** (Rust/C) | 中（嵌入式 Linux 有线 CarPlay 守护进程，调用硬件 `mfi_oracle`） | `vendor/ncm_carplayd/ccpa/probes/mfi_oracle.c`：由硬件协处理器返回 PKCS#7 证书块 | 硬件协处理器签名 | 有线 NCM + AirPlay 会话仲裁 | 参考其有线会话状态管理文档 |
| 12 | **`ZCarlink`** (C, 20★) | 平台参考（WinCE 6.0 车机互联框架） | 不含原生 AirPlay CarPlay MFi-SAP 接收栈 | 无 | 无 | 仅作为 WinCE 6.0 平台兼容参考，不解决当前 AirPlay 协议卡点 |
| 13 | **`LIVI`** (Rust, 1,384★) | 低（CarPlay Ultra / Android Auto，本地克隆目录为空壳） | 无本地源码 | 无 | 无 | 不涉及当前经典有线 CarPlay `/auth-setup` 卡点 |

---

## 二、结论与 6.70 落地改动

1. **头号根因 100% 锁定**：
   - 在 `QM71.TXT` 中，我们 6.69 已经历史上首次在实车跑通了 `/pair-setup` M1–M6、`/pair-verify` M1–M4、HAP 加密通道建立，并成功解密 iPhone 发来的 `POST /auth-setup`（33 B，`mode=1`）且发出了 751 B 加密响应。
   - 核对全部 9 个包含 MFi-SAP 实现的开源项目后，X25519、`SHA1("AES-KEY"/"AES-IV"||shared)[..16]`、`SHA256(acc_pub||peer_pub)`、64 B raw BE `r||s` P-256 ECDSA、128-bit BE AES-CTR、`Content-Type: application/octet-stream`、无 `Server:` 头均 **100% 一致**；**唯一偏差**是 `driver/iphone/mfi55.h:149–175` 在加载 `certificate.p7b` 时把 PKCS#7 SignedData 外壳剥掉了，只把内部 558 B 裸 X.509 传给了 `pair651_set_mfi()`！
   - 此外，6.69 的 `pair649.c` 中 `mfi_cert[1024]` 和 `sap_body669[1200]` 缓冲区偏小，若 `.p7b` 超过 1024 B 会直接静默拒绝。
2. **第二处阻塞提前消除**：
   - 6.69 在 `POST /auth-setup` 和 `GET /info` 之后，尚未实现 `SETUP`（阶段 1 会话建立与阶段 2 媒体流建立）、`RECORD`、`POST /command`、`TEARDOWN` 的加密 RTSP 响应，也未在 lwIP 中开启 `eventPort`（7001）、`timingPort`（7002）、`screenPort`（7003）。
3. **CEProbe 6.70 SD（`NET670`/`NEXT670`/`SD670` 严格宏隔离）已落地**：
   - **保留 iAP2 裸 558 B 证书不变**，同时新增 `authP7b` 通道将 `certificate.p7b` 原始字节直通 `pair651_set_mfi()`，缓冲区扩至 `mfi_cert[3072]` / `sap_body669[3200]`。
   - 补齐 `SETUP` #1/#2、`RECORD`、`POST /command`、`POST /feedback`、`TEARDOWN`、`FLUSH` 等全部加密 RTSP 响应。
   - 在 `net633/port.c` 开启被动监听：TCP 7001（Event）、UDP 7002（NTP 210→211 应答）、TCP 7003（Screen H.264 字节统计）。
   - 已通过 `python build_sd670.py`（0 错 0 警）、`python test_proto670.py`（ARM Unicorn 1280 B PKCS#7 2 帧 HAP 响应 + `GET /info` + `SETUP` #1/#2 + `RECORD` + `POST /command` + `TEARDOWN` 全通过）与 `python test_pair665.py` 回归测试。
