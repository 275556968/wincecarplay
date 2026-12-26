# CEProbe · 奥迪 A4L 副厂 WinCE 6 导航自研有线 CarPlay

> 当前最新实车进度、构建哈希与下一步请直接查看 [HANDOFF.md](HANDOFF.md)。
> 6.54 及以前的完整历史操作说明已无损归档至 [docs/README_ARCHIVE.md](docs/README_ARCHIVE.md)（非追查旧版本无需读取）。

## 项目目标与硬约束

- **目标硬件**：2012 款奥迪 A4L 副厂 WinCE 6 ARM 导航（800×480、单 USB 口、测试 SD 卡 `\Storage Card\CEProbe\`），直连 iPhone（iOS 27.2.1）实现有线 CarPlay，暂不使用外接盒子。
- **操作约定**：保留原车导航卡与原路径，不刷机；停车并保持供电测试；6.84 经用户同意仅在本人测试 SD 卡本地保存配对记录（含私钥，勿上传、勿打包；设置中可忘记手机），此前版本沿用内存临时配对；仅在 `release/SD6xx/` 暂存新版本，不改旧版本代码（严格宏隔离 `NEXT6xx`/`SD6xx`），不覆盖已归档报告。

## 核心目录导航

- `driver/iphone/`：WinCE USB/NCM 驱动与控制面（`host637.h`、`live.h`、`rules12.h`、`screen12.h`、`clean17.h`、`pair_check.py`、`postm4_658.py` 等）。
- `net633/`：WinCE ARM 原生 lwIP IPv6/TCP 与 HAP/RTSP 协议栈（`port.c`、`pair649.c`、`postm4_658_fields.h` 等）。
- `probe/`：SD 卡启动器与助手框架（`swap.c`、`ui.h`、`prep46.h`）。
- `build_sd6xx.py`：各 SD 版本独立构建脚本（当前 [build_sd685.py](build_sd685.py)，[离线验证](test_sd685.py)）。
- `test_pair46.py`、`arm_model.py`、`test_pair6xx.py`：Unicorn ARM 双基址离线模拟与回归验证。
- `release/SD6xx/`：各版本暂存交付目录（含 `CEProbe/IPNCM6xx.EXE`、`CP10.ID` 与操作说明）。
- `reports/A4L/`：实车回盘报告只读归档；当前样本与待测项见 [HANDOFF.md](HANDOFF.md)。
- `docs/`：无损历史归档（`HANDOFF_ARCHIVE.md`、`README_ARCHIVE.md`）。
- [每轮必做](AGENTS.md#L18)：用当前样本对照本项目、`ref_repos/` 的相关源码和 Issue，在交接中留下可复查的结论、局限和验证结果。

## 6.86 SD · 独立实验版（与 6.85 对比）

[测试包](release/SD686/CEProbe-SD686.zip)：480×288 低负载视频协商、显式 `transferType=1` 主音频请求、`DoNotPromptUser` 驱动提示抑制。它是另一种实验思路，**不保证 iPhone 接受低分辨率、不保证音频接管成功，也不保证 30 FPS**。两版差异和明天实车对比表见 [COMPARE_685_686.md](docs/COMPARE_685_686.md)。

## 6.85 SD · 本地已发布，待停车实测

1. 将 [测试包](release/SD685/CEProbe-SD685.zip) 内的 `IPNCM685.EXE` 和 `CP10.ID` 合并到原测试卡 `\Storage Card\CEProbe\`，不要替换整个目录。先保持 USB 空闲，启动程序，按提示确认。
2. 6.85 正常启动不再弹出程序自己的两个确认框。测试手机接入、退出保存时是否仍出现 WinCE 驱动名称框；若测试结束前仍插着手机，6.85 会保留临时驱动，待断开后下次启动静默清理。
3. 测试音乐和地图导航语音是否从原厂喇叭输出；查看报告中的 `ChangeModesTx=0`、`AudOwnerPhone=0`、音频 SETUP/RTP/wave 字段。若仍无声，只带回新 `QHxx.TXT`，不要发送配对文件。
4. 6.85 未达到 30 FPS，也没有宣称 iPhone 已协商到 Baseline；请按 [Baseline 验证记录](docs/BASELINE_PROBE_685.md) 继续收集实车 SPS profile。详细状态见 [交接](HANDOFF.md)。

## 6.84 SD · 历史版本


1. 将 [测试包](release/SD684/CEProbe-SD684.zip) 内的 `IPNCM684.EXE` 和 `CP10.ID` 合并到原测试卡 `\Storage Card\CEProbe\`，不要替换整个目录。先保持 USB 空闲，启动程序，按提示确认。
2. 首次点“开始连接 CarPlay”，等提示后接入已解锁的手机并确认信任。已有有效记录时，下次启动进入主页约 3 秒后自动进入等插线流程；触屏可取消。忘记手机在“设置”中。
3. 观察画面、地图点按与声音。右上角长按 1 秒、2 秒内连点 3 次或从顶部下滑可打开菜单，选“停止并保存报告”。另一条路径是断开手机后观察报告自动保存及返回主页；保存未确认时请在界面重试。
4. 只回传这次的新 `QHxx.TXT`，不要发送整卡、`PAIR684.DAT` 或 `PAIR684.TMP`。配对记录没有加密，测试卡请自行保管。构建校验、回归和实车验收见 [交接](HANDOFF.md)。

## 6.73 SD · 历史实车报告

[QH64](release/SD673/CEProbe/QH64.TXT) 已归档为 [QM78](reports/A4L/QM78.TXT)。屏幕连接收到 16,800 B，还没有完整帧、解码输出或上屏证据。见 [源码、Issue 与计数判读](docs/REVIEW_SD673.md)。没有新 EXE 待测。

```powershell
python -B -X utf8 driver/iphone/pair_check.py --details release/SD673/CEProbe/QH64.TXT
python -B -X utf8 -m unittest test_report673 test_link666 test_trace666
```

`SD673_METADATA_ONLY` 只核对部分计数；`trace666=TRUNCATED` 是明细表截断，`legacyInTiming=UNRELIABLE` 是旧版 USB 状态采样不适用。

## 6.62–6.68 历史记录

以下“当前”“待实车”和操作建议仅指当时版本，不是本轮指令。以[根交接](HANDOFF.md)为准。

### 6.68 SD · 启动状态完整诊断（已构建，待实车）

- [IPNCM668.EXE](release/SD668/CEProbe/IPNCM668.EXE)（`11,612,672` B，SHA-256 `e44aa425ed865ac87e307aa133f6370486acab0f5ce621443aa8947eab83a79e`）· [完整 ZIP](release/SD668/CEProbe-SD668.zip)（`6,236,441` B，SHA-256 `2886e5de0daf8c3f8d0ab37254bc6c6be39f0f5c4c56ad1cd4ba5fa61e1dcbaa`）· [6.68 说明](release/SD668/SD卡6.68_启动状态诊断说明.txt) · [CP10.ID](release/SD668/CEProbe/CP10.ID) 与 6.67 相同。
- 沿用 6.67 测试卡，仅新增 `IPNCM668.EXE`，保留旧版、列表和旧报告；不主动忽略此车，停车供电、手机亮屏解锁，蓝牙与线不变。等清理和保存核对后带回新 `QHxx.TXT`，记录弹窗、点按、列表和蓝牙状态。
- 新增 `trace668`/`A68`/`N68`：每次 `0x4301` 后保存一次启动快照（最多 4 次，含就绪位、网络/邻居状态、RX/发送、USB、轮询、最近控制消息时刻等 26 项数值），并记录最多 8 次邻居状态转换；`trace668Lost`/`trace668NdLost` 应为 0。不保存地址、报文或密钥。6.67 的 M4 37 个字段仍保留。
- 离线：两次构建一致、双基址端到端模拟通过（模拟报告 17,578 码元）、新增 6 项判读单测通过；既有 16/70/11/20/Pair-Setup/UI 回归及 6.67/6.66 复建一致。**尚未实车**。

### 6.67 SD · 两轮实车均 NO_SYN（QM68/QM69）

- [QM68](reports/A4L/QM68.TXT)（QH53，第一次先忽略）与 [QM69](reports/A4L/QM69.TXT)（QH54，第二次未忽略）均判 `HOST637_NO_SYN`；[IPNCM667.EXE](release/SD667/CEProbe/IPNCM667.EXE)（`11,607,040` B，SHA-256 `2f8d41a7c653e3967fdfeb274329270b54799f8db1935187c5644aa1428bf4cd`）· [6.67 说明](release/SD667/SD卡6.67_M4诊断说明.txt)。
- 两轮配对/TLS/认证/识别/五条订阅/可用性/清理均正常；各有 3 次 `0x4301`（首启 + 6s/15s，`lwStartRetry=2`），NDP 到过 REACHABLE 后 STALE，但 60 s 内 `lwFrTCP=0`、`lwSyn7000=0`、`lwAccepted=0`、`lwBytes=0`。
- 9 条/5 条启动后控制消息完整保留（`trace666Lost=0`），但两轮均未进入 `/pair-setup`；37 个 `lwN667` 字段全 0 表示未到 M4，不是 M4 生成或传输失败。两轮弹窗/列表细节未记录。
- 已由 6.68 接续构建待实车（见上），不要求重刷 6.67；不能由两轮推断“忽略”与 NO_SYN 的因果。

### 6.66 SD · 启动诊断已实车两轮（QM66/QM67）

- [QM66](reports/A4L/QM66.TXT) / [QM67](reports/A4L/QM67.TXT) / [IPNCM666.EXE](release/SD666/CEProbe/IPNCM666.EXE)（`11,599,872` B，SHA-256 `0ce8e33d253ada044875540d68fc2878a6ed51b8b9f5988452faf9def5cfa4ff`）· [测试说明](release/SD666/SD卡6.66_启动状态诊断说明.txt)。
- 第一次（先忽略此车）QH51→QM66：`HOST637_TCP_DATA`，单次启动、NS/NA/SYN 建链正常，`M1 274 B→M2 523 B ACK`、`M3 727 B`、`M4 182 B` 已写出但 60 s 内没有 M5；启动后 7 条控制消息完整读出（`0x5001`×5）。
- 第二次（未忽略）QH52→QM67：`HOST637_TCP_ESTABLISHED`，+4,176 ms 建链后无应用字节、未见 M1；启动后 5 条控制消息（末条 `0xAE01` @+40,002 ms），accept 后只有 mDNS 与 RS，无 TCP 7000 应用载荷。
- 两轮均 `trace666Lost=0`、无启动补发；6.66 的启动观测目标已完成。6.67 已接续并完成两轮实车（均 NO_SYN，见上）；6.68 现补充启动状态快照与 NDP 转换诊断。

### 6.65 SD · 五轮实车：4 次建链，2 次到配对设置 M4，未见 M5

- [QM65](reports/A4L/QM65.TXT) / [QM64](reports/A4L/QM64.TXT) / [QM63](reports/A4L/QM63.TXT) / [QM62](reports/A4L/QM62.TXT) / [QM61](reports/A4L/QM61.TXT) / [IPNCM665.EXE](release/SD665/CEProbe/IPNCM665.EXE)（`11,600,896` B，SHA-256 `D2AD4C9FB077DDFAB87E9C038F311A97FE2E6CDB675346DEF1E8E3A671A85A63`）· [测试说明](release/SD665/SD卡6.65_M3异步分片SRP说明.txt)。
- QH46 → QM61、QH47 → QM62：建链后约 1.23 秒收到首包，均发出 `/pair-setup` M4，结束时无未确认字节，但未见 M5。五轮 `lwS645MaxNoIn` 均为 24 ms，未重现上一版的 671 ms 长停顿。
- QH48 → QM63：与 QM62 同为零启动重试、TCP 握手 12 ms，但观察窗口内应用数据为 0。现场看到 `CEProbe` 出现在 CarPlay 列表，不能据此认定完成配对，也未证实息屏导致停滞。
- QH49 → QM64（先忽略此车，有弹窗，点按无反应）：+4.134 s 建链，其后收到 17 帧非 IPv6，未见 IPv6 或应用首包。QH50 → QM65（未忽略，无弹窗）：启动补发 2 次，60 s 窗口内未见 SYN。两轮均亮屏解锁、蓝牙与线未变、列表均有 `CEProbe`；不能从一组先后测试推断因果。
- 6.65 对照已结束；6.66 已回盘（QM66/QM67），6.67 两轮均 NO_SYN（QM68/QM69），6.68 已构建待实车，详见 [交接说明](HANDOFF.md#当前待测和下一步)。

### 6.64 SD · 首轮实车 QH45→QM60（M1→M2 阻塞归零并收到 M3，暴露 M3→M4 671ms 阻塞）

- [QM60](reports/A4L/QM60.TXT) / [IPNCM664.EXE](release/SD664/CEProbe/IPNCM664.EXE)（`11,598,848` B，SHA-256 `F13BE9312608B255E0E32C3A98CD7FD0CC593067FC3B28D7FF9D78D7C1BE385B`）· [测试说明](release/SD664/SD卡6.64_SRP前置预计算说明.txt)。`lwN653GenWorkMs=0`，M2（523 B）1 次写全并在 `36 ms` 内获 ACK，随即收到 M3（727 B @`7,434 ms`）；但 M3→M4 同步模幂阻塞 `671 ms`，导致 M4（182 B）未获 ACK。

### 6.63 SD · 第四至八轮实车 QH40→QM55 … QH44→QM59（QM57/QM59: TCP_DATA，M2 无 ACK）

- [QM57](reports/A4L/QM57.TXT)：`HOST637_TCP_DATA`，accept 1,164→data 2,424，M1 274B→M2 523B 5 次写全但 `lwN653AckBytes=0`。
- [QM55](reports/A4L/QM55.TXT)、[QM56](reports/A4L/QM56.TXT)、[QM58](reports/A4L/QM58.TXT)：`HOST637_NO_SYN`。

### 6.63 SD · 第二/三轮实车回盘 QH38→QM53、QH39→QM54（QM54: HOST637_TCP_DATA, M1→M2）

- [QM54](reports/A4L/QM54.TXT)：`HOST637_TCP_DATA`，accept 1,062→data 8,778 ms，274 B `/pair-setup` M1 → M2 523 B 写+ACK 9,515 ms；`lw63P6=13, tcp7k=2, mdns=9, frag=2`。
- [QM53](reports/A4L/QM53.TXT)：`HOST637_TCP_ESTABLISHED / ACCEPTED_NO_DATA`，`lw63P6=15, mdns=10, frag=5, tcp7k=0`。

### 6.63 SD · 首轮实车回盘 QH37→QM52（NO_SYN，6.63 窗口未触发）

- [QM52](reports/A4L/QM52.TXT)：`HOST637_NO_SYN`，`lwSyn7000=0`，`lw63P6=0`；NS0 186（no-slla）→NS1 9,090→NA 9,096，最后 IPv6 9,090；`lwStartRetry=2`。6.63 分类字段全 0（窗口未触发）。

### 6.63 SD · 已编译暂存待实车（accept 后 IPv6 分类纯诊断）

- [IPNCM663.EXE](release/SD663/CEProbe/IPNCM663.EXE)（`11,598,848` B，SHA-256 `1D677E1611FBB3AB3C68101CC83F4F420ADBAADBD11C37EFEBE10B250401DF04`）· [操作说明](release/SD663/SD卡6.63_post-accept-v6分类说明.txt)。在 6.62 上只加 16 个 `lw63*` 字段，分类 accept 后进入 lwIP input 的 IPv6；两次独立构建一致、report 回归 70 项通过；未跑 --sd663 端到端、未实车。测试前置：先 iPhone「忽略此车」，只取首联。

### 6.62 SD · 两轮实车回盘：QH35→QM50（NO_SYN）、QH36→QM51（建链成功无数据）

- [IPNCM662.EXE](release/SD662/CEProbe/IPNCM662.EXE) · [测试步骤](release/SD662/SD卡6.62_SYN回包与ACK窗口诊断说明.txt)。已通过两次独立构建逐字节一致、11 组离线合成零漂移对照、双基址端到端 ARM 模拟（报告 `15,310` 码元，极值 `< 16,383` 不截断）与 6.61 复建回归。**用户观察（16:16，16:35 已被 QM52 反例修正）：此前见「忽略此车」后首联成功、非首联倒退，但 QM52 用户确认先点「忽略此车」仍 NO_SYN → 该规律非必然。首轮 QH35→QM50：NO_SYN（NS→NA 12 ms 正常，未触发 lw62* 窗口）。第二轮 QH36→QM51（点「忽略此车」后重跑）：SYN 4,236→SYN-ACK 4,242→ACK/accept 4,254，`lw62Sa0F=4087`、`lw62AckF=139` → `ACCEPTED_NO_DATA`；accept 后 `lw61PostV6In=11`、`PostTcpRx=0` → `V6_IN_NO_TCP7000`，`lwBytes=0`。**
- 保持 6.61 的配置 6、NCM 3/4、TCP 7000、正常邻居发现（禁用首包手动 NS）、6/15 秒兜底、60 秒观察窗口及配对/认证/加密流程不变，新增 16 个紧凑 `lw62*` 字段（[link662.py](driver/iphone/link662.py)）：逐条核对前 3 次 SYN-ACK 全链路与重传一致性、首个目标 SYN 开启观测窗口并测量每次 SYN-ACK 写完后的 USB IN 重挂间隙、四分法严格区分 ACK 缺失/未匹配/入栈未 accept/建链无数据，并修复 [link661.py](driver/iphone/link661.py) 的 24 ms 时间基准换算偏差。

### 6.68 当时的验证命令（非当前流程）

```powershell
# 1. 构建历史 6.68 版本（双次独立构建应逐字节一致）
python -B -X utf8 build_sd668.py

# 2. 双基址端到端离线模拟（复建时将目录替换成上一步打印的 SD_STAGE）
python -B -X utf8 test_pair46.py --sd668 .build/card668_m5xl9k_h
python -B -X utf8 test_link668.py
python -B -X utf8 test_link667.py
python -B -X utf8 test_m4_667.py
python -B -X utf8 test_m4_route667.py
python -B -X utf8 test_net662.py
python -B -X utf8 -m unittest -v test_trace666 test_link666 test_link661.Report661.test_shared_layout test_link662.Report662.test_shared_layout

# 3. 6.67 当时的实车基线（两份；收到 6.68 报告后换成实际 QHxx.TXT 路径）
python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QM68.TXT --details
python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QM69.TXT --details

# 4. 驱动判读器单元测试与 UI 冒烟
python -B -X utf8 -m unittest discover -s driver/iphone
python -B -X utf8 simulator.py --test
```
