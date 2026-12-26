# CEProbe · 奥迪 A4L 副厂导航

接手开发请先读 [开发交接与当前进度](HANDOFF.md)。

## 6.54 SD · 当前待测：首个数据段与 RST 诊断

**已构建、已通过双基址模拟；未写卡、未实车。** 只把 [IPNCM654.EXE](release/SD654/CEProbe/IPNCM654.EXE) 复制到原测试卡的 `\Storage Card\CEProbe\`，不替换目录。停车供电，USB 先留空，保持同线、手机解锁和车辆条目不变，按提示接手机。只测一次，待保存和清理结束，带回首行为 6.54 的新 `QHxx.TXT` 及弹窗情况。[测试说明](release/SD654/SD卡6.54_首包与RST诊断说明.txt)

6.54 记录建连后首段、首个带数据段和首个复位段各自的时间、校验结果、连接处理前后状态及应用回调。双基址离线对照可区分“见到 RST 但连接仍在”和“协议栈实际报告复位”，不能倒推 QH22 原因。沿用 6.53 投递诊断，未新增视频功能。[证据与判读](HANDOFF.md#当前待测和下一步)

## 6.53 SD · 最近两轮实车（已归档）

[首轮 QH21 / QM36](reports/A4L/QM36.TXT) 未见 SYN；[二轮 QH22 / QM37](reports/A4L/QM37.TXT) 已在 18 ms 内完成 TCP 7000 握手，但目标 TCP 3 段均不带应用数据。两次均未弹窗。第二轮出现 1 个 RST 标志，清理前连接状态仍为 ESTABLISHED，不能据此确认复位生效。没有首请求，未生成 M2，不是已经证实的 M2 写入失败。

不再重复 6.53，改用上面的 6.54 做对照。判读命令：`python driver/iphone/pair_check.py reports/A4L/QM37.TXT --details`。[证据与下一步](HANDOFF.md#当前待测和下一步)

## 6.52 SD · 最近两次实车结果

- [QH19 → QM34](reports/A4L/QM34.TXT)：先忽略车辆，出现允许锁定时使用的提示，点按未见反应。TCP 已连接，应用收到 0 字节。
- [QH20 → QM35](reports/A4L/QM35.TXT)：未再忽略，未弹窗。TCP 建链后 714 ms 收到 274 字节，车机生成 M2，尚无手机收到 M2 或继续发 M3 的证据。

两次不是相同初始条件；不能凭这组数据判定忽略操作或按钮是否导致差异。保留当前车辆条目，不用重跑 6.52。[计数含义、时序和下一步](HANDOFF.md#当前待测和下一步)。

## 6.51 SD · 历史实车与第一帧进度

**6.51 第二轮 [QM32](reports/A4L/QM32.TXT)**：QH17 已完成 TCP 7000 握手（12 ms），但应用收到 0 字节。握手后 43 秒仍有其他网络数据，未见配对请求。用户确认本次没有 CarPlay 允许提示。[首轮 QM31](reports/A4L/QM31.TXT) 未见 SYN。两轮均未验证本版配对改动。

**最远 [QM30](reports/A4L/QM30.TXT)**：6.50 曾收到 1,001 字节、发出配对 M4，未见 M5。这是历史进度，不代表手机已接收 M4。[本地视频基准](reports/A4L/H201.TXT) 不是手机画面。详见[实车对照表与首帧验收标准](HANDOFF.md#当前待测和下一步)。

## 6.44 SD · 实车报告 QH07 → QM22（历史，已完成）

[实车报告 QM22](reports/A4L/QM22.TXT) · [判读工具](timing644.py) · [与 QM21 的对照及后续排查](HANDOFF.md#当前待测和下一步)

**配置 6 生效，但接口 4 在 45.224 秒内没有有效收发。** 控制接口 3、数据接口 4 alt 1 与描述符一致；配对、TLS、认证、识别及有线可用均有成功记录。本地监听掩码为 15，首次启动在就绪后 1 ms，共提交 3 次。启动后 37 次控制轮询均超时。

- **主窗口**：IN 提交 10 次，0 个有效 NCM 块、0 帧 IPv6；11 次 OUT 全部取消，完整写入、短写及写错误均为 0。未观测到邻居或 TCP 7000 SYN。取消是主机侧记录，不等同于已证实的 USB NAK。
- **结束后单独读取**：接口 4 读超时，接口 6 读到 300 字节（1 帧 IPv6）；这不是接口 4 的接收结果，也不能据此确定业务类型。两个接口均复原，清理正常。
- **判读**：timing644.py 和 driver/iphone/pair_check.py 均返回 `HOST637_NO_SYN`。这次应先核对 USB 读写等待与取消时序，而非调整 TCP。未发布新测试版。
- **复核命令**：`python -B -X utf8 timing644.py reports/A4L/QM22.TXT`

**外部案例对照**：本车为用户确认的 iOS 27.2.1。[DiPlay #634 复测](https://github.com/shihabal3amri/DiPlay/issues/634#issuecomment-6146537180) 同样用配置 6、接口 3/4，但两次均能完成首笔网络写入，本车没有。即使系统版本相同，只有零入站也不代表同一故障。详见[交接文档的时序对照](HANDOFF.md#当前待测和下一步)。

## 6.43 SD · 实车报告 QH06 → QM21（历史，已完成）

[项目包](release/SD643/) · [车机操作说明](release/SD643/SD卡6.43识别组件说明.txt) · [构建脚本](build_sd643.py) · [报告判读 timing643.py](timing643.py)

**[QM21](reports/A4L/QM21.TXT) 已归档，无需重跑。** 配置 5 的接口 4/5 在 45.421 秒内收到 20 个 NCM 块、22 帧 IPv6，24/24 次 OUT 完整写入，邻居可达，但仍未观测到 TCP 7000 SYN。以下为当时的构建与验证记录。

- **依据**：6.42 实车 [QM20](reports/A4L/QM20.TXT) 已使邻居进入 REACHABLE（`lwTNDState=2`、`lwTNDSeen=52`、4 次匹配 NA），仍无 TCP；启动等待（首帧 241 ms 后 504 ms 发首次）与 3 次补发均正常。核对 DiPlay/WinXPlay 有线 `0x1D01`，两者均包含字段 30 RouteGuidance；本项目缺失该组件，却声明并发送了 0x5200/0x5203、接收 0x5201/0x5202/0x5204。
- **唯一行为改动**：`post60_build_ident()` 在 `NEXT643` 末尾追加字段 30 RouteGuidance：子字段 0=42、1="RouteGuidance"、2=64、4=64、6=8、7=64、8=8。其余识别字段、消息列表、电源/订阅、0x4301、接口 4/5、TCP 7000 均不变；ND6 32/32、45 秒窗口、首次/6 s/15 s/匹配 NA 后启动逻辑保持 6.42。
- **验证**：`release/SD643/CEProbe/IPNCM643.EXE`（11,465,728 字节，SHA-256 `aa8aa1f29eda1fae18c5f0bd5e82f08ee04f290ee4579b3b7ce30cdcc01f3a3c`）与桌面副本逐字节一致；helper `bd1507c122c15277aef25215cc6c7c7d8382f66bb9df44eb5556d25ee459dc37`；driver `a441238ec77dafb1f52ef0d4a216f82cdcc1a639af13f2918f70b248f6acb3e8`。`test_pair46.py --sd643 .build/card643_vffvfj3q` 双基址完整 SD/驱动/媒体通过，并断言实际发送的识别信息以该 RouteGuidance TLV 结尾；`test_net633/640/641/642`、17 项 timing、70 项报告、mDNS 与 UI 冒烟通过；6.39–6.42 构建哈希不变。日志 `.build/test643_final_full.log`。
- **实车复核**：`python -B -X utf8 timing643.py reports/A4L/QM21.TXT`。

## 6.42 SD · 实车结果（QH05 → QM20，邻居 REACHABLE、仍无 TCP SYN；已完成）

[实车报告归档 QM20](reports/A4L/QM20.TXT) · [报告判读 timing642.py](timing642.py) · [项目包](release/SD642/)

桌面 `CEProbe-SD642\CEProbe\QH05.TXT` 已逐字节核对并归档 [QM20](reports/A4L/QM20.TXT)，判 `HOST637_NO_SYN`。配对、TLS、认证、识别、电源/订阅、启动和清理正常。`lwTReady=15`，首帧 IPv6 241 ms，首次 0x4301 在 745 ms（首帧后 504 ms），共 3 次、末次 16,009 ms；仍 `lwFrTCP=lwFrExtTCP=0`、`lwSyn7000=0`。

- **ND6 修复生效**：`lwFrNS=5`、`lwFrNA=4`、`lwNaMatch=4`、`lwNsFull=8`、`lwNaFull=5`；首个对端 NS 8,731 ms、自动 NS 17,227 ms；`lwTNDState=2`、`lwTNDSeen=52`、`lwTNDChanges=3`，最终 REACHABLE、seen 含 delay/probe/reachable。
- **启动分支**：`ncmStartCount=3`、`lwStartRetry=2`；6.42 的“首发送之后匹配 NA”第四发送未执行，因为首个匹配 NA 在 253 ms，早于首次发送 745 ms。启动/重发/邻居保活均按预期工作，但 iPhone 仍不发起 TCP。
- **下一步**：对齐工作参考的 `0x1D01` 组件，补字段 30 `RouteGuidance`（DiPlay/WinXPlay 均有），当前代码又声明/订阅了 0x5200/0x5203，需消除声明不一致；其余保持 6.42，做 6.43 单变量试验。**当前无新待测 EXE。**

### 6.42 离线构建、字段与部署记录（历史）

[项目包](release/SD642/) · [车机操作说明](release/SD642/SD卡6.42长邻居说明.txt) · [构建脚本](build_sd642.py) · [报告判读 timing642.py](timing642.py)

**请用桌面 `CEProbe-SD642\CEProbe\IPNCM642.EXE`，不要运行 6.41 或旧包。** 只把包内 `CEProbe\IPNCM642.EXE` 与 `CP10.ID` 手动复制到测试 SD 卡的 `\Storage Card\CEProbe\`，保留已有 `mfi-identity` 和旧报告；标题应显示 6.42 SD，首行含 `CEProbe 6.42` 与 `/ SD`。未写 SD 卡或原 U 盘，尚未实车。

- **依据**：6.41 实车 [QM19](reports/A4L/QM19.TXT) 已把首次 `0x4301` 推迟到手机首帧 IPv6（223 ms）后 504 ms（727 ms），并按 6 s/15 s 发到 3 次，仍无 TCP；晚到目标匹配 NA 在 34,891 ms 出现，但 `lwTNDState=0`、`lwTNDSeen=49`、`lwTNDChanges=3`，组播重试上限 8 仍在 NA 前回收 PROBE 缓存。
- **邻居保活**：`NET642` 将 ND6 组播/单播重试上限由 8/12 提到 32/32，45 秒窗口内保留由对端 NS 建立的 DELAY/PROBE 缓存；独立双基址离线测试验证 SYN 后 20 s 才到 NA 仍发 SYN-ACK、入站 NS 后 19 s 才到 NA仍进入 REACHABLE（`test_net642.py`）。
- **启动与补发**：保持 6.41 的首次等待（手机 IPv6 后约 0.5 s；无手机帧则本地就绪约 1 s 后发）、后到手机帧约 0.5 s 补发、首发送后约 6 s/15 s 按需补发。新增：首个 `0x4301` 之后才收到目标匹配入站 NA 时，在 NA 后约 0.5 s 增加一次 `0x4301`；补发总预算 3 次（含新 0x4300 触发），总发送最多 4 次，见 SYN 即停。观察窗口 45 s。协议内容、接口 4/5、TCP 7000、识别与电源字段均不变。
- **报告**：沿用 6.4x 报告布局；`pair_check.py` 对 6.42 允许 `lwStartRetry<=3`，`timing642.py` 可显示 `ncmStartCount`（1–4）、`ncmStartAgainMs`、`lastRetryAfterPeerNa`、`neighbor.seenStates`。offline 判读示例：`python -B -X utf8 timing642.py <QHxx.TXT>`。
- **交付与验证**：`CEProbe/IPNCM642.EXE` 11,465,728 字节，SHA-256 `8cd530639f811df9f19d54e86ea380ee227ad7068b4b017a7eed9b08d7e9ebf8`；helper `ae39dd1da37a2ff85d4652227af760d9b29741ecac302b578b2f8e36a5b65c77`；driver `ff98ecc71188dda4bfcd9b99673453c0a9e26b2ea4e187126d8b8494d48eddfc`。`test_pair46.py --sd642 .build/card642_w6trhf24` 双基址完整 SD/驱动通过（含匹配 NA 后第四次启动、QH01 保留/QH02 回读、媒体 12 例×双基址）；`test_net642.py` 双基址延迟 NA 通过，`test_net633/640/641`、13 项 timing、70 项报告、mDNS 与 UI 冒烟通过。6.39/6.40/6.41 重新构建哈希保持不变。日志 `.build/test642_final_full.log`。
- **下一轮**：停车保持供电，测试 SD 卡保留，USB 先留空；运行 6.42 SD，接 iPhone，完成后保存报告，只取新增 `QHxx.TXT`（已有 QH01–QH04 时通常为 QH05）。若标题/首行不是 6.42、未新增报告或清理异常，停止并反馈。[详细操作](release/SD642/SD卡6.42长邻居说明.txt)。

## 6.41 SD · 首轮实车结果（QH04 → QM19，无 TCP SYN；已完成，不需重跑）

[实车报告归档 QM19](reports/A4L/QM19.TXT) · [报告判读 timing641.py](timing641.py) · [项目包](release/SD641/)

桌面 `CEProbe-SD641\CEProbe\QH04.TXT` 已逐字节核对并归档 [QM19](reports/A4L/QM19.TXT)，判 `HOST637_NO_SYN`。配对、TLS、认证、识别、电源/订阅、启动和清理均正常。`lwTReady=15`，首帧 IPv6 在 223 ms；首次 `0x4301` 在 727 ms（见手机 IPv6 后 504 ms）发送，共 3 次、末次 16,705 ms，仍无 TCP。

- 30 帧 IPv6：mDNS 14、ICMPv6 3（NS 2/NA 1）、其它分片/扩展 13；`lwFrTCP=lwFrExtTCP=0`，`lwSyn7000=lwSaFull=lwAccepted=lwBytes=0`。
- 启动后控制消息只在 439/691 ms 两条（0x4158/0x4155），都在首个 0x4301 之前；之后 35 秒控制轮询 29 次超时。
- 邻居：首个对端 NS 15,493 ms，首个 lwIP 自动 NS 23,983 ms，首个目标匹配 NA 34,891 ms；`lwTNDState=0`、`lwTNDSeen=49`（NONE/DELAY/PROBE）、`lwTNDChanges=3`、`lwTNDQueued=0`。8 次组播重试仍不足以让缓存等到晚到 NA，不能据此认定手机连接成功或失败。

**结论：** 6.41 的启动等待与 3 次有界补发已按设计执行；它排除了“只在启动过早/缺少补发”这一解释，但没有触发 TCP。下一步需延长 ND6 PROBE 缓存、在首个匹配 NA 后做一次有界启动请求，并补充状态/探针时序。**当前无新待测 EXE。**

### 6.41 离线构建、字段与部署记录（历史）

[项目包](release/SD641/) · [车机操作说明](release/SD641/SD卡6.41时序说明.txt) · [构建脚本](build_sd641.py) · [报告判读](timing641.py)

**请用桌面 `CEProbe-SD641\CEProbe\IPNCM641.EXE`，不要运行旧包、6.40 或桌面根目录的旧文件。** 只把包内 `CEProbe\IPNCM641.EXE` 与 `CP10.ID` 手动复制到测试 SD 卡的 `\Storage Card\CEProbe\`，保留已有 `mfi-identity` 和旧报告；标题应显示 6.41 SD，首行含 `CEProbe 6.41` 与 `/ SD`。未写 SD 卡或原 U 盘，尚未实车。

- **依据**：6.40 实车 [QM18](reports/A4L/QM18.TXT) 的本地监听/端点已就绪（`lwTReady=15`，264 ms），启动后手机并不静默（5 条 0x5001）；但 0x4301 在 271 ms 发出，比首帧可观测 NCM IPv6（295 ms）早 24 ms，且首个目标匹配 NA 到 27,259 ms 才出现，lwIP 邻居缓存只经历 NONE/DELAY/PROBE、未到 REACHABLE。
- **启动时机**：先运行接口 5 泵与控制读取；见到手机 IPv6 后等约 0.5 s 才发首次 0x4301；若一直未见手机 IPv6，本地就绪约 1 s 后仍发送。手机 IPv6 在首次发送后才出现时，再等约 0.5 s 补发；若启动前已见手机 IPv6，则在首次发送后约 6 s、15 s 按需补发。额外补发总预算 2 次（含新 0x4300 触发），总计最多 3 次；一旦观察到 TCP 7000 SYN 立即停止。网络观察窗口 35 s。
- **邻居延迟**：6.41 在 NET641 分支把 lwIP 组播/单播邻居请求重试上限由默认 3 提高到 8/12，使晚到 NA 到达时 INCOMPLETE/DELAY/PROBE 缓存仍在；手工 NS 改为清零完整帧缓冲。独立双基址测试验证 7 s 后到达的 NA 仍能触发缓存完成并发出 SYN-ACK。
- **协议边界**：接口 4/5、TCP 7000、识别、电源/订阅和 0x4301 内容保持不变；不改 mDNS TXT、端口或原厂注册表。
- **报告新增可读值**：`ncmLinkReadyMs`（首个手机 IPv6）、`ncmFirstStartMs`（首次启动）、`ncmStartCount`（总发送次数，≤3）、`ncmStartAgainMs`（末次重发）、`ncmFirstNsMs`（首个 lwIP 自动 NS 整写）、`ncmFirstPeerNaMs`（首个目标匹配的入站 NA）；其余沿用 6.40 的 `lwT*` 字段。不保存地址、MAC、报文、证书或私钥。离线判读：`python -B -X utf8 timing641.py <QHxx.TXT>`。
- **交付校验**：`release/SD641/CEProbe/IPNCM641.EXE` 与桌面副本逐字节一致，11,464,704 字节，SHA-256 `cb7f774f369644cc76524318cf93afe831041f60839eec19278bcd27626e9b95`；helper `1baa657a8bf8c2ac93d14fdb4a1c8da79c654ff4a5e6f3ec9c6bb92a0154e9e0`；driver `1cf5e2f46a4dddfc6b5cc8a625cbf5a11ef126c750dc94517d4a994ab35b4e8a`。两次构建逐字节一致。
- **验证**：`test_pair46.py --sd641 .build/card641_y_6a8xlu` 在 0x10000/0x20000 完整 SD 端到端和媒体用例通过（含启动等待、单次发送、控制消息、TCP 31 字节/FIN、清理与复原）；驱动 0x10000000/0x32000000 双基址通过；`test_net633`、`test_net640`、`test_net641` 双基址、9 项 timing、70 项报告、`test_mdns624` 与 UI 冒烟通过；6.39/6.40 构建逐字节复现不变。日志 `.build/test641_final_full.log`。
- **下一轮**：停车保持供电，SD 卡保留，USB 先留空；运行 6.41 SD，接 iPhone，完成后点“保存报告到 SD 卡”，只取新生成的 `QHxx.TXT`（已有 QH01–QH03 时通常为 QH04）。若标题/首行不是 6.41、未新增报告或清理异常，停止并反馈。[详细操作](release/SD641/SD卡6.41时序说明.txt)。

## 6.40 SD · 首轮实车结果（QH03 → QM18，无 TCP SYN；已完成，不需重跑）

[实车报告归档 QM18](reports/A4L/QM18.TXT) · [报告判读](timing640.py) · [项目包](release/SD640/)

桌面 `CEProbe-SD640\CEProbe\QH03.TXT` 已与归档 [QM18](reports/A4L/QM18.TXT) 逐字节核对，判 `HOST637_NO_SYN`。配对、TLS、认证、识别、电源/订阅与 0x4301 均成功，清理正常。`lwTReady=15`：264 ms 完成就绪核对，271 ms 启动请求返回，277 ms 首次 IN 提交，295 ms 首帧 IPv6，301 ms 首次 NS 整写；因此本地监听或端点未就绪不是本轮卡点。

- 启动后 `lwTPollMsg=5`（541/793/1045/1297 ms 的前 4 条均为 0x5001，长度 28/33/18/18；另 1 条未存），证明 iPhone 启动后仍发送控制消息，6.39 的 `startSeqCount=0` 只是观测缺口。
- 接口 5 收到 16 帧 IPv6（mDNS/UDP 6、ICMPv6 4、未重组分片/扩展 6），USB OUT 12 次均整写，无短写/错误/取消；`lwFrTCP=0`、`lwFrExtTCP=0`，连向任何地址或端口的 TCP 都未出现。
- 邻居：首个对端 NS 13,909 ms，首个目标匹配 NA 27,259 ms；`lwTNDState=4`、`lwTNDSeen=49`（仅 NONE/DELAY/PROBE）、`lwTNDChanges=4`，缓存未到 REACHABLE。`lwNaMatch=2` 只是目标地址匹配，不等于 lwIP 已完成邻居解析。
- 0x4301 在 271 ms 发出，比首个可观测 IPv6 帧早 24 ms。这是下一步值得验证的启动时机差异，但当前证据不能断言手机丢弃了启动请求。

**当前无新待测 EXE。** 下一版应先做只读/有界观测，围绕启动时机与 NDP 状态转移，不盲改端口、mDNS TXT 或原厂注册表。下文计时字段与离线构建记录保留供复现；该版已实车，不需重跑。

### 6.40 离线构建、字段与部署记录（历史）

[项目包](release/SD640/) · [车机操作说明](release/SD640/SD卡6.40计时说明.txt) · [构建脚本](build_sd640.py) · [报告判读](timing640.py)

**只改变观测，不改变 6.39 的网络流程。** 接口 4/5、TCP 7000、启动顺序和手机交互保持原样；新增计时和状态计数写入报告，不保存报文、地址或身份材料。本版已完成首轮实车，以下为交付与复现记录。

部署：用可写的独立测试 SD 卡，把包内 `CEProbe\IPNCM640.EXE` 和 `CP10.ID` 复制到车机 `\Storage Card\CEProbe\`；保留已有 `mfi-identity` 和旧报告。全程保留 SD 卡，USB 口先留空。用一条此前能完成配对的数据线跑一轮即可，不需要换线对照；看到“报告已保存并核对”后带回本次新增的 `QHxx.TXT`（已有 QH01/QH02 时编号顺延）。报告首行应含 `CEProbe 6.40` 和 `/ SD`。详见[操作说明](release/SD640/SD卡6.40计时说明.txt)。

### 报告新增内容

- 所有新时间以 `post60()` 起点为零，单位毫秒；`lwTFlags` 标记观测到的事件，未发生的时间字段为 0。
- 启动前：`lwTPreFirstMs`（首个 0x1d00）、`lwTPreIdMs`（识别接受）、`lwTPre0Ms..lwTPre15Ms`（进入网络时已读到的控制消息时刻）。
- 就绪和启动：`lwTBootMs`、`lwTReadyMs`、`lwTStartAtMs`、`lwTStartDoneMs`、`lwTPumpMs`、`lwTInMs`；`lwTReady` 的位 1/2/4/8 分别核对启动所声明的 IPv6、TCP 7000、数据接口和监听状态，15 为全通过。
- 接口 5：`lwTRxMs`（首个 IPv6 帧）、`lwTOutFullMs`（首个完整写出）、`lwTNsMs`、`lwTFrNsMs`、`lwTNaSeenMs`、`lwTNaMatchMs`、`lwTSynMs`、`lwTSaMs`、`lwTAcceptedMs`、`lwTDataMs`、`lwTClosedMs`；另有 `lwTMaxGap`、`lwTPumpCalls`、`lwTInSubmits`。
- 启动后控制：`lwTPoll` 分为 `lwTPollMsg` + `lwTPollTimeout` + `lwTPollError`；前 4 条消息保存时刻、类型和长度到 `lwTCtlNMs/Kind/Len`，`lwTPollStored`/`lwTPollMore` 为已存和省略数。`startSeqCount` 等于 `lwTPollStored`，完整消息数看 `lwTPollMsg`。
- lwIP 邻居：`lwTNDState`（0 无/1 incomplete/2 reachable/3 stale/4 delay/5 probe/6 other）、`lwTNDSeen`、`lwTNDChanges`、`lwTNDQueued`；目的流量：`lwTDstAny/TCP/7000/UDP/ICMP6` 统计发到本机单播 IPv6 的入站包。
- `timing640.py` 同时支持 6.39（缺失项为 `null`）和 6.40（输出相对时间线、控制反馈、邻居和流量摘要）。6.39 的 `startSeqCount=0` 不能当作手机静默；旧报告无法补出真实启动时序。

### 交付与验证

- SD 程序：11,463,680 字节，SHA-256 `ac690415ac8f7d5c0c515ee71efe8421a0ddd980e026fe3b762c3d8de4d93d76`。helper：`c1334901f92b101e7e81a3004aea74fe51a32933f49e58ec7046ddb9721b146e`；driver：`3178844ccd15b6ab910ab56f918f79a9a556c51ca37975d9fe291c5b3c7f8819`。两次构建与交付包逐字节一致；未写卡，未实车。
- `test_pair46.py --sd640` 在 0x10000/0x20000 的完整 SD 端到端通过（含启动后非可用性消息记录、不触发重试、报告回读）；驱动 0x10000000/0x32000000 的并发、SYN、冷缓存、坏包、控制、清理通过。每基址 12 项 SD 介质用例通过；75 项报告与判读单测、`test_net640`、`test_net633`、`simulator.py --test` 通过。
- 复跑 `build_sd639.py` 能从当前源码逐字节复现原 6.39 USB/SD 包；6.39 网络驱动重新构建及双基址完整 SD 端到端回归通过；`build_sd640.py` 两次构建一致。原桌面 U 盘程序和 `CEProbe-SD639` 均未改。

### 离线背景

6.39 先建立本地 TCP 7000 监听，发完启动请求后才首次驱动接口 5；[QM16](reports/A4L/QM16.TXT)、[QM17](reports/A4L/QM17.TXT) 的 `startMs=7` 只是调用耗时，不是首个 USB IN 提交时刻。独立合成对端显示，7 ms 延迟本身不会必然丢掉对端已保留的 SYN；不能据此推断真机行为，所以本次先带计时上实车，不预先修改网络流程。既有模拟测试仍可用 `python -B -X utf8 test_net640.py`（双 ARM 基址，仅内存，不连手机）。

## 6.39 SD · 新旧线实车对照完成（暂不重测）

两份报告均来自 6.39 SD 版，并已与桌面 SD 文件夹中的原件逐字节核对。用户确认了线材与 iPhone 弹窗的对应关系。弹窗文字未留存，报告不记录手机屏幕，不能据大小判断是否出现 CarPlay 授权。

| 线材与报告 | 配对 / TLS | USB OUT 整写/提交 | IPv6 帧 | 观察窗口 | TCP 7000 SYN / 接受 / 字节 |
|---|---|---:|---:|---:|---:|
| 旧线，小窗 · [QH01 → QM16](reports/A4L/QM16.TXT) | 4.753 秒 / 成功 | 14/14 | 24 | 30.558 秒 | 0 / 0 / 0 |
| 新线，大窗 · [QH02 → QM17](reports/A4L/QM17.TXT) | 3.595 秒 / 成功 | 13/13 | 15 | 30.871 秒 | 0 / 0 / 0 |

两轮均完成配对，未记录 USB OUT 短写、错误或取消，清理正常。换线后同样判为 `HOST637_NO_SYN`。配对耗时包含人的操作和轮询，不是线速；两轮都未看到 SYN，也不能排除间歇性接触问题。后续优先核对网络就绪与启动时序，见[交接记录](HANDOFF.md)。

### 6.39 SD 版部署说明（供复现）

[桌面包的项目副本](release/SD639/) · [换线说明](release/SD639/SD卡换线说明.txt) · [独立构建脚本](build_sd639.py)

**只用桌面 `CEProbe-SD639` 文件夹中的程序，桌面根目录的同名 EXE 是 U 盘版。** 两版文件名和大小相同，使用同一网络驱动。SD 版全程保留卡，唯一的 USB 口留给手机。

1. 使用可写的独立测试卡，保留原导航卡。把包内 `CEProbe` 下的 [IPNCM37.EXE](release/SD639/CEProbe/IPNCM37.EXE) 和 [CP10.ID](release/SD639/CEProbe/CP10.ID) 复制到卡根目录的 `CEProbe` 文件夹。已有文件先备份，保留原有 `CEProbe\mfi-identity\` 子目录；分发包中该目录为空。`Storage Card` 是挂载名，不要在卡内另建。
2. 停车、保持供电、USB 口留空。运行 `\Storage Card\CEProbe\IPNCM37.EXE`，确认显示 **6.39 SD**。按提示接入手机，结束时只拔手机，点“保存报告到 SD 卡”，确认保存并核对后记下文件名、退出。若提示拔 U 盘，先退出并核对版本；若清理异常，暂停测试。
3. 同卡、同程序、同手机和同一 USB 口先测旧线 A，再测新线 B。只取 `CEProbe` 中两份新增的 `QHxx.TXT`，标注线材，不要覆盖之前的报告。编号从 01 起跳过已有文件，首行末尾为 `/ SD`。若结果不同，用旧线再复核一次。比较 USB 重连、完整写出、IPv6 收包和 TCP 进度，不能仅凭未见 SYN 就判定线材故障。

SD 版 SHA-256：`082461DB6B6CA6750A4A86DE9F114D8218376BA5E1AFB535139D1ECCD1404F30`（11451904 字节）。两次独立构建与交付包一致。ARM 双基址端到端、每基址 12 项介质测试、原 U 盘版端到端、独立网络模块、70 项报告回归及 UI 冒烟通过。由用户手动部署并完成上述两轮实车测试。

## 6.39 U 盘版 · NS/NA 探针（实车 QM15）

[QM15](reports/A4L/QM15.TXT) 来自桌面 QH01.TXT，判读为 `HOST637_NO_SYN`。30.57 秒内收 22 帧 IPv6，USB OUT 11 次均整写。手动 NS 入队 1 次（`lwNsSent`），全部 NS 整写 4 次（`lwNsFull`），3 条 NA 的目标地址匹配（`lwNaMatch`）。三项统计不能一一配对，目标匹配不证明协议栈已完成邻居解析。未观察到 TCP 7000 的 SYN、连接接受或首包。

原 U 盘版 `IPNCM37.EXE` SHA-256：`DC6972FE47DE212C97C5DD39B43B99D456780F4A486C5FABEC622D84A367D4E7`（11451904 字节）。不作为本次 SD 换线对照程序。

## 6.38 · TCP 卡点集中修复（离线模拟通过）

- net633 的 NCM 数据报偏移 28→30（按 QM12 的 outDivisor=4/remainder=0/align=4 对齐）；
- IPv6 扩展头（0/60/43/44）按 payload 长度有界遍历，SYN 判读用遍历后的 nh/pos；
- 新增 14 个 OUT/写入/邻居诊断计数（lwQueued/lwSubmitted/lwFull/lwShortWrite/lwWriteError/lwCancelled、lwNonFirst/lwFragHead/lwUnclassified/lwOtherAddr/lwOtherPort、lwSaFull/lwNsFull/lwNaFull）；
- 报告头 CEProbe 6.38；mock637 加 cold-cache 场景。

**实车状态**：2026-12-19 09:47 QH14 为 6.38 实车（报告头 CEProbe 6.38，含 lwQueued 等字段），判 HOST637_NO_SYN：OUT 7/7 整写（无短写/错误/取消）；无 NS/NA/SYN-ACK 发出；14 IPv6 = 9 mDNS（2 条 companion-link 查询已回 2 条应答）+ 1 Hop-by-Hop 内 MLD + 4 分片（未重组）；仍无 TCP SYN。详见 [QM14](reports/A4L/QM14.TXT)。



IPNCM37.EXE SHA-256 9740303F38326985F182644062A5BFD5EAD5C288E6622D41CC2605CD176F80D3（11449344 字节，文件名沿用 637 命名）。test_pair46.py --next637 双基址通过、报告回归 70 项通过、test_net633 通过。已同步桌面，未写 U 盘。

## 6.37 · _companion-link TXT 内容版

clTxt 从空改为带 CompanionLink 字段：rpMac=1、rpVr=715.2、rpMd=AppleTV14,1、rpFl=0x36782、rpHA/rpHN/rpBA/rpAD/rpHI=0（参考 lasharor/tv-remote-bridge docs/PROTOCOL.md 的 _companion-link._tcp TXT）。IPNCM37.EXE SHA-256 446FDFB07D90486E036AA1CED72D247C94A94C1128911CFE8A8D8C52337A950D（11446784 字节），test_pair46.py --next637 全量通过、报告回归 70 项通过，已复制桌面。未写 U 盘。

## 6.36 · 尾随填充容忍与诊断（实车 QL01 已回盘）

6.36 实车报告 [QL01](reports/A4L/QL01.TXT) 判为 `HOST636_NO_SYN`：`lwMac=1`、`lwRxBlocks=7`、`lwMaxFrame=1513`、`lwDrop=0`、`lwErr=0`、`lwTail=1531`、`lwTailNZ=234`、`lwSyn7000=0`、`lwAccepted=0`、`lwBytes=0`；`trafficIF=5 blocks=7 bytes=13793 frames=7`（6 帧 mDNS + 1 帧 MLD，`checked=7 badSum=0 badBody=0`），`rxIF=5` 复原、清理正常。尾随填充容忍已生效，7 个 NCM 块进入 lwIP；仍无 TCP SYN，因为本版不启动 iAP2/CarPlay。`lwTail` 表明每个有效块后仍有较大尾随区（最大 1531 字节，其中累计 234 字节非零），当前实现只忽略非 `NCMH` 尾随，未恢复其中可能的多块数据。

6.35 实车报告 [QK01](reports/A4L/QK01.TXT) 判为 `HOST635_NO_SYN`：`lwMac=1`、`lwRxBlocks=9`、`lwMaxFrame=1513`、`lwDrop=9`、`lwErr=1`、`lwSyn7000=0`、`lwAccepted=0`、`lwBytes=0`（`lwRxPad=0`），`trafficIF=5 blocks=9 bytes=14762 frames=9`（9 帧 IPv6：7 mDNS + 2 MLD），接口复原与清理正常。说明 6.35 的 2 字节数据报偏移修复已让全部 9 个 NCM 块进入 lwIP，但每个有效块后的尾随字节仍使 `feed` 返回 `-1` 并被计作 `lwDrop`。

6.36 修正 [net633/port.c](net633/port.c)：有效块后的非 `NCMH` 尾随字节不再计作丢弃，记录 `lwTail`（最大尾随字节数）与 `lwTailNZ`（尾随非零字节数）；以 `NCMH` 开头但损坏的后续块仍拒绝。新增 6.36 版本接线与 [mock636.py](driver/iphone/mock636.py)、[host636_check.py](driver/iphone/host636_check.py)、`--host636` 双基址模拟，报告 `QL01.TXT`。**仍未启动 iAP2/CarPlay**；没有 SYN 是当前只监听 TCP 7000 的预期结果，不代表真实 CarPlay 会话。

    python -B build_host636.py
    python -B -m driver.iphone.test_live --host636
    python -B build_net633.py
    python -B test_net633.py

验证：`test_live --host636`、`test_net633.py`、69 项报告回归、`test_mdns624.py`、`net632/test_receiver.py`、`simulator.py --test` 通过；测试包含尾随填充、512 填充、偏移 30、2048 大帧、多块、错误对齐/长度/短帧拒绝与重复停机/重启。6.36 发布件已由用户放入 U 盘并回盘 QL01；当前无新待测版本。

| 6.36 文件 | 字节 | SHA-256 |
|---|---:|---|
| `IPNCM36.EXE` | 577024 | `6D7920071D0D61689F42645BE59F8337D9A43E4E4CE12F964D53B59654F2CA94` |
| `IPNCM36.TXT` | 3511 | `35803ED53CAE987B94648BA1D4D6F301688D5DDBFA252CE545C6C7A33924C268` |
| `.build/IPRUN636.EXE` | 102912 | `452D42949CF29D6D573FD5733CB37D9D0785A4352FA3FCCA6E2380B93C017AAB` |
| `.build/IPUSB636.DLL` | 67072 | `D0BA5226206D0FC7741460AA5BB8A4126B2FCED9ABFB1B2D99B71054FAA9692E` |

## 6.35 · 宿主 NCM 偏移修复（实车 QK01 已回盘；由 6.36 修正尾随统计）

6.34 实车报告 [QJ01](reports/A4L/QJ01.TXT) 判为 `HOST634_NO_SYN`：`lwMac=1`（实际接口 MAC 读取成功）、`lwState=2`、`lwMs=30000`、`lwIdle=133`、`lwDrop=9`、`lwTx=5`、`lwSyn7000=0`、`lwRxBlocks=0`，`trafficIF=5 blocks=9 bytes=14454 frames=9`（9 帧 IPv6：8 帧 mDNS、1 帧 MLD），接口复原与清理正常。6.30 解析器接受这 9 个 NCM 块，但 6.34 的 `net633 feed` 将其全部拒绝；6.34 要求数据报起点 4 字节对齐且帧长 ≤1600，而旧 NCM 路径使用 30 字节数据报偏移（`ncm65_pack`），故高度怀疑是 `at&3` 过度严格（未保存原始块，无法直接读取偏移字节）。

6.35 修正 [net633/port.c](net633/port.c)：数据报起点允许 2 字节对齐（仍要求 NDP 4 字节对齐），输入帧长上限调整到 2048，保留 14 字节下限、链式 NDP/重叠、512 填充和多块校验；新增 `lwErr`（最后一次丢弃原因）与 `lwMaxFrame`（观测最大帧长）字段用于下一次确认。宿主 [host634.h](driver/iphone/host634.h)、`Session20`/`Traffic24` 扩展为 6.35 专用；[mock635.py](driver/iphone/mock635.py)、[host635_check.py](driver/iphone/host635_check.py)、[test_live.py](driver/iphone/test_live.py) 新增 `--host635` 双基址模拟，报告 `QK01.TXT`。

    python -B build_host635.py
    python -B -m driver.iphone.test_live --host635
    python -B build_net633.py
    python -B test_net633.py

验证：`test_live --host635`、`test_net633.py`、67 项报告回归、`test_mdns624.py`、`net632/test_receiver.py`、`simulator.py --test` 通过。测试覆盖偏移 30、2048 大帧、512 填充、多块、错误对齐/长度/短帧拒绝、活动连接停机与重启资源清零。**未写 U 盘，未实车；** 发布件已复制到桌面 `C:\Users\<USER>\Desktop`，由用户自行写入原测试 U 盘。目标报告 `QK01.TXT`。

| 6.35 文件 | 字节 | SHA-256 |
|---|---:|---|
| `IPNCM35.EXE` | 576000 | `5D189E52DA22D73CEE842A92BD61D1CC9A5169CABF4DD5EB3756E1A3F8DF78E8` |
| `IPNCM35.TXT` | 3446 | `79EBE7B03523F9239E1894626B00B68C9CCD2C4E1283F0082556A872010C271F` |
| `.build/IPRUN635.EXE` | 102400 | `272A90F18C1EAEFEF5E3C097A932BDB74AFADC8DD2C32300345911D8BC580B42` |
| `.build/IPUSB635.DLL` | 66560 | `410048A1033A806A9909E29B3FF1355644C19E19A9F3B4CF817A09BDB771F4C3` |

## 6.34 · 接口 5 宿主集成（实车 QJ01 已回盘；由 6.35 修复）

6.34 [接口 5 宿主](driver/iphone/host634.h)已集成 6.33 lwIP，[双基址模拟](driver/iphone/mock634.py)通过。已补实车适配三项：读取接口 5 控制接口 4 的 NCM `iMACAddress` 实际 MAC、完善 NTB16 对齐/长度与 512 填充、验证停止/重启和异常断开的资源释放。**6.34 模拟通过，实车 [QJ01](reports/A4L/QJ01.TXT) 判 `HOST634_NO_SYN`；未写 U 盘（由用户自行写入）。**

    python -B build_host634.py
    python -B -m driver.iphone.test_live --host634
    python -B build_net633.py
    python -B test_net633.py

[构建脚本](build_host634.py)将 lwIP 静态链接进 `IPUSB634.DLL`，助手 `IPRUN634.EXE`、启动器 `IPNCM34.EXE` 均在 `.build`；实车测试发布件为 [IPNCM34.EXE](release/CEProbe/IPNCM34.EXE) 和 [IPNCM34.TXT](release/CEProbe/IPNCM34.TXT)。沿用 6.30 的打开与恢复顺序，不含配对或配件身份。6.34 为主动 IPv6 收发，不能视为 6.30 的被动观察。报告 `QJ01.TXT` 由 [判读器](driver/iphone/host634_check.py) 检查；`lwMac=1` 表示已读取有效单播 MAC，`lwSyn7000` 是观察值，`lwAccepted` 是握手完成次数，`lwBytes` 不含重复交付的数据；`lwRxBlocks/lwRxPad/lwRxMulti/lwTxPad` 是 NCM 块、填充和发送计数。`lwMac` 非 1 判 `HOST634_MAC_FAILED`。未验证真实 iPhone 或实车。

实车适配要点：宿主只读取配置 5 控制接口 4 的 CDC Ethernet Functional Descriptor `0x24/0x0f` 的 `iMACAddress` 字符串描述符，失败即停止，不回退旧模拟地址；接收仅接受完整 NTB16，校验 4 字节对齐、链式 NDP/重叠、14–1600 字节帧长和 512 字节倍数后的 0 填充，支持单次传输多块；发送每帧一个 NTB，512 倍数追加 0 填充。停止或失败会释放监听器、活动/时间等待 PCB、netif 和静态状态，释放后允许重新 boot；传输持续无法取消时停止复用/释放在途缓冲区，不发起备用设置复原并报告 `CLEANUP`。

模拟覆盖：正常连接/首包/FIN、空闲、OUT 打开失败、取消失败、缺失 MAC；NCM 512 填充、多块、对齐/长度/短帧拒绝、发送填充；活动连接与空闲状态下停止后重启及资源清零。`test_live --host634`、`test_net633.py`、66 项报告回归、`test_mdns624.py`、`net632/test_receiver.py`、`simulator.py --test` 通过。实车操作见 [IPNCM34.TXT](release/CEProbe/IPNCM34.TXT)；6.34 发布件已由用户写入测试盘并回盘 QJ01，未由助手写盘。

| 6.34 文件 | 字节 | SHA-256 |
|---|---:|---|
| `IPNCM34.EXE` | 576000 | `2AB4F72AC6A27A9F8A687FE3E044A960E77D5346B520469CC9D7782864530581` |
| `IPNCM34.TXT` | 3122 | `C1E48B71AD4CEE601E65D363ECACECA031088DF7F8CAE12F303E1629A8B29E2F` |
| `.build/IPRUN634.EXE` | 102400 | `4124DFE7E01C499F67EF7473ACA00D256C4447DC862141F615237FB1369667E5` |
| `.build/IPUSB634.DLL` | 66560 | `1370FCF71594E99F5853FA422675519678E834A348AF326553216C77A3D43DA8` |

## 6.33 · WinCE ARM 网络模块（仅模拟验证）

6.33 [WinCE ARM 网络模块](net633/port.c)已编译，[双基址模拟](test_net633.py)通过。仅模拟 Host19 收发，未接车机启动器，未写盘，无待测 EXE。

    python -B build_net633.py
    python -B test_net633.py

[构建脚本](build_net633.py)生成 .build/net633/IPNET633.DLL（ARMv4T、WinCE PE，52,224 字节）和 lwIP-COPYING.txt。不是 USB 驱动或可运行 EXE。6.33 专用链接开关支持可写标量初始值，不接受带重定位的初始化数据。模拟器分别加载到 0x10000000 和 0x32000000，模拟 COREDLL 内存函数和 Host19。验证单 NDP16 多帧、坏偏移整块拒绝、IPv6 NS/NA、TCP 7000 握手、重复段去重、FIN、计时回绕、IN 超时、OUT 短写及已建连拔线。未验证真机导入、USB 参数或手机发起 SYN。

单线程、每次加载一个活动会话；stop 后可重新 boot。boot(5,mac) 后用 pump633(host,inPipe,outPipe,nowMs,stop) 驱动；0 继续、1 读超时、2 已停止、-5 坏块或交付错误。-8/-9 表示取消或释放尚未确认，保留管道与 DLL 并继续请求停止，不能提前卸载。stats633(0..12) 分别返回接受数、字节数、正常关闭数、错误数、发队列水位、活动连接标志、TIME_WAIT 标志、模块状态、累计毫秒、输入块数、输入填充数、多块传输数和输出填充数。仅统计字节，不保存首包内容。

宿主模拟进度见 6.34。

## 6.32 · 用户态 IPv6/TCP 接收端（仅离线）

6.32 [用户态接收端](net632/receiver.c)与[合成对端](net632/test_receiver.py)通过 ARM ELF 离线验证，单次启动连续 16 次连接，66 项报告回归通过。未生成 WinCE EXE，未写盘，无需上车。

在项目根运行（Zig 0.13，Python unicorn 2.1.4、pyelftools 0.33）：

    python -B net632/build.py
    python -B net632/test_receiver.py

[构建脚本](net632/build.py)下载并核对 lwIP 2.2.1 源包，许可见 .build/lwip-STABLE-2_2_1_RELEASE/COPYING。产物 .build/net632.elf 以 ARM926 为模拟目标，非 WinCE PE。仅合成帧，不访问手机、USB 或认证材料。接口 5 为输入标签，单 NDP16 单帧，接收偏移 28/30。测试使用预置链路本地地址，关闭 DAD；启用 MLD6 后合成组播 NS 能收到 NA。验证 TCP 7000 最终 ACK 后接受、首包内容、重复段去重、FIN 释放和重连；未验证实机组播过滤、手机是否主动发 SYN 或 CarPlay 会话。

原生移植进度见 6.33。

## 6.31 · 实车未见 UsbCdcDriver.dll 的 iPhone NCM 网卡绑定

[QI01](reports/A4L/QI01.TXT) 已无覆盖归档，与原盘逐字节一致（23166 字节，SHA-256 `1050002C8A89111D5A1697D9CCA4B268704D50E4B03023F8DB36453A96F6A636`）。判定为 `CDC31_INCONCLUSIVE`。无需重跑。这一轮只检查车机文件和注册表，未测试手机或 TCP。

- `UsbCdcDriver.dll` 登记在 `TCDC\CDC_Class`，前缀 `CDC`、索引 3，与 `UsbSerialDriver.dll` 的设备前缀相同。指向目标 DLL 的 21 条加载规则均为特定厂商或产品匹配，没有 Apple 厂商号 1452 或 NCM 接口类 `2_13_0` 的明确绑定。所列 `Comm` 项未见该 DLL 用作 NDIS 映像。
- 两份 DLL 的文件读取结果均为 `not MZ`，数据文件模式均未命中导出。PE 导入和关键词扫描未执行，零计数无法证明 DLL 仅支持串口。`usbcdcncm.dll` 查找返回错误 2。
- [离线判读器](driver/iphone/cdc31_check.py) 在详情中单列目标 DLL 的登记计数，不把其他驱动的 NDIS 登记算入。加入 QI01 后 66 项报告回归通过，6.31 双基址模拟通过。

**用途**：在车上一次只读检查 `\Windows\UsbCdcDriver.dll`、`\Windows\UsbSerialDriver.dll` 以及 `Drivers\USB\ClientDrivers`、`TCDC`、`LoadClients`、`Comm` 等 USB/NCM/NDIS 注册表项，判断本车现有的 `UsbCdcDriver.dll` 是 NDIS/NCM 网卡驱动还是串口/CDC-ACM 驱动。程序不修改注册表、不复制或替换原厂 DLL、不刷机、不插手机、不需要拔盘。

[IPCDC31.EXE](release/CEProbe/IPCDC31.EXE)（`20992` 字节，SHA-256 `B4DC3DEF4A42BC81647F198841F9CF7B8C3E16FE211D2C6706252EE85C66D217`，PE32 ARM/Thumb，标题 `CEProbe 6.31 | UsbCdcDriver`）按 [IPCDC31.TXT](release/CEProbe/IPCDC31.TXT)（`1979` 字节，SHA-256 `4BB3B2079B65CB9F38943AE27CD5BDF39F3C21CB7396C98F8E563E8FCFD2BD96`）从 `\USB Disk\CEProbe\IPCDC31.EXE` 启动。报告写入同目录 `QI01.TXT` 起，同名顺延，UTF-16LE 带 BOM。

- **PE 检查**：读取文件 PE 导出/导入表，统计 `NDIS.dll`、`USBD.dll` 导入，查找 `USBDeviceAttach`、`DriverEntry`、`COM_*`、`CDC_*` 等导出及 NDIS/NCM/串口关键字；若文件打不开或位于只读 ROM，则通过 `GetModuleHandleW` / `LoadLibraryExW(..., LOAD_LIBRARY_AS_DATAFILE)` 只读探查已加载或数据文件模块，不调用 `LoadLibraryW` 入口、不执行 OEM DLL。
- **注册表检查**：仅用 `RegOpenKeyExW/RegEnumKeyExW/RegEnumValueW/RegQueryValueExW` 以只读方式枚举并显示所见项；用完整报告保存，再由离线判读器压缩为分类。
- **判读**：`python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QI01.TXT --details`。分类包括 `CDC31_NDIS`、`CDC31_NDIS_SERIAL_HINT`、`CDC31_NCM_HINT`、`CDC31_NCM_SERIAL_HINT`、`CDC31_SERIAL`、`CDC31_MISSING`、`CDC31_INCONCLUSIVE`（无强 NDIS/NCM 特征且无串口特征，或 ROM 内容不可读）。`CDC31_*` 只是只读诊断结果，不等于已经识别到可用网卡或可直接复用 NDIS。
- **离线验证**：`python -B -X utf8 -u driver/iphone/test_cdc31.py` — 两个基址各覆盖 7 个场景（串口、NDIS+串口、NCM 线索、ROM 模块、数据文件加载、文件缺失、错误目录/只读写入），并检查报告解析边界；`python -B -X utf8 -m unittest driver.iphone.test_pair_reports` 65 项回归通过。隔离目录复建 `IPCDC31.EXE` 字节一致（SHA-256 同上）。原盘新增 `IPCDC31.EXE`、`IPCDC31.TXT` 并逐字节回读一致，旧 205 个顶层文件哈希未变（现 207 件）。

## 6.30 · 接口 5 独立被动观察（实车：收到 mDNS/MLD，无 TCP）

[QH01](reports/A4L/QH01.TXT) 已无覆盖归档并判为 `PASSIVE_DATA_NO_VALID_TCP`（`9238` 字节，SHA-256 `790A0C4C796083AB6AA48F2697EBFD8DA9DBBC3A73D0ABE5B8106D130783E373`）。未配对、未发启动请求时，接口 5 在 `31092` ms 内收到 `15` 帧有效 IPv6：`14` 帧 mDNS、`1` 帧 MLD，`tcp=0`、`synTotal=0`。`rxIF=5 result=1 stage=5 opened=1 restore=1 after=0`，清理正常。报告详情：`python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QH01.TXT --details`（报告回归新增 QH01 用例，65 项通过）。

**路径说明与 WinPlay 对照。** 此前 4.6–6.29 的控制面通过 USBMUX 2.0 + Lockdown 配对，随后在 Lockdown TLS 上请求 `com.apple.carkit.service`，因此会出现 PC 式的「信任此电脑」弹窗。正常有线 CarPlay 车机通常不走该弹窗路径，但 [WinPlay 1.3.2](https://github.com/Roylyl/WinPlay)（commit `19deddd`）的源码证明：PC 式 Lockdown 路径配合完整接收端可以在 Windows 上收到 CarPlay 画面。对照发现当前项目的直接缺口是接收端，而不是继续等待：我们发送的 `0x4301` 仍是占位地址 `fe80::2`、端口 7000、固定测试公钥，没有 TCP 监听；WinPlay 则在 NCM 网卡的真实链路本地 IPv6 地址上监听 TCP 17000，发送实际地址/端口/MAC/Ed25519 公钥，公告 `_airplay._tcp` 的完整 TXT/SRV/AAAA，并实现 pair-setup、pair-verify、RTSP、/info、音视频和 HID 等协议。字段 16 的 USB 接口号，WinPlay 传 NCM 控制接口，我们传数据接口，也需要核对。5.9 曾用第三方提取的 `offline-mfi` 材料通过 iAP2 v1 配件认证，但授权未确认、不得复用；WinPlay 的 GPL-3.0-or-later 许可也不授予认证凭据权利，源码包本身不含 `identity.pk8`/`certificate.p7b`。被动 6.30 不涉及这些认证材料，也不能验证 CarPlay 启动后的 TCP/AirPlay 行为。

本版沿用早期独立接收程序的 USB 配置切换和恢复流程，只在确认第二次回调、配置 5 和两组 NCM 参数后选择接口 5。接口 3 保持未启用。程序不加载配对、认证或 CarPlay 启动代码，也不发送网络数据。它不能复现 6.27 的启动条件或验证投屏。

- [接收循环](driver/iphone/traffic24.h) 在第一次读取前开始计时，目标窗口 30 秒，最多 2048 次读取。最后一次接收可能跨过窗口末尾。超时后仅在成功取消并释放传输时重试。`tail=13` 表示到时，`tail=14` 表示提前达到读取上限。`rxIF=5` 中的帧数来自首个有效块，累计值看 `trafficIF=5`。
- 仅对通过边界与校验和检查的 IPv6 TCP 统计 SYN（SYN 置位且 ACK、RST 清零）。可跳过最多四层逐跳或目的选项头。分片、无法识别的协议、校验错误、IPv4 和 ARP 分别计数。程序不重组分片，不解析 IPv4 TCP。
- `synTotal` 是符合条件的 SYN 总数。`synRef` 是发往历史参考地址 `fe80::2` 的数量，`synPort7000` 是任意 IPv6 地址上目的端口为 7000 的数量，`synRef7000` 是二者的交集。程序不配置参考地址或监听端口。首个 SYN 记录 `firstSynMs`、`firstSynPort` 及 `firstSynRef`（1 为参考地址，2 为其他，0 为未见）。报告不保存设备地址或原始数据。
- [报告校验](driver/iphone/passive630.py) 独立于旧版会话判读。`PASSIVE_NO_DATA` 表示完整等待仍无数据块，`PASSIVE_DATA_NO_VALID_TCP` 表示有数据但无通过校验的 IPv6 TCP，`PASSIVE_TCP_NO_SYN` 表示有 TCP 但未见合格 SYN，`PASSIVE_SYN_SEEN` 仅表示收到了 SYN。提前达到上限、未打开、停止、读取中断和清理异常单独判读。

构建和验证在项目根目录运行。构建依赖本地 Zig 工具链、`.build/drive_marker.h`、`.build/temp_image.h` 及 `.build/helper12.h` 至 `helper23.h` 的历史助手文件匹配数据。

```powershell
python -B -X utf8 build_passive630.py
```

```powershell
python -B -X utf8 driver/iphone/test_live.py --passive630
```

取得并无覆盖归档实车报告后可读取详情（如有顺延，使用实际文件名）。

```powershell
python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QH01.TXT --details
```

双基址 ARM 模拟中，每个助手基址检查 31 份模拟报告和 17 个异常样本。另通过历史 2.4 模拟、64 项报告回归与界面冒烟。隔离复建排除了旧配对和认证实现，主程序、助手、驱动与本地文件逐字节一致。原盘只新增程序和说明，顶层由 202 件增至 204 件，旧文件哈希未变。

| 6.30 文件 | 字节 | SHA-256 |
|---|---:|---|
| `IPNCM30.EXE` | 473600 | `41E1DB3A46E9055D9AE344C086AE45C319A7299A5186DEB110B813EE8F7528AF` |
| `IPNCM30.TXT` | 2501 | `3931C7D0555E8377D1DA8511060E81F612CBE81D9991B370C32B2FBE534EFF20` |
| `.build/IPRUN630.EXE` | 51712 | `C0707BB3E5A9ED0C54F88458A879EB9CE1CE586AFBD5BD46DA0B8E13659BBE78` |
| `.build/IPUSB630.DLL` | 14848 | `26D20C9649769D21AE39936E88EA94279A939F5B8DDA49A3AEA5749B07A65179` |

## 如何读 TCP 观察结果（6.17–6.29）

[离线判读器](driver/iphone/pair_check.py) 的 `--details` 会给出 `synScope` 和 `firstSynDestination`。先看观察范围，再解读原始计数。以下为已归档的实测例子。

| 样本 | `synScope` | `firstSynDestination` | 能确认的事实 |
|---|---|---|---|
| [QB01](reports/A4L/QB01.TXT)、[QF01](reports/A4L/QF01.TXT) | `not-observed` | `not-observed` | 未进入网络观察，不能把初始化的零当成实测 |
| [QD01](reports/A4L/QD01.TXT) | `target-only` | `not-recorded` | 6.17–6.26 仅对本机 7000 端口单独统计 SYN，没有首个 SYN 的目的地字段 |
| [QE01](reports/A4L/QE01.TXT) | `local-ipv6` | `none` | 6.27 统计本机 IPv6 各端口，未见符合条件的 SYN |
| [QG01](reports/A4L/QG01.TXT) | `all-ipv6` | `none` | 6.28–6.29 可统计任意 IPv6 目的地址。本轮未收到数据块，无法判断对端是否发送 |

`all-ipv6` 仅描述目的地址范围。统计限于 [驱动能解析的 IPv6 TCP 帧](driver/iphone/ncm65.h#L759-L799)，不覆盖 IPv4 或需要遍历扩展头的 TCP。`ncmTcpOther` 还包含未通过目标检查的其他 TCP 帧，不能单独证明有非目标端口 SYN。

有首个 SYN 时，`local-7000` 表示目的地为本机 7000，`local-other-port` 表示本机其他端口，`other-address` 表示其他目的地址。只记录首个目的地，后续是否有目标请求看 `ncmSyn`，是否建立连接看 `ncmTcpEstablished`。字段缺失、跨版本混入 SYN 字段或计数矛盾时，判读器会对不一致的网络记录返回 `POST_AUTH_NCM_INCOMPLETE`。

## 6.29 · 实车已打开接口 3，30.186 秒内全部读写超时

**管道修复生效，数据链路仍未打通。** [QG01](reports/A4L/QG01.TXT)（UTF-16，16460 字节，SHA-256 `50C1BA8723A409E82AF2BA8A01E0B912CCD4193316646A05E1ABD2874974E9FB`） 与 U 盘原件逐字节一致。[判读器](driver/iphone/pair_check.py) 返回 `POST_AUTH_AIRPLAY_NCM_IDLE`。

- **控制消息**。识别后前 8 条消息的类型和长度与 [QB01](reports/A4L/QB01.TXT) 一致。第 9 条才收到 `0x4300`（75 字节），旧的 8 条上限会漏掉本轮通知。`startResult=1`、`ncmFirstStartMs=6`、`ncmStartCount=1`。没有成功的网络写入或收到的 IPv6 帧，未触发链路就绪后的补发。网络窗口内记录两条 `0x4158`（各 11 字节），控制消息不计入网络帧。
- **网络收发**。`ncmStage=6`、`ncmOpen=1`、`ncmMs=30186`。读取 100 次、写入 26 次，全都超时。`ncmOutOk=0`、`ncmBlocks=0`、`ncmFrames=0`、`ncmSynAny=0`。本版将超时单独计数，`ncmErr=0` 不能证明传输成功。`ncmProbeSent=0` 指未开始针对已发现对端的探测，不能用来代替 `ncmOutTry`。
- **退出和恢复**。内层 `ncmRestore=0` 符合借用方式。外层接口 3 超时，随后接口 5 收到 1 帧 IPv6（498 字节）。两路均 `restore=1 after=0`，`wipe46=1`、`dllWiped=1`、`preWiped=1`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`。外层帧不能证明本次会话内接口 5 可达。

**版本设计**。[IPNCM29.EXE](release/CEProbe/IPNCM29.EXE)（屏幕标题 `CEProbe 6.29`，报告头 `CEProbe 6.29 / 05AC:12A8 / configuration 5 NCM 2/3 borrowed IN + immediate start`，目标报告 `QG01.TXT`）沿用 6.28 的第一套 CDC-NCM 接口（控制 2 / 数据 3 alt 1，IN `0x87` / OUT `0x05`）、声明 3、主机 MAC 来源控制接口 2、立即首次 0x4301、OUT 超时非致命、周期 Echo 探测、链路就绪后静默 2 秒无 SYN 补发一次、mDNS 仅被动、30 秒窗口、16 条消息窗口、mDNS 记录/名称统计与全部 6.28 报告字段；只修正管道归属：

- **复用外层 IN 管道**：`ncm65_probe()` 经 `post60()`/`pair46()`/`ktls48()` 在 `rx22.h` 的 `port22(iface=3)` 内运行；外层此时已选接口 3 alt 1 并持有 `0x87` IN 管道（`ncm3InPipe`）。6.29 的 `ncm617_open()`（NEXT629）直接令 `c->inPipe=ncm3InPipe`，不再次 `f->open(in3)`、不做 getAlt/setAlt；`ncm3InPipe` 为空时在 `ncmStage=3` 返回 `ncmErr=12`。`ncm617_close()` 只关闭自有 OUT `0x05`，不关闭借用 IN、不恢复接口 3 alt；外层 `port22()` 在 `pair46`/`version28` 返回后读取、关闭管道并把接口 3 恢复 alt 0。因此 6.29 预期 `ncmOpen=1`、`ncmStage=6`、`ncmRestore=0`，外层 `rxIF=3` 仍为 `before=0 active=1 opened=1 restore=1 after=0`。
- **报告校验**。6.29 由外层恢复接口 3。内层 `ncmRestore` 应为 0，外层 `rxIF=3` 已打开时要求 `restore=1 after=0`。对于其余字段完整的 `ncmErr=12` 开管失败，`ncmStage=3` 表示缺少借用的 IN 句柄，`ncmStage=4` 表示 OUT 打开失败。两者均判为 `POST_AUTH_AIRPLAY_NCM_FAILED`，详情保留阶段号。
- [离线判读器](driver/iphone/pair_check.py) 将 6.28 和 6.29 未打开却记录会话活动、被动监听却记录 mDNS 公告或回复的报告判为 `POST_AUTH_NCM_INCOMPLETE`。外层 `rxIF` 被动读取独立统计。6.27 起窗口内消息编号必须从 0 连续递增，最多 16 条。
- **版本与布局**：`CEProbe 6.29` 使用报告模式 `QG00.TXT`、助手 `IPRUN629.EXE`、DLL `IPUSB629.DLL`、启动器 `IPNCM29.EXE`、LIVE_MAP `CEProbe_A4L_629_borrow`、OPEN/DONE `0x7d554950`/`0x7d444e45`、TAG `0x43503654`；`Session20` 仍为 `10752` 字节，SizeOfImage `0xAC1000`，模型中 IPNCM29 stack_base `0xC00000`/limit `0xB00000`/api `0xB80000`，测试 gap `0xB00000`。
- 主要改动：[ncm617.h](driver/iphone/ncm617.h)、[live.h](driver/iphone/live.h)、[rules12.h](driver/iphone/rules12.h)、[screen12.h](driver/iphone/screen12.h)、[clean17.h](driver/iphone/clean17.h)、[swap.c](probe/swap.c)、[build_pair46.py](build_pair46.py)（`build_next629`）、[arm_model.py](arm_model.py)、[pair_check.py](driver/iphone/pair_check.py)、[test_pair46.py](test_pair46.py)、[test_mdns624.py](test_mdns624.py)、[test_pair_reports.py](driver/iphone/test_pair_reports.py)，以及操作说明 [IPNCM29.TXT](release/CEProbe/IPNCM29.TXT)。

[IPNCM29.EXE](release/CEProbe/IPNCM29.EXE) `11261440` 字节，SHA-256 `241D0E1B7751907D45948E65EF2C54F1F144AAAA85BA9CED74C6873BA5416ABD`；`.build/IPRUN629.EXE` `264192` 字节 `07F88535E6A7975E01FFA3A17B05B73BC96D80D9E0DAAC3425D4FE6222C44D66`；`.build/IPUSB629.DLL` `160256` 字节 `61E66294EF57FFF7A6576BA3040411722DB81A8C18FBD1D81687A9367618C2F5`。[IPNCM29.TXT](release/CEProbe/IPNCM29.TXT) `7879` 字节，SHA-256 `8E2C8419F1BAE627B843A3C3B37F8C0C143AA001FE8F01DFD86DF48B5881F2B0`。验证：隔离目录 `.build/stage629_mrqtbzj8` 独立复建 6.29 三件及 6.28 三件共 6 件与根目录逐字节一致（比对后已安全移除 junction 与临时目录）；`test_pair46.py --next629` 通过（`ALL IPNCM29 checks PASSED!`，日志 `.build/test629.log`；mock 在外部占用 `0x87` 时拒绝重复打开、要求 NCM IN 读取走借用管道句柄、校验无内层 alt 步骤与 `ncmRestore=0`，并覆盖立即 0x4301、30 秒窗口、OUT 超时、`retry628`、`reply621`、`mux627` 等）；`--next628`、`--next627` 回归通过（日志 `.build/test628_regress.log`、`.build/test627_regress.log`）；`test_pair_reports` 59 项通过（含第 3、4 阶段失败、内外层恢复、被动 mDNS 和消息编号边界）；`test_mdns624.py` NEXT624–629 解析器通过；`simulator.py --test` UI 冒烟通过。已写盘 `E:\CEProbe\IPNCM29.EXE`、`IPNCM29.TXT` 并逐字节回读一致；U 盘顶层由 199 增至 201 个文件，旧 199 个文件（含 6.28 启动器、说明与 QF01）哈希未变。实车回盘后新增 QG01 及其异常字段回归，[报告测试](driver/iphone/test_pair_reports.py) 共 60 项通过。

**验证范围**。本次只确认接口 3 能完成管道准备、进入观察并恢复。没有观察到 TCP 连接或媒体会话。实车测试仅限已确认授权的硬件及认证接口，停车并保持供电。授权未确认时仅做离线分析。

~~~powershell
python -B -X utf8 -c "from build_pair46 import build_next629; build_next629()"
python -B -X utf8 -u test_pair46.py --next629
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
python -B -X utf8 test_mdns624.py
python -B -X utf8 simulator.py --test
~~~

## 6.28 · 首套 CDC-NCM 接口 2/3 与立即 0x4301（已实车：0x87 管道重复打开失败，未进入 NCM 数据路径）

**实车判为 `POST_AUTH_AIRPLAY_NCM_FAILED`。** [QF01](reports/A4L/QF01.TXT)（`16226` 字节，SHA-256 `85997F94A07F1CCF9154D191B27B665BD430E115A92C8B27AEC30F87DD7EE02A`，与 U 盘原件一致）：报告头 `CEProbe 6.28 / 05AC:12A8 / configuration 5 NCM 2/3 + immediate start`。控制面正常：配置 5、`modeReply=4,4,3,4`、`nextModeReply=6,4,3,4`、`selectedMode=1`、`availWired=1`、`availIdLen=24`、`authResult=1`、`postIdResult=1`、`postIdKind=7426`、`powerResult=1`、`subSent=5`、`subIO=0`；识别后序列 `0x5001`/55、`0xAE01`/11、`0xAE01`/11、`0x5001`/28、`0x5001`/33、`0x4158`/33、`0x4155`/11、`0x4300`/75（`postSeqCount=8`、`postLastKind=17152`、`postLastLen=75`）。**NCM 未打开**：`ncmMode=1`、`ncmUif=3`、`ncmCtrlIf=2`、`ncmDataIf=3`、`ncmMacRead=1`、`macRelation=different`、`ncmStage=3`、`ncmOpen=0`、`ncmErr=12`、`ncmRestore=1`、`ncmMs=66`；`startResult=0`（首次 0x4301 未发送），`ncmStartCount=0`、`ncmLinkReadyMs=0`、`ncmInTry=0`、`ncmOutTry=0`、`ncmFrames=0`、`ncmSynAny=0`，IPv4/ARP/RS/RA/MLD/DHCPv6、mDNS、mux 与所有 6.28 新字段均为 0。**根因：管道归属冲突。** `post60()`（含 `ncm65_probe()`）在 `pair46()`→`ktls48()` 内执行，此时外层 `rx22.h` 的 `port22()` 仍持有接口 3 已选 alt 1 的 `0x87` IN 管道（`ncm3InPipe`）；6.28 的 `ncm617_open()` 未复用该句柄，而是再次 `f->open(h,in3)`，WinCE 拒绝重复打开返回 0，故在 `ncmStage=3` 返回 `ncmErr=12`（与 6.15 [PQ01](reports/A4L/PQ01.TXT) 同类错误）。随后 `ncm617_close()` 因 `restore5=1` 把接口 3 恢复 alt 0 并确认成功（`ncmRestore=1`），外层 `port22()` 的 IN 读取超时（`rxIF=3 result=6 stage=5 bytes=0 inMs=1206`）后关闭管道并再次恢复 alt 0；`rxIF=5 result=1` 收 1 帧 300 字节 IPv6。清理正常：`wipe46=1`、`dllWiped=1`、`preWiped=1`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`。**结论：本轮未能测试第一套 CDC-NCM 数据路径**；立即 0x4301、OUT 超时非致命、周期 Echo 探测、被动 mDNS 与 30 秒窗口均未执行，不能据此判断接口 3 是否可用。历史 6.17 A [PT01](reports/A4L/PT01.TXT) 曾复用外层 `0x87` 管道、独立打开 `0x05` 并立即发出 0x4301，6.217 秒内 `ncmOpen=1`、`ncmStage=6`、`ncmInTry=12`/`ncmInTimeout=12`、`ncmOutTry=4`/`ncmOutTimeout=4`、`ncmOutOk=0`、`ncmFrames=0`、`ncmErr=6`，当时接口 3 无数据，但未覆盖 6.28 的新探测与 30 秒窗口。判读命令：`python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QF01.TXT --details`。

**已实车（6.28 已完成，无需重测）。** [IPNCM28.EXE](release/CEProbe/IPNCM28.EXE)（屏幕标题 `CEProbe 6.28`，报告头 `CEProbe 6.28 / 05AC:12A8 / configuration 5 NCM 2/3 + immediate start`，实车报告 `QF01.TXT`）沿用 6.27 的单轮流程、声明 3、主机 MAC 来源控制接口 2、16 条消息窗口、30 秒 NCM 窗口、mDNS 名称/记录统计（改为仅被动收包）、NA/Echo 探测与 TCP 7000 `/info` 应答；只改以下部分：

- **改用第一套 CDC-NCM 接口对**：控制接口 2 / 数据接口 3 的 alt 1，IN `0x87` / OUT `0x05`（`ncmCtrlIf=2`、`ncmDataIf=3`、`ncmUif=3`、`uif` 声明仍为 3、主机 MAC 仍读控制接口 2、本地 `fe80::2`）。`ncm617_open` 在接口 3 上完整执行 get alt → 必要时 set alt 1 → get alt 1，若接口 3 已是 alt 1 则兼容；`ncm617_close` 关闭自建管道并把接口 3 恢复 alt 0。这与 DiPlay `NcmFunctionDiscovery` 选择的首个 NCM 功能一致。6.17 A 虽复用外层已选 alt 1 的接口 3 管道且只观察约 6 秒、观察到 0 帧与 OUT 4 次超时，但未执行 6.28 的立即 0x4301、周期探测、被动 mDNS 与 30 秒窗口；本轮 6.28 因重复打开 `0x87` 在进入数据路径前退出（见上）。
- **立即首次 0x4301，不再等首帧/NA**：NCM 打开后立即发首次 `0x4301`（`ncmFirstStartMs` 通常远早于 `ncmLinkReadyMs`）。NCM OUT 超时（NAK/未打开）只计入 `ncmOutTimeout`，不置致命 `ncmErr`；窗口内周期性发送无身份字段的 ff02::1 ICMPv6 Echo 探测直到首个 OUT 成功或收到首个入站 IPv6 帧，首次可用时刻记入 `ncmLinkReadyMs`。
- **链路打开后补发一次**：首个 OUT 成功或首个入站帧之后，若静默 2 秒仍无任何 TCP SYN（`ncmSynAny=0`、`ncmSyn=0`），补发一次 `0x4301`（记 `ncmStartAgainMs`、`ncmStartRetry=1`、`ncmStartCount=2`）；若期间已见 SYN 则不补发；首次本地发送失败时有 1 秒后重试路径。成功发送合计不超过 2 次（`ncmStartCount<=2`，启动尝试次数上限仍为 3）。
- **mDNS 改为仅被动**：NEXT628 不发送 3 次公告，也不回复查询（`ncmMdnsAnnounce=0`、`ncmMdnsReply=0`），但继续解析并统计收到的查询和响应记录（`rr*`/`rn*` 字段不变）。
- **帧普查与目标范围**：`ncmSynAny` 改为统计任意 IPv6 目标、任意端口的 TCP SYN，`ncmFirstSynLocal` 记录首个 SYN 的目标（0 无、1 本机 `fe80::2`、2 其它 IPv6）；`ncmSyn` 仍只统计目标本机 TCP 7000。新增 `ncmIpv4`、`ncmArp`、`ncmRs`、`ncmRa`、`ncmMld`、`ncmDhcp6`（UDP 546/547）计数；`ncmFrames` 仍只计 IPv6 帧。报告校验补上 `ncmFirstFrameMs`/`ncmFirstOutMs <= ncmMs`、mux 长度上限 512、IPv6 分类计数不超过历史帧数等约束。
- `Session20` 增至 `10752` 字节（`Pair46Stat` 再追加 8 个 U）；`IPNCM28.EXE` SizeOfImage `0xA81000`，部署地址调整为 stack_base `0xbc0000` / limit `0xac0000` / api `0xb40000`（模型与测试 `gap=0xac0000`）。
- 主要改动：[ncm617.h](driver/iphone/ncm617.h)、[ncm65.h](driver/iphone/ncm65.h)、[live.h](driver/iphone/live.h)、[watch20.h](driver/iphone/watch20.h)、[rules12.h](driver/iphone/rules12.h)、[screen12.h](driver/iphone/screen12.h)、[clean17.h](driver/iphone/clean17.h)、[swap.c](probe/swap.c)、[build_pair46.py](build_pair46.py)（`build_next628`）、[arm_model.py](arm_model.py)、[pair_check.py](driver/iphone/pair_check.py)、[test_pair46.py](test_pair46.py)、[test_mdns624.py](test_mdns624.py)、[test_pair_reports.py](driver/iphone/test_pair_reports.py)，以及操作说明 [IPNCM28.TXT](release/CEProbe/IPNCM28.TXT)。

[IPNCM28.EXE](release/CEProbe/IPNCM28.EXE) `10997760` 字节，SHA-256 `D92072B5B44E9D413D147FFE502807DCF1835B4DFD342DB74E637B680E5EB0B9`；`.build/IPRUN628.EXE` `264704` 字节 `9497107FBF40029D838CED9B44A7FE15AC5D4D1B675D50C0DECD7C9F5B5DECB3`；`.build/IPUSB628.DLL` `160768` 字节 `8F6496288CE750DC20F5942BDB98F6B9C56DA487FAA27573DEF6D2AA54299C1`。[IPNCM28.TXT](release/CEProbe/IPNCM28.TXT) `7867` 字节，SHA-256 `4639F5932DDD60932EC7FA18377098B4337EAF7A4D1EAC3F263D2890EC9FF7A3`。验证：隔离目录 `.build/stage628_knntqea3` 独立复建 6.28 三件及 6.27、6.26、6.25、6.24、6.23 各三件共 18 件与根目录逐字节一致（比对后已安全移除 junction 与临时目录）；`test_pair46.py --next628` 通过（`ALL IPNCM28 checks PASSED!`，日志 `.build/test628.log`；覆盖接口 2/3 alt1 选择与原样恢复、立即 0x4301、无 SYN 时链路就绪 2 秒后补发、有 SYN 时不补发、mDNS 零公告零回复、超时非致命零字段、512 长度与帧普查校验）；`test_pair_reports` 52 项通过（新增 6.28 字段/帧普查/窗口用例）；`test_mdns624.py` NEXT624/625/626/627/628 解析器通过；`simulator.py --test` UI 冒烟通过。已写盘 `E:\CEProbe\IPNCM28.EXE`、`IPNCM28.TXT` 并逐字节回读一致，顶层其余 196 个旧文件（含 6.27 三件与 QE01）哈希未变；实车后将 `E:\CEProbe\QF01.TXT` 无覆盖归档至 [QF01](reports/A4L/QF01.TXT)（与原件哈希一致），U 盘顶层现有 199 个文件。**实车完成（判为 `POST_AUTH_AIRPLAY_NCM_FAILED`，见上），无需重测 6.28。** 报告回归新增 QF01 实测用例，53 项通过。

**判读：** 实车已完成，无需重测 6.28；`python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QF01.TXT --details` 输出 `POST_AUTH_AIRPLAY_NCM_FAILED`、`ncmStage=3`、`ncmOpen=0`、`ncmErr=12`、`ncmRestore=1`、`ncmMs=66`、`startResult=0`，其余 NCM 字段全 0。

~~~powershell
python -B -X utf8 -c "from build_pair46 import build_next628; build_next628()"
python -B -X utf8 -u test_pair46.py --next628
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
python -B -X utf8 test_mdns624.py
python -B -X utf8 simulator.py --test
~~~

## 6.27 · NCM 就绪后 30 秒观察与 iAP2 窗口记录（已实车）

**实车判为 `POST_AUTH_AIRPLAY_OUT_REACHABLE`。** [QE01](reports/A4L/QE01.TXT)（`16248` 字节，SHA-256 `50DAB6015EE35DBED8B519D65C94CFB9FFE6D00EC981B8BAA54BC64EE1F48E8C`）：[IPNCM27.EXE](release/CEProbe/IPNCM27.EXE)（标题 `CEProbe 6.27`）认证、识别（`authResult=1`、`postIdResult=1`、`postIdKind=7426`）、电源与五条订阅（`powerResult=1`、`subSent=5`、`subIO=0`）通过；识别接受后第 2 条即见 `0x4300`（`postSeqCount=2`、`postMsg0 0x5001/55`、`postMsg1 0x4300/75`，`postLastKind=17152`、`postLastLen=75`、`postMs=33835`），`availWired=1`、`availIdLen=24`；`startResult=1`、`startLen=133`、`startMs=6`、`startSeqCount=0`。NCM 时序按要求生效：首帧对端 IPv6 `ncmFirstFrameMs=66`，`ncmLinkReadyMs=84`（收到匹配 NA），首次 `0x4301` `ncmFirstStartMs=90`，`ncmStartCount=3`（首次＋2 次静默重发，`ncmStartRetry=2`），`ncmMs=30115`（30 秒窗口）。NCM 打开（`ncmOpen=1`、`ncmBlocks=8`、`ncmFrames=8`、`ncmOutOk=7`、`ncmFirstOutMs=12`、`ncmInTry=144`、`ncmInTimeout=136`、`ncmErr=0`）；对端 NA 匹配 2 次（`ncmProbeSent=2`、`nsOk=2`、`echoOk=2`、`naSeen=2`、`ncmPeerNa=2`、`naMs=18`、`echoSeen=0`、`ncmEchoReply=0`），**仍无任何端口 TCP SYN**（`ncmSynAny=0`、`ncmSyn=0`、`ncmTcpSynAck=0`、`ncmTcpEstablished=0`、`ncmRtspInfo=0`、`ncmTcpData=0`、`ncmFirstSynMs=ncmFirstSynPort=ncmFirstDataMs=ncmFirstInfoMs=0`）。NCM 窗口内捕获 6 条 iAP2 消息（`ncmMuxCount=6`、`ncmMuxOverflow=0`）：`0xAE01`/11、`0xAE01`/11、`0x5001`/28、`0x5001`/33、`0x4158`/33、`0x4155`/11；它们恰为 QD01 的 `postMsg1…postMsg6`（QD01 中位于 `0x4300` 之前；QE01 中 post 窗口在 `0x4300` 处停止后，这 6 条在 NCM 窗口被捕获，报告无法区分其确切到达时刻是否早于 `0x4301`），不含 `0x4300`、错误码或新访问请求。mDNS：`ncmMdns=5` 全部为外部响应（`mdExternal=5`、查询 0、回复 0），公告 3 次；5 帧外部响应共 38 条记录：`rrPtr=31`（TTL 非零 22、TTL 零 9）、`rrAAAA=1`、`rrTxt=4`、`rrOther=2`、`rrA=0`、`rrSrv=0`、`rrZero=9`、`rrZeroService=9`、`rrAddressOnly=0`、`rrEmpty=0`；全部 31 条 PTR 均为「其它」（`rnPtrOther=22`、`rnPtrZOther=9`），`rnSrv*`/`rnSrvZ*` 与五类已知服务的 PTR/SRV 全为 0；`rnOtherNames=7`、`rnOtherMiss=0`；7 槽：①–③ `Len=62`、`Hash` 各异（`1575121227`/`3759839328`/`2283980860`），各 `PtrZ=3`；④ `Len=25`、`Hash=3068687205` 核对 `_apple-mobdev2._tcp.local`，`Ptr=3`；⑤ `Len=25`、`Hash=3472835927` 核对 `_remotepairing._tcp.local`，`Ptr=1`；⑥ `Len=9`、`Hash=1918515106`，`Ptr=1`；⑦ `Len=83`、`Hash=996355168`，`Ptr=17`；第 8 槽空；槽合计 22+9=31=`rrPtr`，TTL 零和 9=`rrZeroService`。清理正常：`wipe46=1`、`dllWiped=1`、`preWiped=1`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`、`ncmRestore=1`，`rxIF=3` 超时复原、`rxIF=5` 收 1 帧 `IPv6`（280 字节）复原。**结论：** 就绪后发送首次 `0x4301`、30 秒窗口和 iAP2 窗口记录均按设计工作；手机在 `0x4301` 后继续发送正常识别后通知，但 30 秒内仍不向 TCP 7000 或任意端口发起连接，也没有查询 `_airplay` 或返回 `_airplay`/`_raop`/`_companion-link` 等记录。时序/窗口长度不再是阻塞解释；判读命令：`python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QE01.TXT --details`。

本版沿用 6.26 的单轮流程、声明 3、网络接口 5、主机 MAC 来源控制接口 2、识别后 16 条消息窗口、16 条消息停止规则、mDNS 3 次公告/查询回复、NA/Echo 探测与 TCP 7000 `/info` 应答；只改变启动时序和观测：

- **先等 NCM 就绪再发首次 0x4301**：NCM 打开后不再立即发送；收到至少一帧对端 IPv6 后，再等一次匹配的 NA（`peerSeen && peerNa>=1`）才发首次 0x4301。若 NCM 打开后 2 秒内没有匹配 NA，则在已见首帧时回退发送（避免手机不回 NA 时永远不启动；说明文档中「首帧后 2 秒」为近似表述）；`ncmLinkReadyMs`/`ncmFirstStartMs` 记录就绪与首次发送时刻，保证首帧早于首次 0x4301。
- **重试有明确上限**：首次之后只在静默 2 秒或收到新的 `0x4300` 时重发，最多 2 次（合计 `ncmStartCount<=3`，`ncmStartRetry<=2`）。
- **NCM 观察窗口由 6000 ms 延长到 30000 ms**（`NCM65_WINDOW_MS`）；窗口内保持公告/回复、NDP、TCP 7000 SYN-ACK 与 `/info` 统计。NEXT627 下 mux 轮询使用短超时（`poll627`，约 15–30 ms），避免无数据的 iAP2 读取把 NCM 帧处理阻塞约 1200 ms。
- 新增报告字段：`ncmLinkReadyMs`、`ncmFirstStartMs`、`ncmStartCount`、`ncmSynAny`、`ncmFirstNsMs`、`ncmFirstPeerNaMs`、`ncmFirstSynMs`、`ncmFirstSynPort`、`ncmFirstDataMs`、`ncmFirstInfoMs`、`ncmMuxCount`、`ncmMuxOverflow`，以及最多 16 行 `ncmMuxMsgN kind=… len=…`（记录 NCM 窗口内所有 iAP2 消息，含非 `0x4300`；超出 16 条计入 `ncmMuxOverflow`）。`ncmSyn` 仍只统计目标 TCP 7000 的 SYN；`ncmSynAny` 统计发往本机任意端口的 SYN。时间均从 NCM 打开起算，未出现记 0，报告校验保证 `ncmLinkReadyMs <= ncmFirstStartMs <= ncmMs`（有首次发送时）及计数/时序一致性。
- 6.26 的 mDNS `rn*`、8 槽名称分类与 `rr*` 统计保持不变；报告不保存原始名称、TXT 值或设备标识。
- `Session20` 增至 `10720` 字节（`Pair46Stat` 追加 44 个 U：时序/计数/16 组 mux 消息数组）；`IPNCM27.EXE` SizeOfImage `0xA41000`，部署地址调整为 stack_base `0xb80000` / limit `0xa80000` / api `0xb00000`（模型与测试 `gap=0xa80000`）。
- 依据：`.tools/DiPlay-ref` 的 `WiredStartWatchdog.kt`/`WiredStartAgain.kt` 记录正常车机在 `carplay-start-session` 后 2–13 秒才激活 AirPlay 会话（保存重连场景 USB 网络可到 15.8–30.2 秒），且 `post64_start_session` 的 0x4301 字段与 DiPlay `Iap2CarPlayMessages.startSession` 一致；QD01 中首次 0x4301 早于对端首帧约 30 ms，且原 6000 ms 窗口可能在手机发起连接前结束。
- 主要改动：[ncm65.h](driver/iphone/ncm65.h)、[rx22.h](driver/iphone/rx22.h)、[live.h](driver/iphone/live.h)、[watch20.h](driver/iphone/watch20.h)、[rules12.h](driver/iphone/rules12.h)、[screen12.h](driver/iphone/screen12.h)、[clean17.h](driver/iphone/clean17.h)、[swap.c](probe/swap.c)、[build_pair46.py](build_pair46.py)（`build_next627`）、[arm_model.py](arm_model.py)、[pair_check.py](driver/iphone/pair_check.py)、[test_pair46.py](test_pair46.py)、[test_mdns624.py](test_mdns624.py)、[test_pair_reports.py](driver/iphone/test_pair_reports.py)，以及操作说明 [IPNCM27.TXT](release/CEProbe/IPNCM27.TXT)。

[IPNCM27.EXE](release/CEProbe/IPNCM27.EXE) `10734592` 字节，SHA-256 `87D414874D4AC5C6DA925C819E22EE8388DCA3D4AFF2AD5546D4C6321DBB52C0`；`.build/IPRUN627.EXE` `266240` 字节 `954C9FBF189FAF62329D9CD47D20350E269910AC67707095C5D8870051129F54`；`.build/IPUSB627.DLL` `162304` 字节 `786617BC97C8BF79C1E58B46F6952E236AC6A91CA03C05D11D7E7FAC13897535`。[IPNCM27.TXT](release/CEProbe/IPNCM27.TXT) `7415` 字节，SHA-256 `49E66AA776142BF58C834A3423AB2C7D055E78811FF349F7D458CFD989EEB2A0`。验证：隔离目录 `.build/stage627_qt6xu9ik` 独立复建 6.27 三件及 6.26、6.25、6.24、6.23 各三件共 15 件与根目录逐字节一致（比对后已安全移除 junction 与临时目录）；`test_pair46.py --next627` 双基址驱动与端到端通过（覆盖首次 0x4301 在首帧与 NA 就绪后发送、30 秒窗口、窗口内非 0x4300 iAP2 消息捕获 `ncmMuxMsg0 kind=0x4155 len=11`、超时零发送与零字段，日志 `.build/test627.log`）；`test_pair_reports` 50 项通过（含 6.27 时序/窗口/计数合成用例与 QE01 实测用例）；`test_mdns624.py` NEXT624/NEXT625/NEXT626/NEXT627 解析器通过；`simulator.py --test` UI 冒烟通过。已写盘 `E:\CEProbe\IPNCM27.EXE`、`IPNCM27.TXT` 并逐字节回读一致，顶层其余 193 个旧文件（含 6.26 三件与 QD01）哈希未变；实车报告 `QE01.TXT` 已无覆盖归档至 [QE01](reports/A4L/QE01.TXT)（与 U 盘原件哈希一致），U 盘顶层现有 196 个文件。**实车完成，无需重测 6.27。**

~~~powershell
python -B -X utf8 -c "from build_pair46 import build_next627; build_next627()"
python -B -X utf8 -u test_pair46.py --next627
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
python -B -X utf8 test_mdns624.py
python -B -X utf8 simulator.py --test
python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QE01.TXT --details
~~~

**后续实测对照**。6.29 [QG01](reports/A4L/QG01.TXT) 已解决 6.28 的开管问题。接口 3 在 [PT01](reports/A4L/PT01.TXT) 的 6.217 秒和 QG01 的 30.186 秒内均无数据，读写全超时。接口 5 在 [PT02](reports/A4L/PT02.TXT) 有两次 Echo 回复，在 [QE01](reports/A4L/QE01.TXT) 有两次匹配的邻居回应，但均未观察到目标 TCP SYN。以这两份为后续离线对照。

## 6.26 · mDNS PTR/SRV 名称分类（已实车）

**实车判为 `POST_AUTH_AIRPLAY_OUT_REACHABLE`。** [QD01](reports/A4L/QD01.TXT)（`15844` 字节，SHA-256 `623C96C1BCCFEEBC56E7E9AFACB91E8844D7327B2FF3EDCAA5356C0FF987B8DC`）：[IPNCM26.EXE](release/CEProbe/IPNCM26.EXE)（标题 `CEProbe 6.26`）认证、识别（`authResult=1`、`postIdResult=1`、`postIdKind=7426`）、电源与五条订阅（`powerResult=1`、`subSent=5`、`subIO=0`）通过；识别接受后第 8 条见 `0x4300`（`postSeqCount=8`、`postLastKind=17152`、`postLastLen=75`、`postMs=10002`，序列 `0x5001`/55、`0xAE01`/11、`0xAE01`/11、`0x5001`/28、`0x5001`/33、`0x4158`/33、`0x4155`/11、`0x4300`/75），`availWired=1`、`availIdLen=24`；`startResult=1`、`startLen=133`、`startMs=6`、`startSeqCount=0`，NCM 阶段再重发 2 次（`ncmStartRetry=2`）。NCM 打开（`ncmOpen=1`、`ncmBlocks=8`、`ncmFrames=8`、`ncmMs=6258`、`ncmErr=0`、`ncmOutOk=8`、`ncmFirstOutMs=12`、`ncmFirstFrameMs=36`、`ncmInTry=31`、`ncmInTimeout=23`）；对端 NA 匹配 1 次（`ncmProbeSent=2`、`nsOk=2`、`echoOk=2`、`naSeen=1`、`ncmPeerNa=1`、`naMs=18`、`echoSeen=0`、`ncmEchoReply=0`），仍无 TCP SYN（`ncmSyn=0`、`ncmTcpSynAck=0`、`ncmTcpEstablished=0`、`ncmRtspInfo=0`、`ncmTcpData=0`）。mDNS：`ncmMdns=6`＝1 次查询（`_companion-link._tcp.local` PTR：`ncmMdnsCompanion=1`、`ncmMdnsPtrQ=1`）＋5 帧外部响应（`mdExternal=5`、`mdLocal=mdUncertain=mdSkipped=0`），回复 1 次（`ncmMdnsReply=1`），公告 3 次（`ncmMdnsAnnounce=3`）。6.26 名称分类完整执行：5 帧共 30 条记录，`rrPtr=23`（TTL 非零 11、TTL 零 12）、`rrSrv=1`、`rrTxt=3`、`rrAAAA=1`、`rrOther=2`、`rrA=0`、`rrZero=12`、`rrZeroService=12`、`rrAddressOnly=0`、`rrEmpty=0`；全部 23 条 PTR 与 1 条 SRV 均归为「其它」（`rnPtrOther=11`、`rnPtrZOther=12`、`rnSrvOther=1`、`rnSrvZOther=0`），`rnPtr/rnPtrZ/rnSrv/rnSrvZ` 的 Airplay、Raop、Ctrl、Comp、Svc 全为 0；`rnOtherNames=8`、`rnOtherMiss=0`。恒等关系成立：11+12=23=`rrPtr`，1=`rrSrv`，12+0=12=`rrZeroService`，8 槽合计 24=23+1。8 个 Other 槽：①–③ `Len=62`、`Hash` 各异（`3546577048`/`4116821875`/`97807886`），各 `PtrZ=4`（共 12 条 TTL 零 PTR）；④ `Len=25`、`Hash=3068687205` 经 FNV-1a 核对为 `_apple-mobdev2._tcp.local`，`Ptr=3`；⑤ `Len=25`、`Hash=3472835927` 经核对为 `_remotepairing._tcp.local`，`Ptr=1`；⑥ `Len=9`、`Hash=1918515106`，`Ptr=2`；⑦ `Len=83`、`Hash=996355168`，`Ptr=4`；⑧ `Len=23`、`Hash=3673876863`，`Ptr=1`、`Srv=1`。清理正常：`wipe46=1`、`dllWiped=1`、`preWiped=1`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`、`ncmRestore=1`，`rxIF=3` 超时复原、`rxIF=5` 收 1 帧 `IPv6`（280 字节）复原。**结论：** 本轮 5 帧外部响应的 PTR/SRV 目标/所有者名称没有任何一条属于 `_airplay`、`_raop`、`_carplay-ctrl`、`_companion-link` 或 `_services._dns-sd._udp`；已核对出的服务类型是 `_apple-mobdev2._tcp.local` 与 `_remotepairing._tcp.local`，其余是未保存原文的 Other 名称（其中 62 字符 TTL 零项长度符合 36 字符前缀加点加 25 字符服务名，例如 UUID 实例，但未核验，不作为事实）；与 QC01（39 条 PTR 也全为 Other）一致，手机仍未向 TCP 7000 发起连接。判读命令：`python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QD01.TXT --details`。

本版沿用 6.25 的单轮流程、声明 3、网络接口 5、主机 MAC 来源控制接口 2、识别后 16 条消息窗口（共用自 `afterStart` 起算的 3500 ms 截止时间，读到 `0x4300` 且 `availWired!=2` 即停止）、0x4301 重发、NCM 3 次公告与对 `_companion-link._tcp.local` 查询的回复、NA/Echo 探测；不增加请求，不投屏。只扩展 6.24 的 mDNS 外部响应记录统计：

- 除原有 `rrA/rrAAAA/rrPtr/rrSrv/rrTxt/rrOther/rrZero/rrZeroService/rrAddressOnly/rrEmpty` 外，新增 `rnPtrAirplay…rnPtrOther`（TTL 非零）、`rnPtrZAirplay…rnPtrZOther`（TTL=0）、`rnSrvAirplay…rnSrvOther`（TTL 非零）、`rnSrvZAirplay…rnSrvZOther`（TTL=0）。类别顺序为 `_airplay._tcp.local`、`_raop._tcp.local`、`_carplay-ctrl._tcp.local`、`_companion-link._tcp.local`、`_services._dns-sd._udp.local`、其它。
- PTR 按 RDATA 目标名称分类（例如 `_services._dns-sd._udp.local` 指向 `_airplay._tcp.local` 计入 Airplay），SRV 按记录所有者名称分类；只统计 IN 类记录。名称统一为小写、点分、无末尾点；精确匹配服务名或实例前缀 `X.<服务名>` 均归入该服务；压缩名称先解码再分类，嵌入的零字节标签以 `?` 代替。
- 「其它」名称不保存原始文本：每槽只记录规范名称长度 `Len`（1–255）、32 位 FNV-1a 哈希 `Hash` 及该槽的 `Ptr/PtrZ/Srv/SrvZ` 计数，字段名为 `rnOth1Len`、`rnOth1Hash`、`rnOth1Ptr`、`rnOth1PtrZ`、`rnOth1Srv`、`rnOth1SrvZ` … `rnOth8…`。最多 8 个槽，按 `(Len,Hash)` 去重并 first-fit 占用；表满后新名称出现只累计 `rnOtherMiss`。`rnOtherNames` 为已占用槽数。
- 恒等关系：各类 PTR（含 TTL=0）之和等于 `rrPtr`，各类 SRV 之和等于 `rrSrv`，TTL=0 的 PTR/SRV 之和等于 `rrZeroService`；槽计数加 `rnMiss` 等于 Other 的 PTR/SRV 计数之和。报告不保存原始名称、TXT 值或设备标识。
- `Session20` 增至 `10544` 字节（`Pair46Stat` 追加 `rn[24]`、8 槽的 `rnLen/rnHash/rnPtr/rnPtrZ/rnSrv/rnSrvZ` 与 `rnMiss`）。6.25 的 16 条消息窗口及其他逻辑保持不变。
- 主要改动：[mdns623.h](driver/iphone/mdns623.h)（`name626`/`rn626_class`/`rn626_hash`、`Records624`/`add624`/`observe623` 跨包合并）、[ncm65.h](driver/iphone/ncm65.h)、[live.h](driver/iphone/live.h)、[post60.h](driver/iphone/post60.h)、[watch20.h](driver/iphone/watch20.h)、[rules12.h](driver/iphone/rules12.h)、[screen12.h](driver/iphone/screen12.h)、[clean17.h](driver/iphone/clean17.h)、[swap.c](probe/swap.c)、[build_pair46.py](build_pair46.py)（`build_next626`）、[arm_model.py](arm_model.py)、[pair_check.py](driver/iphone/pair_check.py)、[test_pair46.py](test_pair46.py)、[test_mdns624.py](test_mdns624.py)、[test_pair_reports.py](driver/iphone/test_pair_reports.py)，以及操作说明 [IPNCM26.TXT](release/CEProbe/IPNCM26.TXT)。

[IPNCM26.EXE](release/CEProbe/IPNCM26.EXE) `10467840` 字节，SHA-256 `9A5CEF99D1BF9DEEF01F3BCEAF0D48745E42CBE53041BF4877BB4D8EDC45AF1B`；`.build/IPRUN626.EXE` `264704` 字节 `F4C29C3A5E9A15F1419A37E377FD051E0D585822250C2E6DD0AFA4DF4BC6C19C`；`.build/IPUSB626.DLL` `161792` 字节 `CBA50EFA6BE6890AD8E40E6A768A8B22BE12AC0CFC54626031F36EC371B64318`。[IPNCM26.TXT](release/CEProbe/IPNCM26.TXT) `5953` 字节，SHA-256 `2D3B867EBC0739238A6DF0D9AE12FFC69E68B5DF03DC44A16E7870B20EECF2BA`。验证：隔离目录独立复建 6.26 三件及 6.25、6.24、6.23 各三件共 12 件与根目录逐字节一致；`test_pair46.py --next626` 双基址驱动、合成 mDNS 响应（含 `_hap` 外部响应及 TTL=0）与端到端报告判读通过，`--next625` 旧版回归通过；`test_mdns624.py` NEXT624/NEXT625/NEXT626 三套解析器通过（含压缩名称、零字节标签、8 槽溢出/去重、跨包合并与截断/坏指针拒绝）；`driver.iphone.test_pair_reports` 46 项通过；`simulator.py --test` UI 冒烟通过。已写盘 `E:\CEProbe\IPNCM26.EXE`、`IPNCM26.TXT` 并逐字节回读一致，顶层其余 190 个旧文件（含 6.25 三件与 QC01）哈希未变；实车报告 `QD01.TXT` 已无覆盖归档至 [QD01](reports/A4L/QD01.TXT)（与 U 盘原件哈希一致），U 盘顶层现有 193 个文件；回盘后报告回归新增 QD01 实测用例（47 项通过）。**实车完成，无需重测 6.26。**

~~~powershell
python -B -X utf8 -c "from build_pair46 import build_next626; build_next626()"
python -B -X utf8 -u test_pair46.py --next626
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
python -B -X utf8 test_mdns624.py
python -B -X utf8 simulator.py --test
python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QD01.TXT --details
~~~

**下一步建议（已由 6.27 实现并完成实车，见上）：** 6.27 保持 6.26 的控制序列、声明 3、接口 5、0x4301 内容和 mDNS 行为不变，只改启动时序与观测：① 让 NCM/IPv6 就绪先于首次 0x4301——优先在识别接受后、电源/订阅前后就打开 NCM，至少也要等收到首帧对端 IPv6 并完成一次 NS/NA 后再发首次 0x4301（本轮 `startMs=6`、首帧 `ncmFirstFrameMs=36`，0x4301 早于手机 IPv6 帧到达）；后续仅在明确触发（新 `0x4300` 或静默计时）时最多重发 2 次；② 把 NCM 循环由 6000 ms 延长到 20–30 秒，期间保持 TCP 7000 SYN-ACK、`/info` 与 NDP 应答；③ 增加观测：首帧对端 IPv6、首个目标 `fe80::2` 的 NS、首次匹配 NA、任意端口首个 TCP SYN（及端口）、首段 TCP 数据/`/info` 回复时间戳，并记录窗口内所有 iAP2 消息 kind/len（含非 `0x4300`，当前 NCM 循环中会被丢弃）；④ 条件允许时做 A/B：A 为当前顺序+30 秒窗口，B 为 NCM 先就绪+30 秒窗口。依据：6.26 再次确认 NCM 双向可达（NA 匹配 18 ms）且手机在 6 秒窗口内只出现通用 Bonjour 响应（`_apple-mobdev2._tcp.local`/`_remotepairing._tcp.local` 等 Other 名称），没有查询 `_airplay._tcp.local`；对照 `.tools/DiPlay-ref` 的 `WiredStartWatchdog.kt`/`WiredStartAgain.kt`，正常车机在 `carplay-start-session` 后 2–13 秒才激活 AirPlay 会话（保存重连场景 USB 网络可到 15.8–30.2 秒），其有线流程等待手机直接连接 AirPlay TCP 监听（TCP 7000），当前 6000 ms 窗口可能早于手机发起连接；`post64_start_session` 的 0x4301 字段与 DiPlay `Iap2CarPlayMessages.startSession` 一致（组 0 IPv6 字符串、端口 7000、deviceIdentifier、publicKey、sourceVersion `950.7.1`，字符串含 NUL 结尾）。若仍无 SYN，再考虑统一 0x4301/TXT/`/info` 的 deviceIdentifier、内存 Ed25519 密钥与一致 IPv6 身份，以及对照 DiPlay 首个 CDC-NCM 接口对（控制 2 / 数据 3）；不要再把恢复哈希或继续堆 `_airplay`/`_raop` mDNS 记录作为主方案。

## 6.25 · 识别后消息窗口放宽到 16（已实车）

**实车判为 `POST_AUTH_AIRPLAY_OUT_REACHABLE`。** [QC01](reports/A4L/QC01.TXT)（`13608` 字节，SHA-256 `424A6E46EAABACBB9A90925FDF088322B76B176DFDF840E413AC096E928BEE48`）：[IPNCM25.EXE](release/CEProbe/IPNCM25.EXE)（标题 `CEProbe 6.25`）认证、识别（`postIdResult=1`、`postIdKind=7426`）、电源与五条订阅（`powerResult=1`、`subSent=5`、`subIO=0`）通过；识别接受后第 4 条即收到 `0x4300`（`postSeqCount=4`、`postLastKind=17152`、`postLastLen=75`，序列 `0x5001`/55、`0x5001`/28、`0x5001`/33、`0x4300`/75），`availWired=1`、`availIdLen=24`、`postMs=9864`。随后 `startResult=1`、`startLen=133`、`startMs=6`、`startSeqCount=1`（`startMsg0` `0x4155`/11），NCM 阶段再重发 2 次 0x4301（`ncmStartRetry=2`）。NCM 打开（`ncmOpen=1`、`ncmBlocks=9`、`ncmFrames=9`、`ncmMs=6120`、`ncmErr=0`、`ncmOutOk=8`、`ncmFirstOutMs=12`、`ncmFirstFrameMs=42`、`ncmInTry=35`、`ncmInTimeout=26`；9 帧中 6 帧 mDNS、2 帧 NA，另 1 帧未被 TCP/UDP/ICMPv6 计数器归类，`ncmUdpOther=ncmTcpOther=ncmIcmpOther=0`），对端 NA 匹配 2 次（`ncmProbeSent=2`、`nsOk=2`、`echoOk=2`、`naSeen=2`、`ncmPeerNa=2`、`naMs=30`、`echoSeen=0`、`ncmEchoReply=0`），仍无 TCP SYN（`ncmSyn=0`、`ncmTcpSynAck=0`、`ncmTcpEstablished=0`、`ncmRtspInfo=0`、`ncmTcpData=0`）。mDNS：`ncmMdns=6` 为 1 次查询（`_companion-link._tcp.local` PTR：`ncmMdnsCompanion=1`、`ncmMdnsPtrQ=1`）加 5 帧外部响应，回复 1 次（`ncmMdnsReply=1`），主动公告 3 次（`ncmMdnsAnnounce=3`）；6.24 记录分类首次在实车执行：5 帧外部响应共 46 条记录，`rrPtr=39`（其中 TTL 为零的 PTR `rrZero=9`、`rrZeroService=9`）、`rrTxt=4`、`rrAAAA=1`、`rrOther=2`、`rrA=0`、`rrSrv=0`、`rrAddressOnly=0`、`rrEmpty=0`，四类有效 PTR/SRV 均未命中（`mdAirplay=mdRaop=mdControl=mdCompanion=0`）。清理正常：`wipe46=1`、`dllWiped=1`、`preWiped=1`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`，`rxIF=3` 超时复原、`rxIF=5` 收 1 帧 `IPv6` 复原。本轮 `0x4300` 排第 4 条，未触及 16 条上限；6.24 的 8 条窗口在本轮序列下也会读到，但 [QB01](reports/A4L/QB01.TXT) 实测 8 条内未见，16 条上限保留余量。本轮序列（无 `0xAE01`）与 6.10 [PK02](reports/A4L/PK02.TXT) 相同，并非 QB01 序列的延续，手机侧顺序在轮次间会变。

[6.24 实车 QB01](reports/A4L/QB01.TXT) 在识别接受后的 8 条消息窗口内未见 `0x4300`（`availWired=2`、`postSeqCount=8`），因此未发 `0x4301`、NCM 未打开、记录分类未触发。6.25 沿用 6.24 的接口、发送策略、声明 3 / 数据接口 5 / 控制接口 2 与 `rr*`/`md*` 记录分类，只把识别接受后的消息读取上限由 8 条放宽到 16 条（`postSeqKind/postSeqLen[16]`，Session20 `10252` 字节）；整个循环共用自 `afterStart` 起算的 3500 ms 截止时间（不是每条 3500 ms，完整到达的消息仍先返回），读到 `0x4300` 且 `availWired!=2` 即停止并继续启动/NCM/mDNS 流程，不增加请求，不投屏。报告新增 `postMsg8…postMsg15` 行（最多 16 条）。[IPNCM25.EXE](release/CEProbe/IPNCM25.EXE) `10200576` 字节，SHA-256 `5BA9BA4993E74B4D81AC17A0C8385BCFB5482AD22A6A16C6C43097F38067FFA0`，操作见 [IPNCM25.TXT](release/CEProbe/IPNCM25.TXT)。构建验证：独立复建三件逐字节一致，6.24、6.23 隔离复建一致；`test_pair46.py --next625` 双基址驱动及端到端通过（含 QB01 顺序 8 条后第 9 条 `0x4300`、第 16 条 `0x4300` 满窗口）；`test_mdns624.py` NEXT624/NEXT625 解析器、`simulator.py --test` UI 冒烟通过。回盘后报告回归增至 43 项（新增 [QC01 实测用例](driver/iphone/test_pair_reports.py)）。

**下一步建议（已由 6.26 实现并完成实车，见上）：** 6.24 只按记录类型计数，报告不保存原始名称，因此无法从 QC01 判断 5 帧外部响应里的 39 条 PTR（含 9 条 TTL 零）指向哪些服务。6.26 可把响应记录统计扩展到 PTR/SRV 名称类别（沿用 6.8 查询名的 `_airplay`/`_raop`/`_carplay-ctrl`/`_companion-link`/`_services._dns-sd._udp`/其它分类，其它只记长度与 FNV-1a 哈希，并区分 TTL 零与非零），在不保存原始名称的前提下弄清手机响应内容；手机唯一的查询仍是 `_companion-link._tcp.local`，从未查询 `_airplay._tcp.local`。

~~~powershell
python -B -X utf8 -c "from build_pair46 import build_next625; build_next625()"
python -B -X utf8 -u test_pair46.py --next625
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
python -B -X utf8 test_mdns624.py
python -B -X utf8 driver/iphone/pair_check.py reports/A4L/QC01.TXT --details
~~~

## 6.24 · mDNS 记录分类（已实车，记录分类未触发）

**实车判为 `POST_AUTH_AVAILABILITY_NOT_SEEN`。** [QB01](reports/A4L/QB01.TXT)：认证、识别（`postIdResult=1`、`postIdKind=7426`）、电源与五条订阅（`powerResult=1`、`subSent=5`、`subIO=0`）通过；识别接受后连续读到 8 条消息即达上限（`postSeqCount=8`、`postMs=138`），序列为 `0x5001`/55、`0xAE01`/12、`0xAE01`/11、`0xAE01`/11、`0x5001`/28、`0x5001`/33、`0x4158`/33、`0x4155`/11，未见 `0x4300`，`availWired=2`、`availIdLen=0`。因此未发 `0x4301`（`startResult=0`）、NCM 未打开（`ncmOpen=0`），6.24 新增的 `rr*`/`md*` 记录分类计数全为 0，未在车机执行。`rxIF=3` 超时复原、`rxIF=5` 收 1 帧 IPv6 复原，`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`。对照 6.5 [PF01](reports/A4L/PF01.TXT)（8 条、末条为 `0x4300`），本轮多了一条 `0xAE01`，`0x4155` 排在第 8 条，疑似 `0x4300` 落在第 9 条之后，尚未实测证实。建议 6.25 放宽识别后消息窗口后再复测记录分类。

沿用 6.23 接口和发送策略。A、AAAA、PTR、SRV、TXT、其他按条统计，TTL 为零及其中 PTR/SRV 是子集；仅地址和空响应按帧统计。 复测：python -B -X utf8 test_mdns624.py 和 python -B -X utf8 test_pair46.py --next624。

## 6.23 · 公告统计（已实车）

[QA01](reports/A4L/QA01.TXT) 实车 6.114 秒收 8 帧，写入 7/7，NA 匹配 1 次（18 ms）。6 帧 mDNS 全归为外部响应，本机、来源不确定、跳过、查询均为 0。四类有效 PTR/SRV 均未命中，无 TCP SYN，接口复原和清理正常。建议 6.24 先离线核对分类覆盖范围，区分仅地址记录、TXT、其他 PTR/SRV 和 TTL 为零的撤销记录。QA01 没有记录类型明细，不能反推这 6 帧内容。

沿用 6.22 单轮流程，不增加主动请求。按帧统计本机地址一致、来源不确定、跳过及外部响应。外部响应按有效期非零的 PTR/SRV 分类，每帧每类只计一次；不能据此确认设备身份或会话建立。 复测：python -B -X utf8 test_pair46.py --next623。

## 6.22 · 服务公告修复（已实车）

[PZ01](reports/A4L/PZ01.TXT) 实车 6.102 秒收 8 帧，写入 7/7，发公告 3 次，收到 6 帧 mDNS、查询 0；匹配 NA 1 次（18 ms），无 Echo、TCP SYN 或 /info。接口复原、清理正常。建议 6.23 先离线复核 mDNS 接收统计：区分对端公告和本机回环，按服务类型计数，不记录原始报文或标识。不能从查询为零推断手机没收到公告。

修正 SRV 长度字段覆盖优先级的问题。用 build_pair46.build_next622() 构建，python -B -X utf8 test_pair46.py --next622 复测。双基址模拟确认两项服务均指向 ceprobe.local:7000，不代表手机已发起连接。

## 6.21 · 分开统计收到的报文和匹配的回应

**实车已完成。** [PY01](reports/A4L/PY01.TXT) 6.21 实车：收到 7 帧，写入 7/7。NS 与 Echo 各写入 2 次，唯一 NA 匹配，耗时 18 ms；未见 Echo Reply、TCP SYN 或 /info。对端 IP/MAC 变化均为 0，接口已复原，清理正常。 建议 6.22 先离线核对 mDNS 服务声明的目标主机、IPv6 地址及端口是否与实际监听一致。再决定是否需要实车，不增加探测次数。

先看接口复原和清理，再比较完整写入、候选、匹配三组计数。NA 只能按地址、标志和时间窗关联；Echo 还核对标识、序号与载荷。二者都不能代替 TCP 建连或视频首帧证据。

## 6.20 · 固定数据接口 5，对照主机 MAC 来源

**实车已完成。** [PX01](reports/A4L/PX01.TXT) A 来源 2 收 9 帧、写 8/8，记录到 1 条对端 NA；[PX02](reports/A4L/PX02.TXT) B 来源 4 收 7 帧、写 7/7，未见对端 NA。两轮均无 Echo Reply 或 TCP 7000 SYN。单轮差异不足以确认来源优劣。

[6.19 PV01](reports/A4L/PV01.TXT) 证实控制接口 2/4 的地址不同，未证明差异导致无 SYN。停车按[说明](release/CEProbe/IPNCM20.TXT)独立运行两次 [IPNCM20.EXE](release/CEProbe/IPNCM20.EXE)。先 A 来源 2，保存退出；重开后 B 来源 4。两轮都声明 3、使用控制/数据接口 4/5，按同样顺序读两个地址。只切换主机 MAC 的来源，不改固定 mDNS 或 /info 模板。切换后须确认已复原，清理异常请拍照并停止。

[地址选择](driver/iphone/mac619.h)要求两侧有效且不同，否则不发启动请求。报告只记录状态：`ncmMacCtrlIf` 是实际选用的控制接口，0 表示未选用；`ncmIdMatch` 是与模板比较的结果。两份有效报告先比较邻居或 Echo 回应，再看手机 TCP 7000 SYN、建连和 /info。不要凭单次差异认定因果。

~~~powershell
# 需先备齐前序 helper 头文件（含 helper619.h）
python -B -X utf8 -c "from build_pair46 import build_next620; build_next620()"
python -B -X utf8 -u test_pair46.py --next620
python -B -X utf8 -u test_pair46.py --next620 --mode-b
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
# 回盘后按真实编号替换；无效或提前结束的单份报告请用 --details
python -B -X utf8 driver/iphone/pair_check.py E:\CEProbe\PX01.TXT --compare E:\CEProbe\PX02.TXT
~~~

## 6.19 · 同一连接比较两个控制接口的 MAC

[PV01](reports/A4L/PV01.TXT) 实车确认控制接口 2、4 的 MAC 均有效且不同。使用接口 2 的地址、数据接口 5，收 7 帧，USB 写 8/8 成功，未见对端 NA、Echo Reply 或 TCP 7000 SYN。不能据此认定地址差异是原因。

[IPNCM19.EXE](release/CEProbe/IPNCM19.EXE) 只运行一轮。停车并保持供电，按[说明](release/CEProbe/IPNCM19.TXT)操作，保存 PV01.TXT（已存在则顺延）。本版不播放媒体。

保持 6.18 A：声明 3，控制/数据接口 4/5，地址来源仍为控制接口 2。新增 [MAC 核对](driver/iphone/mac619.h)，对同一份配置 5 描述符中的两个字符串分别读取、解析后比较，不切换地址来源。额外的读取可能改变启动耗时。报告不含地址或哈希。`mac2State` / `mac4State`：0 未确定、1 无索引、2 请求失败、3 无效、4 有效。`macRelation`：0 不能比较、1 相同、2 不同。注意 `ncmIdMatch` 仍是与固定模板的比较，不是接口间的比较。

~~~powershell
# 项目根目录，需已有前序助手头文件（含 helper618.h）
python -B -X utf8 -c "from build_pair46 import build_next619; build_next619()"
python -B -X utf8 -u test_pair46.py --next619
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
python -B -X utf8 driver/iphone/pair_check.py E:\CEProbe\PV01.TXT --details
~~~

## 6.18 · 固定网络接口 5，只对照设备识别声明

**6.18 实车两轮完成。** A（声明 3，[PU01](reports/A4L/PU01.TXT)）收 8 帧，USB 写 9/9 成功；B（声明 5，[PU02](reports/A4L/PU02.TXT)）收 7 帧，写 8/8 成功。两轮均未收到对端 NA 或 Echo Reply，约 6 秒内均未见 TCP 7000 SYN。写入成功不能证明手机已接收，不能据此判定哪种声明更好。

**测试方法（已完成）：** [6.17 B](reports/A4L/PT02.TXT) 双向 IPv6 可达，但未见手机向 TCP 7000 发起连接。用同一部手机、同一根线，在停车供电状态下独立运行两轮 [IPNCM18.EXE](release/CEProbe/IPNCM18.EXE)。按[操作说明](release/CEProbe/IPNCM18.TXT)拔盘选 A，按提示换回 U 盘保存、退出；重开 6.18 选 B。若复原或清理异常，拍照、保存后停止。该版本不播放媒体。

| 选择 | USBHostTransport 声明 `ncmUif` | 实际控制 / 数据接口 | 报告（重名顺延） |
|---|---:|---|---|
| A 声明 3 | 3 | 4 / 5 | PU01.TXT |
| B 声明 5 | 5 | 4 / 5 | PU02.TXT |

[设备识别](driver/iphone/post60.h)成功发送后即记录声明，未发送时为 0；无效选择不发送识别。两轮共用 [6.17 B 通路](driver/iphone/ncm617.h)，主机 MAC 仍来自控制接口 2，启动顺序、参数、重发上限和约 6 秒观测窗口均不变。完成接口 5 切换后，两轮均须核实 `ncmRestore=1` 和外层清理。先确认识别、有线可用、两轮 MAC 读取与双向可达情况，再比较 `ncmSyn`、`ncmTcpSynAck`、`ncmTcpEstablished`、`ncmRtspInfo`。仅收到 IPv6 不等于投屏；若只一轮网络可达，不能把后续差异直接归因于声明。字段 16 被拒也不说明一定是其中的 `uif` 子字段。

~~~powershell
# 在项目根目录运行，需已备齐前序助手嵌入头（含 helper617.h）
python -B -X utf8 -c "from build_pair46 import build_next618; build_next618()"
python -B -X utf8 -u test_pair46.py --next618
python -B -X utf8 -u test_pair46.py --next618 --mode-b
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
python -B -X utf8 simulator.py --test

# 回盘后按实际盘符、编号替换；提前退出时单独用 --details，不要与 PT 混比
python -B -X utf8 driver/iphone/pair_check.py E:\CEProbe\PU01.TXT --compare E:\CEProbe\PU02.TXT
python -B -X utf8 driver/iphone/pair_check.py E:\CEProbe\PU01.TXT --details
~~~

主程序 **8393728 字节**，SHA-256 `E2533293D537644D9C441FBE3A818BF79CDC45A9DE36AC43EA64B634FD20457A`。两次独立构建一致；详见[离线验证与写盘](.build/verify618/RESULTS.md)。

## 6.17 · 两次独立连接，对照 USB 网络接口 3 和 5

**实车已完成，不用重测。** [PT01](reports/A4L/PT01.TXT)（A）接口 3 的 12 次读、4 次写全部超时；[PT02](reports/A4L/PT02.TXT)（B）接口 5 收到 8 帧，8 次写入均成功，记录到 2 次 IPv6 Echo Reply。两轮均完成有线可用通知和启动请求发送，接口复原及清理正常。约 6 秒内均未见手机发往 TCP 7000 的 SYN，未建连或投屏。接口 5 可作为双向通信基线，尚不能断定手机选它承载 CarPlay。

同一个 [IPNCM17.EXE](release/CEProbe/IPNCM17.EXE) 运行两次。停车并保持供电，按[操作说明](release/CEProbe/IPNCM17.TXT)等屏幕提示拔盘。第一次选左侧 **A 接口 3**，保存报告、退出；重开同一个程序，第二次选右侧 **B 接口 5**。两次使用同一手机、线缆和车机。报告为 `PT01.TXT`、`PT02.TXT`（已有同名文件则顺延）。如提示 USB 清理或复原异常，拍照、保存报告后停止。此版只做连接诊断，不提供投屏。

| 观测阶段 | A（`ncmMode=1`） | B（`ncmMode=2`） |
|---|---|---|
| USB 控制 / 数据接口 | 2 / 3 | 4 / 5 |
| IN / OUT 管道 | 借用外层 `0x87`，自行打开 `0x05` | 保留外层接口 3，独立打开 `0x88` 和 `0x06` |
| 复原 | 只关自有 OUT，接口 3 由外层复原 | 关闭自有两条管道，恢复接口 5 到 alt 0 并回读确认，再由外层收尾 |

**两组保持不变**：识别声明 `uif=3`、主机 MAC 来自控制接口 2、版本 `950.7.1`、先开通道再发首次启动请求、最多两次额外重发、约 6 秒网络观测窗口。B 是有意将声明与观测接口分开的对照，不是正式配置。主机 MAC 读取失败则用默认值；`ncmIdMatch` 只比较运行时值与 mDNS 和 `/info` 固定模板，报告不存 MAC 值或哈希。若两轮读取情况不同，不要把差异全部归因于接口。

**判读顺序**：先看两轮的 `ncmStage`、`ncmRestore` 和清理状态，再看 IN/OUT 尝试、超时、`ncmOutOk`、`ncmFrames` 与首个事件耗时。单次写入超时可留下 `ncmErr=6`，不代表后续均失败；成功写入也不等于手机已回应。邻居应答、手机发起 TCP 7000、握手建立、车机写出 `/info` 应答是四个不同结果。会话后的 `rxIF` 不参与 A/B 统计。未直接读取 CDC 链路通知，不能由零帧断定物理断开。收到 `/info` 也不表示已经建立媒体会话。

实现：[接口生命周期](driver/iphone/ncm617.h)、[收发统计](driver/iphone/ncm65.h)、[模式选择](driver/iphone/screen12.h)、[报告输出](driver/iphone/watch20.h)、[离线对比](driver/iphone/pair_check.py)。本版共享区 `Session20` 为 10072 字节，使用独立版本标记和映射。

~~~powershell
# 在已备齐前序助手嵌入头的项目根目录运行；构建与模拟不要同时写读同名产物。
python -B -X utf8 -c "from build_pair46 import build_next617; build_next617()"
python -B -X utf8 -u test_pair46.py --next617
python -B -X utf8 -u test_pair46.py --next617 --mode-b
python -B -X utf8 -m unittest driver.iphone.test_pair_reports
python -B -X utf8 simulator.py --test

# 复查实车归档。模式按报告内容自动排序。
python -B -X utf8 driver/iphone/pair_check.py reports/A4L/PT01.TXT --compare reports/A4L/PT02.TXT
# 若某轮提前退出，单独查看该轮
python -B -X utf8 driver/iphone/pair_check.py reports/A4L/PT01.TXT --details
~~~

发布版 **8139264 字节**，SHA-256 `21EB9B7E831B5BCABBA332C2B4B3553E6241005B3871BBF661AE45409CF8B556`；两次独立构建的 EXE、助手、DLL 逐字节相同。实车结论以 PT 系列报告为准，之前的 [PS01](reports/A4L/PS01.TXT) 只属于 6.16。

## 6.16 阶段 1 · 复用接口 3 IN 管道、uif=3、描述符主机 MAC、记录 /info 后下一请求

6.15 实车 [PQ01](reports/A4L/PQ01.TXT) 显示 `ncmOpen=0`、`ncmErr=12`、`startResult=0`。根因是 `rx22.h` 外层已预先占用接口 3 的 `0x87` IN 管道，`ncm65_probe` 再次 `open(0x87)` 失败；同时 `post60_build_ident()` 里仍是 `uif[]={5}`。6.16 [IPNCM16.EXE](release/CEProbe/IPNCM16.EXE) 完成：

1. `port22` 打开接口 3 IN 后保存句柄，NCM 模块复用该句柄，只打开 OUT `0x05`，退出时不关闭/不复位外层 IN 管道；
2. `post60_build_ident()` 的 `uif[]` 改为 `3`；
3. `ncm65_read_mac()` 扫描配置 5 原始描述符，解析 `ctrlIF=2` 的 CDC Ethernet Functional Descriptor（0x24/0x0F）→ `iMACAddress` 字符串描述符，把 12 位十六进制 MAC 用于 NCM 源 MAC 和 0x4301 `deviceIdentifier`；读取失败回退 `02:00:00:00:00:02`；
4. `/info` 后继续收包，记录下一个 RTSP 请求摘要：`ncmNextMethod/ncmNextPath/ncmNextLen`。
- 保留接口 3、sourceVersion `950.7.1`、定时 0x4301、iAP2 轮询、TCP 7000 和 RTSP `/info`。
- 本版仍无 AirPlay 配对、真实私钥、RTSP SETUP、视频/音频/触控。

- **验证**：`python -X utf8 -u test_pair46.py --next616` 全流程通过（双地址助手、双基址驱动、端到端）；6.14 驱动回归、报告回归 18 项、UI 冒烟通过。**尚未实车。**
- **文件**：[IPNCM16.EXE](release/CEProbe/IPNCM16.EXE) `7883264` 字节、SizeOfImage `0x789000`、SHA-256 `0BBCF8918725ECBB80AACCF2A5505DED540FCD9969EE3D8F0110CAF39E6B6079`；[IPRUN616.EXE](.build/IPRUN616.EXE) `250368` 字节；[IPUSB616.DLL](.build/IPUSB616.DLL) `152064` 字节；两次构建逐字节一致。
- **操作**：U 盘已写入 [IPNCM16.EXE](release/CEProbe/IPNCM16.EXE) 与 [IPNCM16.TXT](release/CEProbe/IPNCM16.TXT)，当前只保留该 EXE；目标报告 `PS01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next616;build_next616()"
python -X utf8 -u test_pair46.py --next616
~~~

6.16 实车 [PS01](reports/A4L/PS01.TXT) 判为 **`POST_AUTH_NCM_ERROR`**：控制面正常，`startResult=1`、`startLen=133`、`startSeqCount=3`、`ncmStartRetry=2`，说明 0x4301 及两次重发已发出；`ncmOpen=1` 但 `ncmBlocks=0`、`ncmFrames=0`、`ncmErr=6`、`ncmMdnsAnnounce=0`、`ncmSyn=0`、`ncmRtspInfo=0`。接口 3 重复开管道问题已修复，但接口 3 NCM 数据路径未激活，OUT 超时；下一步需记录 MAC 读取结果并做接口 5 A/B 对照。

## 6.15 接口号与版本修正 · CarPlay 接口 3、sourceVersion 950.7.1、先开 NCM

6.14 实车 [PP01](reports/A4L/PP01.TXT) 仍为 `ncmSyn=0`。按前轮对 DiPlay 的对照，6.15 [IPNCM3.EXE](release/CEProbe/IPNCM3.EXE) 调整四项：

1. 识别 `USBHostTransport` 参数组补上字段 3 `carPlayUsbInterfaceNumber=3`（以及字段 4 空值）；
2. NCM 改用配置 5 第一套数据接口 3：IN 端点 `0x87`、OUT 端点 `0x05`；
3. `sourceVersion` 改为 `950.7.1`（0x4301、mDNS TXT、`/info` plist）；
4. 先打开 NCM 接口 3，再发送首次 0x4301。

保留 6.14 的定时重发、iAP2 轮询、TCP 7000 握手和 RTSP `/info`。

- **报告**：沿用 6.14 字段；目标报告 `PQ01.TXT`。
- **文件**：[IPNCM3.EXE](release/CEProbe/IPNCM3.EXE) `7630848` 字节、SizeOfImage `0x74b000`、SHA-256 `C165FCD125387DFB387C9F66D13C219863C21F6AEF4BB4D1AB2F4A2DC8A1419C`；[IPRUN615.EXE](.build/IPRUN615.EXE) `248320` 字节；[IPUSB615.DLL](.build/IPUSB615.DLL) `150016` 字节。两次构建逐字节一致。
- **验证**：编译成功、双次重建一致；6.14 驱动回归通过。**[6.15 实车 PQ01](reports/A4L/PQ01.TXT) 已回盘并核对一致（`12378` 字节，SHA-256 `E67C9E87A6E8F00F38039285BFB01371C107C8D67313283DEA71BE98D7449007`），判为 `POST_AUTH_CARPLAY_AVAILABLE`**：控制面至 `0x4300`（`availWired=1`）均通过，但 **`ncmOpen=0`、`ncmErr=12`、`startResult=0`**（NCM 接口 3 打开失败，未发出 `0x4301`），收尾清理正常。核对源码定位两处直接缺陷：① [rx22.h](driver/iphone/rx22.h#L150-L171) 在进入 `version28()` 前已对接口 3 执行 `alt=1` 并打开占用了 IN 管道 `0x87`（直至控制流程结束后才在 `rx22.h:232` 关闭），因此 [ncm65.h](driver/iphone/ncm65.h#L571-L579) 再次对接口 3 调 `setAlt(3,1)` 与 `f->open(0x87)` 触发重复打开管道失败返回 `0`（`ncmErr=12`）并提前退出（这也正是 6.15 ARM 模拟未通过的真实原因，并非单纯 mock 假错）；② 6.15 修改了仅用于 5.1–5.7 v2 路径的 [ident51.h](driver/iphone/ident51.h)，而实际执行的 [post60.h](driver/iphone/post60.h#L168) `post60_build_ident()` 仍保留 `uif[]={5}`，并未真正发出 `uif=3`。当前暂无待测新版 EXE。
- **未完成**：接口 3 管道生命周期移交/复用、`post60.h` 的 `uif=3` 修正、USB 字符串描述符读取 NCM 主机 MAC，以及后续用户态协议栈迁移、AirPlay 配对加密、RTSP SETUP、流式 H.264 硬解与触控音频。
- **操作**：6.15 [IPNCM3.EXE](release/CEProbe/IPNCM3.EXE) 已完成实车测试并归档 [PQ01.TXT](reports/A4L/PQ01.TXT)，无需重测。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next615;build_next615()"
python -X utf8 -u test_pair46.py --next614 --driver-only --first-base
~~~

## 6.14 TCP/RTSP · 完成 TCP 三次握手并响应 RTSP `/info`

6.13 之前的实车只证明了 NCM 双向可达，手机尚未连接 TCP 7000。6.14 [IPRTSP.EXE](release/CEProbe/IPRTSP.EXE) 在接口 5 上增加最小 TCP/RTSP 服务端：

- 监听 TCP 7000，收到 SYN 回 SYN-ACK，收到第三次 ACK 后标记连接建立；
- 解析请求，遇到 `GET /info RTSP/1.0` 时回复 `RTSP/1.0 200 OK`；
- 响应体为 2127 字节 AirPlay binary plist，包含 `sourceVersion`、`features`、`modes`、`audioFormats`、`audioLatencies`、`displays`（800×480）、`hidDevices` 等；
- 继续定时重发 0x4301、读取 iAP2、mDNS、NS/NA 与对端探测。
- 本版未实现 AirPlay 配对认证（pair-setup/pair-verify）、RTSP SETUP、视频/音频/触控，也没有真实 AirPlay 私钥。

- **报告**：新增 `ncmTcpSynAck`、`ncmTcpEstablished`、`ncmRtspInfo`、`ncmTcpData`；`pair_check.py` 可判 `POST_AUTH_AIRPLAY_SYN_ACK`、`TCP_ESTABLISHED`、`INFO_ANSWERED`。
- **文件**：[IPRTSP.EXE](release/CEProbe/IPRTSP.EXE) `7382528` 字节、SizeOfImage `0x70e000`、SHA-256 `1A27BBBF5606E2EFA84E7D2B7FD05D9B7869DDD5748D094CDF8F7D65970AF77D`；[IPRUN614.EXE](.build/IPRUN614.EXE) `248320` 字节；[IPUSB614.DLL](.build/IPUSB614.DLL) `150016` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next614` 通过助手双地址、驱动双基址与端到端模拟；模拟 TCP SYN/ACK+/info 请求，确认 SYN-ACK、握手和 `/info` 回复，且模拟器校验出站 TCP 校验和；6.13 驱动回归、报告回归 18 项、UI 冒烟通过。**[6.14 实车 PP01](reports/A4L/PP01.TXT) 已回盘并核对一致（`12686` 字节，SHA-256 `866F569242BE6495739ED4306257558EA41064EDC49DAA7302381DD4FD95265F`），判为 `POST_AUTH_AIRPLAY_OUT_REACHABLE`**：控制面、认证、识别、电源与 5 项订阅、`0x4300`、`0x4301`（含 NCM 阶段额外 2 次定时重发 `ncmStartRetry=2`，共 3 次）、NCM 双向 IPv6（`ncmNs=1`、`ncmNa=1`、`ncmPeerNa=1`）和 3 次主动 mDNS 公告均成功，清理正常；但 **`ncmSyn=0`、`ncmTcpOther=0`、`ncmTcpSynAck=0`、`ncmTcpEstablished=0`、`ncmRtspInfo=0`**，手机仍未连向接口 5 的 TCP 7000。对照本地 `.tools/DiPlay-ref`（`CarPlayHostActivity.kt`、`NcmFunctionDiscovery.kt`、`NcmUsbBridge.kt`、`CarPlayController.kt`）已定位三项关键差异：① 配置 5 有两套 CDC-NCM，DiPlay 使用第一套 `ctrlIF=2(notify=134)/dataIF=3` 且识别字段 `carPlayUsbInterfaceNumber=3`，而 6.1–6.14 使用第二套 `dataIF=5` 与 `uif=5`；② DiPlay 在 `0x4301` 与 `/info` 使用 `sourceVersion="950.7.1"`，而 6.4–6.14 使用 `"3.3"`；③ DiPlay 先开 NCM 并读取 USB 描述符主机 MAC 再发 `0x4301`。当前暂无待测新版 EXE。
- **操作**：6.14 [IPRTSP.EXE](release/CEProbe/IPRTSP.EXE) 已完成实车测试并归档 [PP01.TXT](reports/A4L/PP01.TXT)，无需重测。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next614;build_next614()"
python -X utf8 -u test_pair46.py --next614
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.13 定时重发 · 不再依赖 peerNA，NCM 打开后按时间重发 0x4301

6.12 实车 [PM01](reports/A4L/PM01.TXT) 中 `ncmPeer=1`、`ncmProbeSent=2`，但 `ncmPeerNa=0`，因此以 `ncmPeerNa>=1` 为条件的 0x4301 重发没有执行（`ncmStartRetry=0`）。6.13 [IPTIMER.EXE](release/CEProbe/IPTIMER.EXE) 改为：

- NCM 打开后约 1 秒额外发送一次 0x4301；
- 约 2 秒后（总计约 3 秒）再发送一次；
- 额外重发最多 2 次，总 0x4301 次数不超过 3；
- `ncmPeerNa>=1` 仍可提前触发第一次重发；
- NCM 阶段继续每约 500ms 读取 iAP2；新 `0x4300` 仍触发重发；
- 继续 mDNS/NS/Echo 探测。
- 本版仍不完成 TCP 握手、RTSP 或 AirPlay 服务端。

- **报告**：沿用 `ncmStartRetry` 等字段；`pair_check.py` 识别 6.13 报告。
- **文件**：[IPTIMER.EXE](release/CEProbe/IPTIMER.EXE) `7129088` 字节、SizeOfImage `0x6d1000`、SHA-256 `ACB0CE7B6107DE9B8BBF6D365957AB3F46E986DD671495279CCE389F139B0333`；[IPRUN613.EXE](.build/IPRUN613.EXE) `242688` 字节；[IPUSB613.DLL](.build/IPUSB613.DLL) `144896` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next613` 通过助手双地址、驱动双基址与端到端模拟；无 peerNA 条件下仍按定时器额外重发 2 次（`ncmStartRetry=2`、服务端共收到 3 次 0x4301）；6.12 驱动回归、报告回归 18 项、UI 冒烟通过。**尚未实车。**
- **操作**：将 [IPTIMER.EXE](release/CEProbe/IPTIMER.EXE) 和 [IPTIMER.TXT](release/CEProbe/IPTIMER.TXT) 放入 U 盘 `CEProbe`；目标报告 `PN01.TXT`。U 盘当前只保留该 EXE。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next613;build_next613()"
python -X utf8 -u test_pair46.py --next613
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.12 启动重发 · NCM 可达后重发 0x4301 并继续读取 iAP2

6.11 实车 [PL01](reports/A4L/PL01.TXT) 已确认 NCM OUT/IPv6 双向可达（`ncmPeerNa=1`、`ncmNs=1`、`ncmNa=1`），但 `ncmSyn=0`，手机仍未连接 TCP 7000。6.12 实车 [PM01](reports/A4L/PM01.TXT) 判为 **`POST_AUTH_AIRPLAY_OUT_NO_REPLY`**：`ncmPeer=1`、`ncmProbeSent=2`，但 `ncmPeerNa=0`、`ncmEchoReply=0`、`ncmStartRetry=0`；因为重发条件 `ncmPeerNa>=1` 未满足，6.12 的 0x4301 重发未执行。手机本轮仍无 NS/SYN，mDNS 查询 2 次均已回复。6.12 [IPRESEND.EXE](release/CEProbe/IPRESEND.EXE) 在保持 NCM 接口打开的同时：

- 首次 0x4301 已发送后，在收到对端 NA（`ncmPeerNa>=1`）时再发送一次 0x4301；
- NCM 阶段每约 500 毫秒尝试读取一次 iAP2 控制消息；
- 若读取到新的 `0x4300 CarPlayAvailability`，再发送 0x4301；
- 额外重发最多 2 次，总 0x4301 次数不超过 3 次；
- 继续 mDNS 公告/查询、NS→NA 与对端 NS/Echo 探测。
- 本版仍不完成 TCP 握手、RTSP 或 AirPlay 服务端。

- **报告**：新增 `ncmStartRetry`；`pair_check.py` 可识别 6.12 报告。
- **文件**：[IPRESEND.EXE](release/CEProbe/IPRESEND.EXE) `6886400` 字节、SizeOfImage `0x695000`、SHA-256 `5CEFE8AFA4971FD5ADC4EAFCA511EECD5B2CA9A031BF33063762AFD0427560CF`；[IPRUN612.EXE](.build/IPRUN612.EXE) `242688` 字节；[IPUSB612.DLL](.build/IPUSB612.DLL) `144896` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next612` 通过助手双地址、驱动双基址与端到端模拟；模拟首次 0x4301 + 对端 NA 触发 1 次重发（`ncmStartRetry=1`、服务端共收到 2 次 0x4301）；6.11 驱动回归、报告回归 18 项、UI 冒烟通过。**6.12 实车见 `PM01.TXT`：本轮没有 peerNA，重发未触发；下一步改为定时重发。**
- **操作**：将 [IPRESEND.EXE](release/CEProbe/IPRESEND.EXE) 和 [IPRESEND.TXT](release/CEProbe/IPRESEND.TXT) 放入 U 盘 `CEProbe`；目标报告 `PM01.TXT`。U 盘当前只保留该 EXE。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next612;build_next612()"
python -X utf8 -u test_pair46.py --next612
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.11 NA 长度修正 · 修正 ICMPv6 Neighbor Advertisement 后重测对端可达性

6.10 实车 [PK02](reports/A4L/PK02.TXT) 显示 NCM 收到手机 3 次目标 `fe80::2` 的 NS，程序也发送了 3 次 NA，但 `ncmPeerNa=0`、`ncmEchoReply=0`、`ncmSyn=0`，手机仍在重发 NS。核对 [ncm65.h](driver/iphone/ncm65.h) 发现 `ncm65_na()` 把 ICMPv6 NA 的 IPv6 payload length 写成 28、校验和按 28 计算、函数只返回 82 字节；正确值应为 ICMP 头 8 + target 16 + MAC option 8 = 32 字节，Ethernet 总帧长 86 字节。6.11 实车 [PL01](reports/A4L/PL01.TXT) 已回盘并判为 **`POST_AUTH_AIRPLAY_OUT_REACHABLE`**：`ncmOpen=1`、`ncmBlocks=6`、`ncmFrames=6`、`ncmNs=1`、`ncmNa=1`、`ncmPeer=1`、`ncmProbeSent=2`、`ncmPeerNa=1`、`ncmEchoReply=0`、`ncmSyn=0`、`ncmErr=0`；NA 修正生效，NCM OUT/IPv6 双向可达，但手机仍未连接 TCP 7000。6.11 [IPNAFIX.EXE](release/CEProbe/IPNAFIX.EXE) 修正：

- IPv6 payload length：`28 → 32`
- ICMPv6 校验和长度：`28 → 32`
- 返回帧长度：`82 → 86`
- 其余 6.10 功能（主动 mDNS、NS/Echo 探测、对端 NA/Echo Reply 统计）保持不变。
- 本版仍不完成 TCP 握手、RTSP 或 AirPlay 服务端。

- **报告**：沿用 6.10 字段；使用新前缀 `PL01.TXT`，避免与旧 4.0 `PK01.TXT` 冲突。
- **文件**：[IPNAFIX.EXE](release/CEProbe/IPNAFIX.EXE) `6643712` 字节、SizeOfImage `0x65a000`、SHA-256 `C18BEDBE5110E5C640BF182A2857BAE3FE17F224D3F8FCC60269065A80426D82`；[IPRUN611.EXE](.build/IPRUN611.EXE) `242688` 字节；[IPUSB611.DLL](.build/IPUSB611.DLL) `144896` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next611` 通过助手双地址、驱动双基址与端到端模拟；模拟器新增 NCM OUT 的 Ethernet/IPv6/ICMPv6 长度与校验和验证，确认 NA 为 32 字节 ICMP、86 字节帧；6.10 驱动回归、报告回归 18 项、UI 冒烟通过。**6.11 实车见 `PL01.TXT`：NCM 双向可达已确认，TCP 7000 仍未连接；下一步需在地址解析后重发 0x4301 并继续读取 iAP2。**
- **操作**：将 [IPNAFIX.EXE](release/CEProbe/IPNAFIX.EXE) 和 [IPNAFIX.TXT](release/CEProbe/IPNAFIX.TXT) 放入 U 盘 `CEProbe`；目标报告 `PL01.TXT`。U 盘当前只保留该 EXE。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next611;build_next611()"
python -X utf8 -u test_pair46.py --next611
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.10 NCM 可达性探测 · 主动 NS / ICMPv6 Echo 并统计对端回复

6.9 实车 [PJ01](reports/A4L/PJ01.TXT) 显示主动 3 次 mDNS 公告发送成功，但手机仍只查询 `_companion-link._tcp.local`，没有查询 AirPlay，也没有 NS/SYN。6.10 实车 [PK02](reports/A4L/PK02.TXT) 判为 **`POST_AUTH_AIRPLAY_OUT_NO_REPLY`**：`ncmOpen=1`、`ncmBlocks=7`、`ncmFrames=7`、`ncmNs=3`、`ncmNa=3`、`ncmSyn=0`、`ncmPeer=1`、`ncmProbeSent=2`、`ncmPeerNa=0`、`ncmEchoReply=0`。手机 3 次 NS 说明程序发出的 NA 未被接受；已定位 `ncm65_na()` 的 ICMPv6 NA 长度错误（28/82，应为 32/86），待 6.11 修正。6.10 [IPPING.EXE](release/CEProbe/IPPING.EXE) 在收到对端 IPv6 帧后：

- 记录对端 link-local IPv6 与 MAC（不写入报告）；
- 最多发送 2 组探测（间隔约 1 秒），每组包含：
  - 目标为对端的 ICMPv6 Neighbor Solicitation；
  - ICMPv6 Echo Request（id=0x1234、seq=1、载荷 `CEProbe!`）；
- 统计对端返回的 Neighbor Advertisement 与 Echo Reply；
- 继续 3 次主动 mDNS 公告、响应查询、回答 fe80::2 的 NS，并统计 TCP 7000 SYN。
- 本版不完成 TCP 握手、RTSP 或 AirPlay 服务端。

- **报告**：新增 `ncmPeer/ncmProbeSent/ncmPeerNa/ncmEchoReply`；`pair_check.py` 可判 `POST_AUTH_AIRPLAY_OUT_REACHABLE` / `OUT_NO_REPLY`。
- **文件**：[IPPING.EXE](release/CEProbe/IPPING.EXE) `6401024` 字节、SizeOfImage `0x61f000`、SHA-256 `DB5B2F0A39B5293A554A35B2C3108A84085531661F7558FD043DF8A36DD2EE59`；[IPRUN610.EXE](.build/IPRUN610.EXE) `242688` 字节；[IPUSB610.DLL](.build/IPUSB610.DLL) `144896` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next610` 通过助手双地址、驱动双基址与端到端模拟；模拟对端 NS/NA、Echo Reply、2 组探测（`ncmPeer=1`、`ncmProbeSent=2`、`ncmPeerNa=1`、`ncmEchoReply=1`）；6.9 驱动回归、报告回归 18 项、UI 冒烟通过。**6.10 实车见 `PK02.TXT`（PK01 为旧 4.0 报告）：NA 未被手机接受，根因是 NA 长度 28/82 应为 32/86。**
- **操作**：将 [IPPING.EXE](release/CEProbe/IPPING.EXE) 和 [IPPING.TXT](release/CEProbe/IPPING.TXT) 放入 U 盘 `CEProbe`；目标报告 `PK01.TXT`。U 盘当前只保留该 EXE。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next610;build_next610()"
python -X utf8 -u test_pair46.py --next610
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.9 主动 mDNS 公告 · 不等查询直接广播 AirPlay/RAOP

6.8 实车 [PI01](reports/A4L/PI01.TXT) 确认手机唯一 PTR 查询是 `_companion-link._tcp.local`（Apple Continuity），不是 `_airplay`/`_raop`/服务枚举；仍无 NS/SYN。6.9 实车 [PJ01](reports/A4L/PJ01.TXT) 已回盘：3 次主动公告发送成功（`ncmMdnsAnnounce=3`），但手机仍只查询 `_companion-link._tcp.local`（`ncmMdnsCompanion=1`、`ncmMdnsAirplay=0`、`ncmMdnsRaop=0`），仍无 NS/SYN（`ncmNs=0`、`ncmSyn=0`）。6.9 [IPANNOUN.EXE](release/CEProbe/IPANNOUN.EXE) 在 NCM 打开后、发送 0x4301 的同一轮流程中主动发送 3 次 mDNS 公告：

- NCM 打开后立即发送一次，之后约 1 秒、2 秒各一次；
- 目标 `ff02::fb` / Ethernet `33:33:00:00:00:fb` / UDP 5353，QR=1；
- 公告包含 `_airplay._tcp`、`_raop._tcp` 与 `_services._dns-sd._udp` 记录；
- 同时继续响应 mDNS 查询、处理 fe80::2 的 NS→NA、统计 TCP 7000 SYN。
- 本版不完成 TCP 握手、RTSP `/info` 或 AirPlay 服务端。

- **报告**：新增 `ncmMdnsAnnounce`；`pair_check.py` 在无 NS/SYN 但有公告时判 `POST_AUTH_AIRPLAY_MDNS_ANNOUNCED`。
- **文件**：[IPANNOUN.EXE](release/CEProbe/IPANNOUN.EXE) `6156800` 字节、SizeOfImage `0x5e3000`、SHA-256 `CBDCBAF827341AE2ED617683667FC0B4F47DECBF940B63BA4A582B033F0D03A9`；[IPRUN69.EXE](.build/IPRUN69.EXE) `240640` 字节；[IPUSB69.DLL](.build/IPUSB69.DLL) `143360` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next69` 通过助手双地址、驱动双基址与端到端模拟；无 mDNS 查询时仍主动发送 3 次公告，同时 NS→NA、TCP 7000 SYN 统计通过；6.8 驱动回归、报告回归 18 项、UI 冒烟通过。**6.9 实车见 `PJ01.TXT`：主动公告成功但手机仍未查询 AirPlay，需验证 NCM OUT 可达性并重新评估发现路径。**
- **操作**：将 [IPANNOUN.EXE](release/CEProbe/IPANNOUN.EXE) 和 [IPANNOUN.TXT](release/CEProbe/IPANNOUN.TXT) 放入 U 盘 `CEProbe`；目标报告 `PJ01.TXT`。U 盘当前只保留该 EXE。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next69;build_next69()"
python -X utf8 -u test_pair46.py --next69
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.8 服务枚举 · mDNS 查询名分类与服务类型应答

6.7 实车 [PH01](reports/A4L/PH01.TXT) 显示 NCM 上有 mDNS PTR 查询且程序已发送组播应答，但 `ncmMdnsAirplay=0`、`ncmMdnsRaop=0`、`ncmMdnsOtherName=1`，说明手机这次 PTR 查询的服务名不是 `_airplay` 或 `_raop`，仍无 NS/SYN。6.8 实车 [PI01](reports/A4L/PI01.TXT) 已回盘并判为 **`POST_AUTH_AIRPLAY_MDNS_REPLIED`**：查询名为 **`_companion-link._tcp.local`**（`ncmMdnsCompanion=1`、`ncmMdnsAirplay=0`、`ncmMdnsRaop=0`、`ncmMdnsServices=0`、`ncmMdnsCarplayCtrl=0`），程序发送了 1 次组播应答但未匹配该查询，仍无 NS/SYN。6.8 [IPSERV.EXE](release/CEProbe/IPSERV.EXE) 增加：

- mDNS 应答额外加入服务枚举记录：
  - `_services._dns-sd._udp.local` PTR → `_airplay._tcp.local`
  - `_services._dns-sd._udp.local` PTR → `_raop._tcp.local`
- 查询名分类新增：
  - `_services._dns-sd._udp.local`
  - `_carplay-ctrl._tcp.local`
  - `_companion-link._tcp.local`
  - 其它查询名长度与 32 位 FNV-1a 哈希
- 继续发送 `_airplay._tcp`、`_raop._tcp` 的 PTR/SRV/TXT/AAAA，继续 NS→NA 与 TCP 7000 SYN 统计。
- 本版不完成 TCP 握手、RTSP 或 AirPlay 服务端。

- **报告**：新增 `ncmMdnsServices/ncmMdnsCarplayCtrl/ncmMdnsCompanion/ncmMdnsNameLen/ncmMdnsNameHash`。
- **文件**：[IPSERV.EXE](release/CEProbe/IPSERV.EXE) `5916160` 字节、SizeOfImage `0x5a8000`、SHA-256 `1AB3025B3740A3FB4ADDB9E0DA0C86ECF6EA19471198DBA3D536AA8B67C74B6F`；[IPRUN68.EXE](.build/IPRUN68.EXE) `240640` 字节；[IPUSB68.DLL](.build/IPUSB68.DLL) `143360` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next68` 通过助手双地址、驱动双基址与端到端模拟；模拟 NCM 读取到 5 个数据块（服务枚举、carplay-ctrl、companion-link 三个 PTR 查询、NS、TCP SYN），回复 3 次组播 mDNS、1 次 NA、1 个 SYN；6.7 驱动回归、报告回归 18 项、UI 冒烟通过。**6.8 实车见 `PI01.TXT`：查询名为 `_companion-link._tcp.local`，尚未触发 NS/SYN；下一步需发送主动 mDNS 公告。**
- **操作**：将 [IPSERV.EXE](release/CEProbe/IPSERV.EXE) 和 [IPSERV.TXT](release/CEProbe/IPSERV.TXT) 放入 U 盘 `CEProbe`；目标报告 `PI01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next68;build_next68()"
python -X utf8 -u test_pair46.py --next68
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.7 组播 Bonjour · 标准 mDNS 应答与 AirPlay/RAOP 服务记录

6.6 实车 [PG01](reports/A4L/PG01.TXT) 已确认 NCM 上是 mDNS 流量（`ncmMdns=4`、`ncmMdnsQuery=1`、`ncmMdnsReply=1`），但单播 `_airplay` 应答没有让手机继续到 NS/SYN（`ncmNs=0`、`ncmSyn=0`）；额外 6.5 二跑 [PF02](reports/A4L/PF02.TXT) 也显示 9 个 IPv6 帧仍无 NS/SYN。6.7 实车 [PH01](reports/A4L/PH01.TXT) 已回盘并判为 **`POST_AUTH_AIRPLAY_MDNS_REPLIED`**：`ncmMdns=4`、`ncmMdnsQuery=1`、`ncmMdnsReply=1`，但 `ncmMdnsAirplay=0`、`ncmMdnsRaop=0`、`ncmMdnsOtherName=1`、`ncmMdnsPtrQ=1`，仍无 NS/SYN；说明手机本次 PTR 查询的服务名不是 `_airplay` 或 `_raop`。6.7 [IPBONJ.EXE](release/CEProbe/IPBONJ.EXE) 改为：

- 标准 IPv6 mDNS 组播应答：目标 `ff02::fb`、Ethernet `33:33:00:00:00:fb`、UDP 5353；
- 同时广告 `_airplay._tcp.local` 和 `_raop._tcp.local`：
  - `_airplay`：PTR → `CEProbe._airplay._tcp.local`，SRV → `ceprobe.local:7000`，TXT，AAAA → `fe80::2`
  - `_raop`：PTR → `020000000002@CEProbe._raop._tcp.local`，SRV → `ceprobe.local:7000`，TXT，AAAA → `fe80::2`
- 解析 DNS 查询问题并统计服务名类别（airplay/raop/other）与查询类型（PTR/SRV/TXT/AAAA/other）；
- 继续 NS→NA 与 TCP 7000 SYN 统计。本版仍不完成 TCP 握手、RTSP 或 AirPlay 服务端。

- **报告**：新增 `ncmMdnsAirplay/ncmMdnsRaop/ncmMdnsOtherName/ncmMdnsPtrQ/ncmMdnsSrvQ/ncmMdnsTxtQ/ncmMdnsAaaaQ/ncmMdnsOtherQ`。
- **文件**：[IPBONJ.EXE](release/CEProbe/IPBONJ.EXE) `5675008` 字节、SizeOfImage `0x56e000`、SHA-256 `3C7E1A01D3F96570AD1131EF14FF0FDBDE3DBBFAB288A67172DD7F97D895E858`；[IPRUN67.EXE](.build/IPRUN67.EXE) `239616` 字节；[IPUSB67.DLL](.build/IPUSB67.DLL) `142848` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next67` 通过助手双地址、驱动双基址与端到端模拟；模拟 NCM 读取到 4 个数据块（airplay PTR 查询、raop SRV 查询、NS、TCP SYN），回复 2 次组播 mDNS、1 次 NA，记录 1 个 airplay 查询、1 个 raop 查询；6.6 驱动回归、报告回归 18 项、UI 冒烟通过。**6.7 实车见 `PH01.TXT`：已发组播应答，但查询名不是 `_airplay`/`_raop`，尚未触发 NS/SYN。**
- **操作**：将 [IPBONJ.EXE](release/CEProbe/IPBONJ.EXE) 和 [IPBONJ.TXT](release/CEProbe/IPBONJ.TXT) 放入 U 盘 `CEProbe`，保留 `offline-mfi` 身份文件；目标报告 `PH01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next67;build_next67()"
python -X utf8 -u test_pair46.py --next67
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.6 mDNS 应答 · IPv6 帧分类与 AirPlay 服务广告

6.5 实车 [PF01](reports/A4L/PF01.TXT) 已确认 NCM 接口成功打开并收到 5 个 IPv6 帧（`ncmOpen=1`、`ncmBlocks=5`、`ncmFrames=5`、`ncmErr=0`），但没有目标 `fe80::2` 的 NS，也没有 TCP 7000 SYN（`ncmNs=0`、`ncmSyn=0`）。6.6 实车 [PG01](reports/A4L/PG01.TXT) 已回盘并判为 **`POST_AUTH_AIRPLAY_MDNS_REPLIED`**：`ncmMdns=4`、`ncmMdnsQuery=1`、`ncmMdnsReply=1`、`ncmNs=0`、`ncmNa=0`、`ncmSyn=0`、`ncmErr=0`；确认 NCM 上是 mDNS 流量，程序已发送一次单播应答，但手机尚未继续到 NS/SYN。另 [PF02](reports/A4L/PF02.TXT) 为 6.5 二跑，9 个 IPv6 帧仍无 NS/SYN。6.6 [IPMDNS.EXE](release/CEProbe/IPMDNS.EXE) 在 NCM 阶段增加：

- IPv6 帧分类统计：ICMPv6、UDP、TCP、非 7000 SYN 的 TCP、其它 UDP；
- 对 UDP 5353 的 mDNS 查询发送单播应答，广告 `_airplay._tcp.local`：
  - PTR → `CEProbe._airplay._tcp.local`
  - SRV → `ceprobe.local:7000`（priority 0、weight 0）
  - TXT → `deviceid=02:00:00:00:00:02`、`features=0x5A7FFFF7,0x1E`、`flags=0x4`、`model=CEProbe`、`srcvers=3.3`、`protovers=1.1`、`pi`、测试 `pk`
  - AAAA → `fe80::2`
- 继续回答 fe80::2 的 IPv6 Neighbor Solicitation，并统计 TCP 7000 SYN。
- 本版不完成 TCP 握手、RTSP `/info` 或完整的 AirPlay 服务端；mDNS 使用占位测试公钥和端点。

- **报告**：新增 `ncmMdns/ncmMdnsQuery/ncmMdnsReply/ncmUdpOther/ncmTcpOther/ncmIcmpOther`；`pair_check.py` 可判 `POST_AUTH_AIRPLAY_MDNS_REPLIED`、`POST_AUTH_AIRPLAY_MDNS_QUERY` 等。
- **文件**：[IPMDNS.EXE](release/CEProbe/IPMDNS.EXE) `5433344` 字节、SizeOfImage `0x533000`、SHA-256 `5EB6DF13B3EA37FBADD900BD120777C05C36900A7AFE0B3F33C4BFC773996C80`；[IPRUN66.EXE](.build/IPRUN66.EXE) `237056` 字节；[IPUSB66.DLL](.build/IPUSB66.DLL) `141312` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next66` 通过助手双地址、驱动双基址与端到端模拟；模拟 NCM 读取到 3 个数据块（mDNS 查询、NS、TCP SYN），回复 1 次 mDNS、1 次 NA，并统计到 1 个 SYN；6.5 驱动回归、报告回归 18 项、UI 冒烟通过。**6.6 实车见 `PG01.TXT`：已回复 mDNS，尚未触发 NS/SYN；下一步需改为组播并补全记录。**
- **操作**：将 [IPMDNS.EXE](release/CEProbe/IPMDNS.EXE) 和 [IPMDNS.TXT](release/CEProbe/IPMDNS.TXT) 放入 U 盘 `CEProbe`，保留 `offline-mfi` 身份文件；目标报告 `PG01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next66;build_next66()"
python -X utf8 -u test_pair46.py --next66
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.5 NCM 网络探测 · IPv6 邻居应答与 AirPlay TCP SYN 记录

6.4 实车 [PE01](reports/A4L/PE01.TXT) 已确认 `0x4301 CarPlayStartSession` 发送成功（`startResult=1`、`startLen=129`、`startIO=0`），随后收到 `0x4155 CallStateUpdate`，控制链路未断。6.5 实车 [PF01](reports/A4L/PF01.TXT) 已回盘并判为 **`POST_AUTH_AIRPLAY_NCM_IDLE`**：`startResult=1`、`ncmOpen=1`、`ncmBlocks=5`、`ncmFrames=5`、`ncmNs=0`、`ncmNa=0`、`ncmSyn=0`、`ncmErr=0`；NCM 已打开并读到 IPv6 帧，但未观察到 fe80::2 的 NS 或 TCP 7000 SYN。6.5 [IPNET65.EXE](release/CEProbe/IPNET65.EXE) 在发送 0x4301 后继续：

- 打开配置 5 的第二个 NCM 数据接口（接口 5，alt 1，IN `0x88` / OUT `0x06`）；
- 在约 6 秒内读取 NCM 数据块，解析 Ethernet/IPv6；
- 对目标为 `fe80::2` 的 ICMPv6 Neighbor Solicitation 回复 Neighbor Advertisement（本地 MAC `02:00:00:00:00:02`）；
- 统计发往 TCP 7000 的 SYN。
- 本版**不完成 TCP 三次握手，不实现 RTSP/AirPlay 服务端**；`ncmSyn>0` 只代表看到了手机的连接尝试。

- **报告**：新增 `ncmOpen/ncmBlocks/ncmFrames/ncmNs/ncmNa/ncmSyn/ncmMs/ncmErr`；`pair_check.py` 可判 `POST_AUTH_AIRPLAY_TCP_SYN_SEEN`、`POST_AUTH_AIRPLAY_NDP_READY`、`POST_AUTH_AIRPLAY_NCM_IDLE`、`POST_AUTH_AIRPLAY_NCM_FAILED` 等。
- **文件**：[IPNET65.EXE](release/CEProbe/IPNET65.EXE) `5194240` 字节、SizeOfImage `0x4f8000`、SHA-256 `FF9AAAACF61D5E09780ECEB9A2B920C20BA0AAEE18BAE4C3E4341DA2D773097C`；[IPRUN65.EXE](.build/IPRUN65.EXE) `235008` 字节；[IPUSB65.DLL](.build/IPUSB65.DLL) `139264` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next65` 通过助手双地址、驱动双基址与端到端模拟；模拟 NCM 读取到 2 个数据块、1 个 NS、1 个 NA、1 个 TCP SYN；6.4 驱动回归、报告回归 18 项、UI 冒烟通过。**6.5 实车见 `PF01.TXT`：NCM 收到 5 个 IPv6 帧，但未见 NS/SYN；下一步需判别帧类型并补 mDNS/Bonjour。**
- **操作**：将 [IPNET65.EXE](release/CEProbe/IPNET65.EXE) 和 [IPNET65.TXT](release/CEProbe/IPNET65.TXT) 放入 U 盘 `CEProbe`，保留 `offline-mfi` 身份文件；目标报告 `PF01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next65;build_next65()"
python -X utf8 -u test_pair46.py --next65
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.4 启动探测 · 发送 0x4301 CarPlayStartSession（控制面，占位 AirPlay 端点）

6.3 实车 [PD01](reports/A4L/PD01.TXT) 已确认 wired CarPlay 可用（`availWired=1`、`availIdLen=24`），并在 `0x5001`×3、`0xAE01`×2、`0x4158` 后收到 `0x4300`（75 字节）。6.4 实车 [PE01](reports/A4L/PE01.TXT) 已回盘并判为 **`POST_AUTH_CARPLAY_START_SENT`**：`startResult=1`、`startLen=129`、`startMs=3636`、`startIO=0`、`startSeqCount=1`，发送后收到一条 `0x4155 CallStateUpdate`（11 字节），未检测到断链；认证、识别、电源/订阅、可用性和清理均正常。6.4 [IPSTART.EXE](release/CEProbe/IPSTART.EXE) 在 availability 为 1 后发送一次 `0x4301 CarPlayStartSession`，随后约 2.5 秒内最多读取 4 条消息并记录序列。**本版使用占位 AirPlay 端点**（IPv6 `fe80::2`、端口 `7000`、设备 ID `02:00:00:00:00:02`、RFC 8032 测试 Ed25519 公钥、`sourceVersion=3.3`）；没有本机 NCM/IPv6 网络栈或 AirPlay 接收端，手机可能尝试连接该端点而超时，不会产生 CarPlay 画面。

- **报告**：新增 `startResult/startLen/startMs/startIO/startSeqCount/startMsg0..3`。`pair_check.py` 在 startResult=1 时判 `POST_AUTH_CARPLAY_START_SENT`；发送失败判 `POST_AUTH_START_FAILED`。
- **文件**：[IPSTART.EXE](release/CEProbe/IPSTART.EXE) `4956160` 字节、SizeOfImage `0x4be000`、SHA-256 `F0DC25F68977E9766102311BE7C33419065EC2CC4ED34094D0366A17FE3C6C06`；[IPRUN64.EXE](.build/IPRUN64.EXE) `231424` 字节；[IPUSB64.DLL](.build/IPUSB64.DLL) `136192` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next64` 通过助手双地址、驱动双基址（含发送 0x4301、占位端点长度 129 字节、启动后读取序列）和端到端模拟；6.3 驱动回归、报告回归 18 项、UI 冒烟通过。**6.4 实车见 `PE01.TXT`：0x4301 已发送；无真实 AirPlay 接收端，不产生画面。**
- **操作**：将 [IPSTART.EXE](release/CEProbe/IPSTART.EXE) 和 [IPSTART.TXT](release/CEProbe/IPSTART.TXT) 放入 U 盘 `CEProbe`，保留 `offline-mfi` 身份文件；目标报告 `PE01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next64;build_next64()"
python -X utf8 -u test_pair46.py --next64
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.3 多消息跟踪 · 认证识别后持续读取并等待 CarPlayAvailability

6.2 实车 [PC01](reports/A4L/PC01.TXT) 已确认认证、识别、`PowerSourceUpdate` 和五条订阅成功（`powerResult=1`、`subSent=5`、`subIO=0`），但识别接受后的第一条消息是 `0x5001 NowPlayingUpdate`（55 字节）；6.2 只读一条后续消息，因此 `availWired=2`、未在当前单条窗口看到 0x4300。6.3 实车 [PD01](reports/A4L/PD01.TXT) 已回盘并判为 **`POST_AUTH_CARPLAY_AVAILABLE`**：`availWired=1`、`availIdLen=24`、`postSeqCount=7`，消息序列为 `0x5001`×3、`0xAE01`×2、`0x4158`、`0x4300`（75 字节）；电源/订阅成功，认证、识别和清理正常。6.3 [IPTRACE.EXE](release/CEProbe/IPTRACE.EXE) 改为：

- 识别接受并发送电源/订阅后，约 3.5 秒内最多读取 8 条控制消息；
- 记录 `postSeqCount`、`postLastKind/postLastLen` 和 `postMsg0..7` 的类别/长度；
- 遇到 `0x5001` 等推送继续等待，遇到 `0x4300` 并解析到 wired group 后停止；
- 报告仍给出 `availWired/availIdLen`。本版不发送 `0x4301`。

- **文件**：[IPTRACE.EXE](release/CEProbe/IPTRACE.EXE) `4723712` 字节、SizeOfImage `0x485000`、SHA-256 `9B6E0A82F58DF4F45E2D156EA3165611C371F5850ED650AA04D6C01C67A36797`；[IPRUN63.EXE](.build/IPRUN63.EXE) `229376` 字节；[IPUSB63.DLL](.build/IPUSB63.DLL) `135168` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next63` 通过助手双地址、驱动双基址（含 `0x5001` 后继续读取到 `0x4300` 的序列测试）和端到端模拟；6.2 驱动回归、报告回归 18 项、UI 冒烟通过。**6.3 实车见 `PD01.TXT`：wired CarPlay 可用；下一步需发送 0x4301。**
- **操作**：将 [IPTRACE.EXE](release/CEProbe/IPTRACE.EXE) 和 [IPTRACE.TXT](release/CEProbe/IPTRACE.TXT) 放入 U 盘 `CEProbe`，保留 `offline-mfi` 身份文件；目标报告 `PD01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next63;build_next63()"
python -X utf8 -u test_pair46.py --next63
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.2 电源与订阅 · 解析 CarPlayAvailability，准备启动会话

6.1 实车 [PB01](reports/A4L/PB01.TXT) 已确认：认证通过、识别被接受（`0x1D02`），随后收到 75 字节 `0x4300 CarPlayAvailability`。6.2 实车 [PC01](reports/A4L/PC01.TXT) 显示认证、识别、PowerSourceUpdate 和五条订阅均已发送成功（`powerResult=1`、`subSent=5`、`subIO=0`），但识别接受后的首条消息是 `0x5001 NowPlayingUpdate`（55 字节）；本版只读一条后续消息，因此 `availWired=2`（本次未在单条窗口中找到 wired availability 组，不代表 CarPlay 不可用）。6.2 [IPAVAIL.EXE](release/CEProbe/IPAVAIL.EXE) 在识别接受后继续：

- 发送 `0xAE03 PowerSourceUpdate`（参考 DiPlay 默认值 2400 mA、charging=1）；
- 发送五条订阅：`0x5000 StartNowPlayingUpdates`、`0x5200 StartRouteGuidanceUpdates`、`0xAE00 StartPowerUpdates`、`0x4157 StartCommunicationsUpdates`、`0x4154 StartCallStateUpdates`；
- 解析 `0x4300` 的 group 0 wired 组，记录 `available` 和不保存内容的 identifier 长度；
- 报告新增 `powerResult/subSent/subIO/availWired/availIdLen`，`pair_check.py` 对完整流程判 `POST_AUTH_CARPLAY_AVAILABLE` 或 `POST_AUTH_CARPLAY_UNAVAILABLE`。
- 本版不发送 `0x4301 CarPlayStartSession`；启动会话仍需要本机 AirPlay 端点参数。

- **文件**：[IPAVAIL.EXE](release/CEProbe/IPAVAIL.EXE) `4494336` 字节、SizeOfImage `0x44d000`、SHA-256 `BA7FE91DE9AE28491E87D08AB2260DCA27112B3990A995C938BA801866651B87`；[IPRUN62.EXE](.build/IPRUN62.EXE) `229376` 字节；[IPUSB62.DLL](.build/IPUSB62.DLL) `135168` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next62` 通过助手双地址、驱动双基址（含电源/订阅发送、可用性结构解析）和端到端模拟；6.1 驱动回归、报告回归 18 项、UI 冒烟通过。**6.2 实车见 `PC01.TXT`：电源/订阅成功，单条后续消息为 0x5001；下一步需多消息读取 0x4300。**
- **操作**：将 [IPAVAIL.EXE](release/CEProbe/IPAVAIL.EXE) 和 [IPAVAIL.TXT](release/CEProbe/IPAVAIL.TXT) 放入 U 盘 `CEProbe`，保留 `offline-mfi` 身份文件；目标报告 `PC01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next62;build_next62()"
python -X utf8 -u test_pair46.py --next62
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.1 识别字段修正 · 对齐 DiPlay identificationInformation 并解析拒绝字段

6.0 实车 [PA01](reports/A4L/PA01.TXT) 已确认认证成功、手机发送 `0x1D00 StartIdentification`，但程序回复 `0x1D01` 后收到 `0x1D03 IdentificationRejected`（`postIdLen=10`，只带回一个空参数）。6.1 实车 [PB01](reports/A4L/PB01.TXT) 已回盘并判为 **`POST_AUTH_IDENT_ACCEPTED`**：`authResult=1`、`postResult=1`、`postStart=1`、`postIdResult=1`、`postIdKind=7426`（`0x1D02`）、`postAfterKind=17152`（`0x4300 CarPlayAvailability`）、`postAfterLen=75`、`postMs=378`、`postRejectMask=0`；认证、识别和可用性通知均通过，清理正常。6.1 [IPNEXT61.EXE](release/CEProbe/IPNEXT61.EXE) 做两件事：

1. **拒绝字段解析**：[post60.h](driver/iphone/post60.h) 在 `NEXT61` 下解析 `0x1D03` 参数 TLV，报告新增 `postRejectMask`/`postRejectOther`，可直接看出被回绝的是字段 6（`MessagesSentByAccessory`）还是字段 7（`MessagesReceivedFromDevice`）。
2. **识别信息对齐 DiPlay**：按 DiPlay 有线 `identificationInformation()` 默认值构造字段 6/7 的完整消息列表，字段 8=2、字段 9=20，加入字段 10 的 ExternalAccessoryProtocol 组，并在 USBHostTransport 组（16）加入接口号字段 3（当前填 5）和空字段 4。

- **报告**：6.1 版本报告 `PB01.TXT`；字段沿用 6.0，并新增拒绝位图。`pair_check.py` 对明确只回绝字段 6/7 的报告判为 `POST_AUTH_IDENT_REJECTED_FIELD6`/`POST_AUTH_IDENT_REJECTED_FIELD7`，否则为 `POST_AUTH_IDENT_REJECTED`。
- **文件**：[IPNEXT61.EXE](release/CEProbe/IPNEXT61.EXE) `4263424` 字节、SizeOfImage `0x415000`、SHA-256 `C54586EBA121A560299444A113C24FE36A8D039EB6EAE3CE383FFCF129F9ED7D`；[IPRUN61.EXE](.build/IPRUN61.EXE) `227328` 字节；[IPUSB61.DLL](.build/IPUSB61.DLL) `133632` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next61` 通过助手双地址、驱动双基址（含 Start 应答、主动识别、字段 6 拒绝解析、认证后其他消息）和端到端模拟；6.0 驱动回归、报告回归 18 项和 UI 冒烟通过。**6.1 实车已通过认证与识别，见 `PB01.TXT`；当前尚无待测新版。**
- **操作**：将 [IPNEXT61.EXE](release/CEProbe/IPNEXT61.EXE) 和 [IPNEXT61.TXT](release/CEProbe/IPNEXT61.TXT) 放入 U 盘 `CEProbe`，保留 `offline-mfi` 身份文件；目标报告 `PB01.TXT`。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next61;build_next61()"
python -X utf8 -u test_pair46.py --next61
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 6.0 认证后识别 · v1 认证成功后处理 StartIdentification 并观察后续消息

5.9 实车 [DA01](reports/A4L/DA01.TXT) 已完成 MFi 认证（AA05），但按设计停在认证结束。6.0 [IPNEXT.EXE](release/CEProbe/IPNEXT.EXE) 在 AA05 后继续：[post60.h](driver/iphone/post60.h) 等待手机后续控制消息，收到 `0x1D00 StartIdentification` 时回复 `0x1D01 IdentificationInformation`；若约 1.5 秒内没有收到 StartIdentification，则主动发送一次 0x1D01。随后等待 `0x1D02 IdentificationAccepted` 或 `0x1D03 IdentificationRejected`；识别接受后再观察约 1.5 秒，记录下一条控制消息类别和长度。本版不发送电源状态、订阅消息或 `0x4301 CarPlayStartSession`。**6.0 实车 [PA01](reports/A4L/PA01.TXT) 已回盘：认证成功并收到手机 StartIdentification，程序回复识别信息后收到 `0x1D03 IdentificationRejected`（`postIdResult=2`、`postIdKind=7427`、`postIdLen=10`、`postMs=30`）。当前停在识别被回绝，未启动 CarPlay。**

- **实现**：[auth55.h](driver/iphone/auth55.h) 在收到 AA05 后保留同一链路状态；[post60.h](driver/iphone/post60.h) 延续认证链路序号，完成 StartIdentification 响应、主动识别信息、识别接受/回绝与后续消息观察；[ktls48.h](driver/iphone/ktls48.h) 在认证成功且 `NEXT60` 启用时调用；[live.h](driver/iphone/live.h)、[watch20.h](driver/iphone/watch20.h)、[screen12.h](driver/iphone/screen12.h) 增加 6.0 报告字段和界面分支。身份预载沿用 5.9 的启动前读取路径。
- **报告**：新增 `postResult/postStart/postKind/postLen/postIdResult/postIdKind/postIdLen/postAfterKind/postAfterLen/postMs/postIO`；[pair_check.py](driver/iphone/pair_check.py) 对 6.0 报告校验认证与识别结果，识别接受时判 `POST_AUTH_IDENT_ACCEPTED`。
- **文件**：[IPNEXT.EXE](release/CEProbe/IPNEXT.EXE) `4035584` 字节、SizeOfImage `0x3dd000`、SHA-256 `5D4374C1187AAA3137C2845AD6EDB413805509F7C1FFFA7DFC8F662E1B8FAC5D`；[IPRUN60.EXE](.build/IPRUN60.EXE) `226816` 字节；[IPUSB60.DLL](.build/IPUSB60.DLL) `133120` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --next60` 通过助手双地址、驱动双基址与端到端模拟，覆盖 StartIdentification 应答、主动识别、识别回绝和认证后其他消息；报告回归 18 项、UI 冒烟和 5.9 驱动回归通过。**6.0 实车结果见 `PA01.TXT`：识别被回绝；无待测新版。**
- **操作**：将 [IPNEXT.EXE](release/CEProbe/IPNEXT.EXE) 和 [IPNEXT.TXT](release/CEProbe/IPNEXT.TXT) 放入 U 盘 `CEProbe`，保留 `offline-mfi` 身份文件；目标报告 `PA01.TXT`。说明见 [IPNEXT.TXT](release/CEProbe/IPNEXT.TXT)。

~~~powershell
python -X utf8 -c "from build_pair46 import build_next60;build_next60()"
python -X utf8 -u test_pair46.py --next60
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

## 5.9 真机认证版 · v1 控制会话收到 AA00 后直接完成 MFi 认证

[5.8 实车 V101](reports/A4L/V101.TXT) 已确认：控制会话 v1 同步成功，iPhone 首条消息为 6 字节 `0xAA00` 配件证书请求，本版此前没有回复。5.9 [IPDAUTH.EXE](release/CEProbe/IPDAUTH.EXE) 沿用配对、CarKit TLS 和 v1 同步，但把认证入口提前到同步之后：不再等待设备识别，直接处理 `0xAA00 -> 0xAA01`（证书）、`0xAA02 -> 0xAA03`（P-256 签名），并等待 `0xAA04/0xAA05`。收到 AA05 后即结束，不发送设备说明、电源订阅或 CarPlay 启动请求。**5.9 实车报告 [DA01](reports/A4L/DA01.TXT) 已回盘，判为 `MFI_AUTH_ACCEPTED`：`authResult=1`、`cert=558`、`challenge=32`、`signature=64`、`turns=2`、`authMs=93`；配对、CarKit TLS 1.2、v1 同步和认证交换均通过，清理正常。**

- **身份预载**：[screen12.h](driver/iphone/screen12.h) 在助手初始扫描、U 盘仍插入时调用 [prep46.h](probe/prep46.h) 的 `prep59_auth_early()`，从 `CEProbe\offline-mfi\identity.pk8` 和 `certificate.p7b` 读取身份；预生成 RSA 密钥前保留认证字段，结束时随 `Pair46Pre` 清零。修复了 5.5 拔盘后才读身份导致回落到空列表的问题。
- **协议入口**：[isyn49.h](driver/iphone/isyn49.h) 在 v1 下提议 `SYN49_CONTROL=1` 并初始化认证链路序号；[ktls48.h](driver/iphone/ktls48.h) 在同步成功后直接调用 [auth55.h](driver/iphone/auth55.h)，由 `auth55` 读取首条 `0xAA00` 并完成后续交换；[mfi55.h](driver/iphone/mfi55.h) 提供已有身份解析与签名。
- **报告**：`authResult=1` 表示收到 AA05；2/4/5/6/7/8/9 分别表示 AA04、超时、格式、收发、停止、缺身份、签名失败。报告保留 `cert/challenge/signature/turns/authIo/authErr/authMs`。`pair_check.py` 对 5.9 报告校验同步、`controlVer=1` 和认证结果后判为 `MFI_AUTH_ACCEPTED`；离线 LAB 报告仍单独判读，不能混入实车报告。
- **文件**：[IPDAUTH.EXE](release/CEProbe/IPDAUTH.EXE)（`3806720` 字节，SizeOfImage `0x3a5000`，SHA-256 `D920F524DB3AB069FE6C93A66E34FB41C93FA6EE97ADF68331094F7960597AAF`）；[IPRUN59.EXE](.build/IPRUN59.EXE) `224256` 字节；[IPUSB59.DLL](.build/IPUSB59.DLL) `131072` 字节，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入。两次构建逐字节一致。
- **验证**：`python -X utf8 -u test_pair46.py --v1auth59` 通过助手双地址、驱动双基址和端到端模拟，覆盖 AA00/AA01 证书、AA02/AA03 签名校验、AA05、AA04、超时、证书后静默和 20 字节非法挑战；5.8 全量回归、5.5 驱动回归、报告回归 18 项和 UI 冒烟通过。**5.9 实车已通过，见 `DA01.TXT`；默认不再重跑。**

~~~powershell
python -X utf8 -c "from build_pair46 import build_v1auth59;build_v1auth59()"
python -X utf8 -u test_pair46.py --v1auth59
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
~~~

目标报告 `DA01.TXT`；操作步骤和认证字段见 [IPDAUTH.TXT](release/CEProbe/IPDAUTH.TXT)。

## 5.9 离线自检 V1LAB59（辅助验证）

**2026-12-16 更新。** V1LAB59 是独立的离线验签与报告一致性自检，不是手机认证程序。5.9 真机认证版见上一节 [IPDAUTH](release/CEProbe/IPDAUTH.EXE)；最新实车结果是 [5.9 DA01](reports/A4L/DA01.TXT)，判为 `MFI_AUTH_ACCEPTED`（v1 同步、证书/挑战签名交换均通过）。

| 项目 | 已完成 | 限制 |
|---|---|---|
| [V1LAB59.EXE](release/CEProbe/V1LAB59.EXE) 和 [说明](release/CEProbe/V1LAB59.TXT) | 仅本地构建及 ARM 模拟，重复构建字节一致 | 未写盘，未在车机实测。无需上车 |
| [实验报告判读](driver/iphone/lab59_check.py) | 只解析专用的 LB 系列离线报告 | 不接受手机实测报告；LAB 报告不会被识别为认证成功 |

### 离线自检范围

V1LAB59 使用过期合成样本，不接手机、不读外部身份、不生成手机认证签名。5.9 真机认证版使用独立的 `V1AUTH59` 宏和 `IPDAUTH` 程序，入口在上一节。离线自检结果不能替代实车认证结论。

- U 盘的 IPVONE.EXE、IPVONE.TXT 和 V101.TXT 与本地对应文件校验一致。V1LAB59 自检批次未改 5.8 二进制、未部署；5.8 端到端模拟通过。
- [实车判读器](driver/iphone/pair_check.py)对混入离线字段的报告返回 `MIXED_REPORT`。5.8 的同步、控制和识别计数须齐全，出现额外认证结果或异常列时不采信。详情只统计首条消息及未分类的额外字节。V101 为 1 帧，额外字节为 0。
- [离线判读器](driver/iphone/lab59_check.py)要求验签阶段与各用例计时之和不超过总耗时。[报告回归](driver/iphone/test_pair_reports.py) 18 项及 UI 冒烟通过，含旧版实车记录、实验字段混入及异常计数检查。

### 测试范围

- [离线自检](probe/lab59.c) 用独立宏 `V1LAB59` 编译。程序只有一个 WinCE ARM EXE，未使用 USB 驱动、换盘助手、设备匹配规则、网络连接或配件身份文件。只新建并回读自己的 `LB01.TXT`，重名顺延。不会生成 `DA01.TXT`。
- [固定样本](probe/fixture59.h) 含过期的合成自签证书、公钥及测试向量，不含私钥。电脑端独立核对样本，ARM 端检查分块完整性、重复块、改坏的块、有效签名和被改坏的签名。没有签名或向手机发送消息的能力。
- 程序对 14 组预设的统计数据做一致性检查，覆盖模拟接受、拒绝、超时、缺样本、异常长度、签名错误、读失败、停止和几种后续观察。报告开头固定标明 `labOnly=1 phone=0 liveAuth=0 transport=0`。每组的 `authResult` 等字段描述合成用例，`authMs` 记录本地判读用时。`LAB_SELFTEST_ONLY` 只表示自检符合预期。
- [ARM 测试](test_lab59.py) 在两个地址各通过 14 个场景，覆盖 WinCE API 调用限制、拒绝运行、路径不符、报告重名、写盘错误、回读不符、错误签名、错误样本和错误摘要。固定数据的分块测试与 iAP2 链路传输是独立测试。V1LAB59 自检不包含真机身份预载、手机认证消息收发或认证后的消息观察；这些由 5.9 IPDAUTH 实现。
- 上轮 5.8 驱动模拟在两个地址各通过 12 项初始、12 项切换后状态和 90 个场景。5.5–5.8 的程序、助手、驱动、说明及四份实车报告共 20 个文件的 SHA-256 与本轮修改前一致。

### 本地复现

在项目根目录执行。构建仅用本地已校验的 BearSSL 源码包，不下载外部文件。测试在内存模拟文件系统中完成，主机真实报告目录保持独立。

~~~powershell
python -X utf8 build_lab59.py
python -X utf8 -u test_lab59.py
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 simulator.py --test
python -X utf8 driver/iphone/pair_check.py reports/A4L/V101.TXT --details
python -X utf8 -u test_pair46.py --v158 --end-to-end-only
~~~

去掉最后一行的 `--end-to-end-only` 可执行 5.8 全套模拟。后续以[开发交接](HANDOFF.md)为准。

## 5.8 控制会话 v1 首条消息对照

**[5.7 实车报告 PW01](reports/A4L/PW01.TXT) 已归档。** 配对、CarKit 加密和 iAP2 同步成功。控制会话 v2 下，178 字节设备说明在 24 毫秒后收到 10 字节拒绝。去掉 6 字节消息头和 4 字节字段头后没有剩余数据，手机只指出字段 6，未列任何具体消息。与 [5.6 明确列出五项的拒绝](reports/A4L/LC01.TXT) 不同。电量编解码自检通过，没有向手机订阅电量。取消识别本地发送成功，两路连接关闭、接口复原和清理正常。两次 USB 模式记录一致，无法据此判断热点页面会影响设备识别。

[R32 资料第 21.1、22.2 和 54.3.2 节](https://www.scribd.com/document/863231068/Accessory-Interface-Specification-R32-No-Watermark) 把空的拒绝明细视为配件实现问题的线索。控制会话 v2 允许先识别，要求配件在设备说明中包含认证消息。5.7 只列出了接收侧的认证消息，缺少配套的发送能力。这是优先排查的原因，现有报告没有给出具体缺项。旧资料对当前手机及 CarKit 加密连接的适用性仍需验证。

5.8 [IPVONE.EXE](release/CEProbe/IPVONE.EXE) 已按[操作说明](release/CEProbe/IPVONE.TXT) 测完，见 [V101](reports/A4L/V101.TXT)，无需重复。沿用标准配对、USB 模式和 CarKit TLS 流程，在[链路同步](driver/iphone/isyn49.h)中只提议控制会话版本 1，保留相同会话号。此处的 v1 指 iAP2 内的控制会话，USB 配置仍为 5。v1 要求先进行配件认证。程序只观察实际消息顺序，不做认证。匹配后[分类第一条完整控制消息](driver/iphone/csm50.h)，只保留类别和统计。除链路层确认外，不发任何 iAP2 控制消息。[服务代码](driver/iphone/ktls48.h) 在本版编译时排除了发送设备说明与认证回复的分支。

| 报告中的情况 | 如何解读 |
|---|---|
| `offered=1` | 本地配置为 v1。同步提议是否真正发出还要看 `synResult` 行的 `sent`。 |
| `CSM_UNSUPPORTED` | 对端控制版本或会话号不匹配，或未提供相应控制会话。先看 `controlVer` 和 `sessions`。 |
| `CSM_CERT_REQUEST` 或 `CSM_CHALLENGE_REQUEST` | 首条消息头指向证书请求或挑战响应请求。只分类，不记录正文、不回复。不能据此认定已通过认证。 |
| `CSM_IDENTIFICATION_REQUEST` | 首条为识别请求。此版不会发送设备说明，因此不能比较字段 6 是否被接受。 |
| `CSM_TIMEOUT` 或 `SYNC_TIMEOUT` | 分别表示控制消息或同步应答超时。不能据此断定 v1 不受支持。 |

`idResult` 行所有计数应为 0，包括 `powerCheck`。报告为 `V101.TXT`，重名顺延。实测前后进展见[交接文档](HANDOFF.md)。收到证书请求后，应优先确认可用的正规配件认证支持，避免继续用无关的功能列表试错。

~~~powershell
python -X utf8 -c "from build_pair46 import build_v158;build_v158()"
python -X utf8 -u test_pair46.py --v158
python -X utf8 -m unittest driver.iphone.test_pair_reports
# 回盘后先无覆盖归档，按实际报告名运行
python -X utf8 driver/iphone/pair_check.py reports/A4L/V101.TXT --details
~~~

## 5.7 设备识别与电量状态消息列表

[5.6 实车 LC01](reports/A4L/LC01.TXT) 明确拒绝了收发列表中新增的五个识别消息。5.7 [IPBATT.EXE](release/CEProbe/IPBATT.EXE) 移除这些列表项，保留实际回复识别和拒绝后取消的流程。依据 [iAP2 R32 第 35 和 95.15 节](https://www.scribd.com/document/863231068/Accessory-Interface-Specification-R32-No-Watermark)，改用电量状态的开始、停止、接收三项来验证手机能否接受一组非空的功能列表。旧版资料不能保证本机接受。设备说明的版本和两个列表同时改变，结果无法证明某一条消息单独起作用。

- [设备说明](driver/iphone/ident51.h) 只在单独的识别请求后回复一次，预期 178 字节。字段 6 列出 StartPowerUpdates、StopPowerUpdates。字段 7 在 5.4 原有的 CarPlay 可用性通知、配件认证请求和状态之外增加 PowerUpdate。字段 8 和 9 沿用原值。
- [电量消息编解码](driver/iphone/power57.h) 在本机内存构造开始和停止消息并校验样例。实车不发起订阅、不改变充电设置、不保存电量值。未加载第三方配件身份，不回复认证，不发起 CarPlay 会话。拒绝时沿用 5.6 的取消条件。
- 报告 `PW01.TXT` 重名顺延。`powerCheck` 为 0 表示未运行自检，1 表示通过，2 表示失败并跳过设备说明。`rejectedSent` 的 1、2、4 分别指开始、停止和其他发送项。`rejectedCaps` 的 1、2、4 仍指 CarPlay 可用性、认证请求、认证状态，8、16 改指 PowerUpdate 和其他接收项。零值只说明没有对应明细。
- 仅将含一个有效电量字段的完整更新记为电量消息。`idResult=14` 表示直接收到这类消息，未确认识别接受。`idResult=1 follow=7` 才表示识别接受后收到这类消息。两者均不表示配件认证成功。若收到没有电量值的其他电源状态更新，本次按不支持的格式处理。
- 按[操作说明](release/CEProbe/IPBATT.TXT) 停车测一次。保持已解锁、桌面、热点开启且电脑未连接，尽量复现 5.6 的条件。手机提示不支持也等车机通知换盘，再保存报告。[交接文档](HANDOFF.md) 记录最新进展。

~~~powershell
python -X utf8 -c "from build_pair46 import build_power57;build_power57()"
python -X utf8 -u test_pair46.py --power57
python -X utf8 -m unittest driver.iphone.test_pair_reports
# 回盘后先备份报告，再按实际文件名判读
python -X utf8 driver/iphone/pair_check.py reports/A4L/PW01.TXT --details
~~~

## 5.6 设备识别消息列表与拒绝处理

[5.5 实车 MF01](reports/A4L/MF01.TXT) 与 [5.4 实车 PO01](reports/A4L/PO01.TXT) 都发出了 172 字节的设备说明，手机返回的 10 字节拒绝仅列出字段 6（配件发送消息列表），没有具体消息编号。MF01 的配件认证计数全为零，说明这一轮止于识别。5.5 的短帧与空列表分支相符，报告不足以定位触发该分支的原因。[判读器](driver/iphone/pair_check.py) 原先只接受 5.5 的 176 字节长度，现将 172 字节、明确拒绝且认证统计全零的情况判为 `IDENT_REJECTED`。其他矛盾组合仍按不完整处理。

5.6 [IPCAP.EXE](release/CEProbe/IPCAP.EXE) 和 [操作说明](release/CEProbe/IPCAP.TXT) 单独验证识别列表。基于 5.4 的配对、加密和 iAP2 同步代码，不加载配件身份文件，不发认证回复，不发起 CarPlay 会话，不改 USB 充电设置。[R32 第 22.2、22.2.2 和 95.2.5 节](https://www.scribd.com/document/863231068/Accessory-Interface-Specification-R32-No-Watermark) 说明了识别消息声明、拒绝与取消流程。该资料只作开发参考，实车结果需独立验证。

- [设备识别](driver/iphone/ident51.h) 在收到独立、格式正确的识别请求后，只回复一次 182 字节说明。字段 6 声明可发送设备说明和取消识别。字段 7 在原有接收列表上增加开始识别、识别接受和识别拒绝。字段 8、9 沿用原值。由于两组消息列表和软件版本同时变化，实车结果不能单独归因于某条消息。
- 手机拒绝且消息完整、没有可见尾随数据、链路仍可用时，程序尝试一次取消识别。iPhone 可能提示不支持该配件。等待车机提示再拔线，拒绝也要保存报告。若已接受识别，仅观察下一条消息类别，收到配件认证请求不表明认证通过。
- 报告 `LC01.TXT` 重名顺延。`cancel` 为 0 未进入、1 本地发送成功、2 发送出错、3 跳过。`cancelIO` 记录发送错误。`rejectedSent` 位值 1、2、4 分别表示被列出的设备说明、取消识别、其他发送消息。字段 7 的 `rejectedCaps` 额外位值 8、16、32 分别表示开始、接受、拒绝。零值不代表手机认可整张列表。配合 `mask`、`other`、`idResult` 和 `follow` 判读。

**[5.6 实车 LC01](reports/A4L/LC01.TXT) 已回盘，识别被拒。** 配对、加密和同步通过。24 字节拒绝中，字段 6 列出 IdentificationInformation 和 CancelIdentification，字段 7 列出 StartIdentification、IdentificationAccepted 和 IdentificationRejected，正好对应新增的五项。取消识别的本地发送成功。这个结果表明本机拒绝将它们列为收发能力，不能推断它拒绝了所有 CarPlay 消息。下版不要复用这五项列表声明。实际回复识别请求和处理拒绝的逻辑须与列表声明区分。

用户确认 5.6 接入时手机已解锁，在桌面或其他应用，热点已开但电脑未连接。这次 USB 初始和切换后状态与 5.5、5.1 相同。5.4 的状态组合不同，5.4 和 5.5 均成功配对且同样被拒字段 6。既往报告没有逐次记录热点页面、开关和连接设备数量，不能建立因果关系。[Apple 热点说明](https://support.apple.com/zh-cn/111785) 在无线局域网连接步骤中建议停留在热点页面，未说明此页面是车机 USB 识别的前提。

**此前的离线验证。** 两个加载地址各验证 12 个初始状态、12 个切换后状态和 116 个驱动场景。端到端模拟覆盖识别接受后收到认证请求和字段 6 被拒后发送一次取消。 最新状态见 [交接文档](HANDOFF.md)。

~~~powershell
python -X utf8 -c "from build_pair46 import build_caps56;build_caps56()"
python -X utf8 -u test_pair46.py --caps56
python -X utf8 -m unittest driver.iphone.test_pair_reports
# LC01 已回盘并备份
python -X utf8 driver/iphone/pair_check.py reports/A4L/LC01.TXT --details
~~~

## 5.5 按 DiPlay 本地 offline-mfi 方法接入 iAP2 MFi 认证

5.5 采用 DiPlay 的本地离线认证方式：用户态助手从 U 盘的 `CEProbe\offline-mfi\identity.pk8` 与 `certificate.p7b` 读取 P-256 身份（与 DiPlay `LocalMfiAuthenticationClient` 相同的 PKCS#8 / PKCS#7 文件布局），校验私钥与证书公钥一致后放入共享内存；驱动在设备识别接受后声明 `0xAA01/0xAA03`，并按 `Iap2MfiAuthenticationClient` 的顺序处理 `0xAA00 -> 0xAA01` 证书、`0xAA02 -> 0xAA03` 对 32 字节挑战的原始 64 字节 ECDSA 签名，等待 `0xAA05` 成功或 `0xAA04` 失败。仓库不内置任何 MFi 身份文件；文件需由使用者自行放入 U 盘。

- **实现**：[mfi55.h](driver/iphone/mfi55.h) 负责 PKCS#8/PKCS#7 解析、P-256 曲线与公钥匹配校验、BearSSL i15 原始 ECDSA 签名；[auth55.h](driver/iphone/auth55.h) 实现链路分帧、CSM 参数解析与认证状态机；[prep46.h](probe/prep46.h) 在预生成阶段读取身份，[ident51.h](driver/iphone/ident51.h) 在身份有效时声明认证发送消息，[ktls48.h](driver/iphone/ktls48.h) 在识别接受后进入认证，结束时整块清零共享与工作内存。
- **报告**：新增一行 `authResult=... cert=... challenge=... signature=... turns=... authIo=... authErr=... authMs=...`，只记录结果与长度，不记录私钥、证书正文或手机标识。[pair_check.py](driver/iphone/pair_check.py) 对验证完整的报告判为 `MFI_AUTH_ACCEPTED`；`authResult` 为 2/4/5/6/7/8/9 分别表示拒绝、超时、格式、收发、停止、缺身份、签名失败。
- **身份缺失时**：不声明 `0xAA01/0xAA03`，也不发送证书或签名，界面显示“未加载 offline-mfi 认证身份，未认证”，报告 `authResult=8`。这不会伪装成认证成功。
- **构建与测试**：

~~~powershell
python -X utf8 -c "from build_pair46 import build_mfi55;build_mfi55()"
python -X utf8 -u test_pair46.py --mfi55
~~~

  已编译产物：[IPMFI.EXE](release/CEProbe/IPMFI.EXE)（`3087360` 字节，SizeOfImage `0x2f6000`，SHA-256 `819D95BB539B771194FD569A5446F5BBE8C06094AA8E762CA1E96D0851AE4087`）、`.build/IPRUN55.EXE`（`228864` 字节，SizeOfImage `0x4f000`）与 `.build/IPUSB55.DLL`（`135680` 字节，SizeOfImage `0x25000`，仅导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入）。ARM 双基址（`0x10000`/`0x50000`、驱动 `0x10000000`/`0x32000000`）模拟覆盖身份加载、证书发送、挑战签名、拒绝、超时、证书后静默与 20 字节非法挑战，端到端报告判为 `MFI_AUTH_ACCEPTED`。以上是模拟结果。[5.5 实车 MF01](reports/A4L/MF01.TXT) 在设备识别处收到拒绝，未进入配件认证，见 5.6。
- **边界**：本版认证成功只代表收到手机的 `0xAA05`，不代表已建立 CarPlay 投屏、音视频或触控。下方 5.4 及更早章节保留各自版本的历史范围，5.5 的身份加载与认证能力以上述内容为准。

## 5.4 兼容切换后的两种配置 5 模式响应并送达供电字段识别

[5.3 实车 IU01](reports/A4L/IU01.TXT) 证实针对初始 `modeReply=3,3,3,0` 的单次模式切换已成功将 iPhone 切至配置 5（6 套配置、`nextActive=5`、`ntbIF=2/4 result=1`），但切换后的模式查询返回 `nextModeReply=6,3,3,0`；旧版 [mode19.h](driver/iphone/mode19.h#L206) 仍硬编码仅允许 `6,4,3,4`，导致跳过 `receive22()`、配对、CarKit TLS 1.2 与包含供电字段 8、9 的 172 字节设备识别。[判读工具](driver/iphone/pair_check.py) 已为此补充 `POST_MODE_NOT_MATCHED` 判定以精准区分“配置 5 且两路 NTB 校验均成功但因切换后模式响应不匹配而主动跳过”。

[5.4 实车 PO01](reports/A4L/PO01.TXT) 已回盘并与 U 盘核对一致（`10460` 字节，SHA-256 `08B5207BFC3D09DB9EEAEDAA57D75EF39C85D5A5E7ADEF4BE920188FE450F153`），[判读工具](driver/iphone/pair_check.py) `--details` 判为 **`IDENT_REJECTED`（`rejected fields = 6 (MessagesSentByAccessory)`、`other = 0`、`rejectedCaps = 0`）**。实测流程突破了 5.3 的切换后门禁：初始 `modeReply=3,3,3,0` 成功切换（`transition=1`、`requestCode=1`、`reply=0`、`nextCallback=1`、`nextActive=5`、`wrote5=1`），切换后返回 `nextModeReply=6,3,3,0` 被 5.4 放行，随后同次完整走通密钥预生成（`prep46=1`、`rootMs=17405`、`hostMs=9412`、`prepCertMs=322`）、标准配对（`pair46=1`、`attempts=5`、`pending=4`、`pairMs=4795`）、TLS 1.2（`tlsSuite=49200` `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`、`tlsMs=339`、`peerKey=1`）、CarKit 请求与加密连接（`kitResult=1` `24 ms`、`svcResult=1` `447 ms`）、iAP2 同步与首条控制消息（`synResult=1` `36 ms`、`cmResult=1` `kind=1` `12 ms`），并在 `18 ms` 内完成 `172` 字节含供电字段 8、9 设备说明的发送与回应接收；结束时 `rxIF=3` 超时复原（`result=6`、`inMs=1206`）、`rxIF=5` 收到 `1` 帧 `IPv6`（`515` 字节、`result=1`）并复原，`wipe46=1`、`dllWiped=1`、`preWiped=1`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`。关键结论：**相比 5.1（[DI01](reports/A4L/DI01.TXT)，`tx=161`、`mask=768` 拒字段 8、9），5.4 加入 `8=0` 和 `9=0` 后供电字段已不再被拒绝，iPhone 仅以 `10` 字节回应拒绝空的字段 `6 (MessagesSentByAccessory)`**。保留 [IPPOST.EXE](release/CEProbe/IPPOST.EXE)、[IPPOST.TXT](release/CEProbe/IPPOST.TXT) 与 `reports/A4L/PO01.TXT` 供回查；5.4 为历史版本，5.5 已另增 MFi 认证测试版（见上文 5.5），CarPlay 会话仍未启动。

- **精准放行范围（[mode19.h](driver/iphone/mode19.h#L206-L209)）**：仅允许已实测的两组配置 5 切换后响应——原有 `(6,4,3,4)` 或 `IU01` 实测 `(6,3,3,0)`，其余任意单字节/单bit偏差（包括未切换的 `(3,3,3,0)`、`(4,4,3,4)`）均严格拦截并强制清零 `Pair46Pre`。其余单次切换上限、6 套配置与双 NTB 描述符校验、172 字节含供电字段 8/9（均声明为 0）设备说明、`DEVELOPMENT` 标签及只接收能力均与 5.2/5.3 保持一致。
- **构建与离线核验（[build_pair46.py](build_pair46.py)、[test_pair46.py](test_pair46.py)、[test_pair_reports.py](driver/iphone/test_pair_reports.py)）**：`build_post54()` 两次独立重编译逐字节一致（`.build/IPUSB54.DLL` `103936` 字节 `SizeOfImage=0x1d000` 唯一导出 `USBDeviceAttach`、10 个 `COREDLL.dll` 导入，SHA-256 `D8617544C9916DABD2F83D1EF2BF7094C8F150A4B6B69B5FCE6A9EBD0D49722B`；`.build/IPRUN54.EXE` `166400` 字节 `SizeOfImage=0x3f000`，SHA-256 `1A5F00D38094C9C770F12EEF4E836CD4E803A2A74F5C0D2FC7AF8A4A3E66F4C5`）。`python -X utf8 -u test_pair46.py --post54` 全部通过（`ALL IPPOST checks PASSED!`：PE 检查、双基址 `IPRUN54` RSA-2048 密钥生成与负例、双基址 `IPUSB54.DLL` 12 组初始状态 + 12 组切换后状态（含 `(3,3,3,0)->(6,3,3,0)` 完整识别通过及 8 组单 bit 突变拒绝）+ 108 组 `pyOpenSSL` TLS 1.2 / CarKit / iAP2 用例、`0x10000`/`0x30000` `IPPOST` 7 组启动器清理（含 36 个旧版助手）及两种初始+后置组合端到端 `PO01.TXT -> IDENT_ACCEPTED_AUTH_REQUEST`、`tx=172`）；`python -X utf8 -u test_pair46.py --init53 --driver-only --first-base` 确认 `IPUSB53` 在 `(3,3,3,0)->(6,3,3,0)` 上复现 `IU01` 跳过行为；`python -X utf8 -m unittest driver.iphone.test_pair_reports`（`4` 项含 `IU01 -> POST_MODE_NOT_MATCHED`）与 `python -X utf8 simulator.py --test` 均通过。

~~~powershell
python -X utf8 -c "from build_pair46 import build_post54;build_post54()"
python -X utf8 -u test_pair46.py --post54
python -X utf8 -m unittest driver.iphone.test_pair_reports
python -X utf8 driver/iphone/pair_check.py reports/A4L/PO01.TXT --details
~~~

## 5.3 兼容同一部 iPhone 的两种初始 USB 状态

[5.2 实车 DP01](reports/A4L/DP01.TXT) 已与原盘核对。用户确认同一部手机、接入前已解锁，未弹信任。初次读取的四套配置符合既有特征，模式查询结果与此前 26 份记录不同。[5.2 的匹配条件](driver/iphone/mode19.h)要求此前的特定值，因此未写入配置 5 偏好，未发起模式切换，也未配对或发送设备说明。计时中的 reconnectMs=1 只反映程序收尾。本次无法判断供电字段是否通过。已用 5.2 ARM DLL 分别模拟这两种结果，重现了 DP01 停止、DI01 发起一次切换。

[usbmuxd 的 USB 实现](https://github.com/libimobiledevice/usbmuxd/blob/master/src/usb.c#L703-L749) 也记录了 DP01 这类初始响应，结合配置和接口判断模式。不同响应的触发原因未知。5.3 仅增加 DP01 出现的那一种初始匹配，沿用原来的精确四套配置检查、一次模式请求和切换后的检查。第二次回调仍要求配置 5、六套配置、原有模式响应和接口布局。检查不符就停止并保存报告，不重试。沿用 5.2 的设备说明和收发限制，版本字段改为 5.3。未实现配件认证或投屏。

[IPINIT.EXE](release/CEProbe/IPINIT.EXE) 配套 [IPINIT.TXT](release/CEProbe/IPINIT.TXT)，保留 BearSSL 许可。两个加载地址各完成 108 个驱动场景和 12 个初始状态用例。**[5.3 实车 IU01](reports/A4L/IU01.TXT) 已回盘核对一致（`10280` 字节，SHA-256 `FADEC108DB292B18C58AF6F265FCB3D3B9F8819D6EF6C691FD22C22C7AD9293C`），[判读工具](driver/iphone/pair_check.py) 判为 `POST_MODE_NOT_MATCHED`（细分前初判 `NCM`）。** 实测首轮 `modeReply=3,3,3,0` 已触发一次模式切换并进入配置 5（`transition=1`、`requestCode=1`、`reply=0`、`nextCallback=1`、`nextConfigs=6`、`nextActive=5`、`prefStage=2`、`wrote5=1`、`ntbIF=2` 与 `ntbIF=4` 均为 `result=1`），但切换后手机返回 `nextModeReply=6,3,3,0`，因 [mode19.h](driver/iphone/mode19.h#L206) 仍硬编码 `6,4,3,4` 而跳过 `receive22()`（`rxIF=3/5 result=0`、`pair46=0`、`idResult=0`、`preWiped=1`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`）。无需重跑 5.3，见上文 5.4。

- 先看 [判读工具](driver/iphone/pair_check.py)。`MODE_NOT_REQUESTED` 表示首轮扫描完成但未发起切换。`NO_SECOND_CALLBACK` 仍为未确认二次回调的通用结果，结合 Finish、transition、requestCode、stopSource 和 nextCallback 判断。核对后续配置、配对、TLS 和识别结果，再检查清理。
- [ARM 验证](test_pair46.py) 在两个地址覆盖两种已知初始响应、单字节变动和配置不符。端到端模拟在两个地址分别使用两种初始状态。模拟中的后续配置与识别响应均属合成条件。
- 单独构建用 `python -X utf8 -c "from build_pair46 import build_init53;build_init53()"`。模拟用 `python -X utf8 -u test_pair46.py --init53`，报告回归用 `python -X utf8 -m unittest driver.iphone.test_pair_reports`。备份后运行 `python -X utf8 driver/iphone/pair_check.py reports/A4L/IU01.TXT --details`。

## 5.2 补全 iAP2 设备识别中的供电信息

[5.1 实车 DI01](reports/A4L/DI01.TXT) 已备份核对。配对、CarKit 加密连接和 iAP2 同步成功。手机要求识别，收到 161 字节设备说明后 18 毫秒内返回 14 字节拒绝。判读为 `IDENT_REJECTED`，`mask=768` 对应 8、9 两项，`other=0`。5.1 没有填写这两项。手机没有在这条回复里列出 CarPlay 或认证相关消息，仍不能据此判断它接受了哪些能力。没有收到后续认证请求或可用性通知。

[5.2 设备说明](driver/iphone/ident51.h) 增加两项，版本更新为 5.2，整帧为 172 字节。保留 5.1 的接收能力、单次回复和等待限制。参见 [Accessory Interface Specification R32 表 95-10 和第 22.2.3 节](https://www.scribd.com/document/863231068/Accessory-Interface-Specification-R32-No-Watermark)。

| 字段 | 本轮取值和依据 |
|---|---|
| 8 PowerProvidingCapability | 填 0（None），未验证高级供电能力或透传供电。该值仅用于设备说明。 |
| 9 MaximumCurrentDrawnFromDevice | 按车机独立供电假设填 0 mA，描述车机从手机取电的上限。手机从车机充电的电流未测量。 |

5.2 版本不改 USB 供电或充电设置，也不发送认证消息或启动投屏请求；5.5 起增加上述离线身份 MFi 认证路径。手机可能保留信任和收到的开发设备资料。识别通过、收到认证请求、完成配件认证和开始投屏是独立结果。

[IPDESC.EXE](release/CEProbe/IPDESC.EXE) 配套 [IPDESC.TXT](release/CEProbe/IPDESC.TXT)（含 BearSSL 许可）。[5.2 实车报告](reports/A4L/DP01.TXT) 已回盘，未进入设备识别，见 5.3。判读表沿用 5.1。

构建用 `python -X utf8 -c "from build_pair46 import build_desc52;build_desc52()"`，模拟用 `python -X utf8 -u test_pair46.py --desc52`。回盘后先备份核对，再运行 `python -X utf8 driver/iphone/pair_check.py reports/A4L/DP01.TXT --details`。判读工具只对通过完整性检查的识别拒绝报告展开字段名，保留旧版单行输出作为默认值。

## 5.1 回复设备识别请求并接收 CarPlay 通知或认证请求

[5.0 实车 CM01](reports/A4L/CM01.TXT) 已备份核对。iPhone 在同步后 12 毫秒内发来一条 6 字节、无正文的 StartIdentification。服务阶段 463 毫秒，两路 TLS、接口复原和清理通过。5.0 仅接收，尚未回答这条请求。

[5.1 实车报告](reports/A4L/DI01.TXT) 已回盘，识别被拒，详情见 5.2。[IPIDEN.EXE](release/CEProbe/IPIDEN.EXE) 与 [IPIDEN.TXT](release/CEProbe/IPIDEN.TXT) 配套，报告 `DI01.TXT`，重名顺延。需在车机确认本次自报信息，在 iPhone 上确认信任并输入锁屏密码。手机可能保留信任和收到的开发设备信息。程序不保存密钥、证书、手机标识或原始报文。保留说明中的 BearSSL 许可。

### 本轮能验证什么

[设备识别代码](driver/iphone/ident51.h) 参考本地 DiPlay 快照的 [识别信息格式](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/Iap2IdentificationClient.kt) 和 [有线控制流程](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/Iap2WiredControlClient.kt)。仅在控制会话 v2 的第一条有效消息为独立、无正文的 StartIdentification 时回复一次。若当前 TLS 记录中仍有未处理数据则跳过。设备名 CEProbe，型号 WinCE-USB，制造方 CEProbe Project，固定开发标签 DEVELOPMENT，软件版本 5.1，硬件描述 ARM，中文，USB 主机传输。没有真实序列号、原厂身份或车辆资料。

- 5.1 版本的发送能力列表为空，接收能力列表包含 CarPlay 可用性通知、配件认证请求及认证状态。该版本只按消息类别记录，不解读可用性标志或认证状态的成败，识别回复整体为 161 字节；5.5 起才声明并处理认证发送消息。
- 接收首个识别结果，若为接受则在同一约 3 秒预算内继续观察下一条消息。最多 8 个链路帧、4 个数据帧，累计上限 2048 字节。USB 传输可能使实际等待更久。检查序号、确认号、会话、校验和及消息长度。遇到拒绝仅标记字段类别，不重试，不保存正文。
- 手机的“信任此电脑”、设备识别接受、配件认证和投屏会话分别验证。[Apple MFi FAQ](https://mfi.apple.com/en/faqs) 将 CarPlay 和 iAP2 列为许可技术。5.1 版本没有配件认证实现；5.5 已按 DiPlay 本地 offline-mfi 文件格式加入证书与挑战签名，但实车接受情况仍待验证。即使收到 CarPlay 通知或认证请求，也不表示已认证、可以启动会话或已有视频流。

### 5.1 报告判读

优先检查 [判读工具](driver/iphone/pair_check.py) 的清理、控制和服务结果。若关闭出错，仍需检查 `cmResult` 和 `idResult` 区分接收与关闭。

| 字段 | 解释 |
|---|---|
| idResult | 0 未进入，1 接受识别，2 拒绝，3 先收到认证请求，4 其他消息，5 跳过发送，6 超时，7 链路异常，8 顺序或会话不符，9 格式异常，10 停止，11 收发异常，12 再次请求识别，13 先收到 CarPlay 通知 |
| follow | 仅在识别接受后使用。1 认证请求，2 CarPlay 通知，3 认证状态，4 其他，5 窗口内未收到完整后续消息，6 后续解析或收发异常 |
| mask、other | 拒绝时 mask 的第 n 位代表出现字段 n（0–30），other 统计其余字段数。字段 6、7 分别是发送和接收列表 |
| rejectedCaps | 若拒绝的字段 7 中附有可解析的消息列表，按位标记 1 CarPlay 通知、2 认证请求、4 认证状态。0 可能没有明细，不等于认可所有声明 |

构建用 `python -X utf8 -c "from build_pair46 import build_ident51;build_ident51()"`，模拟用 `python -X utf8 -u test_pair46.py --ident51`。可分别运行 `--driver-only --first-base`、`--driver-only --second-base` 和 `--end-to-end-only`。先备份回盘报告，再运行 `python -X utf8 driver/iphone/pair_check.py reports/A4L/DI01.TXT`。

## 5.0 接收首条 iAP2 控制消息

[4.9 实车 IS01](reports/A4L/IS01.TXT) 已备份核对，判为 `IAP2_SYNC_ONLY`。24 毫秒收到通过校验的同步应答并在车机侧发出确认。手机声明一个会话，控制版本为 2，窗口为 4，最大帧长为 65535 字节。两路 TLS 关闭、接口复原和清理均正常。4.9 没有读取后续控制消息。

5.0 已完成 [实车测试](reports/A4L/CM01.TXT)，无需再测。[IPICSM.EXE](release/CEProbe/IPICSM.EXE) 配套 [IPICSM.TXT](release/CEProbe/IPICSM.TXT)，测试报告为 `CM01.TXT`，同名顺延。停车操作，手机信任只在 iPhone 上确认并输入密码。手机可能保留信任。程序不保存密钥、证书、设备标识或原始报文，随包保留 BearSSL 0.6 许可。

[接收逻辑](driver/iphone/csm50.h) 参考本地 DiPlay 快照的 [控制消息分帧](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/iap2/wire/Iap2CsmFramer.kt)、[链路状态](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/Iap2LinkEngine.kt)与[识别消息定义](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/Iap2IdentificationClient.kt)。沿用 4.9 的同步请求。限于协商的控制会话 10、版本 2。同步确认后等约 3 秒，最多检查 8 个链路包，其中最多 4 个数据帧，消息上限 4056 字节。USB 在途传输可能使耗时增加。接受 TLS 分段、同步与首帧合并、跨帧控制消息。只对首个数据帧前完全相同的同步重传补发一次链路 ACK。收到完整消息后仅按消息类型归类，不解释或保存正文，不发送控制、身份、认证或投屏消息。超时只说明本次等待窗口没有收齐消息。

- [判读工具](driver/iphone/pair_check.py) 优先核对清理、配对、服务 TLS、关闭与同步。若关闭失败，另看 `cmResult` 确认此前是否已接收消息。
- `cmResult=1` 时 `kind` 的 1 至 5 分别代表识别请求、认证请求、认证状态、识别状态和其他。状态类别不区分成功或失败。记录首条消息长度、所在帧累计载荷长度、帧数、空确认数、补发次数和耗时。只收到请求不能认定身份核验、认证或 CarPlay 已完成。
- `cmResult` 为 0、2、3、4 时分别表示未执行、协商参数不支持、超时和传输异常。5 至 10 分别表示帧头错误、长度错误、载荷校验失败、对端重置、序号或控制字段不符、会话不符。11 至 14 分别为消息格式错误、重复同步异常、超出接收上限、停止。
- [关闭处理](driver/iphone/pair46.h) 在收到首帧或检测到坏帧头后释放当前 TLS 记录尾部。关闭期间限量释放剩余数据，超限报告关闭失败。复测重点包括错误帧头、正常帧后另有数据、重复同步和不完整消息。
- 构建用 `python -X utf8 -c "from build_pair46 import build_csm50;build_csm50()"`，模拟用 `python -X utf8 -u test_pair46.py --csm50`。可分别跑 `--driver-only --first-base`、`--driver-only --second-base` 与 `--end-to-end-only`。回盘后备份核对再运行 `python -X utf8 driver/iphone/pair_check.py reports/A4L/CM01.TXT`。

## 4.9 验证 iAP2 有线链路同步

[4.8 实车 KS01](reports/A4L/KS01.TXT) 已回盘核对，判为 `CARKIT_TLS_ONLY`。CarKit 服务请求用时 24 毫秒，服务连接、TLS 1.2、公钥核对和关闭合计 363 毫秒。控制链路正常结束。接口 3 超时，接口 5 有 1 帧 IPv6，均已复原。4.8 没有发送 iAP2 消息。

4.9 已完成 [实车验证](reports/A4L/IS01.TXT)，无需再测。[IPISYN.EXE](release/CEProbe/IPISYN.EXE) 和 [IPISYN.TXT](release/CEProbe/IPISYN.TXT) 配套使用。测试需要在车机确认、在手机上授权信任。手机可能保留信任。本程序不保存密钥、证书、手机标识或原始报文。沿用 4.8 实验验证时间与公钥核对，保留说明内的 BearSSL 许可。

[链路实现](driver/iphone/isyn49.h) 参考本地 DiPlay 快照的 [有线参数](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/Iap2LinkChannel.kt) 与 [同步流程](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/Iap2LinkEngine.kt#L158-L179)。4.9 只声明控制会话 v2，窗口为 4，最大帧长 1024 字节。CarKit TLS 和手机公钥核验通过后，车机发一次标记和 SYN。接收允许分段，接受带或不带一个标记的 SYN+ACK。检查长度、校验和、确认号及参数。只对有效回应发一次 ACK，随即关闭，不发身份、认证或 CarPlay 控制消息。接收预算 2400 毫秒，USB 在途传输可能使实际耗时更长，无重发。超时或格式不符只反映这次参数和时间窗口。

- [判读工具](driver/iphone/pair_check.py) 先检查清理、配对、两路 TLS 和关闭。只有 `IAP2_SYNC_ONLY` 表示收到通过检查的同步应答且本地确认发送完成。没有证明手机收到最终确认，也没有完成控制会话、MFi 或 CarPlay。即使关闭失败也要单独核对 `synResult`，避免把关闭和同步混为一谈。
- `synResult` 为 0 表示未执行，1 表示本地同步流程通过，2 至 4 依次为请求发送失败、接收超时、I/O 异常。5 至 10 分别为头部或标记错误、长度错误、载荷校验失败、对端重置、控制字段或序号不符、参数不支持。11 为发送确认失败，12 为停止。另查 `marker`、`bytes`、`valid`、`ack`、`window`、`limit`、`sessions`、`controlVer`。控制版本为零表示没有观察到控制描述符。
- 构建用 `python -X utf8 -c "from build_pair46 import build_isyn49;build_isyn49()"`，模拟用 `python -X utf8 -u test_pair46.py --isyn49`。也可分别追加 `--driver-only` 与 `--end-to-end-only` 运行两部分。备份回盘报告后运行 `python -X utf8 driver/iphone/pair_check.py reports/A4L/IS01.TXT`。

## 4.8 验证 CarKit 服务的加密连接

[4.7 实车报告 CK01](reports/A4L/CK01.TXT) 已核对原盘。有效端口和 SSL 要求均已确认，服务回复用时 36 毫秒。接口 3 在 1206 毫秒后超时，接口 5 收到一帧 IPv6，均已复原。4.7 从未连接该服务。

4.8 已完成 [实车验证](reports/A4L/KS01.TXT)，无需再测。此前使用 [IPKTLS.EXE](release/CEProbe/IPKTLS.EXE)，停车后按 [IPKTLS.TXT](release/CEProbe/IPKTLS.TXT) 操作一次，报告 `KS01.TXT`，同名顺延。需在车机同意本轮连接，并在 iPhone 上确认信任和输入锁屏密码。手机可能保留信任，本程序不持久保存密钥、证书、服务端口、手机标识或报文。请随包保留说明中的 BearSSL 0.6 许可。

- [服务流程](driver/iphone/ktls48.h)参考 [DiPlay 的连接顺序](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/LockdownCarKitClient.kt#L51-L108)。只连接加密回复中要求 SSL 的有效 CarKit 服务端口一次，排除控制端口。保留原 Lockdown 会话，复用 USBMUX 传输，两条 TCP 连接分别维护序号和 TLS 状态。沿用临时配对信任根、固定实验验证时间和本次手机公钥核对。两次 TLS 各使用预生成随机数的独立 32 字节。无明文回退，不向 CarKit 写应用层数据。尝试先关服务再关 Lockdown，正常结束后沿用 4.7 的两次被动接收。
- [报告判读](driver/iphone/pair_check.py) 将 `CARKIT_TLS_ONLY` 限定为控制链路、服务连接、TLS 1.2、手机公钥核对、关闭及清理检查均通过。这里的关闭是本地检查，服务端是否收到复位不单独确认。未发起 iAP2、MFi 或 CarPlay 会话，未验证手机投屏。若手机立即主动发送数据，关闭检查也可能失败，需区分握手和关闭。
- `svcResult` 的 0 表示未执行，1 表示加密连接验证通过，2 表示手机未明确要求 SSL，3 表示端口冲突。4、5、6 分别为连接失败、TLS 失败、手机公钥不匹配。7、8、9 分别为 TLS 关闭失败、传输关闭失败、已停止。另查 `kitResult`、`svcResult` 所在行的状态及 `rxIF` 两行，不根据背景流量判定 CarPlay。
- 单独构建用 `python -X utf8 -c "from build_pair46 import build_ktls48; build_ktls48()"`。模拟用 `python -X utf8 test_pair46.py --ktls48`。接回 U 盘后先备份并核对报告，再运行 `python -X utf8 driver/iphone/pair_check.py reports/A4L/KS01.TXT`。

## 4.7 iPhone 配对后的 CarKit 请求与 USB 网络接收

[IPKIT.EXE](release/CEProbe/IPKIT.EXE) 已完成 [4.7 实车测试](reports/A4L/CK01.TXT)，无需再测。此前按 [IPKIT.TXT](release/CEProbe/IPKIT.TXT) 操作一次，报告为 `CK01.TXT`，同名顺延。启动器会清理内容匹配的旧助手，用户可拒绝授权。标准配对需要在 iPhone 上点信任并输入密码，手机可能保留信任关系。程序只在内存中使用临时配对材料，不保存密钥、证书、设备标识、服务端口或报文。

[4.7 请求](driver/iphone/kit47.h) 参考 [DiPlay 的 LockdownCarKitClient](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/LockdownCarKitClient.kt)。沿用 [4.6 配对流程](driver/iphone/pair46.h)，仅在 TLS 1.2 验证及加密 QueryType 成功后发一次 `StartService`，固定为 `com.apple.carkit.service`。这可能启动手机端服务。车机不连接返回端口，不尝试其他服务。正常完成 StopSession 并关闭 TLS 后，[依次从接口 3、5 各尝试接收一次](driver/iphone/rx22.h)，每次等数据约 1.2 秒。控制失败、停止或清理异常可能中止后续采样。未发送网络探测包。此实验尚未建立 iAP2 或 CarPlay 会话。

- [判读工具](driver/iphone/pair_check.py) 先检查清理和控制链路。只有 `CARKIT_PORT_ONLY` 表示回复含有效端口。对应 `kitResult=1`，此时 `kitSSL` 的 0、1、2 分别表示未提供、关闭、开启。其余 `kitResult` 的 2 至 8 依次代表服务无效、服务限制、拒绝、其他服务错误、不符合解析预期、二进制 plist、收发异常。未收到可判读回复时不能断言服务不存在。
- 独立查看两行 `rxIF`。只有 `opened=1`、`result=1`、`ntb=1` 才按帧计数解读 `ipv6` 和 `ipv4`，并检查 `restore=1 after=0`。接收阶段超时只说明本次窗口没收到数据。收到数据可能来自排队或后台流量，不能据此归因于 CarKit。
- 构建用 `python -X utf8 -c "from build_pair46 import build_kit47; build_kit47()"`，模拟用 `python -X utf8 test_pair46.py --kit47`。备份实车报告后运行 `python -X utf8 driver/iphone/pair_check.py reports/A4L/CK01.TXT`。不带参数的构建与测试仍走 4.6。随程序保留含 BearSSL 0.6 许可的说明。

## 4.6 iPhone 配置 5 标准配对与 BearSSL TLS 1.2 加密查询

[4.6 实车 PR01](reports/A4L/PR01.TXT) 已备份并与 U 盘核对一致（`9440` 字节，SHA-256 `62A0820AE10C505E5B46DDC09EED902D26E5883F2FDCB6B1048954A1E482F14B`），`pair_check.py` 判为 **`PAIR_TLS12_ONLY`（实车通过）**。实测流程与关键指标：① 拔盘后用户态预生成（`prep46=1`、`rootBits=2048`、`provErr=0`、`rootDer=658`、`hostDer=671`）：根密钥 `rootMs=11412` ms、主机密钥 `hostMs=9513` ms、签发证书 `prepCertMs=322` ms；② 插入解锁手机并在手机点信任后，配置 5 第二次回调（`secondWorkMs=5534` ms、`reconnectMs=3183` ms、`controlMs=5432` ms）依次完成设备公钥校验（`devFmt=1`、`devBits=2048`、`devDer=702`）、标准 `Pair` 轮询（`attempts=5`、`pending=4`、`locked=0`、`pairMs=4747` ms、`remoteErr=1`）、`StartSession`（`startSessMs=36` ms、`enableSsl=1`、`sessIdLen=36`）、BearSSL TLS 1.2 双向认证握手（`tlsVer=771`、`tlsSuite=49200` 即 `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`、`tlsMs=327` ms、`peerKey=1`、`tlsErr=0`）、加密只读 `QueryType`（`encQuery=1`、`encBody=297`）、`StopSession`（`stopSess=1`、`tlsClosed=1`、`stage=7`、`pair46=1`、`tls46=1`）；③ 通信与清理：`muxConns=6`、`muxTx=31579`、`muxRx=7691`、`muxReads=35`、`partialAcks=0`、`wipe46=1`、`dllWiped=1`、`preWiped=1`、`rxIF=3` 复原（`restore=1 after=0`）、`rxIF=5` 按设计跳过（`opened=0`）、`nextCleanup=0`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`。本版仅完成用户显式点信任的 Lockdown 标准配对与 TLS 1.2 加密控制信道验证，未落盘保存任何密钥或证书，尚未建立 iAP2/CarPlay 会话或实时音视频与触控；保留 [IPPAIR.TXT](release/CEProbe/IPPAIR.TXT) 与 `reports/A4L/PR01.TXT` 供回查。

- **目标与合规边界**：基于 4.5 测得的两组 RSA-2048 密钥生成耗时约 `20.7` 秒的结论，将两步密钥与证书预生成（[prep46.h](probe/prep46.h)）前移至拔盘后、接手机前的用户态界面（提供程序 24 + BearSSL 0.6 `br_rsa_i31_keygen`，经 [x509_lockdown46.h](probe/x509_lockdown46.h) 签发空 DN 的 X.509 v3 Root/Host DER 证书写入共享内存 `Pair46Pre`）。随后在用户解锁 iPhone、点击“信任此电脑”并输入锁屏密码后，由配置 5 回调中的 [pair46.h](driver/iphone/pair46.h)（`rx22.h` 跳过空闲 NCM 读与接口 5）在同一连接链路上依次执行 `SetValue(UntrustedHostBUID)`、`GetValue(DevicePublicKey)`、本地签发 `DeviceCertificate`、标准 `Pair`（含 `PairingDialogResponsePending` / `PasswordProtected` 60 秒轮询，第二次回调总预算 `SECOND_WORK23=80000 ms`）、`StartSession(EnableSessionSSL=true)`、BearSSL TLS 1.2 双向认证握手（`BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` 等 4 套件，逐字节核对对端公钥与 `DevicePublicKey` 一致）、加密只读 `QueryType`、`StopSession`、`close_notify` 与 USBMUX `RST`。全程不落盘、不写注册表、不安装证书、不请求 `WiFiAddress`，并在 `pair46`、`live.c`（`s==&session->after` 出口）、`prep46_wipe_all` 与退出路径上强制清零 `Pair46Work` 与 `Session20.pairPre`；[pair_check.py](driver/iphone/pair_check.py) 显式拒绝含私钥/证书头/`SessionID`/`EscrowBag`/`HostID`/`SystemBUID`/`WiFiAddress`/原始 plist 等字段的报告。分发程序附含 BearSSL 0.6 MIT 许可的 [IPPAIR.TXT](release/CEProbe/IPPAIR.TXT)。
- **构建与离线核验（[build_pair46.py](build_pair46.py)、[test_pair46.py](test_pair46.py)）**：两次独立完整构建逐字节一致，导出与输入表严格受控（`.build/IPUSB46.DLL` `90112` 字节 `SizeOfImage=0x1a000` 仅保留唯一导出 `USBDeviceAttach` 与 10 个 `COREDLL.dll` 导入；`.build/IPRUN46.EXE` `150528` 字节 `SizeOfImage=0x3b000`；[IPPAIR.EXE](release/CEProbe/IPPAIR.EXE) `1509376` 字节 `SizeOfImage=0x175000` <= `0x180000`）；[test_pair46.py](test_pair46.py) 全部 4 步通过：PE 检查、Unicorn ARM 双基址（`0x10000`、`0x50000`）`IPRUN46.EXE` 密钥生成与 `cryptography.x509`/`pyOpenSSL` 证书链核对及 3 组负例（`prov_fail`/`rng_fail`/`rng_equal`）、`IPUSB46.DLL` 双基址（`0x10000000`、`0x32000000`）共 `21` 组（42 次）与实时 `pyOpenSSL` TLS 1.2 服务端交互（含 cipher fallback、19 字节拆包、`spki_pub`、`Pending`/`Locked` 重试与超时、拒信、假证书、错私钥、查询/关闭错误、停止清零校验）、双基址 `IPPAIR.EXE` 5 组清理/复用用例与端到端 `IPRUN46 + IPUSB46` 报告 `PR01.TXT -> PAIR_TLS12_ONLY`；同日回归通过 `test_cert45.py`、`test_cross44.py`、`driver/iphone/test_live.py --flow44` 与 `simulator.py --test`。

~~~powershell
python -X utf8 build_pair46.py
python -X utf8 test_pair46.py
python -X utf8 driver/iphone/pair_check.py reports/A4L/PR01.TXT
~~~

## 4.5 车机本地 RSA-2048 密钥生成与 X.509 证书签发自检

[4.5 实车 CT01](reports/A4L/CT01.TXT) 已备份并与 U 盘核对一致（`650` 字节，SHA-256 `5D1DAC3202A8F634D0F2B96A41D93560853DDEA2233757BCF85CB03F1574CAC3`），`cert_check.py` 判为 **`LOCAL_CERT45_ONLY`**：`phase=7`、`providerErr=0`、`c32Err=0`、`clientErr=0`、`serverErr=0`、`cleanup=0`；车机内存动态生成两组 2048 位 RSA 临时密钥并解析模拟 2048 位 PKCS#1 公钥（`rootBits=hostBits=devBits=2048`），签发三张 DER X.509 v3 证书（`rootDer=736`、`hostDer=750`、`devDer=754`），系统 `crypt32.dll` 全部解析通过（`c32Parsed=3`），随后 BearSSL 双向 TLS 1.2 握手与 914/4092 字节收发关闭通过（`tls12=1`、`closed=1`）。实测耗时 `rootMs=8603`、`hostMs=12059`、`certMs=495`、`tlsMs=518`、`elapsedMs=22490`（无手机参与，仅车机内存隔离自测）。关键工程结论：两组 RSA-2048 密钥生成合计约 `20.7` 秒（已超过 15 秒 USB 回调上限），后续若进入配对必须在接入手机前的用户态启动阶段预先生成根/主机密钥及证书；回调内动态签发单张设备证书（三张合计 `495 ms`）与 TLS 1.2 握手（`518 ms`）合计约 1 秒，可稳妥落在 15 秒预算内。保留 [CERT45.TXT](release/CEProbe/CERT45.TXT) 与 `reports/A4L/CT01.TXT` 供回查。

- **实验目的（[probe/cert45.c](probe/cert45.c)、[probe/x509_der45.h](probe/x509_der45.h)）**：在真正发起标准配对与持久会话前，先行在车机内存独立验证两项后续依赖能力与耗时——① 使用提供程序 24 熵源与 BearSSL 0.6 `br_rsa_i31_keygen` 动态生成两组 2048 位 RSA 临时密钥（`rootSk`/`hostSk`，统计 `rootMs`、`hostMs`），避免放进 15 秒 USB 回调超时；② 解析模拟 2048 位 PKCS#1 设备公钥（[make_fixture45.py](make_fixture45.py)）并动态编码签发三张规范 DER X.509 v3 证书（自签名根 CA、带 SAN 的主机与设备叶证书），调用系统 `\Windows\crypt32.dll`（`CertCreateCertificateContext`）完成解析核对，再用刚生成的密钥与证书在车机内存跑通一次双向 TLS 1.2 握手、914/4092 字节数据校验与关闭，并在写盘前将全部密钥状态清零。
- **隔离边界与许可**：仅使用内存中临时密钥与公开可复现合成设备样本，禁止用于真实连接；不安装证书、不落盘保存私钥或证书。分发程序须保留含 BearSSL 0.6 MIT 许可声明的 [CERT45.TXT](release/CEProbe/CERT45.TXT)。
- **离线交叉核验（[build_cert45.py](build_cert45.py)、[test_cert45.py](test_cert45.py)、[cert_check.py](driver/iphone/cert_check.py)）**：两次重编译逐字节一致；在 Unicorn ARM `0x10000` 和 `0x50000` 双基址各通过 `26` 个场景（含双随机种子产生不同 2048 位密钥、全部 3 张 DER 证书通过 `cryptography.x509` 全字段与签名校验、`pyOpenSSL` `X509StoreContext` 信任校验、篡改拒绝、实时 OpenSSL TLS 1.2 握手，以及 `crypt32` 缺失/解析失败/释放异常和报告写盘异常）；另构建并验证 `BAD_DEVPUB`（`CERTS`）、`WRONG_SAN`（`TLS_VERIFY`）、`TAMPER_CERT`（`TLS_VERIFY`）三组独立负例；`test_btls43.py`、`test_cross44.py` 与 `simulator.py --test` 回归全数通过。

~~~powershell
python -X utf8 build_cert45.py
python -X utf8 test_cert45.py
python -X utf8 driver/iphone/cert_check.py reports/A4L/CT01.TXT
~~~

## 4.4 有线控制分段连续查询与跨库 TLS 1.2 互通

[4.4 实车 FL01](reports/A4L/FL01.TXT) 已备份并与 U 盘核对一致（`8404` 字节，SHA-256 `AB273C139B5FAF41F47282ADAF6402926B982AD294B5216A136C07594B69C037`），`wired_check.py` 判为 **`TWO_QUERIES_ONLY`**：配置 5 打开接口 3 后，在单条 `USBMUX 2.0` + Lockdown 连接上 `102 ms` 内完成两次只读 `QueryType`（`replies=2`、`firstBody=297`、`body=297`、`segments=4`、`partialAcks=0`、`tx=1664`、`rx=710`、`reads=3`、`closed=1`）；随后 `rxIF=3` 被动读超时后复原、`rxIF=5` 收到 `1` 帧 IPv6 后复原，`nextCleanup=0`、`RuleAbsent=1`、`dllRemoved=1`。未发起配对、未读公钥、未启 TLS，保留 [IPFLOW.TXT](release/CEProbe/IPFLOW.TXT) 与 `reports/A4L/FL01.TXT` 供回查。

- **实车测试范围（[query44.h](driver/iphone/query44.h)、[stream44.h](driver/iphone/stream44.h)）**：沿用 3.9/4.0 在配置 5 打开接口 3 后的 `USBMUX 2.0` 与 Lockdown 逻辑连接，在同一条连接上连续发送两次只读 `QueryType`；第一条沿用 3.9 格式，第二条仅在 XML 尾部前增加空白扩充至 `1100` 字节正文（加 4 字节长度前缀共 `1104` 字节）并按 `PAYLOAD44=448` 分三段发送，检查手机分段 ACK 与合并响应处理。不读取设备公钥，不发起配对，不启动 TLS，不发网络包，查询关闭后被动读取接口 3，复原后再酌情读取接口 5。
- **仅限电脑的跨库 TLS 1.2 互通验证（[probe/cross44.c](probe/cross44.c)、[test_cross44.py](test_cross44.py)）**：与实车程序共用 [stream44.h](driver/iphone/stream44.h) 与 [words44.h](driver/iphone/words44.h)，在 Unicorn ARM 模拟器下运行真实 BearSSL 0.6 客户端，经内存 USBMUX 帧与电脑端 `pyOpenSSL` 服务端完成双向 TLS 1.2 握手、双向载荷校验（914 / 4092 字节）与关闭，已通过 `normal`（512 字节帧界）和 `tiny`（19 字节拆包边界，各 29 帧）双场景。仅使用公开可复现合成身份，不代表手机实际表现。

~~~powershell
python -X utf8 -c "import build; build.build_flow44()"
python -X utf8 test_cross44.py
python -X utf8 driver/iphone/test_live.py --flow44
python -X utf8 driver/iphone/wired_check.py reports/A4L/FL01.TXT
~~~

## 4.3 车机内存中的 TLS 1.2 双向收发

[BTLS43.EXE](release/CEProbe/BTLS43.EXE) 已完成实车验证，保留[说明](release/CEProbe/BTLS43.TXT)与 [4.3 实车 BT01](reports/A4L/BT01.TXT)（SHA-256 与原盘一致）供回查：`LOCAL_TLS12_ONLY`、`phase=7`、`tls12=1`、`c2s=914`、`s2c=4092`、`closed=1`、`cleanup=0`、`helloMs=927`、`dataMs=6`、`elapsedMs=934`（无手机参与，仅车机内存隔离自测）。

[4.2 实车 TL01](reports/A4L/TL01.TXT) 判为 NO_MODERN_OFFER_SEEN。默认输出为 69 字节旧兼容消息，版本字段 769 对应 TLS 1.0，14 个套件。指定 TLS 1.2 后凭据句柄成功，初始化返回 [0x80090308 SEC_E_INVALID_TOKEN](https://learn.microsoft.com/en-us/windows/win32/com/com-error-codes-4)，未生成首包。清理正常。结果仅限于本轮 Schannel 设置，不涉及手机或远端协商。

### 车机实验

[4.3 代码](probe/btls43.c)在同一进程内运行两个独立 TLS 引擎，双方都验证证书，客户端还检查服务名。选用 [BearSSL](https://www.bearssl.org/) 0.6 的 TLS 1.2、ECDHE_RSA、P-256 和 AES-128-GCM-SHA256 组合。使用 4.1 验证过的提供程序 24 提供随机输入。每次最多搬运 512 字节加密数据。双向分别传 914 和 4092 字节合成负载，加上各自的长度前缀，逐字节检查，然后关闭会话。循环在步骤间检查 30 秒与 512 步限制，不能中断阻塞的系统调用。没有 USB 驱动操作、手机配对或网络连接。

**仅限隔离自测。** [测试身份](make_fixture43.py)从公开固定样本生成，验证时钟固定在测试证书有效期内，不依赖车机日期。不得将这些样本或固定时间用于任何真实连接。未安装系统证书，报告不含身份材料、会话密钥或报文。若打算接入手机，需独立评估库维护和兼容性、真实身份及对端校验。当前尚未验证与独立 TLS 实现互通。

### 构建和判读

[构建入口](build_tls43.py)缓存并校验[上游源码包](https://www.bearssl.org/bearssl-0.6.tar.gz)，校验值固定在代码中。编译 71 个对象并按需链接，配合[最小运行库](probe/freestanding43.h)。实测构建环境为 Zig 0.13.0、PyCryptodome 3.24.1、cryptography 46.0.7。首次缺少缓存会下载源码。分发程序须附带含上游许可的 BTLS43.TXT。最后一条仅在收到真实报告后执行。

~~~powershell
python -X utf8 build_tls43.py
python -X utf8 test_btls43.py
python -X utf8 driver/iphone/btls_check.py reports/A4L/BT01.TXT
~~~

[ARM 模拟](test_btls43.py)在两组加载地址各通过 19 个场景，实际执行了 ARM 库。另建三个负例，缺少客户端证书、服务名不匹配、密文损坏均被拒绝。模拟时钟、随机源和文件接口不能代表车机性能。负例只留在电脑。

| [判读结果](driver/iphone/btls_check.py) | 含义 |
|---|---|
| CLEANUP、INCOMPLETE、INCONSISTENT | 先核对资源释放、报告完整性与字段一致性 |
| RANDOM、SETUP | 阶段 1 或 2，检查系统随机源、输入及 TLS 初始化 |
| HANDSHAKE | 阶段 3，检查两端错误码、累计耗时和步数 |
| C2S、S2C、SHUTDOWN | 阶段 4 至 6，检查客户端到服务端、反向传输或关闭过程 |
| LOCAL_TLS12_ONLY | 阶段 7，本机双向验证、收发及关闭完成。helloMs 包含准备时间，dataMs 为双向收发耗时，elapsedMs 包含关闭过程 |

## 4.2 车机离线 TLS 首包检查

[TLS42.EXE](release/CEProbe/TLS42.EXE) 已完成实测，保留[说明](release/CEProbe/TLS42.TXT)和 [TL01](reports/A4L/TL01.TXT) 供回查。

### 4.1 实车结论

[CR01](reports/A4L/CR01.TXT) 的总耗时为 1620 毫秒，清理正常。提供程序 24 通过随机数样本、SHA‑256、RSA 正确签名接受和错误签名拒绝测试，后续优先使用它。提供程序 1 的 SHA‑256 步骤报 0x80090008，微软将此错误记为 [NTE_BAD_ALGID](https://learn.microsoft.com/en-us/windows/win32/com/com-error-codes-4)。因此该提供程序未进行 RSA 验签。DPAPI 同进程往返、证书解析和系统安全包查询通过，仍未验证跨重启保管或 TLS 协商。

### 分开验证电脑和车机

[DiPlay 的客户端实现](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/LockdownTlsEngineFactory.kt)采用客户端 TLS 引擎。这里只参考传输分层，未导入它的信任策略或配对资料。选择 TLS 1.2 和 1.3 作为本项目的兼容性测试目标，尚未测定这部手机的具体要求。

- [电脑模型](driver/iphone/tls_memory.py)使用内存中的临时证书和密钥，两端只信任对方的测试证书。TLS 1.2 和 1.3 均能完成双向校验，传输带长度前缀的 914、4092 字节合成负载，拆分记录并拒绝不受信任的任一端。全程没有套接字、手机报文、落盘私钥或系统证书库修改。
- [WinCE 程序](probe/tls42.c)只调用系统 Schannel 在本地生成客户端首包。先用系统默认设置，再请求 TLS 1.2，出现释放异常则停止。首包未发送，未调用手机驱动。使用 [CE 的 SCHANNEL_CRED 结构和禁用默认凭据选项](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms926432%28v%3Dmsdn.10%29)，按 [InitializeSecurityContext 首次调用约定](https://learn.microsoft.com/en-us/windows/win32/secauthn/initializesecuritycontext--schannel)请求令牌。只记录状态、长度、版本和少数算法标志。实际支持情况以实车为准。
- [首包解析](probe/hello42.h)仅识别单条完整消息，单独标识旧兼容格式。参照 [TLS 1.2 ClientHello](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.1.2) 和 [TLS 1.3 supported_versions](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.1)。优先读取版本扩展，不靠设置成功或记录头版本推断，也不进行远端连接或认证。
- [ARM 模拟](test_tls42.py)将上述电脑生成的首包输入实际 ARM 程序。每组加载地址覆盖 44 个场景，含回退、旧格式、长度异常、错误状态和写盘失败。系统调用是模拟的，不能替代实车。

### 如何判读 TL 报告

| 字段或结果 | 含义 |
|---|---|
| requested | 0 为默认，2048 为请求 TLS 1.2。enabled 为 0 表示该轮跳过。4294967295 作为未调用的初值 |
| wire / legacy | 0 未识别，1 为完整 TLS 握手记录，2 为旧兼容格式。legacy 的 769、770、771 分别对应 1.0、1.1、1.2 的版本编码 |
| versions | 显式支持版本的位掩码。1、2、4、8 依次表示 TLS 1.0 到 1.3。0 表示未见该扩展，回看 legacy |
| ecdheRsaGcm / suite13 | 是否见到 ECDHE_RSA AES-GCM 套件或常见 TLS 1.3 套件。两者只作特征记录 |
| MODERN_OFFER_ONLY | 见到 TLS 1.2 或更高版本提议。未验证对端接受、双向认证或完整连接 |
| NO_MODERN_OFFER_SEEN / UNRECOGNIZED | 仅见旧格式或未识别可用的现代提议，或无法完整解析。不能据此断定设备完全不支持 |
| MISSING_API / NO_TOKEN | 先排查库加载和导出、凭据句柄与初始化状态 |
| CLEANUP / INCOMPLETE / INCONSISTENT | 先查释放、文件完整性或字段矛盾。cleanup 位值 1、2、4、8 对应令牌、上下文、凭据句柄和库 |

已在项目 .tools/tls42 单独安装 pyOpenSSL 25.3.0，使用现有 cryptography 46.0.7。单独构建不需要 pyOpenSSL。最后一条仅在收到实际报告后运行。

~~~powershell
python -X utf8 -c "from build import build; build('TLS42',src='probe/tls42.c')"
python -X utf8 driver/iphone/tls_memory.py
python -X utf8 test_tls42.py
python -X utf8 driver/iphone/tls_check.py reports/A4L/TL01.TXT
~~~

## 4.1 车机离线加密自检

[CRYPT41.EXE](release/CEProbe/CRYPT41.EXE) 已完成实车验证，保留[操作说明](release/CEProbe/CRYPT41.TXT)和 [CR01](reports/A4L/CR01.TXT) 供回查。

[4.0 实车报告](reports/A4L/PK01.TXT)通过 PUBLIC_FORMAT_ONLY。在配置 5 下，控制阶段耗时 84 毫秒。三次读取，正文 914 字节，确认 PKCS#1 格式和 2048 位 RSA 模数。逻辑连接正常关闭，两个接口均复原，规则和临时 DLL 已清理。五个加密导出和三个文件可见。没有配对。报告未保存公钥或指纹。

[4.1 源码](probe/crypto41.c)独立运行，不启动临时助手或 USB 驱动，不操作注册表或证书库。程序只使用[独立的公开测试数据](probe/fixture41.h)，可用 [make_crypto41.py](make_crypto41.py) 在电脑离线重新生成。生成器只输出公钥、测试签名、摘要和自签的非 CA 测试证书。常规构建使用固定文件，不要为了复现已发布版本重新生成样本。

| 报告项 | 如何判读 |
|---|---|
| provider 24、1 | 依次测试两个临时上下文。在同一上下文内验证两次随机数样本有变化、SHA‑256 已知摘要、RSA‑2048 正确签名通过和错误签名明确被拒绝。随机数检查不评估熵。 |
| dpapi | 只在进程内保护并还原固定样本文字，检查输出变化和还原值。未验证重启后的可用性、用户隔离或持久保存安全性。 |
| crypt32 | 在内存解析单张样本证书。没有安装证书或验证信任链。 |
| secur32 | 查询统一安全协议提供程序，单独记录函数表入口和一组直接导出是否可见。没有创建安全会话，不说明支持哪些 TLS 版本。 |
| cleanup | 非零优先排查释放失败。位值 1、2、4 对应哈希、密钥、提供程序，8、16 对应数据保护输出，32、64 对应证书上下文和库，128、256 对应安全包缓冲区和库。 |

本地调用参考微软的 [CE 临时加密上下文](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms884430%28v%3Dmsdn.10%29)、[CE 数据保护](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms938309%28v%3Dmsdn.10%29)和[还原](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms884634%28v%3Dmsdn.10%29)。测试样本与可选接口按 [WinCrypt 验签](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptverifysignaturew)、[证书上下文](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certcreatecertificatecontext)和[安全包查询](https://learn.microsoft.com/en-us/windows/win32/api/sspi/nf-sspi-querysecuritypackageinfow)设计。不同系统版本和厂商裁剪存在差异，实际支持情况以本车报告为准。

[ARM 模拟测试](test_crypto41.py)用 Python cryptography 复核内置签名和证书，模拟 WinCE 的库、数据保护、随机数和文件系统接口。在两组加载地址下各跑 55 个场景。报告须经过写入、刷新、关闭、重新打开与逐字节核对。最后一条命令仅在收回报告后执行。

~~~powershell
python -X utf8 -c "from build import build; build('CRYPT41',src='probe/crypto41.c')"
python -X utf8 test_crypto41.py
python -X utf8 driver/iphone/crypto_check.py reports/A4L/CR01.TXT
~~~

[报告判读](driver/iphone/crypto_check.py) 的 LOCAL_CHECKS_ONLY 仅代表上述本地项目通过。PARTIAL 列出未通过的项目，需结合具体错误码排查。CLEANUP、INCOMPLETE 或 INCONSISTENT 应先核实资源释放与报告完整性。后续仍需验证 TLS 兼容性及配对资料的安全保管。

## 4.0 配对前只检查设备公钥格式

[IPPUB.EXE](release/CEProbe/IPPUB.EXE) 已完成实测，保留[车上步骤](release/CEProbe/IPPUB.TXT)和 [PK01](reports/A4L/PK01.TXT) 供回查。目标是判断未配对时能否取得可识别的公钥，以及 WinCE 暴露了哪些加密接口。此版未实现配对、TLS、CarKit、iAP2 或实时投屏。

[3.9 实测 WC01](reports/A4L/WC01.TXT) 同一次连接确认了配置 5、接口 3 的接收管道、USBMUX 2.0 和 Lockdown QueryType。控制阶段用时 72 毫秒，回复正文 297 字节，逻辑连接已关闭。接口 3 被动读超时，接口 5 收到一帧 IPv6。两路接口复原，临时规则和 DLL 已清理。无需再跑 3.9。

### 改动与判读

参考 [DiPlay 的配对前查询](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/LockdownPairingClient.kt)。4.0 复用 3.9 的传输和复原流程，将单次 QueryType 换为固定的 GetValue，只请求 DevicePublicKey。没有通用属性读取入口。启动时仅检查 coredll 中五个加密函数的导出和三个系统文件是否存在，具体见 [route15.h](driver/iphone/route15.h)。未调用这些函数，检查结果无法证明算法可用或 TLS 兼容。

[传输层](driver/iphone/query18.h)限制每次读取 512 字节，最多 16 次，单个 USBMUX 帧不超过 4096 字节，plist 正文不超过 4092 字节。[格式检查](driver/iphone/public40.h)只接受指定 XML 字典，逐层验证 Data、PEM、DER 结构及 RSA 模数与指数形状。允许 PKCS#1 或 RSA SPKI，支持 1024、2048、3072、4096 位。其他编码、长度或额外字段可能导致未确认。公钥内容只在驱动缓冲区处理，正常结束后清空控制区，USB 传输释放不确定时不重用缓冲区。报告不含公钥内容、指纹、原始回复或手机标识。

| PK 报告或判读结果 | 解释 |
|---|---|
| CLEANUP / STOPPED | 优先处理释放、复原或中止，勿凭单个成功字段判断 |
| queryResult 为 4、5、6、8 | 分别指帧或 XML 不符合预期、公钥结构未确认、服务返回错误、不支持的二进制 plist |
| keyFormat 为 1 或 2 | 分别为 PKCS#1 或 SPKI，keyBits 是模数位数。单独出现不表示逻辑连接已关 |
| PUBLIC_FORMAT_ONLY | 本次控制查询、结构检查、关闭和清理通过。未验证密钥归属或手机信任 |
| coreAcquire 等字段 | 仅指指定导出可见性。0 不能排除其他库存在对应功能 |

用完整构建生成旧版嵌入文件后可单独重建 4.0。[模拟用例](driver/iphone/mock40.py)使用合成数据，覆盖分包、两种公钥封装、错误字段、异常长度、截断、停止及清理。最后一条仅在收到实际 PK 报告后执行。

~~~powershell
python -X utf8 -c "from build import build_public40; build_public40()"
python -X utf8 driver/iphone/test_live.py --public40
python -X utf8 driver/iphone/wired_check.py reports/A4L/PK01.TXT
~~~

## 3.9 在配置 5 的第一组 NCM 开启时查询 Lockdown

已完成 [IPWIRED.EXE](release/CEProbe/IPWIRED.EXE) 实测，保留[操作说明](release/CEProbe/IPWIRED.TXT)和 [WC01](reports/A4L/WC01.TXT) 供回查。此版只验证有线控制连接。无需点击信任，不建立配对或安全会话，不访问 CarKit，不做 iAP2 认证，不投屏。

### 为什么换测试顺序

[QT01](reports/A4L/QT01.TXT) 在配置 3 验证过一次 QueryType，[CX01](reports/A4L/CX01.TXT) 在配置 5 的接口 5 开启时验证过 USBMUX 2.0。[RT01](reports/A4L/RT01.TXT) 的网络对照只收到组播，未发出目标查询。这三份报告分别独立，不能合并当作同一次控制会话的证据。

参考固定版本的 [DiPlay 有线启动流程](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/orchestration/CarPlayController.kt#L2607-L2819)、[NCM 选择](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/NcmFunctionDiscovery.kt#L30-L51)和 [CarKit 客户端](https://github.com/shihabal3amri/DiPlay/blob/bf1238ee49dde1f23dd0b8ced1f46893107095f8/shared/src/main/java/com/shilapi/xcertplay/transport/LockdownCarKitClient.kt#L22-L90)。该实现打开 NCM 与 USBMUX 后使用配对记录、Lockdown 安全会话和 CarKit 服务，再进入 iAP2。3.9 是我们自己的诊断步骤，QueryType 只用来验证既有传输代码能否在这种配置下运行。接口 2/3 的用途仍待确认。

### 测试边界及判读

沿用两次确认、临时匹配、一次模式请求和配置 5 校验。仅在第二次回调、协议描述符和 NTB 参数符合实测、接口 3 的 alt 1 和接收管道已确认时执行。[驱动](driver/iphone/control39.h) 复用 [USBMUX 连接](driver/iphone/link17.h) 和[固定查询](driver/iphone/query18.h)。先核对 USBMUX 2.0，建立一条逻辑连接，发一次 QueryType，核对服务类型后尝试关闭。只保留状态和计数。网络接收不与控制传输重叠。网络静默不会阻止控制查询。

| WC 报告 | 含义 |
|---|---|
| nextActive=5，rxIF=3 active=1 opened=1 | 配置和第一组接收管道已开启 |
| muxResult=1 major=2 minor=0 | USBMUX 版本匹配，后一阶段另看 linkResult |
| linkResult=1，queryResult=1，closed=1 | 连接成功，匹配 Lockdown 类型，关闭指令发送完成。不能推断信任、认证或 CarPlay 可用 |
| queryResult=0 / 3 / 4 / 5 / 6 / 8 | 未执行 / 超时 / 格式异常 / 其他类型 / 错误回复 / 不支持的二进制格式 |
| rxIF=3 result=14 | 控制阶段未通过或释放异常，跳过后续网络读取 |
| rxIF=3 result=6，rxIF=5 result=0 | 接口 3 读取超时，接口 5 未测。接口 5 只在剩余时间允许且安全时读取 |
| nextCleanup、restore、after、RuleAbsent、cleanupCode、dllRemoved | 核查复原和撤销。异常时先断开手机，按操作说明处理 |

完整构建用 python -X utf8 build.py。若已有全部旧版嵌入头文件，可单独构建 3.9。后两条命令分别用于模拟和实车报告判读。每次只分析一份完整报告。3.9 的 LOCKDOWN_ONLY 表示只读控制验证通过。它不会连接设备。

~~~powershell
python -X utf8 -c "from build import build_wired39; build_wired39()"
python -X utf8 driver/iphone/test_live.py --wired39
python -X utf8 driver/iphone/wired_check.py reports/A4L/WC01.TXT
~~~

## 3.8 邻居重试、完整 2.4 秒窗口与应答失配诊断

[3.8 实测 RT01](reports/A4L/RT01.TXT) 已备份并与 U 盘核对一致（`10148` 字节，SHA-256 `70E60F54CED7794E25C58314E71978EC81A619160C0FCBF887965741B144FD08`）。实车确认切换配置 5 与事后复原干净（`nextActive=5`、`nextModeReply=6,4,3,4`、`ntbIF=2/4 result=1`、`nextCleanup=0`、`RuleAbsent=1`、`dllRemoved=1`）；接口 5 上首轮 IPv6 邻居发现一次通过（`nsSent=1 nsBlocks=1 naSeen=1 matched=1`、`ndResult=1`、`ms=5214`）。完整控制等待窗口（`controlBytes=129`、`controlMs=3456`）收到 1 个组播 mDNS 包（`controlBlocks=1 multicast=1 unmatched=0 controlReplies=0 firstMismatch=0`），解析为 `partialRR=112 partialSrv=112`（即 `16=_remoted`、`32=_remotepairing`、`64=_apple-mobdev2`），无 CarPlay/AirPlay 位（`1/2/4/8=0`），因 `controlReady=0` 跳过后续目标查询（`askBytes=0 askTail=6`）。结合此前报告，配置 5 接口 4/5 上多次观察到 remoted 等服务。接口 2/3 本轮在接收窗口内无数据。接口的专属用途、静默原因和认证前后的行为仍待验证。

针对 3.4 [OR01](reports/A4L/OR01.TXT) 等待 NA 单次 1.2 秒超时导致跳过查询，以及 3.3 [SP01](reports/A4L/SP01.TXT) 控制与目标等待阶段遇到首个 `wait22` 超时即提前退出的问题，[IPRETRY.EXE](release/CEProbe/IPRETRY.EXE)（宏 `-DRETRY38`，操作见 [IPRETRY.TXT](release/CEProbe/IPRETRY.TXT)）保存 `RT01.TXT`..`RT99.TXT`：
- **邻居请求重试与单调序号**：`nd25.h` 为每次 OUT 写入单调递增的 NTB16 `wSequence`，若首次 NS 在 1.2 秒内未收到匹配的 NA（`rc == 6`），在总预算内补发一次 NS（共最多 1 次 DAD + 2 次 NS = 3 条邻居请求），并记录 `nsSent` 与 `nsBlocks`。
- **完整 2.4 秒等待窗口**：`ask30.h` 在 `_remoted` 对照及 `_carplay-ctrl` 目标接收循环遇到单次 1200 ms 读超时时继续轮询至满 2400 ms，收到 `_carplay-ctrl` 有效应答后提前结束并返回 0。
- **失配与组播透视**：`parse30` 在组播包也同步提取 `responseRR` / `srv` 到 `partialRR` / `partialSrv`，并对任一未通过严格校验的单播包运行 `detail38`，保存首条失配明细 `firstMismatch`、`qd`、`an`、`echoMask`、`partial`、`partialRR`、`partialSrv`、`invalid`。

离线验证运行 `python -X utf8 driver/iphone/test_live.py --retry38`（同时验证 `--order34` 向后兼容）。

## 3.7 800×480 硬件 H.264 解码与叠加层渲染基准测试

[3.7 实测 H201](reports/A4L/H201.TXT) 已备份并与 U 盘核对一致（SHA-256 `A5C5B2F00769FCAAE2BB4DCDA7A7014E8CEC22C65BCFE08414D61A913B537F08`）。零拷贝 MVED1 硬件 H.264 解码 + DirectDraw 叠加层链路一次跑通（`CVR_CreateVideoRender` / `BSM_Init` / `h264_dec_open(0,0,1)` / `h264_dec_header(800x480)` / `VR_SETUP` 返回全 `0`，自动分配 4 个环形零拷贝 Surface：`0x000B555C`、`0x000B5A3C`、`0x000B589C`、`0x000B56FC`，`nullSurf=0`、`waitErr=0`、`outErr=0`、`TEARDOWN_OK`）。`PASS1` 250/250 帧耗时 `8332 ms`（平均 `30.0 FPS`，首帧 IDR 解码 `decMaxMs=52` ms，后继 P 帧 `14–18 ms`，叠加层提交 `4–6 ms`，`cpuBusyPct=57%`，最低剩余内存 `63508480` 字节）；`PASS2`（用户点击屏幕提前结束前完成 69 帧）69/69 帧耗时 `2313 ms`（`29.8 FPS`，`decMaxMs=39`，`renMaxMs=5`，`cpuBusyPct=56%`，最低剩余内存 `63483904` 字节）；实车观感评价为 `VERDICT=1 (正常流畅)`。

停车后只插测试 U 盘，无需连接手机或拔盘，运行 `\USB Disk\CEProbe\H264TEST.EXE`，操作步骤见 [H264TEST.TXT](release/CEProbe/H264TEST.TXT)。测试读取 [make_h264_bench.py](make_h264_bench.py) 从 `H264FULL.MP4` 无损提取（去除 SEI、保持 4 字节 Annex-B 起始码）的 `CEVIDEO\H264FULL.264`（358268 字节，800×480，250 帧 Baseline 3.1），直接在车机上实测硬件解码与全屏渲染吞吐及 CPU 占用率，并将逐帧日志保存为 `H201.TXT`..`H299.TXT`。

- **恢复并验证的厂商调用链路**（[测试程序](probe/h264test.c)）：按依赖顺序动态加载 `BHVidRenderer.dll` -> `BHSurfMgr.dll` -> `Filters\h264decdll.dll`（跳过已验证在系统重启后才能卸载干净的驱动无关操作，全部只读使用并反向释放）：
  - **主路径（Pass 1 满速 + Pass 2 30 FPS 稳态）**：`CVR_CreateVideoRender(&vr, hwnd)` -> `BSM_Init(vr)` -> `h264_dec_open(0, 0, 1)` -> `h264_dec_header` -> `CVR_SetVideoFormat(vr, 1 /* I420 */, w, h, &rect, &yStride, &uvStride)`、`CVR_SetDisplayMode(vr, 0, 0, 0)`、`CVR_SetDstRect(vr, 0.0f, 0.0f, 1.0f, 1.0f)`、`CVR_SetRenderLayer(vr, 0, 0.0)` -> 循环 `h264_dec_process` + `CVR_WaitComplete` + `BSM_OutputSurf(outSurf, 0)`。Pass 1 运行 250 帧（上限 10 秒）测最高零拷贝 FPS；若渲染帧数不少于 10 帧，重新打开解码器运行 Pass 2（33 ms 节拍、100 帧）测 30 FPS 下的 `GetIdleTime` 系统忙比例。
  - **回退路径（Fallback）**：仅当主路径打开/解析失败或渲染 0 帧时触发，关闭主路径解码器后以 `h264_dec_open(0, 0, 0)` 重开，使用 `h264_dec_surface_lock` -> `CVR_LockSurface` 拷贝 I420 -> `CVR_UnlockSurface` -> `CVR_Render(vr, surf, 0)` 测最多 50 帧。
- **报告字段判读**：
  - `F0`..`F4`：前 5 帧的 `h264_dec_process` 返回值（`0` 正常、`-11` 表示 DPB 仍有缓冲帧待吐出）、字节消耗、`outSurf` 指针及单帧解码/渲染耗时。
  - `PASS1` / `PASS2` / `FALLBACK`：`decoded`、`rendered`、`nullSurf`、`drain`、`ms`、`fps`、`decMaxMs`、`renMaxMs`、`late`（超过 33 ms 的帧数）、`cpuBusyPct`、`minFreeRam`、`waitErr`、`outErr`、`lastRc`。
  - `VERDICT`：用户触摸评价（`1=正常流畅`、`2=有画面卡顿`、`3=花屏/偏色`、`4=无画面/黑屏`、`0=未选/跳过`）。
- 离线验证运行 `python -X utf8 test_h264test.py`，在 Unicorn ARM 模拟器下直接对真实提取出的 `h264decdll.dll` 与 `BHSurfMgr.dll` 进行 ABI 实跑冒烟校验，并在 `0x10000` 和 `0x50000` 两个基址完整覆盖 `H264TEST.EXE` 的零拷贝、`-11` 排空偏移处理、触摸中断、拷贝回退、文件缺失/加载失败、报告递增与超时分支。

## 3.6 提取车机解码与渲染 DLL 以核对 C 接口签名

[3.6 实测 DM01](reports/A4L/DM01.TXT) 及全部 9 个解密/渲染 DLL 已从 U 盘备份至本地（`reports/A4L/dec_bin/`，不入库）并完成逐字节 CRC-32 与 SHA-256 校验（9/9 成功，合计 `817664` 字节）。通过 `pefile` + `capstone` 对提取镜像的反汇编，已确认 3 个核心组件的确切 C ABI：
- `h264decdll.dll`：`h264_dec_open(arg0, arg1, useSurfMgr)` 在 `useSurfMgr=1` 时调用 `PVREnableSurfMgr(g_pvr, 0)`；`H264DecParam` 为 24 字节（`+0x0c inBuf`、`+0x10 inLen`、`+0x14 outSurf`），`h264_dec_process` 返回 `0` 或 `-11` 时把本帧消耗字节数回写至 `inLen`（但 `-11` 排空调用不消耗新输入）。
- `BHVidRenderer.dll`：`CVR_SetVideoFormat(vr, fmt, w, h, &srcRect, &yStride, &uvStride)` 中 `fmt=0/1/2` 对应 `YV12` / `I420` / `IMC3`；`CVR_SetDstRect` 接收 4 个 IEEE-754 单精度 `float` `[0.0f..1.0f]`，`CVR_SetRenderLayer` 接收 `layer` 及 `double` alpha。
- `BHSurfMgr.dll`：`BSM_Init(vr)` 绑定渲染器实例后，可在 `h264_dec_process` 输出 `outSurf` 时通过 `BSM_OutputSurf(outSurf, 0)` 零拷贝提交显示。

停车后只插测试 U 盘，无需连接手机或拔盘，运行 `\USB Disk\CEProbe\DUMPDEC.EXE`，操作步骤见 [DUMPDEC.TXT](release/CEProbe/DUMPDEC.TXT)。保存清单 `DM01.TXT` 及 `DEC_BIN\` 目录下的 9 个解码与渲染组件。

- 由于路畅 I9 的 `h264decdll.dll`、`BHVidRenderer.dll`、`BHSurfMgr.dll` 及 VisualOn 解码封装（`voH264Dec.dll`、`voVidDec.Dll`、`voFltVR.Dll`、`voPV.dll`、`voCCRRR.Dll`、`voMP4FR.dll`）无公开 C 头文件，[提取程序](probe/dumpdec.c) 仅只读流式拷贝这 9 个白名单 DLL（总计约 800 KiB）到 `\USB Disk\CEProbe\DEC_BIN\`，并记录各文件字节数与 IEEE CRC-32。不修改车机内置存储或注册表，不触碰 `\Storage Card`。
- 离线验证运行 `python -X utf8 test_dumpdec.py`，在两组基址下用 Unicorn ARM 模拟器覆盖 9 文件完整流式拷贝与 CRC-32 核对、缺失文件、目标已存在不覆盖、超大文件拒绝、路径守卫及写入异常场景。

## 3.5 硬件 H.264 解码与副厂播放器只读探测

[3.5 实测 DC01](reports/A4L/DC01.TXT) 已备份并与 U 盘核对一致（SHA-256 `31149B285F3FB6BCDC7F0C8F0204D89F5FD7F990CE7D80E4467A1B6C2CBB02F8`）。实测确认 `HKCR\Filter`、`HKCR\DirectShow\MediaObjects` 和 `HKCR\Media Type\Extensions` 仅包含微软内置的 WMV / ASF / AVI / MPEG-1 组件，无 MP4 拆包或 H.264 DirectShow 滤镜（直接解释了 0.7 `RenderFile` 报错的原因）。同时查明该车机为路畅（RoadRover）I9 平台（`\StaticStore\I9\Manager.exe`、`\NAND FLASH\Bin_CE\Roadrover_Zone.exe`），在 `\StaticStore\I9\` 自带完整独立媒体解码与渲染栈：
- `\StaticStore\I9\Filters\h264decdll.dll`（6 个导出函数：`h264_dec_open`、`h264_dec_header`、`h264_dec_process`、`h264_dec_surface_lock`、`h264_dec_surface_unlock`、`h264_dec_close`），直接从 `\Windows\pvr_mved1.dll` 导入 20 个 PowerVR MVED1 硬件解码接口（`PVRInitialise`、`PVRVDADecodeBegin`、`PVRVDADecodeProcessCmds`、`PVRVDADeblock*`、`PVRSurface*` 等）。
- `\StaticStore\I9\Filters\voH264Dec.dll`（VisualOn H.264 解码封装：`voH264DecInit`/`Process`/`GetParameter`/`SetParameter`/`Uninit`），以及 `voMP4FR.dll`、`voAACDec.dll`、`mpeg4decdll.dll`、`mpeg2decdll.dll`、`wmvdecdll.dll`、`jpgdecapi.dll`。
- `\StaticStore\I9\BHVidRenderer.dll`（18 个 `CVR_*` 视频渲染导出函数，依赖 `DDRAW.dll` 的 `DirectDrawCreate`）与 `BHSurfMgr.dll`。
- 加载验证确认 `\Windows\pvr_mved1.dll`（`load=OK`）、`ddraw.dll`（`DirectDrawCreate=1`）、`quartz.dll`、`msdmo.dll`、`libEGL.dll`、`libGLES_CM.dll`、`imaging.dll` 均可在用户态正常加载；`\Windows\VideoProcessNew.dll` 与 `\Windows\SPGOD_CE_DLL.dll` 为 `loadErr=193`（仅内核态可加载）。

停车后只插测试 U 盘，无需连接手机或拔盘，运行 `\USB Disk\CEProbe\DECODE.EXE`，操作步骤见 [DECODE.TXT](release/CEProbe/DECODE.TXT)。保存 `DC01.TXT`。

- 针对 0.7 中 DirectShow `RenderFile` 无法打开 `.mp4`（[VD06](reports/A4L/VD06.TXT)）但副厂「电影」可播放 H.264 的差异，[探测程序](probe/decode.c) 以纯只读方式排查真实解码接口：枚举当前运行进程（`toolhelp.dll`）、DirectShow Filter / DMO / 视频解码 DMO 与媒体扩展名注册表项、`PVR/VGD/DSP` 驱动配置与显示驱动、扫描 `\StaticStore` / `\NAND FLASH` / `\Program Files` 下的可执行文件与 DLL（不触碰 `\Storage Card`），解析 `\Windows` 相关视频/PowerVR DLL、注册表组件及内置存储媒体相关 PE 文件的导出/导入表，最后逐个刷新日志并探测加载相关媒体与厂商 DLL。
- 离线验证运行 `python -X utf8 test_decode.py`，在两组基址下用 Unicorn ARM 模拟器与合成 PE32 二进制验证导出/导入解析、ROM 访问拒绝、畸形 PE 边界、路径守卫与异常恢复。

## 3.4 先确认对照服务，再查询 CarPlay 控制服务

[3.4 首次实测 OR01](reports/A4L/OR01.TXT) 已备份并与 U 盘核对一致。模式 4 切换、配置 5 及 NCM 参数读取、接口 5 前两帧 IPv6 接收与校验、对端发现、DAD（108 字节）与 NS（116 字节）发送、接口复原及临时规则和 DLL 清理均正常完成（`usbError=0`、`osError=0`、`RuleAbsent=1`、`cleanupCode=0`、`dllRemoved=1`）。但邻居验证阶段等待 NA 超时（`ndStage=5`、`ndResult=6`、`rxBlocks=3`、`naSeen=0`、`matched=0`、`ms=2964`），因此跳过顺序 mDNS 查询（`controlReady=0`、`controlBytes=0`、`askBytes=0`），3.4 的顺序查询尚未在实车上观测到。

[3.3 实测 SP01](reports/A4L/SP01.TXT) 已备份核对。IPv6 邻居验证成功，两个 USB 写入分别完成 134 和 129 字节。接收阶段 askBlocks=0、askTail=6，未收到任何数据块。对照也没有回应，不能推断目标服务是否存在。两路接口已复原，临时规则和 DLL 清理成功。

停车后运行 \USB Disk\CEProbe\IPORDER.EXE，见[操作说明](release/CEProbe/IPORDER.TXT)。先查询 _remoted，只有校验和、地址、端口、事务编号、问题和相应服务记录通过检查，才发送 _carplay-ctrl 查询。两次查询使用不同编号和独立接收窗口。不额外重试，不配对。保存 OR01。

controlBlocks 和 controlMs 分别记录对照阶段接收块数和等待时间。controlReady=0、askBytes=0 表示跳过目标，controlReady=1 且 askBytes=134 才表示完成目标写入。askBlocks 只统计第二阶段。askTail 为最后的传输状态，应结合 replies 和 responseRR 解读。离线测试用 python driver/iphone/test_live.py --order34。

## 3.3 分别查询 CarPlay 控制服务和对照服务

[3.2 实测 DT01](reports/A4L/DT01.TXT) 已核对。firstMismatch=288 是 32 和 256 之和。地址、端口、编号匹配，qd=1、an=1，echoMask、partialRR 和 partialSrv 都是 16。手机只回显 _remoted 并返回相关服务记录。两路接口复原及临时规则和 DLL 清理成功。无法据此判定手机是否支持 CarPlay。

停车后运行 \USB Disk\CEProbe\IPSPLIT.EXE，见[操作说明](release/CEProbe/IPSPLIT.TXT)。邻居验证成功后，在同一 USB 链路先后发两个不同编号的单问题 PTR 查询，共用接收窗口。用户无需信任或配对。保存 SP01。

askBytes、replies、responseRR、srv 对应 _carplay-ctrl，期望发送 134 字节，服务位为 1。controlBytes、controlReplies、controlRR、controlSrv 对应 _remoted，期望发送 129 字节，服务位为 16。wrongID 和 wrongQuestion 分别记录编号或问题检查未通过的数量。askTail=6 只表示最后一次接收等待超时。对照有回复而目标静默，只能说明本次未观察到目标回复。离线测试用 python driver/iphone/test_live.py --split33。

## 3.2 记录单播应答未匹配的原因

[3.1 实测 DQ01](reports/A4L/DQ01.TXT) 已核对。邻居验证成功，发出 209 字节查询，收到一个数据块，multicast=0、unmatched=1、neighborNS=0、replies=0。最后一次等待超时，两路接口复原，临时规则及 DLL 已清理。用户在提示拔下手机、插回原 U 盘时看到信任提示。日志不能确定弹窗来源。

停车后运行 \USB Disk\CEProbe\IPDETAIL.EXE，见[说明](release/CEProbe/IPDETAIL.TXT)。保持 3.1 的发送方式和严格判据不变。保存 DT01。firstMismatch 只记录首个未匹配包，各位可相加。1 为目标 IPv6 地址不同，2 为目标 MAC 不同，4 为目标端口不同，8 为编号不同，16 为未设置响应位，32 为问题数量非四，64 为无答案，128 为问题解析或类型、类检查失败，256 为问题服务掩码非 23。qd、an、echoMask 分别记录该包的问题数、答案数和前四个问题的类型掩码。

partial 单独统计地址、端口、编号、响应位匹配且有答案、通过解析但问题回显未完全匹配的报文。partialRR、partialSrv 为对应类型掩码，invalid 是该分支未通过解析的次数。它们不计入严格匹配的 replies。离线测试用 python driver/iphone/test_live.py --detail32。

## 3.1 区分直接应答和组播

[3.0 实测 AQ01](reports/A4L/AQ01.TXT) 已备份。用户未点击信任。邻居验证通过，发送 209 字节，随后收到 1 条组播，responseRR 和 srv 都是 112，和被动观察相同。最后一次等待超时。两路复原、临时规则及 DLL 清理成功。无法确定组播与查询的因果关系或弹窗来源。

停车后运行 \USB Disk\CEProbe\IPDIRECT.EXE，见[操作说明](release/CEProbe/IPDIRECT.TXT)。沿用四个问题，通过 [RFC 6762 §6.7](https://datatracker.ietf.org/doc/html/rfc6762#section-6.7) 的方式请求单播回复。仍只发一次查询，无需授权信任。保存 DQ01。

replies 只计入来自已验证手机、地址和端口匹配、编号一致并回显四种 PTR 问题的有效单播回答。multicast 单独统计组播，unmatched 记录未匹配的候选 UDP 包，neighborNS 记录询问车机临时地址的邻居请求。本版不会额外回应邻居请求。手机若只回显部分问题、未使用单播或需要进一步地址解析，可能得不到匹配回复。未匹配不能排除服务存在。模拟测试用 python driver/iphone/test_live.py --direct31。

## 3.0 通过 USB 主动查询本地服务

[2.9 实测 CX01](reports/A4L/CX01.TXT) 已核对备份。接口 5 首帧校验通过后，保持 IN 管道打开，USBMUX 在 12 毫秒内返回 2.0，随后又收到 4 块数据、4 帧通过校验的 IPv6。两路接口复原、临时匹配与 DLL 清理成功。只验证了交替传输。被动监听的 responseRR 和 srv 仍为 112。

停车后运行 \USB Disk\CEProbe\IPASK.EXE，见[操作与异常处理](release/CEProbe/IPASK.TXT)。复用 2.5 邻居验证，匹配后只发一个 IPv6 mDNS 多问题 PTR 查询，不发 USBMUX。只统计同一手机发往 ff02::fb 的直接 UDP 组播。保存 AQ01。

askBytes 是发送字节数，askTail 是最后的传输状态，6 表示等待超时，仍需检查此前的 replies。responseRR 与 srv 的位值 1、2、4、16 分别对应 _carplay-ctrl、_carplay、_airplay、_remoted。查询后的通告也可能是自发广播。未见回应不能排除服务存在，看到标识也无法确认认证或投屏。离线验证用 python driver/iphone/test_live.py --ask30。

## 2.9 保持网络管道打开，验证 USBMUX 查询后能否继续接收

[2.8 实测 CB01](reports/A4L/CB01.TXT) 在配置 5 下接口 3 超时，接口 5 收到 3802 字节，5 帧 IPv6 校验通过。mDNS 服务匹配结果与 DR01 相同，未见 CarPlay 标识。恢复网络接口后 USBMUX 收发各 20 字节，返回 2.0。两路接口复原及临时规则清理成功。

停车后运行 \USB Disk\CEProbe\IPCOEX.EXE，按[操作说明](release/CEProbe/IPCOEX.TXT)保存 CX01。接口 5 首次收到数据块后保持网络管道打开，串行执行一次版本查询，再继续接收。muxMs 为查询耗时，postBlocks 为查询后收到的块数。muxResult=1 且 preChecked 和 postChecked 都大于零才确认查询前后都收到有效 IPv6 帧。后续无包可能只是手机静默。本轮不验证并发传输、认证或投屏。

离线测试命令为 `python driver/iphone/test_live.py --coex29`。

## 2.8 在同一 USB 配置上依次验证网络和控制通道

停车后运行 \USB Disk\CEProbe\IPBOTH.EXE，见 [操作与异常处理](release/CEProbe/IPBOTH.TXT)。已完成实车测试，见 CB01。

[2.7 实测 DR01](reports/A4L/DR01.TXT) 已备份。接口 3 超时，接口 5 收到 3734 字节和 5 帧通过校验的 IPv6 数据。mDNS 有 3 条查询和 1 条回应。responseRR 和 srv 都为 112，匹配 _remoted、_remotepairing、_apple-mobdev2。questions 为 880，另含其他 TCP、UDP 类型。未匹配四种目标服务。只能确认观察窗口中的服务类型，无法推断配对状态。两路复原成功，规则及 DLL 清理正常。

2.8 仍检查 mDNS。若接口 5 首次接收完成、网络接口已恢复并且 USB 未报告释放异常，在同一次配置 5 连接下核对 USBMUX 接口 1 的端点 0x85 和 0x04。只做一次版本交换，不发 IP 包，不请求配对或打开应用会话。成功仅表明两种功能可以先后工作，仍需单独验证并发使用和认证。正常退出保留 54 KiB 的 IPRUN28.EXE，可按说明清理。

muxResult 为 0 表示跳过，1 表示版本有效，2 表示端点不符，3 或 4 表示打开接收或发送管道失败，5 至 9 表示提交失败、超时、状态异常、长度不符或停止，10 表示协议不符，11 表示释放异常。muxStage 的 1 至 5 依次为开接收、开发送、发请求、收回应、检查版本。核对 tx、rx 各 20 字节及 major、minor，并同时检查 nextCleanup 与接口恢复结果。

构建后运行 python driver/iphone/test_live.py --combo28，模拟器会核对网络管道关闭和接口恢复顺序、请求内容、异常版本、端点变化、超时与短传输。

## 2.7 区分 mDNS 记录和服务类型

停车后用原盘运行 `\USB Disk\CEProbe\IPREC.EXE`，参照 [上车步骤及异常处理](release/CEProbe/IPREC.TXT)。离线测试通过，尚待实车验证。保存 DR 报告。

[2.6 实车报告 DN01](reports/A4L/DN01.TXT) 已核对备份。接口 3 超时，接口 5 收到 3802 字节、5 帧通过校验的 IPv6 数据。解析了 3 条 mDNS 查询、1 条回应，未拒绝报文。四种预设标识均未匹配。未记录其他类型，无法从旧报告判定回应内容。两路均已复原，临时规则和 DLL 已清理。2.5 的双向验证结论不变。

2.7 沿用只接收流程，未加入网络发送。保留 2.6 的服务位，额外匹配 16 的 _remoted、32 的 _remotepairing、64 的 _apple-mobdev2、128 的 _apple-pairable，名称参考 [pymobiledevice3 的 Bonjour 定义](https://github.com/doronz88/pymobiledevice3/blob/master/pymobiledevice3/bonjour.py)。256 和 512 表示其他 TCP 和 UDP 类型，不保存名称。命中类型不代表可用或已配对。

recordIF 行的 qTypes 表示问题，queryTypes 表示查询附带记录，replyTypes 表示回应内的记录。这三个字段采用独立的位值组合，1 为 A，2 为 AAAA，4 为 PTR，8 为 SRV，16 为 TXT，32 为 ANY，64 为 NSEC，128 为其他。类型仅反映记录头。服务类型仍看 dnsIF 行。短时间未见标识不能排除后续出现。

运行 python driver/iphone/test_live.py --records27 验证。常规退出保留 52.5 KiB 的 IPRUN27.EXE，旧版只清理文件名和内容都一致的 16 个已知助手。

## 2.6 识别手机主动发来的 mDNS 服务类型

停车后运行 `\USB Disk\CEProbe\IPMDNS.EXE`。先看 [风险和操作步骤](release/CEProbe/IPMDNS.TXT)。2.6 实车结果见上方。按提示只接一次同一部已解锁的手机，等换盘提示后保存 DN 报告。未发现标识也请保存。

### 2.5 实车结果

[NN01.TXT](reports/A4L/NN01.TXT) 已备份并与 U 盘核对一致。车机使用配置 5，接口 3 等待超时。接口 5 上先收到两帧校验通过的链路本地 IPv6 数据。车机打开了发送管道，发送 108 字节的地址冲突检查和 116 字节的邻居请求，验证阶段收到 4 个数据块，其中 1 个候选邻居通告匹配。ndResult=1、matched=1、usbError=0、osError=0。两个接口都恢复为设置 0，临时匹配规则和驱动 DLL 均已清理。这确认了本次 USB 链路上的 IPv6 邻居请求与回应。系统网卡、应用会话、认证和 CarPlay 仍未验证。

### 2.6 检测范围

基于 2.4 的接收版本构建，不编入 2.5 的网络发送逻辑。沿用已验证的 USB 模式与临时配置测试，接口 3 读取一次，接口 5 最多 12 次。按 [mDNS 规则](https://www.rfc-editor.org/rfc/rfc6762.html) 区分查询与回应。[解析器](driver/iphone/dns26.h) 只对已通过 UDP 校验的 5353 端口相关报文检查 DNS 格式，支持 [名称压缩](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1.4)，限制长度、条数、指针和遍历次数。记录名只比较末尾的类型标签，未完整解析的报文不提交部分匹配结果。

| DN 报告字段 | 判读 |
| --- | --- |
| dnsIF / queries / replies / rejected | 按接口分别统计解析的查询、回应及拒绝解析的报文数 |
| questions | 手机查询的服务类型 |
| queryRR | 查询报文中附带记录的类型，可能是已知答案或探测记录 |
| responseRR | 回应中 TTL 非零的 PTR、SRV 或 TXT 记录匹配到的类型 |
| goodbye / srv | 回应中的零 TTL 类型，以及有非零端口的有效期内 SRV 类型 |

后五个类型字段是按位组合的数值。1 对应 `_carplay-ctrl._tcp.local`，2 对应 `_carplay._tcp.local`，4 对应 `_airplay._tcp.local`，8 对应 `_raop._tcp.local`。例如 12 代表后两项。类型选取参考 [社区对一款适配器的记录](https://github.com/lvalen91/CPC200-CCPA_resources/blob/main/documentation/02_Protocol_Reference/carplay_handshake.md)，仅作候选，不能推断本机必然出现这些类型。只看到查询无法证明手机提供该服务，短时间未见标识也不能排除后续出现。

报告不含实例名称、地址、服务端口或报文正文。程序只清理文件名和内容均匹配的 15 个旧助手，正常退出保留 51 KiB 的 IPRUN26.EXE 供复用。构建后运行 `python driver/iphone/test_live.py --mdns26`。[离线样本](driver/iphone/mock26.py) 覆盖大小写、名称压缩、复合记录、查询附带记录、下线通知、截断、循环指针和无关流量。

## 2.5 USB 双向通信验证

停车后运行 `\USB Disk\CEProbe\IPND.EXE`。先看 [风险、发送范围和操作步骤](release/CEProbe/IPND.TXT)。这是首次允许发送网络帧的测试版，第二个弹窗默认选否。确认接受才选是。仍用上次的 iPhone 与原线，只接一次，等换盘提示后保存 NN 报告。2.5 实车结果见上方。

### 2.4 实车结果

[NV01.TXT](reports/A4L/NV01.TXT) 已备份并核对。手机重新接入后车机使用配置 5。接口 3 在约 1206 ms 内未收到数据。接口 5 从第 48 到第 1806 ms 收到了 5 个 NTB16，共 3802 字节，内含 5 帧 IPv6 数据。地址类别均为链路本地源、组播目的。所有 5 帧上层校验和均通过，4 帧 UDP 使用 mDNS 端口，1 帧为 ICMPv6 组播侦听消息。最后一次继续等待超时，已收到的帧仍有效。没有停止信号，两路均恢复为设置 0，规则和 DLL 均已清理。仅靠端口无法确认具体服务，更无法确定 CarPlay 是否可用。

### 2.5 的验证范围

* 沿用 2.4 的设备、配置和端点检查。接口 3 继续只接收，接口 5 匹配实时收到的有效 IPv6 链路本地源、有效单播 MAC、mDNS 组播目的地址和目的端口、跳数限制 255 及 UDP 校验和。找到符合条件的来源后停止首轮统计。2.4 没有记录全部匹配条件，本次有可能跳过发送。
* [驱动](driver/iphone/nd25.h) 只在当前连接的接口 5 上打开实测的 0x06 发送端点。使用临时生成的本地 MAC 和链路本地地址。先发一次重复地址检测请求。等待至少 1 秒且未发现冲突，才向刚才观察到的对端发一次邻居请求。不重发，不发送路由通告，不调用手机应用服务，不保存帧内容或地址。协议依据为 [重复地址检测](https://www.rfc-editor.org/rfc/rfc4862.html#section-5.4)、[IPv6 邻居发现](https://www.rfc-editor.org/rfc/rfc4861.html#section-7.1.2) 及 [IPv6 组播地址映射](https://www.rfc-editor.org/rfc/rfc2464.html#section-7)。NTB16 中以太网从偏移 30 开始，IPv6 从偏移 44 开始，匹配本机报告的 4 字节负载对齐，参考 [USB-IF NCM 规范](https://www.usb.org/sites/default/files/NCM11.pdf#page=28)。
* 仅在收到校验和、跳数、请求回应标志、源与目标地址、双方 MAC 和目标链路层地址选项均匹配的邻居通告后记录 matched=1。校验比单纯判断收到数据严格，未匹配时仍需查看发送阶段和错误码。即使验证通过，也只说明该 USB 链路能进行邻居请求与回应，尚未建立系统网卡、应用会话或 CarPlay。
* 正常退出撤销临时匹配项并删除 DLL，保留 53.5 KiB 的 IPRUN25.EXE 供复用。清理旧助手只处理文件名和内容都相符的 14 个已知副本。

| NN 报告项 | 判读 |
| --- | --- |
| ndPeer / outOpened | 1 分别表示获得合格来源、打开接口 5 的发送管道 |
| ndStage | 0 未进入，1 打开发送管道，2 发送地址冲突检查，3 等待冲突迹象，4 请求手机回应，5 等待匹配的通告 |
| ndResult | 0 未运行，1 已匹配，5 提交失败，6 超时，7 USB 或系统状态异常，8 长度不符，9 停止，10 解析异常，11 释放异常，12 打开失败，15 可能冲突，16 达到接收次数上限 |
| dadBytes / nsBytes | 两次完整发送的 USB 字节数依次为 108 和 116。写入完成不能单独证明收到回应 |
| rxBlocks / naSeen / matched | 验证阶段收到的块数、候选通告数、是否匹配。trafficIF 仍统计验证前的接收，二者分开 |
| nextCleanup / restore / after | 应同时检查 USB 清理状态和接口复原结果 |

构建后运行 `python driver/iphone/test_live.py --nd25`。[离线测试](driver/iphone/mock25.py) 通过独立的 Python 帧构造器逐字节核对 ARM 驱动发出的两条请求，覆盖应答、静默、冲突、取消、错误校验和、错误来源、错误选项与未请求的通告等情况。

## 2.4 统计 iPhone 发来的 IPv6 数据

停车后用原盘运行 `\USB Disk\CEProbe\IPV6.EXE`，请先看 [上车步骤、风险和异常处理](release/CEProbe/IPV6.TXT)。2.4 已有实车数据，见上方记录。使用同一部已解锁的 iPhone，按提示只接一次，自动重连和继续接收时保持连接。超时也请保存 NV 报告。

### 2.3 实车结果

[NS01.TXT](reports/A4L/NS01.TXT) 已备份并与原盘核对。手机重连等待约 4202 ms，车机再次选中配置 5，未收到停止信号。两路接收管道都成功打开，均从备用设置 1 恢复到 0。临时规则和 DLL 清理正常。

| 接口 | 首次接收耗时 | 结果 |
| --- | --- | --- |
| 3 | 1206 ms | 这次等待超时，未收到数据 |
| 5 | 66 ms | 260 字节，识别一个 NTB16 中的一帧以太网数据，类型为 IPv6 |

2.3 只识别以太网类型，没有保存原始帧。无法从旧报告追溯 IPv6 头、具体协议或校验和。已确认手机向车机的 USB 接收路径有数据，双向通信与 CarPlay 仍未验证。

### 2.4 检测方法

沿用 2.3 的计时、两次确认与恢复检查。接口 3 只做一次对照。接口 5 首次接收且 NTB16 解析通过后才继续，最多 12 次，开始接收约 2400 ms 后不再提交新读取。每次等待约 1200 ms，遇到超时、停止、传输或布局异常就结束。后续读取与首包结果分开记录。没有打开网络发送管道，不保存帧内容或地址，不配对。临时助手 IPRUN24.EXE 为 49 KiB，可复用。只清理名称和内容都核对成功的 13 个已知旧助手。

[解析逻辑](driver/iphone/traffic24.h) 核对 IPv6 版本和长度，有限处理逐跳与目的选项，跳过分片、路由头和其他不支持的格式。按 [RFC 8200 第 8.1 节](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1) 计算 ICMPv6、UDP 和 TCP 校验和。分类参考 [IPv6 邻居发现](https://www.rfc-editor.org/rfc/rfc4861.html)、[MLDv2](https://www.rfc-editor.org/rfc/rfc3810.html) 和 [组播 DNS](https://www.rfc-editor.org/rfc/rfc6762.html)。协议类型和端口计数不能确认应用服务可用。

| NV 新字段 | 判读 |
| --- | --- |
| rxIF / inMs / portMs | 保留 NS 的首次读取结果及耗时。portMs 包含后续接收和恢复 |
| trafficIF / blocks / bytes / frames | 按接口汇总完整通过 NTB16 布局检查的数据块数、USB 字节数、以太网帧数 |
| firstMs / lastMs | 从首次提交开始算，首个和最后一个可解析块的耗时 |
| tail / tailUsb / tailOs / layout | 0 未继续读取，6 后续等待超时，9 停止，10 后续布局不支持，13 观察时间到，14 达到 12 块。其他传输错误沿用 NR 含义。后续超时不抵消首包 |
| ip6 / shortIP / linkSrc / zeroSrc / multi | 头部基本检查通过、版本或长度异常、链路本地源、未指定源、组播目的分别计数 |
| checked / badSum / badBody / linkOK | 上层校验和通过、校验和错误、长度或头部异常、校验通过且源为链路本地的数量 |
| icmp / udp / tcp / mdnsPort / dhcpPorts | 通过校验的协议计数，后两项仅判断端口特征 |
| rs / ra / ns / na / dadHint / mld | 识别路由请求与通告、邻居请求与通告、源未指定的邻居请求、组播侦听消息类型 |

构建后运行 `python driver/iphone/test_live.py --ipv6`。[合成数据测试](driver/iphone/mock24.py) 包括 3 超时和 5 收到单个 260 字节块的组合、连续接收、多帧、分片、错误校验和、异常长度、停止与恢复。样本中的地址和协议为离线构造。

## 2.3 分开计时，重新测试 NCM 接收

停车后用原盘运行 `\USB Disk\CEProbe\IPWAIT.EXE`，先看 [操作步骤、风险及异常处理](release/CEProbe/IPWAIT.TXT)。2.3 已有实车结果，见上方记录。只接一次同一部已解锁的 iPhone，自动重连期间保持连接。正常测试不用点「停止检测」。等看到换盘提示再拔手机。无论结果如何都请保存 NS 报告。

### 2.2 实车结果

[NR01.TXT](reports/A4L/NR01.TXT) 已在电脑备份。配置 5 生效，两个控制接口的参数都读到了。检测总共用时 20332 ms，其中包括等待手机接入的时间。

| 数据接口 | 进入接收前 | 接收结果 | 退出时 |
| --- | --- | --- | --- |
| 3 | 起始设置 0，已切到 1，成功打开接收管道 | stage=5、result=9，收到停止信号，未取得数据 | restore=1、after=0，恢复并核对成功 |
| 5 | 未启动 | stage=0、result=0，跳过 | 未改动 |

nextCleanup=0、RuleAbsent=1、cleanupCode=0、dllRemoved=1，未发现 USB 释放或清理异常。此次没有完成两路接收测试，仍无法判断手机是否会主动发送网络帧。

### 2.3 改动与验证

[2.2 计时逻辑](driver/iphone/watch20.h) 在等待第二次回调达到 12 秒时，即使回调已经开始，也可能置位停止标志。报告没有单独记录重连耗时、窗口关闭或停止按钮事件，不能仅凭 20332 ms 的总耗时认定实车触发原因。

* [新计时逻辑](driver/iphone/watch23.h) 将初次等待、重连等待分别设为约 45 秒和 20 秒。每次观察到回调已开始后，给本次处理另计 15 秒。空闲截止时若回调已经取得处理权，计时器切入处理阶段。取消或处理超时后等回调结束再提示换盘。系统阻塞时这些时间可能延长。
* 沿用 2.2 的 USB 请求条件、每个接口一次接收及约 1200 ms 等待，接收后尝试恢复并回读。保持只接收，不增加网络发送、配对或重置操作。正常退出保留 45.5 KiB 的 IPRUN23.EXE 供复用，旧助手仅清理 12 个已知且字节相符的版本。
* [模拟回归](driver/iphone/mock23.py) 使用合成的静默手机。以 11500 ms 时已进入接口 3 接收、12100 ms 时触发定时器的时序检查两版 ARM 程序。2.2 复现接口 3 停止和接口 5 跳过，2.3 完成两路接收等待和恢复。另覆盖重连等待接近截止、回调恰好与空闲截止竞争、按钮、关闭、Esc 和处理超时。构建后分别执行 `python driver/iphone/test_live.py --rx22` 与 `python driver/iphone/test_live.py --wait23`。

| NS 新字段 | 判读 |
| --- | --- |
| stopSource | none 表示助手未发停止请求。button、close、esc 对应停止按钮、窗口关闭、Esc。firstWait、secondWait 是尚未接入或重连的等待超时。firstWork、secondWork 是回调处理超时。transition 表示切换时请求终止 |
| stopMs / slot / stopStep | 助手发出停止请求或空闲截止时，距启用匹配的毫秒数、回调序号及所处步骤 |
| firstStop / secondStop | 两次回调各自的停止标志。Finish 表示结束时的回调状态，应与停止来源一起看 |
| firstSeen / firstMs / waitStarted / secondSeen / reconnectMs / secondWorkMs | 由助手约每 500 ms 观察一次，可能漏掉过快的中间步骤。重连耗时包含等待回调的时间。仅在相应标志生效时判读 |
| portMs / inMs | 驱动分别记录该接口总用时及接收用时，单位为毫秒。先检查 rxIF 的 result、stage 和 restore，沿用下方 NR 的含义 |

## 2.2 测试 iPhone NCM 数据接收

停车后用原盘运行 `\USB Disk\CEProbe\IPRX.EXE`，先看 [测试步骤和异常处理](release/CEProbe/IPRX.TXT)。2.2 已有实车报告，见上方结果。继续用上次那部手机和数据线，保持解锁，只接一次。即使两路超时也请保存 NR 报告。无需重测 2.1。

### 2.1 实车结果

[NB01.TXT](reports/A4L/NB01.TXT) 记录了从配置 3 到配置 5 的变化。临时偏好回读成功，等待 264 ms。请求模式 4 后再次收到回调，手机公布 6 套配置，WinCE 采用了配置 5。配置 5 与 6 均查到两组由 CDC Union 明确关联的接口。只有活动配置 5 实际接受了参数查询。

| 配置 5 控制接口 | 数据接口 | 备用设置 | 通知端点 | 接收端点 | 发送端点 | GET_NTB_PARAMETERS |
| --- | --- | --- | --- | --- | --- | --- |
| 2 | 3 | 1 | 0x86 | 0x87 | 0x05 | 28 字节，成功 |
| 4 | 5 | 1 | 未见 | 0x88 | 0x06 | 28 字节，成功 |

两组的 Bulk 最大包长均为 512 字节，NTB 格式位为 3，收发上限均为 32764 字节。两次 USB 回调均无释放异常，临时规则与驱动 DLL 已确认清理。2.1 没有启用数据接口，尚未验证网络帧收发、IP 通信或 CarPlay。

### 2.2 运行边界

* [USB-IF 的 NCM 规范第 46 页](https://www.usb.org/sites/default/files/NCM11.pdf#page=46) 说明备用设置 0 没有数据端点，设置 1 提供一对 Bulk 端点。本版沿用 2.1 两次确认和临时匹配流程，只有再次回调的活动配置为 5、接口特征、两组参数与实测条件匹配时才进入 [接收测试](driver/iphone/rx22.h)。
* 按接口 3、5 的顺序，调用 WinCE 的 [GetInterface](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms899299%28v%3Dmsdn.10%29) 和 [SetInterface](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms920654%28v%3Dmsdn.10%29) 检查起始值 0、临时设为 1 并回读。只开 IN 管道，各尝试接收一次，每次最多等约 1200 ms。关闭后恢复 0 再读回。若出现传输未释放或无法确认恢复的情况，停止后续操作。系统调用本身可能阻塞。
* 不开 OUT 管道，不发网络包，不配对，不修改包过滤设置。只解析单个无 CRC、无链表的 NTB16，按以太网类型统计 IPv6 和 IPv4。报告不写入帧内容或地址。收到 IPv6 类型帧不能证明双向网络已通。超时也可能是这个时间段内手机没有主动发包。
* 沿用临时匹配规则的所有权核对，正常退出撤销规则并移除 DLL。只清理前 11 个已知且字节完全相符的旧助手。正常保留 42.5 KiB 的 IPRUN22.EXE，如需删除，断开手机，在本版第一个弹窗选「否」。

| NR 报告字段 | 判读 |
| --- | --- |
| rxIF / stage | 3 或 5。阶段 1 查询原值，2 选设置 1，3 回读，4 打开 IN 管道，5 提交接收 |
| result | 0 跳过，1 完成接收，3 缺少 API，4 分配失败，5 提交失败，6 超时，7 状态异常，8 长度异常，9 停止，10 设置不符，11 释放异常，12 打开管道失败 |
| before / active / opened | 0 / 1 / 1 表示成功启用并打开接收管道。256 表示尚未读到设置，result=0 时不解读 |
| ntb / frames / ipv6 / ipv4 | ntb 为 0 未解析，1 识别，2 头部不符，3 长度或指针表异常，4 不支持的布局，5 数据报范围异常。后三项为计数 |
| restore / after | 切换过的接口应为 1 / 0。restore 为 0 表示未执行恢复，其余非 1 值为错误码 |
| nextCleanup / RuleAbsent / cleanupCode / dllRemoved | 正常为 0 / 1 / 0 / 1。nextCleanup 位 1、2、4、8、16、32 依次表示中止失败、释放失败、保留内存、释放内存异常、关闭管道失败、复原未确认 |

构建后执行 `python driver/iphone/test_live.py --rx22`。用 [合成数据与模拟 USB 接口](driver/iphone/mock22.py) 测试单路静默、双路超时、正常收包、异常长度、数据报重叠、取消、设备断开、恢复失败和参数变化等。模拟测试没有使用手机的实际网络流量。

## 2.1 测试配置 5 与 NCM 参数

停车后运行 `\USB Disk\CEProbe\IPNTB.EXE`，请先看 [两次确认、换盘和异常处理](release/CEProbe/IPNTB.TXT)。2.1 已实车验证，见上方结果。原有 2.0 及更早的程序可保留。无需重测 2.0。

### 2.0 实车结果

[NC01.TXT](reports/A4L/NC01.TXT) 显示本次请求模式 4 收到 1 字节应答，值为 0。WinCE 收到了第二次回调，完整扫描到的 USB 配置由 4 套变为 6 套。原四套主要特征保持一致，GET_MODE 从 `4,4,3,4` 变为 `6,4,3,4`。两次回调中实际使用的都是配置 3。驱动规则和临时 DLL 已确认撤销，未检测到此前九版已知的临时助手。

| 新增配置 | 描述符总长 | 接口数 | USBMUX | NCM 控制与 CDC 数据双向 Bulk | 额外的 FF/FD/01 |
| --- | --- | --- | --- | --- | --- |
| 5 | 209 字节 | 6 | 有 | 有 | 未见 |
| 6 | 264 字节 | 7 | 有 | 有 | 有 |

先测配置 5，因为有目标接口且少一个额外接口。2.0 的解析器遇到第二个 NCM 控制接口会中止配对。本次没输出 unionIndex，尚无法确定具体原因或接口数量。[社区记录](https://theapplewiki.com/wiki/iOS_USB_device_modes) 提示这两套配置可能各含两组，2.1 会分开记录。车机能创建本地 IPv6 套接字，但没有确认可用的 NCM 网卡，未测试联网、认证或 CarPlay。

### 2.1 的测试范围

* 同一手机、同一线，只接一次。两次选「是」后，先用配置 3 接入。初次回调符合 [1.9 实测特征](reports/A4L/MD01.TXT) 时，[助手](driver/iphone/watch21.h) 会核对四层临时规则、归属、DLL 和旧偏好，再把本程序创建的 05AC:12A8 易失性偏好改成 5 并回读。若校验失败、超时或取消，不请求切换。系统有可能仍然选 3。
* [驱动](driver/iphone/mode19.h) 最多请求一次模式 4。再次回调后解析配置 5 和 6，只有在实际配置为 5、共 6 套配置、配置 5 的长度和接口特征匹配、扫描成功且未超时时，才向最多两个实际 NCM 控制接口分别读取 28 字节 GET_NTB_PARAMETERS。首个请求失败或参数异常时停止。参考 [Linux CDC-NCM 参数结构](https://github.com/torvalds/linux/blob/master/include/uapi/linux/usb/cdc.h#L313-L326) 和 [读取方式](https://github.com/torvalds/linux/blob/master/drivers/net/usb/cdc_ncm.c#L482-L489)。
* [参数检查](driver/iphone/ncm21.h) 仅检查长度、格式位、收发上限的基本条件，不设定传输格式，不切换接口，不发网络包，不强制重置，不配对。成功后仍需单独验证收发能力。
* 正常撤销临时规则和 DLL，保留 37.5 KiB 的 IPRUN21.EXE 供复用。需要删除时断开手机，重进本版第一个弹窗选「否」。对于此前十版助手，仅清理文件名与内容均匹配的副本。[恢复逻辑](driver/iphone/rules12.h) 对本版写入的偏好 3 和 5 均可核对清理。

| NB 报告项 | 判读 |
| --- | --- |
| prefStage / prefError / waitMs / wrote5 | 0 未尝试，1 等待，2 已核对偏好 5，3 失败，4 超时，5 取消。写入成功还要看实际配置 |
| nextCallback / nextConfigs / nextActive / nextScan | 首先查是否为 1 / 6 / 5 / 1。若 nextActive 仍为 3，则跳过参数请求 |
| configuration / controls / ctrlIF | 配置值、控制接口总数和各接口号，每套最多记录两组详情 |
| association / union / iad | 0 未配齐，1 Union，2 IAD，3 仅按相邻接口推断，4 关联冲突。256 表示没有对应编号 |
| ntbIF / result / bytes | 0 跳过，1 收满 28 字节且初检通过，5 提交失败，6 超时，7 状态或 USB 错误，8 长度不符，9 停止，10 内容异常，11 释放失败 |
| formats / inMaxBytes / outMaxBytes | 手机公布的 NTB 格式与单次传输上限。另记录对齐、余数、除数和数据报数，未实际协商 |
| RuleAbsent / cleanupCode / dllRemoved | 正常为 1 / 0 / 1。异常时断开手机，保留报告与现场照片 |

离线验证使用 [合成 USB 描述符](driver/iphone/mock21.py) 和 [ARM 模拟测试](driver/iphone/test_live.py)。构建后运行 `python driver/iphone/test_live.py --ntb21`。覆盖两组应答、一组应答、配置仍为 3、拒绝写入、超时、偏好变更后异常退出的恢复等场景。真实车机加载驱动时的锁和时序须由实测确认。

## 2.0 可选的 USB 模式 4 测试

停车后在 **\USB Disk\CEProbe\IPNCM.EXE** 运行。请先看 [风险、两次确认和换盘步骤](release/CEProbe/IPNCM.TXT)。已完成 2.0 实车验证，结果见上方。准备好同一台 iPhone 和数据线。第二个弹窗默认选「否」，只有确认接受本次 USB 模式变化后才选「是」。测试中不要手动拔插手机等待重连。

### 1.9 实车结果

[MD01.TXT](reports/A4L/MD01.TXT) 已经完整读取四套配置，长度依次为 39、149、62、117 字节。活动配置为 3。配置 3 和 4 有 USBMUX，配置 4 还带 FF/FD/01，四套中均未发现 NCM 控制接口或 CDC 数据双向 Bulk 端点。GET_MODE 原始回复为 4,4,3,4，无法据此认定当前是模式 4。手机系统版本由用户提供为 iOS 27.2.1，检测程序未查询系统版本。没有发现八个已知旧助手文件。临时规则和驱动 DLL 已核对清理成功。

### 2.0 改动与边界

[社区的 USB 模式记录](https://theapplewiki.com/wiki/iOS_USB_device_modes) 和 [WinXPlay 的 WinCE 实现](https://github.com/Peterinor/WinXPlay/blob/d7f1fca267bb9fc01e3ba17f724714b3925db8cf/carplay/platform/wince/usb_driver/driver.cpp#L270-L289) 提供实验依据，不保证适用于该 iOS 和车机。选择配置 4 仍在原先四套配置内。请求模式 4 则可能改变手机公布的配置集合。

* 启动器使用独立文件和临时匹配项，确认后才清理可逐字节验证的旧助手。沿用 05AC:12A8 和易失性配置 3 偏好。程序不配对，不强制重置 USB，不选择新配置，不启动网卡。
* [驱动](driver/iphone/mode19.h) 使用本次实际读取的设备标识、活动配置、配置数、每套的值、长度、接口数、网络标识和四字节回复做检查。匹配 [已知样本特征](driver/iphone/switch20.h) 才尝试一次模式 4 请求。参数固定，不由报告内容提供。
* [回调](driver/iphone/live.c) 用两个独立区域收集初次和后续数据。后续回调不执行模式切换。[助手](driver/iphone/watch20.h) 等待约 12 秒，收到第二次回调就读取结果。一个回调本身不能证明发生了重新枚举。若设备标识改变、系统未回调或驱动仍持有旧缓存，可能无法观察新配置。超时不重试，系统调用阻塞仍可能导致卡住。
* 正常退出保留 33 KiB 临时助手，想删除时断开手机，在本版第一个弹窗选「否」。异常请按操作说明处理。

| NC 报告项 | 判读 |
| --- | --- |
| scan、modeReply、cfgIndex | 切换前的读取结果，与 1.9 相同 |
| transition=0 | 未进入模式切换步骤 |
| transition=1、requestCode=1、bytes=1、reply=0 | 收到预期应答，仍需检查后续配置 |
| requestCode 非 1 或 reply 非 0 | 未确认预期应答。reply=256 表示没有取得有效的单字节回复 |
| nextCallback、nextStatus、nextConfigs、nextActive | 是否观察到第二次回调，以及回调结果、配置总数和活动配置 |
| nextScan、nextOp、postIndex | 再次读取配置的完整性和各配置标识。无第二次回调时不能推断 NCM 不可用 |
| unionIndex | 按 CDC Union 描述符关联 NCM 控制接口及其数据接口，记录备用设置与端点。没有确认实际网络收发 |

运行 `python -X utf8 driver/iphone/test_live.py --switch20` 进行离线验证。含新配置的样本均为模拟。测试覆盖拒绝确认、初始特征不符、连接中断、返回非零、缺少后续回调、重复回调、模拟 NCM 和异常清理。

## 1.9 iPhone USB 配置与模式检测（已完成）

旧版 **\USB Disk\CEProbe\IPMODE.EXE** 的 [实车操作说明](release/CEProbe/IPMODE.TXT) 保留供查阅。1.9 已完成实车测试，无需重复运行。

### 1.8 实车结果

[QT01.TXT](reports/A4L/QT01.TXT) 记录 USBMUX 2.0 及控制连接成功，QueryType 的 297 字节 plist 被识别为 com.apple.mobile.lockdown，查询阶段读取两次，已发送逻辑连接关闭指令。未配对。临时规则不存在，驱动 DLL 已删除，传输释放无报错。oldRemoved=0 和 oldUnconfirmed=0 表示检查时七个旧助手路径都未发现文件，不能据此推断由哪次操作清除了文件。1.8 自身的助手是在检查后启用的。

本次连接使用配置 3，未见 NCM 接口。已确认的控制服务和本地 IPv6 套接字不足以确认媒体网络或 CarPlay。根据 [WinXPlay 的平台说明](https://github.com/Peterinor/WinXPlay/blob/d7f1fca267bb9fc01e3ba17f724714b3925db8cf/docs/devices/mrn/usb.md)，还需分开验证配对、配件认证、网络与媒体能力。

### 本版范围

[驱动](driver/iphone/mode19.h) 读取手机当前公布的配置，先取每个配置的 9 字节头，再按声明长度读取完整描述符。上限为 8 个配置，每个 1024 字节。核对头部、配置值、活动配置、接口和端点边界，读取完整后再发送一次只读 GET_MODE，参见 [usbmuxd 请求定义](https://github.com/libimobiledevice/usbmuxd/blob/master/src/usb.h) 和 [响应处理](https://github.com/libimobiledevice/usbmuxd/blob/master/src/usb.c#L703-L745)。四字节回复只作为线索，不直接映射成确定的模式编号。没有 SET_MODE、主动重枚举、USB 重置、配对、服务请求或读取字符串描述符。车机仍沿用临时匹配和配置 3 偏好，系统驱动可能阻塞。

选「是」会先尝试清理八个已知旧助手，包括 1.8。只删除与内嵌样本逐字节一致的文件。正常保存并退出后保留 29 KiB 的 IPRUN19.EXE 供复用，想一并删除时可以断开手机后重进选「否」。

| MD 报告字段 | 判读 |
| --- | --- |
| scan=1、modeReply | 完成全部配置读取及四字节模式查询 |
| scan=2 / 3 / 4 | 设备或配置结构不符、所需主机 API 不符、内存分配失败 |
| scan=5 / 6 / 7 / 8 | 提交失败、超时、状态错误、长度不符 |
| scan=9 / 10 / 11 | 停止、描述符不一致或格式异常、传输句柄释放失败 |
| op=1 / 2 / 3 | 配置头、完整配置、模式查询。index 是从零开始的配置索引，value 才是配置值 |
| muxBulk、iphethBulk | USBMUX、Apple 网络接口及其双向 Bulk 端点标识 |
| ncmControl、cdcDataBulk | 标准 NCM 控制接口、CDC 数据接口的双向 Bulk 端点。仅报告同一配置下的标识，尚未验证接口关联、驱动绑定或流量 |
| ioCleanup | 正常为 0。位值 1、2、4、8 分别表示取消失败、释放传输失败、保留缓冲区、释放内存失败 |

诊断时先核对 scan 和 op。读取不完整时不能断定缺少 NCM。完整读取也仅反映当前连接模式。离线测试命令为 `python -X utf8 driver/iphone/test_live.py --mode19`，使用 [电脑采集的四套配置](reports/A4L/iphone_usb_01.json) 与单独构造的 NCM 样本。

## 1.8 旧助手清理与服务类型确认（已完成）

旧版 **\USB Disk\CEProbe\IPTYPE.EXE** 的 [操作和异常处理](release/CEProbe/IPTYPE.TXT) 保留供查阅，已完成实车测试，无需重复运行。

### 上次实车结果

[LK01.TXT](reports/A4L/LK01.TXT) 已确认 USBMUX 2.0 握手，控制连接收到 SYN+ACK（flags=18）。版本交换后车机发出 125 字节，收到 36 字节，完成确认与关闭指令发送。报告记录 ioCleanup=0、RuleAbsent=1、cleanupCode=0 和 dllRemoved=1。未发送应用层请求。助手 EXE 的清理发生在旧版报告之后，无法由该报告确认。

### 减少换盘后的操作

选「是」会先检查旧版助手再测试，选「否」只清理，选「取消」退出。启动器对照七份内嵌样本，范围为 \Temp 中的 CPUSB10.EXE 和 IPRUN12.EXE 至 IPRUN17.EXE。文件名和内容完全相同才尝试删除，删除后复查。已缺失的文件不计数。占用、内容不符和读取失败等情况计入未确认数。未检查旧版其他文件或修改旧版驱动规则。

正常保存后直接退出，保留 35 KiB 的 IPRUN18.EXE 供下次复用。需要删除它时断开手机，重进本版选「否」。如果本版匹配规则未确认撤销，请按异常提示先清理。

### 查询范围和判读

1.8 的 [固定查询](driver/iphone/query18.h) 仅在 USBMUX 2.0 握手和控制端口连接成功后发送一次 QueryType。参考 libimobiledevice 的 [服务类型查询](https://github.com/libimobiledevice/libimobiledevice/blob/master/src/lockdown.c#L340-L378) 和 [长度前缀及 plist 封装](https://github.com/libimobiledevice/libimobiledevice/blob/master/src/property_list_service.c#L110-L128)。不请求配对、设备属性或启动其他服务。记录计数和状态，不保存原始回复。仅支持受限的 XML 回复格式，二进制及无法识别的回复保留为未确认。控制服务正常也不能证明 CarPlay 认证或媒体网络可用。

| QT 报告字段 | 含义 |
| --- | --- |
| oldRemoved、oldUnconfirmed | 已确认删除的旧助手数、未确认数。均为 0 时七个旧路径均未发现文件 |
| link=1、stage=5 | 已完成控制连接并进入查询。1.8 将查询和关闭流量单独计入 queryTx、queryRx |
| query=1、closeSent=1 | 识别到 QueryType 及 com.apple.mobile.lockdown，关闭指令已发送 |
| query=0 / 2 / 3 / 4 | 未查询 / 传输失败 / 超时 / 帧或 XML 不符合预期 |
| query=5 / 6 / 7 / 8 / 9 / 10 | 类型不符 / 服务返回错误 / 未收齐 / 二进制 plist / 停止 / 对端关闭 |
| queryStage=1 至 4 | 发送查询、等待回复、发送确认、发送关闭。queryIo 沿用 1.6 传输错误编号 |

运行 `python -X utf8 driver/iphone/test_live.py --type18` 可离线验证启动器、助手和 DLL。测试包含清理时文件占用或变动、取消、超时、分段、错误回复、长度超限和传输清理。

## 1.7 控制连接和旧版助手清理（已完成）

旧版 **\USB Disk\CEProbe\IPLINK.EXE** 的 [操作与清理说明](release/CEProbe/IPLINK.TXT) 保留供查阅。已收到实车报告，无需重复运行。

**只清理**时请断开手机并保留原盘，选「否」。**同时测试**时先选「是」，按提示换盘，保存 LK01.TXT 并退出，再进入选「否」即可。旧版助手只在明确选「否」且产品匹配项确认不存在时检查。清理中断的本版规则后，需重新进入选「否」才检查旧助手。

### 1.6 实测与遗留文件

[HV01.TXT](reports/A4L/HV01.TXT) 记录车机使用配置 3，端点结构长 20 字节，Bulk OUT 04、IN 85，最大包长 512。请求和回复各 20 字节，收到 USBMUX 2.0，传输及释放错误均为零。尚未测试上层服务、配对、认证或 CarPlay 媒体网络。

已收回的 [1.2](reports/A4L/IL01.TXT)、[1.3](reports/A4L/IC01.TXT)、[1.5](reports/A4L/MX01.TXT)、[1.6](reports/A4L/HV01.TXT) 均记录 RuleAbsent=1、cleanupCode=0 和 dllRemoved=1。报告在退出前生成，无法据此确定助手 EXE 是否还在。没有收到 1.4 实测报告。

[旧助手清理](driver/iphone/clean17.h) 只核对 \Temp 下 CPUSB10.EXE 和 IPRUN12.EXE 至 IPRUN16.EXE，六份样本共 139776 字节。逐字节及文件末尾比对一致才尝试删除，并复查路径。已不存在的不计入删除数，版本不同或被占用的显示为未确认。不会清空目录、修改旧版驱动规则或删除旧 DLL。1.7 自身沿用独立标记、临时规则和文件核对。

### 1.7 实现和结果判读

[驱动](driver/iphone/link17.h) 在版本 2.0 回复通过后发 USBMUX SETUP，向固定的 62078 发起一次连接。收到匹配的 SYN+ACK 后发 ACK，再发 RST 关闭该逻辑连接。不发送应用层请求，不保存原始帧，不配对，不重置 USB 设备。协议参考 [usbmuxd](https://github.com/libimobiledevice/usbmuxd/blob/master/src/device.c) 和 [WinXPlay](https://github.com/Peterinor/WinXPlay/blob/d7f1fca267bb9fc01e3ba17f724714b3925db8cf/carplay/platform/wince/usbmux.cpp)。控制连接最多读四次，支持短帧分段与控制帧合并。系统调用自身仍可能阻塞。

| 报告项 | 判读 |
| --- | --- |
| hello=1、major=2、minor=0 | 本次版本握手成功 |
| link=1、stage=5、flags=18 | 手机回应，车机已提交确认和关闭，未验证上层服务 |
| link=0 / 2 / 3 | 未进入连接 / 传输错误 / 超时 |
| link=4 / 5 / 6 / 7 / 8 / 9 | 帧格式错误 / 端口不符 / 对端拒绝 / 回复不符 / 未收齐 / 停止 |
| stage=1 至 5 | SETUP、SYN、等待回应、ACK、关闭。io 沿用 1.6 传输错误编号 |
| linkTx、linkRx | 版本交换后的成功收发字节数，独立于 tx 和 rx |

运行 `python -X utf8 driver/iphone/test_live.py --link17` 可模拟 ARM 启动器、驱动和助手，覆盖旧助手清理、超时、拒绝、分段、错误帧和退出清理。

## 1.6 单次 USBMUX 版本测试（已完成）

旧版 **\USB Disk\CEProbe\IPHELLO.EXE** 的 [测试与清理步骤](release/CEProbe/IPHELLO.TXT) 保留供查阅。程序使用同目录下的 CP10.ID。报告从 HV01.TXT 起顺延。已收到实车版本回复，无需重复运行。

### 1.5 实车结果

[MX01.TXT](reports/A4L/MX01.TXT) 显示车机采纳配置 3，约 7.6 秒后记录到完整回调。接口 0 是 PTP，接口 1 为 FF/FE/02，包含两个端点。未发现 NCM 或 ipheth 接口。车机能创建本地 IPv6 套接字，这不能证明手机与车机之间存在可用网络。报告确认临时规则已撤销且 DLL 已删除，未记录退出后助手文件的清理结果。1.5 未发送 USBMUX 请求。

### 1.6 测试范围

本版沿用临时配置 3 偏好，使用独立的 IPRUN16.EXE、IPUSB16.DLL 和 CEProbeIP16 标记。驱动检查 05AC:12A8、实测结构长度、配置及接口描述符，再核对 Bulk OUT 04 和 IN 85。具体实现见 [hello16.h](driver/iphone/hello16.h)。版本包格式参考 [WinXPlay](https://github.com/Peterinor/WinXPlay/blob/d7f1fca267bb9fc01e3ba17f724714b3925db8cf/carplay/platform/wince/usbmux.cpp#L284-L300) 和 [usbmuxd](https://github.com/libimobiledevice/usbmuxd/blob/master/src/device.c)。一次测试最多提交一次发送和一次接收，不重试、不配对、不打开手机服务、不记录原始回包。未实现 CarPlay 会话。

每次传输轮询期限约 1.5 秒。停止时先请求取消，再尝试释放传输、关闭管道。WinCE 厂商驱动调用本身可能阻塞。若传输与管道均无法确认结束，程序会保留缓冲区，避免系统继续访问已释放的内存。真实端点布局和厂商 USB 调用行为须实车核实。

| HV 报告字段 | 含义 |
| --- | --- |
| hello=1 | 收到符合预期的 20 字节版本回复，查看 major、minor 和 ioCleanup |
| hello=0 或 2–6 | 未执行交换，或配置、API、接口、端点、分配检查未通过 |
| hello=7–9 | 打开接收或发送管道失败，或停止 |
| hello=10–13 / 14–17 | 发送 / 接收失败，依次为提交、超时、状态、长度错误 |
| hello=18 / 19 | 回复格式不符 / 传输句柄释放失败 |
| ioCleanup | 正常为 0。位值 1、2、4、8、16、32 分别表示取消失败、释放传输失败、发送或接收管道关闭失败、保留缓冲区、释放内存失败 |
| RuleAbsent=1、cleanupCode=0、dllRemoved=1 | 已确认临时匹配项不存在且 DLL 已删除。退出后重进本版选「否」清理助手 |

运行 `python -X utf8 driver/iphone/test_live.py --hello16` 可在两个装载地址下模拟 DLL、启动器和临时助手，包括版本 1/2、短包、超时、连接中断、清理异常及报告回读。这些模拟不会连接手机。

## 1.5 USBMUX、NCM 和 IPv6 检测（已完成）

本次直接运行 **\USB Disk\CEProbe\IPMUX.EXE**，无需先测 1.4。停车操作，按 [操作和清理说明](release/CEProbe/IPMUX.TXT) 接一次手机，插回 U 盘保存 MX01.TXT 后断开手机，再进导航选「否」清理。加载驱动可能卡死或留下临时项。异常时请先断开手机，重新启动后用原盘清理。

### 改变测试目标的依据

[IC01.TXT](reports/A4L/IC01.TXT) 证实 1.3 车机只选到配置 1。重新核对 [手机的电脑样本](reports/A4L/iphone_usb_01.json) 后，配置 3、4 均提供 FF/FE/02，配置 4 还提供 FF/FD/01。它们都没有标准 CDC-NCM 控制接口 02/0D/00。[WinXPlay 的 USB 说明](https://github.com/Peterinor/WinXPlay/blob/d7f1fca267bb9fc01e3ba17f724714b3925db8cf/docs/devices/mrn/usb.md) 将 USBMUX 控制与 CDC-NCM 媒体网络分开处理。即使 1.4 发现 FF/FD/01，也不能据此判断 CarPlay 媒体网络可用。

本次选择配置 3 只为验证能否看到 USBMUX 接口。[参考项目的配置偏好逻辑](https://github.com/Peterinor/WinXPlay/blob/d7f1fca267bb9fc01e3ba17f724714b3925db8cf/carplay/platform/wince/usb_driver/driver.cpp#L246-L289) 用于其他平台。本项目只在新建的易失性 1452_4776\Default\Default 下写入 DWORD 类型的 bConfigurationValue=3，核对后才注册 IPUSB15.DLL，且不写厂商通配项。车机能否采纳该偏好未知。没有主动模式切换、强制重新枚举、配对或 USB 数据传输。正常结束、超时、用户停止时分别尝试移除偏好和 DLL 引用，再核对整个临时分支。清理工具只处理本版标记与预期内容。临时助手为 IPRUN15.EXE。

### 判读 MX 报告

| 字段 | 能确认的内容 |
| --- | --- |
| preferenceVerified=1 | 写入的偏好通过回读。实际值看 complete=1 且 status=1 时的 active |
| allDefaultIF=1 | 活动配置所有默认接口都已读到，最多检查 8 个；不查备用设置 |
| mux=1、ncm=1、ipheth=1 | 分别发现 FF/FE/02、02/0D/00、FF/FD/01。只确认接口标识。检查不完整时，0 只能表示未确认 |
| ipv6Socket=1 | [本地 Winsock](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms898774%28v%3Dmsdn.10%29) 可创建 IPv6 数据报套接字。没有绑定、连接或发送，不代表存在可用的 USB 网络 |
| file=1、open=0 | [主机检查](driver/iphone/route15.h) 发现指定文件或规则路径。UsbCdcDriver.dll 名称不足以证明其支持 NCM。未发现已知名称也不能排除其他实现 |
| RuleAbsent=1 | 核对时已查不到临时产品分支，含配置偏好。dllRemoved 另行记录 DLL 删除结果 |

电脑复测运行 python build.py 和 python -X utf8 driver/iphone/test_live.py --route15。包含偏好被忽略、写入拒绝、值冲突、清理失败、IPv6 不可用、真实四套手机样本以及独立合成的 NCM 接口。合成结果不代表本机实测。

## 1.4 iPhone USB 接口匹配对照

上车请看 [操作和清理说明](release/CEProbe/IPMATCH.TXT)。导航路径为 **\USB Disk\CEProbe\IPMATCH.EXE**，画面显示 1.4。停车后操作，保持供电。启动时点「是」才开始。A 轮无回调时先拔手机，USB 口留空 5 秒，开始 B 轮，按提示接回手机。等程序要求插回 U 盘再保存 IM01.TXT。断开手机，退出后再点导航选「否」清理。仍有临时加载驱动导致系统卡死、异常中断后残留规则或文件的风险。

### 1.3 实车证据

[IC01.TXT](reports/A4L/IC01.TXT) 记录了约 6.65 秒后收到的回调。车机选择配置 1，配置总长 39，只有接口 0、备用设置 0，类别 6/1/1，3 个端点，与[电脑样本](reports/A4L/iphone_usb_01.json)的照片传输配置吻合。配置结构为 32 字节，接口结构为 28 字节。netCheck=0 表示没有查询配置 4 的接口，不能推断手机不支持网络。RuleAbsent=1、dllRemoved=1 确认临时匹配和 DLL 已清理。此报告不能确认退出后对助手 EXE 的手动清理。

### 1.4 要验证的假设

WinCE 的 [USB_DRIVER_SETTINGS](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923236%28v%3Dmsdn.10%29) 支持按接口类别匹配驱动。[WinCE 主机枚举流程分析](https://jandroid.iteye.com/blog/1202705.html) 将配置选择与设备接入回调分开描述。尚无证据说明这台主机会根据接口匹配规则选择配置 4。本次不发送 SET_CONFIGURATION，也不修改主机控制器或其他现有驱动。

- A 轮只新建 1452_4776\Default\255_253_1\CEProbeIP14，等待约 25 秒。若系统传入网络接口且当前配置为 4，说明这种匹配方式在本次插入时能看到目标接口。仍需独立验证收发、网络和上层协议。
- A 轮超时且没有部分回调时，只有核对规则已撤销，才提供可选的 B 轮。用户断开手机并确认后，B 轮只匹配 1452_4776\Default\6_1_1\CEProbeIP14。两轮不会同时注册。选中照片接口并不授予读照片的操作，程序只读系统缓存。提前停止将直接进入保存。
- 若 A 无回调而 B 命中照片接口，可确认限定接口的注册方式在该次对照中生效。A 轮无回调本身不提供活动配置号。两轮都无回调时，要考虑组合匹配路径是否受支持、插拔时机和车机的加载行为，不能直接判定手机或线材故障。

### 报告字段和回归

每轮保留 1.3 的字段。另按 [USBDeviceAttach](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923216%28v%3Dmsdn.10%29) 读取系统传入的接口。boundKind 为 1 表示网络类标识，2 表示照片传输，3 表示其他或未识别，0 表示未记录接口。仅当 complete=1 且 status=1 时解读活动配置和绑定信息。cachedHeaderMask 来自 [USB_DEVICE 的 lpConfigs 数组](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923207%28v%3Dmsdn.10%29)，只在四套配置、已验证的 32 字节结构、活动指针与数组位置相符时比对头部。15 表示四个头部连续符合样本，0 也可能是检查条件不足，不表示手机没有配置。

运行 python build.py 和 python -X utf8 driver/iphone/test_live.py --match14。测试覆盖两组加载地址、不同绑定类别、缺失或不完整的配置缓存、A 超时后 B 成功、两次超时、跳过、回调未结束、撤销失败和 B 轮中断后的恢复。测试只使用内存中的模拟系统。

## 1.3 读取车机选中的 iPhone 配置和接口

请看 [停车操作与清理说明](release/CEProbe/IPCFG.TXT)。在导航设置改选 `\USB Disk\CEProbe\IPCFG.EXE`，按 1.3 的屏幕提示换盘，保存 IC01.TXT 后退出。保持手机断开，再点导航选「否」清理。旧的 IPLIVE.EXE 仍为 1.2，IPCHECK.EXE 仍为 1.1，均可保留。

### 1.2 实车结果

[IL01.TXT](reports/A4L/IL01.TXT) 首次确认系统在连接 iPhone 时调用了我们的驱动。等待开始后约 17.2 秒收到结果。通过了 05AC:12A8 和设备描述符检查，手机报告有 4 套配置。apiBytes=172，deviceBytes=32，configBytes=32。旧版要求配置结构为 28 字节，在 step=3 返回 status=6，尚未读取配置号。因此 active=0 是初始值，不能据此判断活动配置。RuleAbsent=1 和 dllRemoved=1 确认匹配分支和 DLL 已清理，报告没有记录助手 EXE 退出后的清理情况。[IP02.TXT](reports/A4L/IP02.TXT) 与 IP01 相同，是另一次离线自检。

### 新版的读取范围

[配置读取代码](driver/iphone/config13.h) 对 28 和 32 字节的配置结构，只读大小字段和紧邻的 9 字节标准描述符。按 [USB_CONFIGURATION 定义](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923188%28v%3Dmsdn.10%29) 校验头部，避免按旧结构大小遍历数组。若头部与电脑样本的配置值、总长和接口数匹配，用 [LPFIND_INTERFACE](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/aa447799%28v%3Dmsdn.10%29) 查询默认接口。若配置 4 的接口 2 符合 FF/FD/01，再查询其备用设置 1 和 2。不会切换配置、设置接口或打开数据管道。

- 只有 complete=1 且 status=1 时才使用 active。profileMatch=1 表示配置头的三个字段符合样本，lookup=1 表示已尝试接口查询。
- 每个 queryIF 行用十进制记录。result 为 1 表示有效，2 表示未找到，3 表示结构大小未识别，4 表示头部或编号不符。netCheck=1 表示接口 2 默认设置的类别为 255/253/1。twoEndpointAltMask=6 表示备用设置 1 和 2 都报告两个端点，尚未确认地址、类型或传输能力。
- 延续 1.2 的易失性匹配和撤销流程，1.3 使用独立的 IPRUN13.EXE、IPUSB13.DLL、CEProbe13Owner 和 CEProbeIP13。若其他版本的规则还在，会停止，不覆盖它。系统加载仍有卡死和中断残留风险，需停车操作。

编译后运行 `python -X utf8 driver/iphone/test_live.py` 和 `python -X utf8 driver/iphone/test_live.py --cfg13`。前者用实车记录的结构大小复现 1.2 的退出条件，后者结合手机的四个电脑样本测试 1.3，检查描述符读取边界、异常输入及换盘清理。模拟结果无法替代实际活动配置。

## 1.2 iPhone USB 配置实测

请看 [停车操作和恢复说明](release/CEProbe/IPLIVE.TXT)。本次路径为 `\USB Disk\CEProbe\IPLIVE.EXE`。首次测试需要原 U 盘、已解锁的 iPhone 和数据线。按界面顺序换盘，拿到结果后插回原盘保存 IL01.TXT。断开手机，再次点导航选「否」清理。出现残留规则提示时选「确定」仅清理。不要向安装对话框输入 DLL 名称。

### 1.1 实车证据

[IP01.TXT](reports/A4L/IP01.TXT) 中 Replay PASS 证明在车机用户进程里加载 IPUSB11.DLL 和回放四份样本成功。加载系统 usbd.dll 单独报错 0xC1，即 [ERROR_BAD_EXE_FORMAT](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-)。此结果无法判断系统能否自行加载 USB 客户端，也不能证明 DLL 损坏。1452_4776、1452 均未查到，Default 下仅见 HID、打印、存储、CCID。该次测试没有接入手机。

### 这次有哪些改动

- [启动器](driver/iphone/stage12.h) 复用 [1.0 单 USB 交接](probe/swap.c)。选择「是」才在车机新建或复用逐字节匹配的 `\Temp\IPRUN12.EXE` 和 `\Temp\IPUSB12.DLL`。助手确认启动器已退出、用户拔盘、存储驱动已消失，才允许启用临时匹配。USB 上的原标记 CEProbe/CP10.ID 必须保留。
- [匹配与撤销](driver/iphone/rules12.h) 仅在 HKLM 下现有的 `Drivers\USB\LoadClients` 中新建 `1452_4776\Default\Default\CEProbeIP12`。每级都要求 [REG_OPTION_VOLATILE 和新建结果](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms891450%28v%3Dmsdn.10%29)，逐层写入并核对标记。拒绝覆盖已有分支，不尝试持久化。最后写入 DLL 路径。匹配范围是该 VID/PID 的所有设备，不是按手机序列号匹配。
- [观察 DLL](driver/iphone/live.c) 在 [USBDeviceAttach](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923216%28v%3Dmsdn.10%29) 中始终拒绝接管。它通过 [系统函数表](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923262%28v%3Dmsdn.10%29) 查询缓存的 [活动配置](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923207%28v%3Dmsdn.10%29)。仅当配置 4 含三个接口时额外检查接口 2、备用设置 0 的标识。没有 USB 传输、配置切换或配对操作。系统可能在内核中加载 DLL，存在卡死风险。电脑模拟无法保证实车内核 ABI、装载路径或跨进程通信可用。
- [助手](driver/iphone/screen12.h) 在收到结果、停止、计时约 45 秒或正常退出时尝试撤销。只移除与预期完全相同的 DLL 值，逐层确认标记和空子树。遇到异常时请保存报告并清理，避免再插手机。断电、卡死、系统挂起或消息阻塞可能延迟或打断清理。助手运行中不能删除自身，退出后再用启动器清理。

### 报告判读

| 字段 | 含义 |
| --- | --- |
| armed=1 | 助手已写入并回读匹配规则，尚不能说明系统已调用 DLL |
| complete=1 且 status=1 | 收到了完整回调，active 为实际配置值。无法仅凭回调证明 USB 网络可用 |
| status=2 至 6 | 依次表示函数表不符、设备结构不符、设备标识不同、没有活动配置、配置结构不符 |
| netCheck | 0 表示未检查，1 表示 FF/FD/01 匹配，2 表示未确认 |
| complete=0 | 未收到完整回调，需结合 step、注册状态和屏幕提示分析，不能判定手机或线材有故障 |
| RuleAbsent=1 | 已查不到测试分支。若有多行请看最后一次结果。dllRemoved 表示本次助手是否已删除 DLL |

电脑执行 `python build.py` 后运行 `python -X utf8 driver/iphone/test_live.py`。测试使用内存模拟注册表与换盘，在两组基址上执行实际编译的启动器、助手和 DLL，覆盖各级创建失败、并发冲突、未知文件、超时、回调和中断恢复。仍需实车验证。

## 1.1 iPhone USB 驱动离线自检

停车后只插测试 U 盘，导航路径改到 `\USB Disk\CEiPhone\IPCHECK.EXE`。点导航后一直保留 U 盘，看到结果就拍照、确认退出。等车机正常关机再取盘。无需接手机、切 AUX 或输入驱动名。详见 [U 盘操作说明](release/CEiPhone/IPHONE.TXT)。原来的 VIDEO.EXE 仍是 1.0。

### 实测依据

[第二次接手机](reports/A4L/US02.TXT) 也完成了四次采样，与第一次相同，只新增 UIP1，未发现新 USB 驱动或网卡。电脑通过 [USB 集线器描述符请求](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usbioctl/ns-usbioctl-_usb_descriptor_request) 读取到这部 iPhone 的 [四套配置](reports/A4L/iphone_usb_01.json)。设备标识为 05AC:12A8，采集时 Windows 选择了配置 4。车机选择哪一套仍未知。

| 配置值 | 字节数 | 实际描述符中的功能 |
| --- | ---: | --- |
| 1 | 39 | 照片传输 |
| 2 | 149 | 音频、HID |
| 3 | 62 | 照片传输、厂商接口 FF/FE/02 |
| 4 | 117 | 照片传输、FF/FE/02、接口 2 的 FF/FD/01 |

配置 4 的接口 2 与 [Linux ipheth 的匹配条件](https://github.com/torvalds/linux/blob/master/drivers/net/usb/ipheth.c#L40-L79) 一致。备用设置 0 没有端点，1 和 2 都有批量输入 0x86、输出 0x05，最大包长均为 512 字节。驱动仅将 1 标为首选，不发送切换请求。FF/FE/02 不作为以太网接口。

### 如何判断这次结果

- [IPCHECK](driver/iphone/check.c) 从同目录加载 [IPUSB11.DLL](driver/iphone/client.c)，逐个回放 [原始配置](driver/iphone/captured.h)，再构造内存中的模拟主机回调。报告为 `CEiPhone\IP01.TXT` 至 `IP99.TXT` 的下一个空号。数据按十六进制记录，预期前三组 status 为 2，第四组为 0，altMask 为 6。
- `Replay PASS` 表示 DLL 能在当前进程中加载，离线解析和模拟回调通过。按 [USBDeviceAttach 的约定](https://learn.microsoft.com/en-us/previous-versions/windows/embedded/ms923216%28v%3Dmsdn.10%29)，模拟回调的 accept 应为 0。该结果不能验证系统真实回调的结构布局、权限或当前 USB 配置。有关 32 位结构布局另对照了 [ZCarlink 的 CE USB 定义](https://github.com/EVOL-Z/ZCarlink/blob/5d7a6e623a8e8e8c3c8779ce9575251a08eaa18a/wince_client/driver/ce_usb_ddk.h)。
- 报告末段单独检查 usbd.dll 的几个导出名，并只读列出 LoadClients 下 1452_4776、1452 和 Default 的子键名，最多 48 项。open=00000002 表示该键不存在。接口名可见不保证有注册权限。程序没有调用注册或卸载函数，不写车机文件，不改注册表，不进行手机配对或 USB 收发。后续需要验证真实枚举和配置选择，才能评估网络通信。

### 电脑复测

在项目根目录运行 `python build.py` 和 `python -X utf8 driver/iphone/test_driver.py`。后者使用 Unicorn 在两组基址下执行实际 ARM EXE 和 DLL，用模拟系统调用检查 16 种场景、每组配置的所有截断长度和异常端点。原始 JSON 在本地时还会逐字节比较样本。仅需重新采样时才运行 [capture.py](driver/iphone/capture.py)，它在 Windows 上为唯一匹配的已连接设备保存下一份 JSON，不会自动替换内置样本。

## 1.0 实车结果与 iPhone 连接判断

- [US01.TXT](reports/A4L/US01.TXT) 确认临时程序在车机上运行并完成换盘。初始 U 盘对应 DSK3，拔盘后激活设备从 67 项下降至 66 项。接上手机后在 9、2078、6079、12085 ms 采到的唯一新增项都是 Other UIP1。活动驱动和网络表查询均成功，仍只有回环接口，未发现新增 USB 类驱动、外部接口或候选 IPv4 地址。
- 手机侧评分是「仅充电」，车主另报告车机弹出名称输入框，随后提示安装出错。程序没有要求输入名称，也没有执行驱动安装。车主已确认首个英文弹窗是 Unidentified USB Device，要求输入驱动名称。车主确认第二个错误框包含 install，未显示 VID、PID 或 IF，无法从该弹窗推断设备或接口编号。根据 [CompuLab 的 WinCE 示例](https://mediawiki.compulab.com/w/index.php?title=WinCE:_Sysconf)，UIP1 可能是 uiproxy。HW01 的 DLL 清单中有 uiproxy.dll。US01 未保存该设备的 Key 或 DLL，不能据此确认设备身份。
- iPhone 另行出现过 Hand Free 和 Bluetooth 的配对 PIN 请求。目前两个名称与车机模块的对应关系未确认，蓝牙页面照片显示已保存的手机和黄色设置齿轮，未显示 PIN。1.0 程序没有发起蓝牙配对，蓝牙提示不能作为 USB 驱动已成功加载的依据。
- Windows 主机近期对应的苹果设备记录为 VID 05AC、PID 12A8。MI_00 归属便携设备服务，MI_01 由 WinUSB 管理，MI_02 为 Apple Mobile Device Ethernet，驱动服务名 Netaapl，接口标识 FF/FD/01。这是电脑端的枚举结果，不能替代车机端描述符。车机的 [HW01](reports/A4L/HW01.TXT) 中没有明显 Apple 客户端、专用驱动名或对应 1452 的显式厂商分支，原扫描未展开 Default 下的全部通用规则。
- 不需要补输名称或重新跑 1.0。后续自研应先确定在 WinCE 上能否匹配目标接口，读取设备及接口描述符，再评估 [USB 网络驱动和配对](https://github.com/torvalds/linux/blob/master/drivers/net/usb/ipheth.c)。这与获得原生 CarPlay 接收能力是两个验证目标。本轮未更改任何驱动或车机程序。

## 1.0 单口 USB 换盘检测

请先看 [车机操作说明](release/CEProbe/VIDEO.TXT)。程序检测接入手机前后 WinCE 可见的驱动和网络变化。它不与 iPhone 配对、读取手机文件、安装驱动、修改注册表或访问导航卡。未发现变化也不能证明线有问题或手机没有发生 USB 枚举。普通 USB 枚举与已经建立手机数据通道、支持 CarPlay 是不同的验证阶段。

- U 盘的 VIDEO.EXE 含有固定的 ARM 助手。它核对启动路径和 CP10.ID 后，征得确认才以 CREATE_NEW 在车机的 \Temp\CPUSB10.EXE 新建一个文件，写入后逐字节回读。未知的同名文件不会被覆盖或删除。已有同版文件可复用。测试结束后再次点导航，在同版提示选「否」只清理该文件。车机重启后如果文件已经消失，首次创建提示可直接取消。0.9 程序和说明保存在 release/video09。
- 两进程通过内存映射交接。临时助手核对自身路径，在启动器仍运行时打开它的进程句柄。只有确认启动器已退出、读完并关闭 U 盘标记文件、在 Drivers\Active 找到 U 盘存储驱动后，才显示换盘提示。车机外壳和其他播放器可能另有磁盘访问，请先退出音乐、电影及文件管理器。厂商系统在拔盘时也可能关闭导航窗口，如有异常先拍照并结束测试。
- 从提示拔盘到用户确认插回为止，助手不读写 U 盘文件。点击空接口检查以后，确认 USB 大容量存储记录消失，再读取无手机基线。用户确认已接好手机后，在约 0、2、6、12 秒读取四次系统当前激活的驱动、接口及 IPv4 状态。只在原盘标记匹配后保存 US01.TXT 至 US99.TXT 的下一个空号，关闭文件后比对内容。CP10.ID 为拷贝到测试盘的标记，不是硬件序列号。报告保存在内存中直至用户保存，退出或约 5 分钟自动关闭前须完成换盘。
- newUSB 表示新增 Drivers\USB 下的激活记录，newInterface 表示新增非回环接口编号，newIPv4 表示新增候选 IPv4 地址。只记录端口名、USB 驱动类别和接口编号等诊断数据，不记录完整 IP。incomplete=1 表示至少一次取样有错误或检测时仍存在 USB 存储设备。读取结果及页面按钮由用户实际操作决定。
- 电脑版「USB 1.0」回放 HW01 的设备基线，模拟装卸过程。测试分别运行启动器和助手 ARM 程序，用模拟的进程状态验证交接，未在电脑上实际挂载、弹出设备或创建车机临时文件。

## 0.9 实车结果

[NT01.TXT](reports/A4L/NT01.TXT) 的两次查询结果一致。三个接口均返回成功，GetIfTable 只列出类型 24 的本机回环接口，GetIpAddrTable 只有回环地址，WZCEnumInterfaces 无无线接口。当前系统没有可用的外部 IPv4 地址，无法直接用已有的 Wi-Fi 接口连接 iPhone 热点。尚不能区分硬件缺失、未加载驱动或无线模块由独立系统管理。本轮没有把 iPhone 插进 USB 口，也没有测试 USB 数据连接。

## 0.9 本机网络检测

现有设备是 iPhone 和单 USB 口车机。先保留 U 盘启动方式，确认车机的本机网络接口情况。详见 [操作说明](release/video09/VIDEO.TXT)。这版不需要手机、网线或集线器，不安装驱动，不连接热点，不改注册表，不请求附近设备或网络服务。仅向 U 盘 CEProbe 目录中下一个空闲 NT01.TXT 至 NT99.TXT 写入检测记录。0.8 的程序和说明保留在 release/video08。

- 在工作线程中调用本机 IP Helper 和无线零配置接口。第一步调用 GetIfTable、GetIpAddrTable，先保存结果。第二步通过 WZCEnumInterfaces 读取系统管理的无线接口数量。分阶段记录便于识别哪个 API 不可用。每阶段界面等候上限约 10 秒，停止后不采用未完成的结果，不强行终止系统调用。操作系统或系统驱动自身卡死无法由此保证恢复。
- status=0 代表查询成功。61440 表示返回数据的数量、长度或布局不符合预期，61441 表示所需函数不可用，61442 表示未能载入对应 DLL。其他非零值为系统调用返回码。使用 32 位 MIB 布局，厂商 ROM 接口差异仍需实车验证。
- type=71 或成功枚举到无线接口才提示系统报告有无线接口。部分驱动也可能表现为以太网接口，枚举为零不证明硬件不存在。仅报告 IPv4 地址分类与接口编号，排除未指定、回环、链路本地和标记断开的地址。172.20.10.x 只是网段标志，不证明 iPhone 已连接。不会记下完整 IP、网卡物理地址、SSID 或密码。有网络地址也不能证明手机可达。
- 实现参考 [GetIfTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getiftable)、[MIB_IFROW](https://learn.microsoft.com/en-us/windows/win32/api/ifmib/ns-ifmib-mib_ifrow)、[MIB_IPADDRROW](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrasm/3dec2a67-bfd3-4a64-9e82-d1a51e86d844) 和 [WZCEnumInterfaces](https://learn.microsoft.com/en-us/windows/win32/nativewifi/wzcenuminterfaces) 的公开接口说明。电脑端「网络 0.9」使用模拟接口数据，不读取电脑的网络。
- 此阶段只评估通过本地网络传输自定义数据的可能性。原生 CarPlay 接收端需要另行评估，详见 [Apple 车载系统开发说明](https://developer.apple.com/carplay/)。

## 0.8 实车结果与投屏预算

[FR01.TXT](reports/A4L/FR01.TXT) 两次评分均为流畅，正常结束。以下是从每段累计值除以帧数得到的均值。

| 画面 | 成功提交 | 提交速率 | 解码 | 显示 | 最大提交间隔 |
|---|---:|---:|---:|---:|---:|
| 640 × 352 JPEG | 88 帧 / 5027 ms | 17.5 fps | 49.58 ms | 6.42 ms | 149 ms |
| 320 × 96 RLE | 146 帧 / 4999 ms | 29.2 fps | 1.27 ms | 1.03 ms | 83 ms |

JPEG 样本平均 24,340 字节，若手机按同等复杂度每秒发送 12 帧，仅图像数据约 2.34 Mbit/s。每帧 83.3 ms 的时间预算扣除本地解码和显示的 56 ms 后，串行处理余量约 27 ms。后续可先用 12 fps，接收积压时只保留最新完整 JPEG 帧。局部刷新需单独维护画面一致性，不能任意丢弃增量。以上均为初始设计值，实际带宽、延迟、触控回传和手机端编码尚未测量。RLE 的区域只有 JPEG 的约 14%，画面也更简单，两者不能作为相同负载下的编解码比较。

## 0.8 画面测试

按 [0.8 操作说明](release/video08/VIDEO.TXT) 测试。0.8 的 VIDEO.EXE 直接在本程序窗口绘制，不启动助手、DirectShow、DirectDraw 或手机连接，也不改注册表。唯一的持久写入是 U 盘 CEProbe 目录下的 FR01.TXT 至 FR99.TXT，按空号新建。

- 第一段在 640 × 352 的 RGB565 位图上逐帧解码内置的 24 张基线 JPEG，白色箭头往返移动。第二段只解码并复制 320 × 96 的 RLE 区域，青色圆点来回移动，周边保持静止。每段约 5 秒，按屏幕提示分别评价。两段全程无声。
- 每 33 毫秒请求一次刷新。Frames 为成功提交的帧数，elapsed_ms 从启动计时至最后一次成功复制结束。rate 统计每秒完成的提交量，包含调度等待，不代表物理屏幕帧率。Decode_ms、display_ms 分别为累计解码和显示调用时间。worst_work_ms 与 max_interval_ms 分别记录最长工作耗时、最长提交间隔。compressed_bytes 为累计处理的压缩字节数，无网络或手机传输。没有实际画面时，以用户评分为准。
- JPEG 代码来自 [ZCarlink 5d7a6e6](https://github.com/EVOL-Z/ZCarlink/tree/5d7a6e623a8e8e8c3c8779ce9575251a08eaa18a/wince_client)，按 [MIT 许可](probe/jpeg/LICENSE) 保留作者声明，针对无 CRT 的 ARM 编译调整清零和整数运算。只测试编译时生成的固定样本。RLE 解码与样片生成位于 probe/frame.h 和 make_frames.py。
- 电脑版增加「画面 0.8」。模拟 GDI、触摸和计时，ARM 实际执行解码。测试会用 OpenCV 比对地图像素，核对圆点轨迹及区域外的像素。模拟用的时钟不代表实车性能。

## 0.7 实车结论

[VD06](reports/A4L/VD06.TXT) 及 VP01 至 VP05 表明，五个助手均使用共享会话并走到阶段 12。三个 MP4 在 RenderFile 返回 0x8004022F，MPEG-4 AVI 返回 0x80040255，分别表示格式无效和找不到合适的解压器，见 [Microsoft 错误表](https://learn.microsoft.com/en-us/windows/win32/directshow/error-and-success-codes)。只能说明这些样片经过当前 DirectShow 文件播放路径失败。不能据此排除其他解码接口。
[WMV 记录](reports/A4L/VP05.TXT) 中完成事件为 1，耗时 7706 ms，主报告中实际评分为无画面、无法判断同步。窗口遮挡或显示驱动行为仍待验证。0.7 在 release/video07 下保留可重建的控制器及原助手和说明。

## 0.7 视频复测

[操作说明](release/video07/VIDEO.TXT)。0.5 版的 [VD01](reports/A4L/VD01.TXT) 和 [VD03](reports/A4L/VD03.TXT) 都截止于 DirectDraw 开始标记，未写出 COM 或视频文件记录。该区间没有更细的检查点，无法确定停在哪个具体调用。[VD02](reports/A4L/VD02.TXT) 记录了未开始播放就退出。车主反馈副厂「电影」播放正常。

0.6 移除了独立的 DirectDraw 测试。实车 [VD04](reports/A4L/VD04.TXT) 和 [VD05](reports/A4L/VD05.TXT) 都只启动了 H264LOW.MP4，随后记录 Worker exited unexpectedly，未收到助手的第一条阶段日志。现有记录无法判定助手提前退出的位置或 H.264 支持情况。

- 0.7 的 VIDEO.EXE 负责界面和日志。每段样片单独启动同目录 VPLAY.EXE 运行 DirectShow。两者使用短期命名内存映射传递停止请求、阶段和日志。播放器只读固定样片，不读取或修改车机音源配置。
- 0.7 只根据映射内容判断会话是否有效。成功创建映射时的 GetLastError 仅供排查。助手启动后先在 U 盘上另存 VP01.TXT 至 VP99.TXT，每段一份，依次使用空号。编号独立于主报告 VD。助手的 Entry tick 与主报告 Launch tick 可用于对应。若无法创建 VP，仍尝试向主程序发送日志。助手在建立日志后才查找播放专用接口。
- 映射失败时，助手可从 CE07_0 至 CE07_4 选择固定样片。此时主程序可能一直显示「启动中」，助手结束后通过进程退出码返回结果。退出码 0x6701 至 0x6704 的末位对应 result。0x6710 表示执行路径校验失败，0x6711 表示会话状态或编号不匹配，0x6712 表示无有效会话和样片参数。拿不到退出码且无共享结果时中止测试，以 VP 为排查依据。
- 控制器每 200 ms 查询一次进程状态，等待参数为零。等待首次进度 22 秒、其余非播放阶段停滞 8 秒、播放阶段停滞 16.5 秒或按停止时，先通过共享内存请求本次助手退出。没有共享内存时，助手无法收到这个请求。等待 1.6 秒无响应时仅对仍在运行的本次子进程句柄请求终止，最多再观察 2 秒。异常中止后不继续下一段。若未确认退出，报告会写明。系统级驱动冻结、启动进程或同步存储操作阻塞不在此保护范围内。
- VDnn.TXT 按阶段写入。阶段编号 0 等待进程、1 加载 ole32、2 COM 初始化、3 创建图、4 控制接口、5 RenderFile、6 枚举滤镜、7 视频窗口、8 Run、9 播放、10 Stop、11 释放、12 已完成。
- 汇总 result=0 未运行，1 收到完成事件，2 错误，3 运行后 14 秒未收到完成事件，4 中途停止或异常退出。录像实际可见性与同步情况以用户评分为准。CPU 数字为整机估算，可用内存为采样值。IQualProp 仅保存原始计数。成功播放不能证明硬件解码。
- 三段无声样片和两段带声同步样片仍使用 0.5 版原文件。可用 python make_av.py 重建带声样片，依赖 release/CEProbe/STEREO.WAV、imageio-ffmpeg、NumPy 和 OpenCV。
- ARM 测试分别执行两个二进制，以模拟的 COM、共享内存和进程状态验证流程和超时分支，真实并发和车机驱动仍需实车验证。复测结果见上文。

## 当前进度

手套箱 U 盘启动 HELLO、PROBE、SCAN、TEST、AUDIO 已实测通过。AUX 下自研程序的立体声输出已验证。
- [AU01](reports/A4L/AU01.TXT) 是 AUX 下的 PlaySound，最后一次耗时 7279 ms。[AU02](reports/A4L/AU02.TXT) 是 AUX 下的 waveOut 设备 0，耗时 7276 ms。两份均为成功且车主选择“左右分明”。两份都没有 CD 测试记录。
- 副厂音乐播放器识别了 MP3。AUDIO.EXE 自行读取 44.1 kHz、16 位双声道 WAV，测试步骤见 [AUDIO.TXT](release/CEProbe/AUDIO.TXT)。车主反馈调高音量后可听，此前短音未听到可能受音量和时长影响。尚未区分具体音频路由。
- 后续可优先用 AUX 与 waveOut 设备 0 验证连续 PCM 缓冲、延迟和音画同步。当前只验证了单段 7 秒语音。
- [第一次 AUX](reports/A4L/UI01.TXT) 和 [第二次 AUX](reports/A4L/UI02.TXT) 均未听到短音。第二份原始记录是 unanswered，听感来自车主补充。
- [第三次 CD](reports/A4L/UI03.TXT) 能听到，车主描述类似之前 CD 播放时的主驾侧低保真声音。三份 PlaySound 均返回成功。副厂蓝牙音乐在 AUX 可听。短音仅 300 ms、单声道，不能确定物理声道路由。
- 三次均为 48 次画面复制、109 ms。车主确认三段视频均能显示画面，流畅性、硬件解码和低延时播放仍需验证。
- AUDIO 复用触摸窗口和 USB 写入逻辑。A 用 PlaySound，B 使用 waveOut 设备 0。音源由人手动标记，未自动检测。只向原目录新增 AUnn.TXT。Windows 端通过 make_audio.ps1 用本机合成语音生成测试样本，依赖 Microsoft Huihui Desktop、numpy、imageio-ffmpeg。
部署时将 release 下的 CEProbe、CEVIDEO 放在 U 盘根目录。保留旧报告，不覆盖原车文件。
TEST 仅在已验证的 \USB Disk\CEProbe\ 目录新建 UI01.TXT 至 UI99.TXT。按保存退出或超时才写入。
按下并在同一按钮内松开才触发动作，最多记录前 32 个松开坐标。主界面支持 Esc 和 90 秒计时退出。

### 已确认的实车数据

- [CE01.TXT](reports/A4L/CE01.TXT) 与 [设备参数](profiles/A4L.json) 记录了 Windows CE 6.0 build 3122，单核 ARM，800 × 480。系统报告物理内存 92.76 MiB，第一次可用 62.56 MiB。芯片具体型号、主频和板载内存容量仍未知。
- [HW01.TXT](reports/A4L/HW01.TXT) 记录了 TT4X0A，PrimaCE6EVB_Rel9.04.5.10，16 位色深，96 DPI。可见 NAND FLASH、StaticStore、Storage Card、USB Disk。枚举到 67 条活动登记和 247 个 Windows DLL 文件名。
- WAV1 有 WaveOut 双声道、WaveIn 单声道设备记录。USB 盘已作为大容量存储工作。注册的 USB 驱动类别无法证明特定互联盒子能接入。COM8 登记为 GPS，程序没有打开它。
- PowerVR、ddraw.dll、libGLES_CM.dll、quartz.dll、VideoProcessNew.dll 和 pvr_mved1.dll 都是后续调查线索。DirectShow Filters 查询返回 2，Windows 的 .ax 搜索返回 18。当前无法确定是否存在可调用的 H.264 解码接口。
- 两份报告的 SHA-256 依次为 E87CCF88257039C4F4C2602A8086B56F288A7BA8404809FE5B6DED3E323F2716 和 27594C52A41B06286B7C33FB8111EF523D3C462667D488692F79CD127FE23D31。

### 如何解读测试

GDI 测试从兼容位图向窗口提交 800 × 480 的 BitBlt，最多 48 次或在累计达到 850 ms 后停止。该值只反映画面复制调用耗时，不等于显示刷新率或视频解码帧率。PlaySound 只在点试听时调用，播放低幅度单声道 PCM。Heard 记录人的听感。
三段样片均为低码率的无声图形，25 fps。自带播放器能播只能证明相应样片能在该播放器中运行。播放失败也可能与封装、入口或实现限制有关。投屏仍需独立验证解码接口、传输、延迟和音频路由。

## 在 Windows 上调试

双击 [CEProbe-PC.cmd](CEProbe-PC.cmd)。切换两份原车报告或运行各版 ARM 程序。
800 × 480 窗口使用 Unicorn 执行 ARM 指令，按需模拟 WinCE API，不包含完整 WinCE、厂商桌面或真实驱动。
SCAN 正常模式可从 HW01.TXT 回放已记录的接口返回值。其余情景使用测试数据。
TEST 和 AUDIO 中鼠标点击会重放给真实的 ARM 窗口过程，画面由电脑端重绘。Esc 返回。模拟耗时和音频是预设值，电脑不会出声或写 U 盘。

## 构建和验证

在项目目录打开 Windows PowerShell，使用 Python 3。依赖已安装时直接运行最后三行。

    python -m pip install --target .tools ziglang==0.13.0
    python -m pip install pyelftools==0.33 pefile==2024.8.26 unicorn==2.1.4 numpy opencv-python
    python build.py
    python test_arm.py
    python simulator.py --test

build.py 用 Zig 附带的 Clang 编译 ARMv4T ARM 状态代码，LLD 链接中间 ELF，再生成 WinCE GUI PE32。
导入表按名称引用 COREDLL.dll，使用 ARM 跳转桩和按页 HIGHLOW 重定位。构建脚本仅支持当前布局。
test_arm.py 在两个基址执行十一种 PE 文件（含播放助手）。本机有两份实车报告时，测试会逐字节比较模拟输出与原件。
按需重建样片可用 python make_clips.py，依赖 imageio-ffmpeg、numpy、opencv-python。文件写到 release/CEVIDEO，生成后逐帧解码检查。
