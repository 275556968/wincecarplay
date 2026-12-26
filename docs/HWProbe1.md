# HWProbe 1 车机视频能力排查

> [!WARNING]
> 2026-12-25 实车在原厂电影模块播放 A 时 Manager.exe 报错退出，车机卡死。停用本版探针和 A–E 视频，不执行下方旧步骤。已发布的旧压缩包内说明未更新。HW00 报告保留至 44 秒，模块枚举从基线起便失败。原因未定，暂无复测要求。

## 旧版操作记录（已停用）

1. 把压缩包里的 CEProbe 和 HWVIDEO 两个目录合并到 SD 卡根目录。保留原有 CEProbe 目录和 6.93 程序。建议预留 40 MB 空间。车机应能访问 `\Storage Card\CEProbe\`。
2. 先退出 CarPlay 和原厂播放器，拔下手机。通过车机文件管理器单次启动 `\Storage Card\CEProbe\HWPROBE.EXE`。开始时会在后台采集目录和基线，请等弹窗，勿重复启动。
3. 弹窗点“确定”就开始约 180 秒的采样。用原厂播放器打开 HWVIDEO 目录，按文件名顺序播放 A、B、C、D、E，每段 20 秒。可设置顺序连播。记下各片大概开始秒数和表现（正常、卡顿、花屏、黑屏、报错）。不能播就跳到下一段，最后退出播放器等保存提示。只想采集静态清单和基线可点“取消”。
4. 若没有看到提示，先退出全屏播放器查看。看到已保存的报告路径再关机取卡。带回 CEProbe 目录下本次新建的 HW00.TXT 至 HW99.TXT 中的一份及播放表现。报告是 UTF-16LE，含系统路径、驱动名称和进程模块名称。没有 END 行说明报告不完整。不会覆盖旧报告。

## 视频对照

全部为 MP4、H.264 Level 3.1、30 fps、600 帧、无音频、无 B 帧、约 900 kbps，画面是运动测试图。若播放器不识别封装或无声视频，记录现象即可。视频内容与手机实际画面及传输封装有差异。

| 文件 | 分辨率 | Profile | 熵编码 | 允许 8×8 变换 |
|---|---|---|---|---|
| A | 800×480 | Baseline | CAVLC | 否 |
| B | 800×480 | Main | CABAC | 否 |
| C | 800×480 | High | CAVLC | 是 |
| D | 800×480 | High | CABAC | 是 |
| E | 480×288 | High | CABAC | 是 |

C 和 D 主要对照熵编码，D 和 E 对照分辨率。A 和 B 同时改变了 Profile 和熵编码。单独一次播放失败不能定位芯片限制。

## 报告判读

- ROOT 覆盖 Windows、StaticStore、Program Files、ResidentFlash、NandFlash、Flash Disk、ResidentFlash2。枚举 DLL、AX、ACM 的路径、尺寸和属性。HIT 仅按名字筛选，LIB 保留其余组件。DIR_ERROR 包含不存在或无法访问的路径。深度上限 10 层、2000 目录、50000 条目、约 60 秒扫描预算。检查 LIMIT、SKIP_DIR 和 END limits。
- REG 记录驱动和过滤器注册信息。CLSID 按候选名称或 InprocServer32 路径筛选。只读取明确列出的字段。CPU 型号取决于系统提供的信息，可能无法识别具体 SoC。
- BASELINE 为播放前快照。T_ms 是自点确定后的毫秒数。每约 4 秒采集前台 PID 和模块名，每约 20 秒重新列出各进程模块。按 PID 比较新增项，留意后台播放服务。短暂加载可能漏采。UNAVAILABLE、ERROR 和 NA 表示信息缺失。整机单核忙碌率可按 100% × (1 − idle_ms / dt) 估算，包含其他进程和采样自身开销。
- 仅在 SD 卡新建报告，不写注册表、不加载候选解码库、不调用未知硬件接口。没有采集真实解码帧率或硬件计数器。能播放、低 CPU、模块出现都只能提供线索。需后续确认硬件调用及连续帧输出。

## 开发复验

在项目根目录执行 `python build_hwprobe.py`。沿用项目 Zig 工具链和现有 Python 构建依赖，生成视频另需带 libx264、trace_headers 的 imageio-ffmpeg。构建执行 ARM 指令检查、Unicorn 模拟、SPS/PPS 核对、全帧解码和压缩包回读。只构建程序可加 `--compile`，随后可执行 `python test_hwprobe.py`。
