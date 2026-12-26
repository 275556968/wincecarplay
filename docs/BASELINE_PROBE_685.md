# 6.85 视频 Profile 验证记录

本轮重新检查了 DiPlay、WinXPlay、nbt-android-auto、playport、xcertplay 和 ZCarlink 的本地源码与测试。结论分为“已证实”和“尚未实测”两部分。

## 已证实

- 6.84 实车报告 QH81 的手机视频为 H.264 profile_idc=100、level=31，即 High@L3.1；原厂 h264decdll/voH264Dec 的支持范围仍是 Baseline，当前回退到 edge264 软件解码。
- 参考项目的 AirPlay /info 使用相同能力位 0x615653aee2，未发现可请求 H.264 Baseline 的标准字段或已验证的 changeModes 参数。WinXPlay/DiPlay/nbt 都没有发送视频 Profile 请求，而是直接接收手机 SPS/PPS。
- 不能通过改写 SPS/PPS 或伪造 profile 字段来让原厂解码器接受 High 流；这属于无效且会破坏解码的做法。

## 尚未实测

当前开发环境没有连接 iPhone（Windows PnP 中没有 Apple/iPhone 设备），因此不能把“iPhone 是否能协商到 Baseline”写成已验证结论。6.85 保留真实 SPS profile 记录，不会伪报 Baseline。

要完成这项验证，需要一次停车实车测试，记录以下矩阵：

1. 当前 /info 原样，动态导航画面，记录 lwD676Profile/lwD676Level、lwV680Pushed/DecOk/RenOk 和实际秒级帧率。
2. 只调整显示能力/兼容性字段（不改 H.264 能力位），重复同一动态画面，观察 SPS profile 是否变化。
3. 若仍为 profile=100，则确认当前标准 /info 路径无法让该 iPhone 输出 Baseline；下一步应转向 ARM 解码优化、降低分辨率或外部硬件解码，而不是继续调 USB 读块。

本轮未修改视频编码路径，6.85 仍是诊断/功能版本，不宣称已达到 30 FPS。
