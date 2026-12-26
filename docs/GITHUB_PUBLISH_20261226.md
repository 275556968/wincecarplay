# GitHub 私有仓库发布记录（2026-12-26）

- 仓库名：`wincecarplay`（私有 / Private），分支 `main`。
- 快照内容：当前工作树的源码、文档与离线测试（487 个文件，约 6.2 MiB）。
- 未进源码快照：`release/` 其余版本（约 1.1 GB 的构建产物；6.49 起的 EXE 内嵌 AirPlay 私钥）、`.build/`、`.tools/`（含 MFi `identity.pk8`）、`backup/`、`reports/`、`ref_repos/`、`__pycache__/`、`*.jpg`、`*.img`。
- 脱敏：
  - [net633/pair649.c](../net633/pair649.c) 的 `pair649_ed_priv[32]` 原为 AirPlay Ed25519 长期私钥，已替换为全 0 占位；原文备份在 `backup/github-publish-20261226/`（不上传）。本地克隆后构建前，从本地、已被 `.gitignore` 的 `driver/iphone/airplay_key637.h` 取回 32 字节填入。
  - 文档中的本地用户目录路径已替换为 `<USER>`，旧工作目录路径已替换为 `<WORKDIR>`。
  - `driver/iphone/airplay_key637.h`（AirPlay 私钥）与 `PAIR684.DAT` / `PAIR684.TMP`（本地配对记录）继续由 `.gitignore` 排除。
- 验证：在 487 个上传文件中搜索 AirPlay 私钥原字节与十六进制写法均为 0 命中；搜索本地用户名与旧工作目录字符串 0 命中。
- 未改业务逻辑；原文件备份见 `backup/github-publish-20261226/`。


## 2026-12-26 13:20 更新

- 仓库改名为 `wincecarplay`（私有）。
- GitHub Releases tag `v6.97`：上传 `CEProbe-SD697.zip`、`IPNCM697.EXE`、`CP10.ID`、`QH14.TXT`、`QH15.TXT`（即 release/SD697 全量 5 件）。
- 注意：GitHub Releases 的 `IPNCM697.EXE` / `CEProbe-SD697.zip` 是原始构建，同 6.49+ 其他构建一样内嵌 AirPlay Ed25519 私钥；仓库与 Release 均为 Private（仅拥有访问权限者可看），不要改为公开。源码快照里的 `pair649_ed_priv` 仍是全 0 占位。
- README.md 重写为项目总览，不再逐版本说明。
