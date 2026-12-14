# Chromium 158：COSMIC Wayland 编译任务

本编译分支采用已集成的 `f7b842106754e765b943a96fc5090190893b53ee` 源码，
为 CyxiaOS 的 COSMIC 桌面编译 Linux ABI / AArch64 Chromium `content_shell`。
工作流固定检查当前提交，实际运行完整上游源码的 GN/Ninja 目标，并使用
现行 `ports/chromium/wayland/resource-policy.json` 和已有原生适配器。

## 目标与产物

- 工作流：`.github/workflows/chromium-content-shell.yml`，在现有
  `ci/resume-content-shell-3d694279-j10` 专用分支执行。
- 构建选项：`--wayland --jobs 10 --build-seconds 18000`。
- GN 输出：`out/CyxiaOSWaylandArm64`；构建回执和主要日志：`build/wayland`。
- 开始回执必须确认 `ozone_platform=wayland`、Wayland 编译开关、
  `ozone_platform_headless=false` 和 `//ui/ozone/platform/wayland:wayland` 依赖。
- COSMIC 配置显式设置 `use_qt5=false`、`use_qt6=false`，关闭可选的 Qt 桌面适配。
  原生 Ozone Wayland 仍启用；GN 依赖检查拒绝残留 Qt UI 目标，避免默认 Qt shim
  引入现有冻结运行库未包含的 Qt 依赖。打包器继续验证完整 GN 运行清单，
  不替换为早期离线试验的有限文件集。开始回执同时保存 GN 运行清单及其摘要。
- 成功产物包含实际 AArch64 ELF、运行资料及验证过的依赖包；最终成功状态为
  `CONTENT_SHELL_PACKAGED_NOT_RUN`。后续使用相同产物进行 COSMIC 会话验证。

现有移植目标是 `content_shell`。完整 Chromium 产品界面、原生会话、网络、
持久资料和正式准入各按其实际构建和运行证据判断；本任务不代替这些结果。

## 可继续的编译状态

Wayland 检查点绑定源码 SHA/tree、源码锁、原生策略、SDK/构建绝对路径和独立
输出目录。旧 X11 构建 `3d694279` 的缓存不能作为当前 Wayland 的同源检查点。
首轮为本配置建立缓存；重跑同一提交时恢复同源、同后端的最新检查点。

检查点保留文件的完整纳秒时间戳，并在安全提取后精确恢复；Ninja 的依赖日志
保持原字节。经校验的 SDK、基础适配源码和 Wayland 策略输入使用固定提交时间，
避免新 runner 的解包时间使已有对象重复编译。输入摘要不符时拒绝恢复。
SDK 文件名沿用已验证 SDK 的 POSIX 归档路径规则，支持 `getty@.service`
及 systemd 转义文件名；处理时间戳前仍检查规范路径和真实普通文件，拒绝
目录越界及文件或祖先目录的符号链接。源码适配文件保持原来的路径规则。

普通构建时限仍为 18,000 秒，整个任务上限为 360 分钟。停止完整构建进程组后
才保存检查点。检查点最多 300,000 个条目、24 GiB 展开内容、6 GiB 压缩内容，
保存 7 天；产物和日志保存 14 天。首个 Ninja 编译步骤会单独发布开始回执，
便于区分已排队、准备输入、实际编译和已完成打包。
