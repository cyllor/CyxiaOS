# 在 Apple Silicon 上交叉编译 CyxiaOS 的 content_shell

这条实验路径适用于 Chromium 158.0.8127.107。Mac 原生执行 GN、Ninja、编译器和 V8 构建工具。浏览器仍使用 AArch64 Linux ABI、项目的 CyxiaOS 适配器与 V8 小地址空间沙箱。Linux x86_64 构建和 CI 保持原有入口。

| GN 目标 | 编译目标 | 头文件与链接库 |
| --- | --- | --- |
| `//v8:mksnapshot(//build/toolchain/mac:clang_arm64)` | `arm64-apple-macos` | 当前选中的 macOS SDK |
| `//content/shell:content_shell` | `aarch64-linux-gnu` | 项目锁定的 Debian arm64 sysroot |

## 准备

需要原生 arm64 Python 3、`pkg-config`、Apple Command Line Tools 或 Xcode，以及 macOS SDK 15 或以上。开发工具由 `xcode-select` 和 `xcrun` 选择。已在仅安装 Command Line Tools 26.2 的机器上完成编译和链接。完整 Xcode 路径沿用上游 SDK 探测，尚未在本机验证。

在 MacData 工作树根目录执行。将 `CYX_CHROMIUM_WORK` 设为外置、区分大小写的 APFS 构建目录，路径需稳定，使用支持符号链接和可执行权限的文件系统。若使用稀疏磁盘映像，映像也放在 MacData，并同时检查映像和物理卷的可用空间。首次准备需要全新的 `build`、`sdk`、`host` 子目录。已有经校验的归档可以复用。

```sh
set -eu
work="${CYX_CHROMIUM_WORK:?请指定外置构建目录}"
cache="$work/downloads"
archive="$cache/chromium-158.0.8127.107.tar.xz"
mkdir -p "$cache"
if [ ! -f "$archive" ]; then
  curl -fL --retry 3 -C - -o "$archive.part" \
    https://commondatastorage.googleapis.com/chromium-browser-official/chromium-158.0.8127.107.tar.xz
  mv "$archive.part" "$archive"
fi

git cyx-run python3 -B tools/chromium_port.py build-content-shell --prepare-only \
  --source-archive "$archive" --output "$work/build"
git cyx-run python3 -B tools/chromium_content_shell_host.py fetch --group shell \
  --deps "$work/build/src/DEPS" --cache "$work/shell-inputs"
git cyx-run python3 -B tools/chromium_sdk.py fetch --cache "$cache"
git cyx-run python3 -B tools/chromium_sdk.py assemble --output "$work/sdk" \
  --clang-archive "$cache/0b76afc1a29b0583f7723e966b9b65a22b15d8fdcd38e7c567ae32343c68944d.tar.xz" \
  --sysroot-archive "$cache/278c36fe3a785d7f89fbe3f46956899a3bd49fe665f68dc667d6f626a951fcd6.tar.xz"
git cyx-run python3 -B tools/chromium_macos_host.py --fetch \
  --cache "$cache" --target-sdk "$work/sdk" --output "$work/host"
```

`chromium_macos_host.py` 从 [Mac 工具锁](../../ports/chromium/macos_arm64_host.lock.json) 读取 GN、Ninja、Clang、LLVM 工具、Rust、Node、CPython、Go、TypeScript 和 DevTools esbuild 的包信息，校验归档大小、SHA-256 和安装结果。GN 和 Ninja 与主锁的版本一致。只有加上 `--fetch` 才会下载缺失的包。目标 SDK 中的 Linux 编译器不在 Mac 上执行，Mac Clang 只从中补充目标架构的 compiler-rt 库。

V8 的 `metagen` 会在独立临时目录运行 `gn desc`。构建器把已验证的 GN 映射到 `buildtools/mac/gn`。只安装 Command Line Tools 时，主构建使用 `sdk/MacOSX.sdk`，临时查询使用 V8 会复制的 `xcode_links/MacOSX.sdk`。两个链接都必须指向当前选中的同一个 Apple SDK。

Dawn 的 Tint 源码生成器会直接运行 `third_party/dawn/tools/golang/mac-arm64/bin/go`。构建器按照 Dawn 的 `DEPS` 接入 Mac ARM64 版 Go 1.26.6，保留原有 Linux 版工具。生成阶段使用锁定工具链，禁用自动下载，缓存位于 `build/go-cache` 和 `build/go-path`。

TypeScript 根据 `tsc` 的真实路径定位标准库。构建器将已经校验的 Mac 包复制到构建副本的 `third_party/typescript/mac-arm64/src`，让 `--listFilesOnly` 报告的声明文件留在 Chromium 允许的目录中。旧版构建留下的软链接只有指向当前已校验工具包时才会被替换。续编会核对副本内容和可执行权限，校验通过就保留原文件和时间戳。遇到其他链接或内容冲突会停止并报告。

## 编译与续编

```sh
work="${CYX_CHROMIUM_WORK:?请指定外置构建目录}"
git cyx-run python3 -B tools/chromium_port.py build-content-shell --resume \
  --output "$work/build" --target-sdk "$work/sdk" --mac-host "$work/host" \
  --shell-inputs "$work/shell-inputs" --sandbox-profile cyxiaos-arm64-small-va --jobs 10
```

Mac 构建沿用 Chromium 在 `build/config/ozone.gni` 中为各平台选择的默认值，并显式关闭 Wayland 和 headless。Linux 目标启用 Ozone 和 X11，Mac 构建工具不启用 Ozone。不要在 `args.gn` 全局设置 `use_ozone=true`，该设置会让 Mac 工具编译依赖 Linux 消息循环的代码。构建器在运行 Ninja 前检查两个目标的 `USE_OZONE`，将结果写入回执的 `gn_compiler_sysroots`。

只检查构建图时，在命令末尾加 `--generate-only`。该模式执行 GN 并检查目标和宿主的编译参数、sysroot 及运行依赖清单，返回 `GN_GRAPH_VERIFIED_NOT_BUILT`。需要预演全部依赖时，在未运行编译的情况下执行下列命令。预演无法发现所有脚本中调用的二进制格式错误。

```sh
git cyx-run "$work/host/ninja" -C "$work/build/src/out/CyxiaOSMacArm64" -n content_shell
```

构建中断后重复同一条续编命令。保持工具目录、源码目录和挂载点稳定，不重新解压源码或清空 `out`。Ninja 每次启动会重新计算剩余步骤，计数器从 1 开始。用 `build/ninja.log` 对照两次的总步数和对象路径，用 `build/src/out/CyxiaOSMacArm64/.ninja_log` 查看已完成的工作。

`build/mac-host.json` 绑定主机工具锁、路径、Apple SDK 和开发工具版本。首次编译仅在专用构建副本中接入 Mac 工具，将发行包原有的 Linux Rust、Python 和 esbuild 目录保留在 `build/release-*`。只有 Command Line Tools 的环境会校验并改写该副本的 `mac_sdk.gni`，保留原件用于续编复核。主机工具锁或 Apple SDK 改变时另建构建目录。Linux 和 Mac 各用独立的源码副本、输出目录和缓存，不跨主机恢复 CI 检查点。

## 核对结果

2026-12-13 在 Apple Silicon 上以 10 个并行任务完成了上述构建。Mac 版 `mksnapshot` 生成了 `snapshot_blob.bin`，目标程序为 AArch64 ELF，动态加载器为 `/lib/ld-linux-aarch64.so.1`。本次生成的 `content_shell.runtime_deps` 中 8,664 条路径均存在。再次执行 Ninja 预演返回 `no work to do`。

- 查看 `build/gn.log`、`build/gn-sysroots.log`、`build/ninja.log` 和 `build/build-receipt.json`。只有链接成功且 ELF 架构与动态加载器检查通过，回执才会给出 `CONTENT_SHELL_BUILT` 和 `target_built=true`。
- 完整产物位于 `build/src/out/CyxiaOSMacArm64/content_shell`。打包时将 Linux 示例里的 `cyx_out` 换为 `out/CyxiaOSMacArm64`，使用单独验证的实际运行库。sysroot 只供链接使用。
- 编译结果不代表 CyxiaOS 已实际运行浏览器。来宾加载、多进程、JIT 和原生沙箱验收仍走现有的独立验证流程。
