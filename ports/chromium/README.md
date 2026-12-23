# Chromium source port — V0.30.3 foundation

这是 [V0.30.3 浏览器移植方案](../../docs/design/v0.30.3/01_总体架构设计.md#browser) 的持续实现，路线为 AArch64、Chromium `SOURCE_PORT`、多进程 `content_shell`、软件呈现及 CyxiaOS 原生沙箱。代码基线是 `6c3899fc0e9536d385507f19fbfa556a02b74888`；它保留软件版本 `0.20.0-dev`，设计版号不充当软件发布号。

当前交付包含真实上游 V8 补丁、显式小地址空间配置、固定源码切片的准备工具与 VA 检查、接入现有 AArch64 原生角色加载/分派路径的受保护 ABI 选择、真实 VM owner 使用的区间预留、稀疏页状态、FrameMeta 按需多级表页、任务至组的页表预算与临时页表写窗口，以及 r8/r9 的目标窗口/ASID 退休诊断夹具、浏览器布局 trial、四维 VM 预算与有界 Linux VM 候选。Chromium 158 已在[独立的 X11 会话](../../docs/handoffs/2026-12-13-chromium158-x11/README.md)创建窗口，网页渲染和生产启动仍受阻。本目录的来源绑定是实施记录，不把冻结设计包中的 38 个候选字段或 124 个运行场景改成通过。

## 检查浏览器专用内核

`layout-check` 和 `build-plan` 可以通过 `--browser-kernel <kernel.elf>` 选择显式的 `v0303-browser-profile`。这要求使用 39 位 EL0、4 KiB 页和严格的 `cyxiaos-arm64-small-va` 配置。工具从只读 ELF 段核对源码指纹、V8 预留、13 个区间、随机化约束、实际任务授权与内核元数据。缺少此参数时仍检查普通任务。两种配置的授权互不通用。

`--browser-fixture` 与 `--browser-capture` 配对复核测试签名和来宾原始记录。`--browser-package` 与 `--closure-sha256` 配对校验真实运行包，计算 V4 容量下限。检查不会签名、安装或执行运行包。见[生产配置排查记录和复核命令](../../docs/handoffs/2026-12-14-chromium-production/README.md)。

## 目标 SDK、实际运行库与上游接线增量

本轮增加固定 Clang/sysroot 的字节验证、经 Debian 签名元数据核验的真实 AArch64 loader/glibc、固定 Chromium libc++/libc++abi 源码构建及实际 ELF 依赖图。链接 sysroot 中的精简 `.so` 被明确排除为可执行运行时。JIT 与多进程 `content_shell` 的上游补丁通过 `chromium_runtime.py` 与原有 foundation 补丁组合，`chromium_port.py build-plan --target-sdk … --native-runtime` 消费相应输入。

`cyxia_native_runtime` 默认关闭。显式启用 `cyxia_native_owner_trial` 后，`//cyxia:native_owner` 为 AArch64 试验构建提供 `RuntimeOwner` 和 `JitOwner`。正式 `RuntimeBundle` 的受保护加载与运行准入仍待完成。实施、复现入口和剩余目标依赖见 [SDK 与原生适配记录](../../docs/implementation/v0303-chromium-runtime-adapters.md)。

## Chromium 开发分支与编译审批

`ci/resume-content-shell-3d694279-j10` 上的日常推送运行移植和 SDK 检查。验证 V8 启动、Wayland 渲染及输入时，使用 `chromium-cosmic-hosted-test.yml`。它核对已成功构建的 `content_shell` 所属提交、运行编号、产物编号和 SHA-256，再用当前代码生成测试镜像和内核。产物缺失、过期或校验失败时停止验证。

每次在本机或 CI 全量编译 Chromium 前，必须先取得仓库所有者明确同意。CI 只接受该开发分支上的手动构建请求，`chromium-full-build` 环境由 `cyllor` 审批。续编和重试须使用同一提交的有效检查点。检查点不可用时停止，重新全量编译须另行申请。不要重跑旧版自动编译工作流。

## 从官方完整源码构建 AArch64 content_shell

Apple Silicon 可使用[macOS 原生宿主交叉编译流程](../../docs/implementation/v0303-chromium-macos-arm64.md)。显式传入 `--mac-host` 后，V8 构建工具使用 Apple SDK，浏览器继续使用 AArch64 Linux ABI，输出位于独立的 `out/CyxiaOSMacArm64`。可加 `--generate-only` 先检查两套编译参数。

从 CyxiaOS 仓库根目录执行。示例固定 Chromium 158.0.8127.107，在 Linux x86_64 上使用发行包中的 GN、锁定版本的 Ninja 和 `chromium_sdk.py assemble` 生成的 AArch64 SDK。`CYX_CHROMIUM_WORK` 可指向构建卷，首次准备使用新的 `build` 目录。`CYX_CHROMIUM_RUNTIME` 应指向含 AArch64 动态加载器和实际共享库的根目录。工具身份和 SDK 制备方法见 [SDK 实施记录](../../docs/implementation/v0303-chromium-target-runtime-sdk.md)。

```sh
set -eu
cyx_work="${CYX_CHROMIUM_WORK:-$HOME/chromium-arm64}"
cyx_build="$cyx_work/build"
cyx_sdk="${CYX_CHROMIUM_SDK:-$cyx_work/sdk}"
cyx_gn="${CYX_CHROMIUM_GN:-$cyx_build/src/buildtools/linux64/gn}"
cyx_ninja="${CYX_CHROMIUM_NINJA:-$cyx_work/tools/ninja}"
cyx_runtime="${CYX_CHROMIUM_RUNTIME:-$cyx_work/aarch64-runtime}"
cyx_out="out/CyxiaOSArm64"
cyx_release="chromium-158.0.8127.107.tar.xz"

mkdir -p "$cyx_work"
if [ ! -f "$cyx_work/$cyx_release" ]; then
  curl -fL --retry 3 -C - -o "$cyx_work/$cyx_release.part" \
    "https://commondatastorage.googleapis.com/chromium-browser-official/$cyx_release"
  mv "$cyx_work/$cyx_release.part" "$cyx_work/$cyx_release"
fi
if [ ! -f "$cyx_build/source-receipt.json" ]; then
  python3 -B tools/chromium_port.py build-content-shell --prepare-only \
    --source-archive "$cyx_work/$cyx_release" --output "$cyx_build"
fi

python3 -B tools/chromium_content_shell_host.py fetch --group shell \
  --deps "$cyx_build/src/DEPS" --cache "$cyx_work/shell-inputs"
python3 -B tools/chromium_port.py build-content-shell --resume --output "$cyx_build" \
  --target-sdk "$cyx_sdk" --gn "$cyx_gn" --ninja "$cyx_ninja" \
  --shell-inputs "$cyx_work/shell-inputs" --sandbox-profile cyxiaos-arm64-small-va --jobs 1

python3 -B tools/chromium_runtime_package.py --application "$cyx_build/src" \
  --entrypoint "/app/$cyx_out/content_shell" --runtime-root "$cyx_runtime" \
  --runtime-deps "$cyx_build/src/$cyx_out/content_shell.runtime_deps" \
  --output "$cyx_work/content-shell-package" > "$cyx_work/package-receipt.json"
```

准备步骤核对整个官方归档的 SHA-256、DEPS 和补丁。编译启用实验 provider `//cyxia:native_owner`，GN 分别检查目标和宿主快照工具的 sysroot，并生成相对构建目录的 `content_shell.runtime_deps`。修复 GN 或 Ninja 报错后可重复上面的 `--resume` 命令，沿用源码和增量对象。续编会核对已登记文件，并用核验后的适配器和补丁摘要刷新 `source-receipt.json`。`build-receipt.json` 记录编译阶段与成功产物摘要，打包生成 `rootfs/` 和 `closure.json`。客体启动结果由独立的 CyxiaOS 运行记录给出。

### 完整 `chrome` 目标构建（`--target chrome`）

`build-content-shell` 与 `build-plan` 接受 `--target chrome`（默认仍为 `content_shell`，既有路径不变）。`chrome` 目标额外加载 `ports/chromium/chrome_adapter.json` 与 `ports/chromium/patches/chromium/0004-cyxiaos-chrome-native-runtime.patch`：把 `//cyxia:runtime_bridge` 链接进上游 `//chrome:chrome_initial`，并在 `ChromeMainDelegate::BasicStartupComplete` 与 `ChromeMainDelegate::ZygoteForked` 两个入口调用 `cyxia::EnterContentProcess`。共享的 content/zygote/sandbox 补丁继续由 `content_shell_adapter.json` 提供；上表两个适配器文件都未改动，因此已有 `content_shell` 源码与 checkpoint 的 port identity 不受影响。

实测 GN 只为可执行目标生成 `<output_name>.runtime_deps`；`//chrome:chrome` 是 installer 面向的 group，用它作为 `--runtime-deps-list-file` 目标不会产生 `chrome.runtime_deps`。因此 `chrome` 目标用可执行目标 `//chrome:chrome_initial` 驱动 GN 生成、sysroot 检查与 runtime deps 清单；`--wayland` 的 deps 检查使用 group `//chrome:chrome`（传递依赖与可执行目标相同，另含 `packed_resources`）。Ninja 目标为 `chrome`，产生产物 `chrome`、`chrome.runtime_deps`，成功状态为 `CHROME_BUILT`（receipt 新增 `target` 字段并记录存在的 `chrome_crashpad_handler` 摘要）。`chrome` 应在全新的 `--output` 目录准备，不能复用 `content_shell` 的 prepared source/checkpoint。Mac 宿主 X11 路线示例（`--wayland` 时改用 `--out-dir out/CyxiaOSWaylandArm64`）：

```sh
cyx_target=chrome
python3 -B tools/chromium_port.py build-content-shell --prepare-only --target "$cyx_target" \
  --source-archive "$cyx_work/$cyx_release" --output "$cyx_build"
python3 -B tools/chromium_port.py build-content-shell --resume --target "$cyx_target" \
  --output "$cyx_build" --target-sdk "$cyx_sdk" --mac-host "$cyx_host" \
  --shell-inputs "$cyx_work/shell-inputs" --sandbox-profile cyxiaos-arm64-small-va \
  --jobs 10 --generate-only   # 先核对 GN 图；确认后去掉 --generate-only
python3 -B tools/chromium_runtime_package.py --application "$cyx_build/src" \
  --entrypoint "/app/out/CyxiaOSMacArm64/$cyx_target" --runtime-root "$cyx_runtime" \
  --runtime-deps "$cyx_build/src/out/CyxiaOSMacArm64/$cyx_target.runtime_deps" \
  --output "$cyx_work/chrome-package" > "$cyx_work/chrome-package-receipt.json"
```

`chromium_browser_profile.package_requirements()` 接受入口 basename 为 `content_shell` 或 `chrome` 的运行包并记录 `target`，因此可以直接用真实 `chrome` 包重测 V4 四项。`chrome` 的容量（非 ELF 资产、ELF 对象/字节、入口页跨度）实测仍须等 V4 容量设计裁决；`chromium_browser_image` 的导出路径与 `chromium_wayland_image`/V5 绑定仍只针对 `content_shell`，构建成功也不代表可启动或通过任何 NATIVE blocker。

生成 COSMIC Wayland 离线测试镜像时，`tools/chromium_wayland_image.py` 按本次构建的 `content_shell.runtime_deps` 选择 V8 启动快照。清单含 `v8_context_snapshot.bin` 时只打包这一份，即使同时列出了 `snapshot_blob.bin`。仅声明默认快照的构建继续使用 `snapshot_blob.bin`。所选文件缺失或为空时，打包失败。切换构建后应从同一份构建包重新生成镜像和测试内核绑定，子进程的共享文件参数必须与镜像中的快照一致。

打包器在发布前回读落盘的 ELF 和数据文件。复制运行包后，可以用单独保存的打包回执核对接收端的文件清单、大小和 SHA-256。

```sh
cyx_closure_sha=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["closure_sha256"])' "$cyx_work/package-receipt.json")
python3 -B tools/chromium_runtime_package.py verify "$cyx_work/content-shell-package" --closure-sha256 "$cyx_closure_sha"
```

158 的发行源码自带 x86_64 宿主 sysroot、Rust、Node、`node_modules` 和 GN。上面的 `--group shell` 命令从 DEPS 指定的官方归档补齐 `content_shell` 依赖的 83 个测试字体，包含 `Ahem.ttf`。构建器核对归档长度和 SHA-256，并在回执中记录数据包身份。如果源码树缺少宿主依赖，运行 `python3 -B tools/chromium_content_shell_host.py fetch --deps "$cyx_build/src/DEPS" --cache "$cyx_work/host-inputs"`，然后在 `--resume` 命令中加入 `--host-inputs "$cyx_work/host-inputs"`。

打包后可用 CyxiaOS 的 ELF 解析器检查主程序和包内解释器。下面的两个地址是 `full-os-v3` 布局内的检查用基址。主程序超出映像窗口时，输出会分别给出主程序和解释器的结果。AArch64 解释器带有标准 BTI/PAC 兼容性标记时，成功输出会显示 `interpreter_aarch64_feature_1_and`。客体的签名装载和 EL0 启动记录用于验证实际执行。[Arm ELF 程序属性](https://github.com/ARM-software/abi-aa/blob/main/sysvabi64/sysvabi64.rst#98program-property)

```sh
cyx_rootfs="$cyx_work/content-shell-package/rootfs"
cargo run --locked -p cyxia-posix --features linux-elf --example check_elf_layout -- \
  full-os-v3 aarch64 "$cyx_rootfs/app/$cyx_out/content_shell" \
  --dynamic-pair "$cyx_rootfs/lib/ld-linux-aarch64.so.1" 0x01000000 0x03000000
```

同一解析器支持检查 AArch64 候选进程类 `v8-host` 和 `service`。两者的主程序与解释器共享 4 至 16 GiB 的 `ImageLoader` 窗口，下面显式选择 4 GiB 和 8 GiB 两个基址。`--stage-stack` 在本地缓冲区构造带保护页布局的初始栈，使用包内执行路径、示例非特权身份和宿主熵源。输出含解释器启动 PC、从栈读回的 `AT_BASE`、`AT_ENTRY` 和 `AT_PHDR`，以及 TLS 和装载页数。`backing=UNBOUND` 表示仍需由受保护的运行时批准并提供页面。[进程类地址空间](../../crates/kernel-core/src/security/memory/browser_layout.rs)

```sh
cargo run --locked -p cyxia-posix --features linux-elf --example check_elf_layout -- \
  v8-host aarch64 "$cyx_rootfs/app/$cyx_out/content_shell" \
  --dynamic-pair "$cyx_rootfs/lib/ld-linux-aarch64.so.1" 0x100000000 0x200000000 \
  --stage-stack "/app/$cyx_out/content_shell"
```

V0.30.3 的签名业务包入口只嵌入一个最大 128 KiB 的 `linux-process.elf`。独立的 Debian 156.0.8078.149 AArch64 对照包中，主程序占 196,348,912 字节，加载段跨越 199,209,848 字节，解释器占 201,344 字节。`full-os-v3` 的 64 MiB 映像窗口可以规划该解释器，主程序返回 `Bounds`。客体要运行同类程序，还需从受保护的运行包读取主程序、解释器与共享库，并将通过验证的页面映射进同一受授权进程。[签名业务包入口](../../kernel/build/business_package.rs) · [映像窗口](../../crates/contracts/src/user_layout.rs) · [受保护的文件读取](../../kernel/src/arch/aarch64/production/signed_business/file_owner/durable.rs)

## 来源与补丁

固定 Chromium `158.0.8127.107` / `03768130ff041b65ae5b9ec12e4f1902756ffb44`，V8 `87d7094b57ea42ac78cc43b88db46808eca9829f`。来源、原始字节摘要、补丁及产出摘要由 [upstream.lock.json](upstream.lock.json) 和 [source_inventory.json](source_inventory.json) 维护；获取的上游文件保留原有版权头。

V8 补丁新增默认关闭的 `v8_cyxiaos_require_secure_sandbox` 构建选择。开启时要求固定的 Linux ABI / AArch64 源码移植配置，并把完整 V8 sandbox 预留要求固定在编译路径：不能借运行时 flag 放行 partial reservation，不能在完整预留失败后降级。默认关闭时保留原上游行为。该选项不等于 CyxiaOS 原生进程沙箱或 JIT 发布接口已经实现。

普通 Linux/AArch64 配置仍需要 **1,376 GiB 虚拟地址预留**。新增的默认关闭选项 `v8_cyxiaos_small_va_sandbox` 显式采用 128 GiB sandbox、前后各 64 GiB guard，并启用上游三个 typed-array 访问路径的掩码，完整预留为 **256 GiB**。公开宏按照 `v8_current_cpu` 同时传播到目标、embedder 和 arm64 snapshot 生成器；普通 x64 宿主工具保留原布局。特性 JSON 记录各工具链实际生效值。没有改用 Android/ChromeOS 身份，JIT 与严格完整预留要求保持。

这仍是实验源码配置。参考平台的 39-bit EL0 总范围为 512 GiB，匿名选址窗口为 192 GiB；默认业务 VM 的地址区域仍为 **2 MiB**；显式内核特性 `v0303-vm-table-trial` 提供 **2 GiB** 内部试验区域，两者的最大 VM 预留配额均为 **8 页**。窗口大小不等于已经具备的 `mmap` 容量。另有默认关闭的 `v0303-browser-vm-trial` 提供有限稀疏 backing 的 256 GiB 试验几何；它不扩大物理 grant，也未绑定浏览器工作负载。两种 V8 配置都被 `layout-check` 明确拒绝；256 GiB 配置尚未成为可运行的 BrowserProfile。完整来源见 [第二批实施记录](../../docs/implementation/v0303-chromium-small-va.md)，后续原生接线见 [第三批实施记录](../../docs/implementation/v0303-chromium-native-vm.md) 、[第四批动态表页记录](../../docs/implementation/v0303-chromium-table-pages.md) 、[第五批按需多级表记录](../../docs/implementation/v0303-chromium-demand-tables.md) 、[第六批固定表封存记录](../../docs/implementation/v0303-chromium-fixed-tables.md) 、[第七批窗口维护记录](../../docs/implementation/v0303-chromium-window-maintenance.md) 、[第八批窗口/VM 试验记录](../../docs/implementation/v0303-chromium-window-vm-trials.md) 和 [第九批 ASID 退休记录](../../docs/implementation/v0303-chromium-asid-retirement.md)。

## 原生 ABI 分派增量

`crates/kernel-core/src/security/syscall_binding.rs` 提供内部类型化绑定；现有角色注册所有者仍负责包验证、主体代际、地址空间、调度所有权和退休。`LifecycleBinding`、`role_loader` 与 `signed_resident` 消费这个绑定，在解释调用号之前核对受保护的当前状态。

- Native ABI v3 的 19 个调用及其参数、保留位、权限检查继续使用原实现。
- 默认关闭的 `v0303-linux-process-trial` 已通过独立签名包和受保护进程注册连接有限 Linux VM 后端，支持本轮授权映射、权限变更、解映射和单线程退出；未实现调用返回 Linux `-ENOSYS`，不尝试 Native v3 或历史 `NativeOs` 表。
- `0x40`、`0x50`、用户提供的寄存器、ELF 标签和角色字符串均不能改变已安装的 ABI；CPU 编号不作为本绑定的授权来源。
- 当前接口是 Rust 内部契约，没有新增 syscall 号码、外部 wire 格式或旧 `reserved` 含义。

该入口已连接有限的受保护单进程执行链；进程派生、完整应用依赖和 BR-18/BP-T18 的完整原生沙箱验收仍有独立前置。当前进程 VM 增量见文末实施记录。

## 原生 VM 区间与稀疏状态

`VirtualReservation` 保存不可复用的 region 身份和剩余 live 区间，`SparsePages` 只为实际 backing 职责保存条目。它们已经接入现有 owner 的 `reserve/map/fault/unmap/retire`，空预留不会创建逐页 backing 行。原生仍保持 16 个 region slot、每 region 最多 8 个 live 区间、全 VM 最多 8 个 sparse 条目及 64 个 receipt；没有增加物理分配权威。

完全释放的 region 保留原身份，之后复用 VA 时使用新 slot；owned mapping 保留可能并存的匿名承诺帧。解除映射先预计算区间删除，完成原 PTE、TLB 和 FrameMeta 责任后才释放 VA。按需表 owner 已接入 FrameMeta、临时写窗口和断链回收；`COMMIT_RESERVE` 一次预检所需表页与数据页，owned map 在发布第一个 PTE 前备齐全范围路径。当前受保护 owner 已记录真实执行 CPU 代际，并使用目标核 ACK 完成 BBM；有限 Linux mmap 后端已连接文件快照和共享对象。通用调度迁移策略、完整 BrowserProfile 预算与浏览器实际工作负载仍需独立验证。能表达 256 GiB VA 不代表已经提供相应物理 backing。

## 动态表页与受保护写窗口

空匿名树不占用动态表页。首次 map、lazy fault 或 eager commitment 为完整请求预检所需 L2/L3 路径，使用唯一 canonical FrameMeta 分配权威；同一 owner 可跨多个 L3/L2 边界。表页正常存续时高直映为 RO/NX。写入先取得真实 Pin，再借用每 CPU 专用 slot 1；撤窗及本地失效完成后才释放 Pin。用户复制的 slot 0 与新窗口双向拒绝嵌套，EL0 重入前实际检查两槽均关闭。

每张动态表持有不可复制的预算 charge 和准确父链接身份。已认证 SecurityProfile 的每组 128 页上限包含 owner/child 各 5 张固定表；owner 获 123 页额度（含固定 5 页），child 获固定 5 页额度，合计不重复使用父级余额。当前覆盖这个真实任务家庭的任务→组两级；其他地址空间、任意祖先链与完整 BrowserProfile 的预算仍待接入。

unmap 完成数据 Mapping、Pin、ACK 与 transition 后才回收空表。仍持有 eager reserved frame 的真实 page state 会保留对应路径；可回收表依次完成断父链接、用户 ASID 失效、释放 Mapping、FrameMeta 清零回收，最后退还页表预算。详见 [第五批实施记录](../../docs/implementation/v0303-chromium-demand-tables.md)；[第四批记录](../../docs/implementation/v0303-chromium-table-pages.md) 保留其当时的两页实现与证据。

第六批把签名业务包、child 与启用的 file owner 各自五张固定 root/image/stack 表在初次建表后封存为 RO/NX，同时处理直映和 KASLR 镜像别名。严格 StaticPage 来源校验与确切 Backing/角色/代际/ASID 绑定共同约束写入；运行期根表增删和退休清零通过静态表专用窗口，回调不能修改账本。EL0 入场核对固定表、live epoch 和实际窗口关闭状态，正常账本争用按未入场处理。

第七批封存普通窗口 L3 的日常写别名。每 CPU 使用正常根 N、无窗口桥接根 B 和维护根 M；N 的 root/L2/L3、B root 及 M root/L2/L3 共七页均为精确 RO/NX。M 只临时映射本 CPU 的正常 L3，23 条无栈汇编完成 N→B→M→B→N 单槽比较写入，两次本地全 TLB 失效后才返回。回调在 N 下运行，Err 返回也先撤窗；B/M 状态的异常直接进入终止路径。原有 8 槽编译容量新增 32 页（128 KiB），单槽新增 4 页（16 KiB）。

该实现保留规范页所有者及用户 ASID／远端退休责任。业务编译夹具缺少生命周期授权，不能把其链接裁剪后的产物当作业务调用可达证明；现有诊断消费者及明确保留的 KASLR 维护例程另作机器指令检查。控制角色固定表、其他 bootstrap/RAM 映射表和全内核写保护仍未完成，目标硬件 RO/TLB 与性能验证仍为 NOT_RUN。详见 [第七批实施记录](../../docs/implementation/v0303-chromium-window-maintenance.md)。

## 目标窗口诊断与浏览器 VM 试验（第八批）

`v0303-window-selftest` 系列 opt-in feature 在隔离无签名 profile 中运行真实闭合维护例程：8 个场景（租约往返、L3 只读拒绝、copy/table/维护撤窗拒绝、B/M 根 BRK 直接终止、回调故障保留租约）× 1/4 CPU，共 16 次 QEMU 运行，`proof_class=RUNTIME_QEMU`。独立 QMP 检查器只读 guest 证据，CPU 停止不冒充窗口 ACK，夹具不证明表帧回收。

`browser_layout.rs` 给出 12 区、512 GiB 全覆盖的布局 trial v1：256 GiB V8 预留（64+64 GiB guard、128 GiB sandbox、4 GiB 被包含 cage），`vm_budget.rs` 提供 virtual/committed/page-table/metadata 四维只读准入并接入真实 VM owner。第八批的 `linux_vm.rs` 与 `task_vm/linux.rs` 从 private-anonymous mmap/mprotect/munmap 候选起步；当前显式进程 trial 已追加受授权的文件快照和共享对象路径，继续拒绝 SHARED_VALIDATE、破坏性 MAP_FIXED 和 PROT_EXEC，Pending 保留原 request_id。WP-04/WP-06 的进程类布局/有界 ASLR/guard 候选与 Linux VM 拒绝负例同时保留。默认构建的 AbiBinding Linux 分支仍返回 `-ENOSYS`，只有显式 `v0303-linux-process-trial` 才启用受保护注册后的有限分派。trial 不是 BrowserProfile；默认 192 GiB 选址窗口/8 页 grant 与完整浏览器预算的绑定仍未完成。历史边界见 [第八批实施记录](../../docs/implementation/v0303-chromium-window-vm-trials.md)，当前有限容量见下文 `vm_capacity.json`。

## 有界 ASID 退休与帧复用（第九批）

`asid_retirement.rs` 是绑定完整空间/ASID 代际的一次性退休账本：begin 冻结目标 CPU 化身并永久关闭入场，全停→断链回读 0→逐 CPU TLBI ACK 后才允许回收；没有 timeout/cancel/reset，缺失证据终身保留义务。`v0303-asid-retire-selftest` 系列夹具用真实 canonical FrameMeta owner 在 1/2/4 CPU 上运行 5 场景 × 3 拓扑共 15 次 QEMU 运行：complete 证明回收→清零→同 PA 新代际重发→库存守恒；missing-ack/stale-request/stale-generation/retained-pin 证明缺 ACK、旧请求、旧代际与保留 Pin 都拒绝回收。前台 mailbox 是诊断传输，不是生产 shootdown；终端 CPU 停止永不授权帧回收。详见 [第九批实施记录](../../docs/implementation/v0303-chromium-asid-retirement.md)。

## 构建与验证入口

从仓库根目录运行以下命令，每轮选择新的输出目录。`fetch-slice` 是显式联网动作，示例指定官方 GitHub 镜像；省略 `--source` 则使用固定 Gitiles 来源，工具不会自动切换。其余步骤离线运行。

```sh
python3 -B tools/chromium_port.py fetch-slice --source github-mirror --output artifacts/chromium/reproduce-fetch
python3 -B tools/chromium_port.py verify --source-root artifacts/chromium/reproduce-fetch/source
python3 -B tools/chromium_port.py prepare --source-root artifacts/chromium/reproduce-fetch/source --output artifacts/chromium/reproduce-prepared
python3 -B tests/host/test_chromium_sandbox_flow.py --source-root artifacts/chromium/reproduce-prepared/source --report artifacts/chromium/reproduce-sandbox-flow.json -v
python3 -B -m unittest tests.host.test_chromium_port -v
python3 -B tools/chromium_port.py build-plan
```

准备动作针对固定的 40 份原件导出新切片，顺序应用两份补丁并核对全部产出字节；不会把该切片当作完整 Chromium checkout，也不执行上游 hooks。`build-plan` 输出 GN 参数、构建命令和当前缺失前置，不执行构建。V8 测试需要 `g++`；它编译实际初始化方法体及受控接缝，完整 V8 构建另行验证。

小 VA 配置与准入检查入口：

```sh
python3 -B tools/chromium_port.py build-plan --sandbox-profile cyxiaos-arm64-small-va
python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va
python3 -B tests/host/test_chromium_sandbox_layout.py --source-root artifacts/chromium/reproduce-prepared/source --report artifacts/chromium/reproduce-layout.json -v
python3 -B tests/host/test_chromium_gn_config.py --source-root artifacts/chromium/reproduce-prepared/source --gn /absolute/path/to/fixed/gn --report artifacts/chromium/reproduce-gn.json -v
python3 -B -m unittest tests.host.test_chromium_va_layout -v
```

`layout-check` 对当前后端返回 JSON 与退出码 **2**，表示 `BLOCKED_NATIVE_RUNTIME`；输入错误返回 1。它核对完整范围、guard、对齐、pointer cage 包含关系、区间碰撞、当前 aperture/配额和逐份原生源码摘要，其中包括区间/稀疏状态、表页 owner、窗口与 EL0 入口的真实生产实现。它不执行预留、不测量物理内存、不凭几何可容纳提升运行资格。Profile 的八个关键数值与真实 public header 编译输出在源码测试中逐项比对。

GN 测试使用锁中固定的 GN 二进制执行实际源片段，分别检查目标、snapshot 和宿主工具链以及 embedder；它不生成完整 V8/Chromium 构建图，也不运行 snapshot。公有头与方法测试为宿主编译执行，完整目标构建仍需另行完成。

内核改动的定向验证入口为：

```sh
cargo test --locked --offline -p cyxia-kernel-core --lib security::syscall_binding
cargo test --locked --offline -p cyxia-kernel-core --lib security::memory::virtual_ranges
cargo test --locked --offline -p cyxia-kernel-core --lib security::memory::table_budget
cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate
RUSTC="$(rustup which rustc)" CYX_NATIVE_VM_EVIDENCE_DIR="$PWD/artifacts/chromium/native-vm-host" \
  python3 -B -m unittest -v tests.host.test_chromium_native_vm
RUSTC="$(rustup which rustc)" CYX_PAGE_TABLE_EVIDENCE_DIR="$PWD/artifacts/chromium/page-tables-host" \
  python3 -B -m unittest -v tests.host.test_chromium_page_tables
RUSTC="$(rustup which rustc)" CYX_WINDOW_MAINTENANCE_EVIDENCE_DIR="$PWD/artifacts/chromium/maintenance-host" \
  python3 -B -m unittest -v tests.host.test_chromium_window_maintenance
cargo build --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat --features v0302-candidate
```

使用仓库 CI 固定的 Rust 1.95.0，并预先获取 `Cargo.lock` 中的依赖及相应 target。首次准备依赖的联网动作和后续离线构建应分别记录。完整命令、实际结果及证据边界见 [首批实施记录](../../docs/implementation/v0303-chromium-port-foundation.md)。

目标侧 QEMU 诊断矩阵（需要 PATH 中的 QEMU 10.2.2；CI 从固定源码重建，本机二进制身份分别绑定）：

```sh
RUSTC="$(rustup which rustc)" python3 -B tools/chromium_window_native_ci.py \
  --output artifacts/chromium/window-native --qemu-sha256 "$(shasum -a 256 "$(which qemu-system-aarch64)" | cut -d' ' -f1)"
RUSTC="$(rustup which rustc)" python3 -B tools/chromium_retirement_native_ci.py \
  --output artifacts/chromium/retirement-native --qemu-sha256 "$(shasum -a 256 "$(which qemu-system-aarch64)" | cut -d' ' -f1)"
```

两矩阵分别产出 16/15 次运行的 summary.json、逐运行 QMP 回执与源码清单；`proof_class=RUNTIME_QEMU`、`formal_verdict=false`，浏览器与实体硬件验证保持 NOT_RUN。r8/r9 在集成 tip 的重跑证据见 [第八批](../../docs/implementation/evidence/chromium-window-vm-r8/validation.json) 与 [第九批](../../docs/implementation/evidence/chromium-asid-retirement-r9/validation.json) 登记。

## 下一个可执行增量

1. 窗口/退休的**隔离诊断**目标证据已由 r8/r9 QEMU 矩阵取得（16+15 次运行，RUNTIME_QEMU）；尚未取得的是生产准入路径上的授权目标侧 RO 拒绝、开关窗、异常终止及 TLB／退休证据。下一步完成剩余控制角色与 bootstrap/RAM 表的写保护，把诊断结论接入真实业务调用链，再扩展完整浏览器 VA 布局及祖先预算。
2. 使用锁定的 AArch64 SDK 完成 `content_shell` 最终链接，按该产物的 `runtime_deps` 生成并回读运行包，核对实际加载器、库和资料文件。
3. 继续扩展已有受保护 Linux 包加载与有限 VM 入口，落实进程派生、继承净化及不可绕过的沙箱安装。
4. 在 AArch64 CyxiaOS 中取得主程序与渲染器的受保护启动记录，验证 JIT 写入、发布、修改与退休，再接入软件显示、网络、输入和资料工作流。

宿主行为测试、目标内核链接、原生运行及实体缓存验证分别记账。`--no-sandbox`、`--single-process`、宿主 Linux 启动或 `jitless` 演示不能代替设计要求的浏览器运行结果。

## 进程 VM 容量配置

[vm_capacity.json](vm_capacity.json) 将当前进程 VM 切片的硬件要求、构建上界和部署配置分开登记。它选择已存在的 `cyxiaos-arm64-small-va` 实验构建，保留完整 **256 GiB** V8 预留及两侧 guard；这不是对上游普通 Linux 配置的隐式降级。

| 维度 | 当前有限切片 |
| --- | --- |
| VA 预留 | 67,108,864 页，即 256 GiB；包含 cage，避免重复计数 |
| 数据承诺 | 最多 16 页；实际仍与受保护 native grant 求交 |
| 页表预算 | owner 最多 123 页，包含固定表；原 task/group 总账继续负责准入 |
| 元数据 | 64 KiB 上界；装载时必须核对真实 owner 和 continuation 尺寸 |
| 描述符 | 16 region、8 sparse page、4 backing object、32 mapping reference |
| 收据与完成 | 64 槽；普通准入最多使用前 48 槽，另外 16 槽为完成与回收保留 |
| 单次页表转换 | 最多 8 页；缺失 ACK 时保留原义务 |

`memory::vm_capacity::BoundVmCapacity::bind` 在原生 owner 准备阶段校验四维预算、描述符上限、全部预留、真实元数据尺寸及 canonical pool 容量。它只做容量准入，既不分配资源，也不产生权限。普通请求耗尽时仍保留完成供给；每个已受理义务原有的动态回收预留检查继续生效。

JSON 中的 pool 容量和实际元数据尺寸保持 `null`，因为只有对应运行构建的原生准备路径能绑定它们。`layout-check` 同时输出 `bounded_vm_capacity`：静态配置出现未绑定运行输入时为 `BLOCKED_RUNTIME_BINDING`，通过算术检查仍不改变 `native_ready=false`。完整 Chromium 的进程数、工作集、共享缓存及恢复供给仍为 `browser_workload_capacity=UNBOUND`；8 个 sparse page 的诊断上界不能作为浏览器容量足够的证据。主设计包的候选 Profile、正式工程门与浏览器运行状态保持各自原有身份。

定向验证：

```sh
RUSTC="$(rustup which rustc)" python3 -B -m unittest -v tests.host.test_chromium_vm_capacity
```

测试覆盖四维分别超限、描述符不足、普通/完成收据隔离、真实元数据及物理池不足、未绑定输入、上游预留不匹配和 JSON/Rust 配置一致性。这些是宿主行为检查，目标 PTE/TLB 与完整浏览器工作流使用各自的运行证据。

### 受保护进程 VM 实现

[进程 VM 补齐记录](../../docs/implementation/v0303-chromium-process-vm.md) 说明已提交页权限 BBM、保持 backing 的 `PROT_NONE`、授权文件快照和共享对象、通用 owner、实际 CPU 代际集合及 SGI 目标确认。新增后端与有限容量配置均不自动绑定完整 Chromium workload；文件回写、全局 memfd seal、动态执行映射及调度器迁移另有前置契约。
