# Chromium 158 在 COSMIC 上的原生 Wayland 会话

## 原生浏览器记录

在 Apple Silicon 上以 10 个 Ninja 作业增量构建 Chromium 158.0.8127.107，目标为使用 Linux ABI 的 AArch64 `content_shell`。最后一次增量只重编 `native_owner.cc` 并重新链接。对相同输入执行 Ninja 预演得到 `no work to do`。GN 依赖包含 `//ui/ozone/platform/wayland:wayland`，并且 `ozone_platform_headless=false`。目标程序的 SHA-256 为 `4f75c91c82cb0d6776010a98c9eca5762aa97057e017802afab5dd467be17538`。

[四次冷启动](cold-starts.json) 使用同一内核、介质、页面和合成器，每次都在新建的 QEMU AArch64 来宾中执行。前三次使用虚拟 GPU 扫描输出，[第四次](cocoa-result.json) 还在 macOS 上用 Cocoa 窗口显示同一虚拟 GPU 的画面。每次均通过 [10 项检查](browser-result.json)。[串口与 QMP 摘录](browser-events.json) 保留实际请求与回执编号，截图路径只保留文件名。完整的原始文件位于各轮本机采集目录。下图来自首轮的 1024 × 768 虚拟 GPU 输出，PNG 转回 PPM 后与原始帧逐字节相同。

| 加载离线 HTML | 点击网页 | 在网页内按 A |
| --- | --- | --- |
| ![Click the page](browser-page.png) | ![Press A](browser-click.png) | ![Input received](browser-key.png) |
| Cyxia input ready | Cyxia pointer accepted | Cyxia key accepted |
| 蓝色 1175/1200 | 橙色 1180/1200 | 绿色 1170/1200 |

四轮均在同一位置采样，范围从 (352,176) 到 (664,408)，背景匹配阈值为 85%。有些帧会先出现纯色背景。因此还要在页面中央观测到至少 160 个接近白色的像素，覆盖至少 44 列、10 行。首轮三张截图中分别有 482、342、534 个这样的像素。标题变化与 `wl_pointer.button`、`wl_keyboard.key` 的按下和释放均可从浏览器连接上观测。页面只接受 `isTrusted` 为真的事件，输入从 QMP 经来宾 virtio 键鼠传入。脚本结束时要求五个地址空间都被回收、内核返回 `V5_STOP(0,0,…)` 且 QEMU 正常退出。

## 阻塞定位与修复

- **显示会话**。一个内核调度合成器与浏览器。合成器使用 Cyxia 后端，浏览器指定 `--ozone-platform=wayland`，不启动 X.Org。为该配置划分独立的桌面堆、可执行空间、共享内存和进程私有页，并按五个进程完成一次调度后才进入空闲等待。
- **子进程**。Browser 258 派生 Zygote 260、GPU 384 和 Network 448，Zygote 派生 Renderer 512。修复继承描述符、fork 后线程标识、资源上限、单次 epoll 唤醒和权限发布。各进程有独立的页表根和执行记录。三组 `BROKER_SEND` 与 `BROKER_RECV` 根据实际端点关联，不依赖固定到达顺序。
- **进程通信**。这个移植只给每个子进程提供一个 ipcz 节点，Wayland 构建选用 Chromium 的普通 Mojo Receiver。原先主线程等在 `GetSharedMemoryForFlushId`，未出现首次缓冲提交。关闭 `ConditionallySkipGpuChannelFlush` 后，通过同步 `Flush()` 等待真实 GPU 服务响应。保留独立 GPU 和 Network 进程。
- **绘制与输入**。为合成器和浏览器接通共享内存缓冲、只读键盘映射，以及只允许指定浏览器和 Renderer 之间传递的只读字体。来宾验证同时检查协议、标题、窗口像素及 QMP 回执。
- **并发回归**。旧版三次离线验证通过后，在 Cocoa 显示和无宿主显示两种模式均捕获了 Renderer 的 `SIGABRT`。V8 的 `ConcurrentMarking` 工作线程在 `JSDispatchTable::Mark → EnterJitWrite → CurrentSession` 上失败，线程 522 的会话查询收到 `EACCES`。旧版在准备消息时分配序号，线程被抢占后可能晚于更新的序号提交。移植层现在先打包参数，只在取号和一次 `ioctl` 期间串行化，返回后再核对答复。内核继续拒绝旧序号，保持独占写入和写入结束后发布的规则。
- [并发回归用例](../../../tests/host/chromium_wayland_owner_order.cc) 先让后准备的查询抢先提交。旧实现确定性失败，修复后按实际提交顺序取号，6 个线程各 512 次查询均成功。还检查了进程序号耗尽时拒绝已准备的请求。

## 验收范围

本次运行的是同一台 CyxiaOS AArch64 来宾中的真实 `content_shell`。桌面启动原生 `cosmic-comp`，禁用 XWayland。浏览器从同一个 UID 1000、权限 0700 的 `/run/user/1000` 连接 `wayland-1`，环境中没有 `DISPLAY`。本次采用直接启动的 COSMIC 合成器，不含面板、壁纸服务、D-Bus 会话管理或完整 Chrome 产品界面。

AArch64 使用 `v0303-browser-wayland-selftest`。现有的 x86_64 完整系统和 AArch64 签名生产配置保持独立。公开测试密钥和一次性镜像仅用于离线来宾。生产布局检查仍保留原有拒绝项。浏览器页面采用仓库中的 [page.url](../../../kernel/src/arch/aarch64/smp/browser_start/page.url)，本轮不连接外网。

## 对照实验

[原始对照记录](control.json) 中 `browser_executed=false`。用同一份合成器 ELF 和独立客户端确认会话、输入和重绘，仅将这一组截图用作桌面侧的对照。合成器来自 `41497b42d9744d9963c4c6d17e8add49489b45ee`，使用 CyxiaOS 后端和 AArch64 Mesa。仅将合成器工作线程栈设为 1 MiB，主线程保持 2 MiB。堆峰值从 11,436 页降至 9,644 页，三次屏幕抓取与原配置逐字节相同。

| 合成器首帧 | 独立窗口 | 左键和 A 键后 |
| --- | --- | --- |
| ![COSMIC 首帧](control-compositor.png) | ![蓝色测试窗口](control-client.png) | ![绿色测试窗口](control-interaction.png) |

[帧统计](control-audit.json) 记录了 19 个启动阶段和 145 个串口帧。独立窗口的蓝色像素为 75,548，按键后绿色像素为 75,131，蓝色归零。这些时间取自宿主观测，编译负载会影响实际耗时。

[负向对照](wrong-medium.json) 使用同一内核与旧 X11 ELF 打包的测试卷。卷的 SHA-256 为 `683bd98297ecbae4d2f71bf9e4a42ab9e7ca7e9d881b68a935a7cf43b1a576cf`。合成器首帧与本节的对照图相同。内核记录 `BOOT` 后以 `STOP(1,1,0)` 拒绝未绑定标题页，无 `VERIFIED`、`ENTER`、`ROLE_PC` 或 `WL_CONNECT`。

## 实现与通过条件

| 检查 | 证据 |
| --- | --- |
| 1. 桌面和浏览器 | 同一 CPU0 内核在浏览器运行时继续调度 COSMIC 输入、定时器和扫描输出 |
| 2. 编译目标 | GN 目标依赖包含原生 Wayland，最终程序为 Linux AArch64 ELF，独立输出目录与记录 |
| 3. 介质 | EL1 比对固定的测试卷摘要、文件表、ELF 加载计划及按需读入的页 |
| 4. 窗口 | 浏览器 PID 258 在同一套接字完成 `wl_surface`、`xdg_surface`、`xdg_toplevel`、配置应答和实际缓冲提交 |
| 5. 进程 | Browser、Zygote、GPU、Network、Renderer 分别有独立页表根、EL0 执行记录和身份确认 |
| 6. IPC | 三个服务均须把独立的共享内存服务端点经 SCM_RIGHTS 交给浏览器。Renderer 还须具备真实 Zygote 派生记录 |
| 7. 显示 | 虚拟板没有可用的 DRM 渲染节点，独立 GPU 进程运行 Viz 显示合成，CPU 生成的像素经 Wayland 共享内存送入 COSMIC。未验证硬件加速 |
| 8. 页面 | 指定离线页的初始标题、蓝色区域和中央文字均出现在来宾扫描输出中 |
| 9. 交互 | 同一窗口收到真实 QMP 左键与 A 键的按下及释放。受信任的页面事件依次更新标题，并使同一位置变为橙色、绿色 |
| 10. 回收 | 观测完成后回收五个地址空间。异常信号、角色拒绝、传输损坏及超时均无法通过 |

## 当前边界与主机回归

浏览器桌面集成采用 COSMIC 与原生 Wayland。X11 仅保留单独的回归配置。上述三次后台采集分别耗时约 87、84 和 84 秒。Cocoa 可见窗口这轮约 6 分 12 秒，包含冷启动、三次截图及资源回收。宿主上还有并行测试在运行，耗时仅供复现参考。

- 测试板为 1 GiB 单核 AArch64 QEMU，使用 TCG、virtio GPU 和 virtio 键鼠。启动 `cosmic-comp`，完整会话服务、硬件加速、HTTP(S) 联网、持久配置及长时间稳定性均未验收。部分 `/proc` 条目、系统 D-Bus、DRM 和缓存目录不可用，浏览器仍会记录相应诊断。当前验证了 Network 服务的启动及 IPC。
- [生产布局检查](production-layout.json) 的状态为 `BLOCKED_NATIVE_RUNTIME`，返回 2。9 项原因包括当前地址窗口无法对齐放置、预留超出活动地址范围和现有 VM 配额，以及完整浏览器布局、ASLR、页表元数据预算、Linux VM 约定、进程沙箱和 JIT 发布机制尚未完成生产绑定。此配置保留独立的测试密钥和固定布局，不替换签名系统的启动入口。
- [主机回归记录](host-checks.json) 包含 Chromium 417 项全部通过、无跳过的结果，其中 Wayland 专项为 20 项。测试覆盖适配、GN、V8、目标编译、ELF、角色、会话、IPC、原有启动配置及 X11 配置。Wayland 专项用例加入 [Chromium 工作流](../../../.github/workflows/chromium-port-foundation.yml)。这次在本机执行，GitHub Actions 未触发。
- POSIX 与运行时 646 项测试通过。调试版主机单元测试在默认线程栈下触发 `devfd` 栈溢出。以下命令仅为测试进程设置 16 MiB 线程栈，来宾栈配置独立。

```sh
git cyx-run env RUST_MIN_STACK=16777216 cargo test --locked --offline -j 4 \
  -p cyxia-posix -p cyxia-ai-runtime \
  --features cyxia-posix/browser-wayland-session,cyxia-posix/linux-elf,cyxia-ai-runtime/browser-wayland-session
git cyx-run python3 -B -m unittest discover -s tests/host -p 'test_chromium_wayland*.py'
git cyx-run python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va
```

完整的 Chromium 主机测试使用上游源码、已准备源码、目标构建目录与 GnuPG。下方复现命令中的 `Y` 对应本机的独立构建卷。签名验证使用临时解包的 GnuPG 2.5.24，未写入系统安装目录。复现时需将 `gpg` 所在目录加入 `PATH`，否则两项签名测试会跳过。

```sh
Y=/Volumes/CyxChromiumMac158
git cyx-run env PATH="$Y/host:$PATH" CYXIAOS_CHROMIUM_GN="$Y/host/gn" \
  CYXIAOS_CHROMIUM_PREPARED_SOURCE_ROOT="$Y/build/src" \
  CYXIA_JIT_SOURCE_ROOT="$Y/checks/rebuilt-originals" \
  CYXIA_CHROMIUM_AARCH64_OUT="$Y/build/src/out/CyxiaOSWaylandArm64" \
  python3 -B -m unittest discover -v -s tests/host -p 'test_chromium*.py'
```

## 复现

按[合成器构建说明](../../../ports/cosmic/native-comp-aarch64/README.md) 准备目录 `CATALOG`。在 MacData 的开发工作树中运行。下例使用本机预先验证过的 Chromium 158 工作区、Linux 目标运行库和 QEMU。新的独立输出目录可以从已验证的 X11 输出做首次 APFS 克隆，之后保留 Wayland 的 Ninja 状态。不得在同一源码树并发运行两组 Ninja。合成器构建说明中的 `C` 对应下文的 `CATALOG`。

```sh
set -eu
D=/Volumes/MacData/CyxiaOS/v0.30.3
Y=/Volumes/CyxChromiumMac158
Q="$D/history/private-tmp/cyx-browser10-verification/qemu"
R=/Volumes/CyxiaOS-v0303-Cache/chromium-content-shell/158.0.8127.107/target-runtime-debian-trixie-158-r1/rootfs
CATALOG=${CATALOG:?请先指定合成器构建产出的目录}
H=$(mktemp -d "$D/tmp/wayland-run.XXXXXX")
git show 7f738c96:ports/chromium/upstream.lock.json > "$H/prepared-lock.json"
git cyx-run python3 -B tools/chromium_port.py build-content-shell --resume --wayland \
  --prepared-lock "$H/prepared-lock.json" --output "$Y/build" --target-sdk "$Y/sdk" \
  --mac-host "$Y/host" --sandbox-profile cyxiaos-arm64-small-va \
  --gn "$Y/host/gn" --ninja "$Y/host/ninja" --jobs 10
git cyx-run cargo build --target-dir "$H/host" --locked --offline \
  -p cyxia-posix --example check_segmented_runtime --features linux-elf
git cyx-run python3 -B tools/chromium_wayland_image.py \
  --receipt "$Y/build/wayland/build-receipt.json" --runtime-root "$R" \
  --work "$H/image" --checker "$H/host/debug/examples/check_segmented_runtime"
cmp "$H/image/wayland_medium.rs" kernel/src/arch/aarch64/smp/browser_start/wayland_medium.rs
git cyx-run env CYXIA_SYSROOT="$CATALOG" CYXIA_CONTROL_PLANE=off \
  CYXIA_CC="$Y/host/clang/bin/clang" cargo build --release --locked --offline \
  --no-default-features --features v0303-browser-wayland-selftest -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat --target-dir "$H/kernel"
git cyx-run env TMPDIR="$D/tmp" PATH="$Q/build:$PATH" python3 -B -u \
  tools/chromium_wayland_session.py --qemu-source "$Q" \
  --kernel "$H/kernel/aarch64-unknown-none-softfloat/release/cyxia-kernel" \
  --image "$H/image/browser.v5" --binding "$H/image/binding.json" \
  --compositor "$CATALOG/cosmic-comp.elf" --capture "$H/session"
```

`--prepared-lock` 仅供该旧版准备目录使用，限定差异为内核沙箱目录，重新校验所有移植输入。新工作区使用匹配的当前锁文件即可。构建期间在目录锁内装入[资源与线程修补](../../../ports/chromium/wayland/resource-policy.patch)，验证前后文件摘要，链接结束恢复基础文件。镜像工具只提出新绑定，不会自行修改内核。若 `cmp` 失败，应核实新的 ELF、闭包与页表参数后单独评审绑定变更。

会话工具默认用 QEMU 虚拟 GPU 和真实输入设备采集扫描输出。macOS 可加 `--display cocoa` 显示同一画面。启动脚本等待合成器完整首帧，发送 Ctrl-] 进入浏览器，再次发送后结束观测。仅程序退出码为零且 `result.json` 的 `status` 为 `PASS` 时，才将浏览器链路视为通过。
