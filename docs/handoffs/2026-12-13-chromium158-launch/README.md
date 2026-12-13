# Chromium 158 在 CyxiaOS 上的启动验证

**实际执行已到达浏览器主循环的早期初始化。窗口仍然阻塞。** 2026 年 12 月 13 日，三次独立冷启动均观察到原始 AArch64 `content_shell` 在 CyxiaOS 用户态运行，创建受限的通用 Zygote，完成一次沙箱状态请求处理，随后进入 `BrowserMain()` 和 Ozone X11。两种本地显示地址都返回 `ENOENT`，浏览器主进程执行 `exit_group(1)`。没有观察到浏览器窗口、渲染进程、页面绘制或脚本执行。

这次使用外置工作树 `work/v0303-chromium158-launch-20261213`，基线为 `3120cdbcfc72e876bbd5f940eb68be5f7cc01c19`。累积补丁包含[前一轮 V4 运行时修复](../2026-12-13-chromium-158-runtime/README.md)。新增的 `v0303-browser-start-selftest` 默认关闭，使用专用启动内核和一次性测试介质。没有修改 Chromium、替换用户态入口、放宽正式生产策略或打开网络。该配置没有授予 B2 或正式发布资格。

## 十项排障结果

| 项 | 处理和观测 | 本轮结果 |
| --- | --- | --- |
| 1. 原始入口 | 158.0.8127.107 的编译输出与来宾入口逐字节摘要一致，SHA-256 为 `4de7c78c92bd1ee28aec6cb09af76e7ff19b0b7ca341b0becb3e4faa3e2b8eba` | 已确认 |
| 2. 镜像和资源 | V4 对非 ELF 资源及容量的拒绝仍然有效。独立 V5 测试介质收纳 95 条 ELF 路径及 5,239 条资源路径，共 881,561,600 字节。10 个任务并行校验与打包，两次输出完全一致 | 已复现 |
| 3. 加载和内存 | EL1 先将介质设为只读和不可执行，核验固定摘要、测试签名、目录及实际访问的文件页。可执行映射只允许签名 ELF 的代码段。PartitionAlloc 两个大池与预留区域分离 | 已验证本次路径 |
| 4. 动态链接 | 从原始 `ld-linux-aarch64.so.1` 进入。浏览器打开 59 个不同依赖库，实际执行了 `_start`、`main` 和 `BasicStartupComplete` | 通过 |
| 5. 进程和资源 | 限定初始角色、根页表、请求序号和运行时身份。观察到 ICU、`content_shell.pak` 及子进程快照数据映射 | 通过 |
| 6. 线程与通信 | 实际调用线程创建、私有 futex、管道、定向关闭、受限本地包传输和事件等待。每次记录 11 个额外线程，IPC 线程进入 `SandboxIPCHandler::Run` | 通过本次启动路径 |
| 7. 通用 Zygote | 两套独立页表和私有内存。只移交请求中指定的两个端点。PID 260 重新执行原始 ELF，在 fd 3 收到 8 字节并执行 `HandleGetSandboxStatus` | 通过 |
| 8. 主进程 | 观察到 `RunBrowser`、Mojo 初始化、`BrowserMain`、`BrowserMainLoop::Init`、`EarlyInitialization` 和 `OzonePlatform::InitializeForUI` | 通过入口验证 |
| 9. X11 会话 | 仅编入 X11 后端。PID 258 对抽象和文件系统两种 `/tmp/.X11-unix/X0` 地址的连接均失败。另一个内核上的 X.Org、TWM 和 Xlib 探针通过绘制与输入检查 | **同会话显示阻塞** |
| 10. 回归和反例 | 115 项主机测试通过，含调用 4 项 Rust 组件测试的用例。独立 V4 镜像回归通过。默认内核无新增启动符号。3 次冷启动、4 组损坏介质对照均完成 | 证据复核通过 |

## 如何判断执行到了哪里

证据包的 `release/boot1` 至 `boot3` 保存内核串口原始帧、解码结果、应用日志、QEMU 指令块执行轨迹和判定文件。每次捕获 1,671 个 CYX1 帧、45 条目标执行记录、3,039 次系统调用，丢帧和损坏均为零。下面是与同一份 ELF 符号表对应的地址。加载器和两次启动使用各自的装载基址。

| 进程 | 精确命中的用户态程序计数器 | 符号 |
| --- | --- | --- |
| 浏览器 258 | `0x540479eb00`、`0x540479ec14` | `_start`、`main` |
| Zygote 260 | `0x542479eb00`、`0x542479ec14` | `_start`、`main` |
| Zygote 260 | `0x542a3c1048`、`0x542a3c29bc` | `ProcessRequests`、`HandleGetSandboxStatus` |
| 浏览器 258 | `0x5409194d28`、`0x5409195604` | `BrowserMain`、`BrowserMainLoop::Init` |
| 浏览器 258 | `0x54052085d0`、`0x540bd688bc` | `OzonePlatform::InitializeForUI`、`x11::Connection` |

应用日志的关键证据是 `ozone_platform_x11.cc:259` 和 `ui/aura/env.cc:262`，同时内核记录 `V5_X11` 的两个地址都返回 errno 2。QEMU 收到退出命令后返回 0，来宾浏览器退出码为 1，验证器返回 2 并写入 `BLOCKED_X11`。V5 内核的清理标记只表示两个地址空间被回收。

损坏介质均来自独立副本，每次只改变一位。修改签名页或目录时，启动在加载前终止。修改主 ELF 头时，第 0 页校验失败。修改入口所在文件页时，第 18,318 页在取指前被拒绝，只有解释器及先行初始化可以运行，未命中主程序入口。原始包保持不变。签名使用公开测试向量，内核另行固定完整头页摘要。该测试签名不能用于发布。

## 隔离边界和后续集成

- QEMU 10.2.2 模拟四核 Cortex-A53、1 GiB RAM，启动试验只在 CPU0 调度两个地址空间。随机源由本机系统每次新生成，两进程分区使用。无持久磁盘、无来宾网络、AI 控制面关闭。
- 浏览器使用 `--ozone-platform=x11 --disable-gpu --no-unsandboxed-zygote about:blank` 和 `DISPLAY=:0`。默认先请求无沙箱 Zygote 的路径被现有移植层拒绝，保留对照记录。这里选用 Chromium 自带的仅启动通用受限 Zygote 的选项，未关闭沙箱、切为单进程或关闭 JIT。
- 该试验只允许一个精确匹配的 Zygote 启动请求。未提供 renderer fork、JIT 发布、任意 fd 转交、完整信号投递、网络和完整文件系统。每进程 24 个线程槽，浏览器独立共享存储为 8 MiB。仍观察到进程映射、inotify、CPU 信息、D-Bus、字体配置及共享空间告警。不能据此宣称通用 Linux 兼容性、长期稳定性或沙箱完整性。
- `kernel/src/composition/aarch64.rs` 的既有编译约束禁止叠加 SMP 自测与单核 `graphics,ported` 桌面配置。实际合并构建也被拒绝。独立桌面来宾的 `x11-control/summary.json` 和 `desktop.ppm` 仅来自 Xlib 探针。两份内核之间没有共享的本地套接字命名空间。下一步需要让浏览器与 X.Org 通过同一受控显示会话通信，为浏览器进程接入实际的 X11 数据传输、字体及输入资源，随后验证渲染子进程、页面绘制、交互与回收。
- 正式 `cyxiaos-arm64-small-va` 的 `layout-check` 仍返回 `BLOCKED_NATIVE_RUNTIME`，共 9 项。该试验的固定布局、按页加载与资源上限只适用于这组输入。

## 复核与重跑

解压证据包后，在包的顶层执行 `python3 -B recheck.py` 即可离线校验七组记录。独立复核绑定本次运行的 SHA-256，另一次冷启动会产生新的计时和轨迹摘要。归档没有包含大型介质、私有随机输入或可写磁盘。

在 MacData 工作树中重跑可使用以下命令。将 `QEMU_SRC` 设为经过校验且包含 `build/qemu-system-aarch64` 的目录，将 `MEDIA` 设为同一份 `browser.v5`，将 `CAPTURE` 设为尚不存在的外置捕获目录。所需 Rust 工具链为 1.95.0。

```sh
git cyx-run cargo build --locked --offline --release -j10 --no-default-features \
  -p cyxia-kernel --target aarch64-unknown-none-softfloat --features v0303-browser-start-selftest
git cyx-run python3 -B tools/chromium_start_trial.py --qemu-source "$QEMU_SRC" \
  --image "$MEDIA" --kernel "$PWD/target/aarch64-unknown-none-softfloat/release/cyxia-kernel" \
  --capture "$CAPTURE"
```

重建介质时，沿用上一轮已核验的 `guest158` 和 `guest-parts`，输出路径必须未被占用。

```sh
git cyx-run cargo build --locked --offline -j10 -p cyxia-posix --features linux-elf \
  --example check_segmented_runtime
git cyx-run python3 -B tools/chromium_start_image.py "$NEW_MEDIA" --build \
  "$GUEST158" "$GUEST_PARTS" "$PWD/target/debug/examples/check_segmented_runtime"
```
