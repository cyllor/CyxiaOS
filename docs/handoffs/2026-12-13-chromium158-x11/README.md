# Chromium 158 与 X.Org 同会话验证

2026 年 12 月 13 日，在 CyxiaOS 的同一台 AArch64 来宾中，真实 `content_shell` 已创建可见窗口，TWM 能用鼠标拖动它。**网页验证结果为 `BLOCKED`**。浏览器开始加载离线测试页，客户区保持白色。没有证据表明页面渲染完成或脚本收到输入。

| 标题栏拖动前 | 同一窗口拖动后 |
| --- | --- |
| ![窗口起点为 50,50](client.png) | ![窗口终点为 130,110](after-drag.png) |

截图来自同一次 QEMU 帧缓冲抓取，原始分辨率为 1024 × 768。TWM 在空标题时显示 `Untitled`。这两张截图说明窗口位置发生变化，白色区域没有满足网页首帧条件。

## 十项检查

| 项目 | 证据和结论 |
| --- | --- |
| 1. 构建输入 | [Apple Silicon 构建方法](../../implementation/v0303-chromium-macos-arm64.md)。Chromium 158.0.8127.107，目标 ELF SHA-256 为 `4de7c78c92bd1ee28aec6cb09af76e7ff19b0b7ca341b0becb3e4faa3e2b8eba` |
| 2. 启动身份 | 内核校验 V5 测试介质，5,334 项中有 95 个 ELF。匹配解释器入口、浏览器执行轨迹和两组不同的页表根。仅使用公开测试签名 |
| 3. 桌面会话 | 在 `DISPLAY=:0` 下依次确认 X.Org 就绪、TWM 接管根窗口、客户列表为空。随后在同一个内核中启动浏览器。隔离配置仍复现 [BLOCKED_X11](../2026-12-13-chromium158-launch/README.md) |
| 4. X11 连接 | PID 258 通过来宾的抽象 UNIX 地址 `/tmp/.X11-unix/X0` 连接成功，fd 22 上观察到多次双向读写。没有使用宿主 X 服务 |
| 5. 窗口身份 | 执行轨迹命中 `X11Window::CreateXWindow` 和 `Map`。来宾内 Xlib 经 `XQueryTree` 检查 `NormalState` 与 `IsViewable`，读取 `_NET_WM_PID=258` 和 `WM_CLASS=chromium-content_shell`，XID 为 `0x400002`，客户区 804 × 627 |
| 6. 桌面交互 | QMP 输入收到成功回复，同一 XID 的位置从 (50, 50) 变为 (130, 110)。还观察到 Chromium 鼠标分发入口。空白客户区的原生点击及 B 键只记录发送，未确认 Chromium 键盘分发 |
| 7. 离线导航 | 实际执行 `NavigationControllerImpl::LoadURLWithParamsForResult` 和 `NavigationRequest::StartNavigation`。地址取自 [page.url](../../../kernel/src/arch/aarch64/smp/browser_start/page.url)，无外部网络依赖 |
| 8. 首帧 | 标题未变为 `Cyxia input ready`，窗口下部两个 8 × 8 像素采样区为白色，目标为 RGB (41, 85, 153)。未取得首帧 |
| 9. 页面交互 | 仅在首帧同时满足标题和像素条件后，才发送页面点击和 KeyA。未进入这一步。页面脚本还要求可信事件、同一窗口以及橙色、绿色两次变化 |
| 10. 进程和退出 | PID 260 的通用 Zygote 处理了沙箱状态请求。图形、网络启动分别被拒绝，fd 10 上两次尝试移交 5 个描述符均被拒绝。未证实 renderer 启动。应用记录 `GPU process launch failed: error_code=1003` 和 `GPU process isn't usable. Goodbye.`，主进程收到 SIGABRT，两个地址空间均有回收记录 |

## 复核

运行代码版本为 `35d92cda273306b09f9c10c867f1001c0acbf261`。[测量记录](measurements.json) 逐次列出窗口、流量、回收记录和原始文件摘要。`recheck.py` 读取保留的原始捕获，重算串口和指令轨迹判定，并核对 QMP 回执、窗口与截图。它只用于复查这组阻塞结果。新的运行会有不同的轨迹与时间。

| 串行冷启动 | 串口帧 | X11 读 / 写次数 | 收 / 发字节 | 页面验证 |
| --- | ---: | ---: | ---: | --- |
| 1 | 4408 | 133 / 30 | 20612 / 6292 | BLOCKED |
| 2 | 4334 | 127 / 30 | 20612 / 6292 | BLOCKED |
| 3 | 4355 | 117 / 30 | 20612 / 6292 | BLOCKED |

使用带项目补丁的 QEMU 10.2.2、TCG、单个 Cortex-A53、1 GiB RAM 和 virtio 显示及键鼠设备。来宾未连接网卡。`v0303-browser-x11-selftest` 默认关闭，桌面使用三个进程槽和本地 AI_DIRECT 准入，浏览器和通用 Zygote 使用独立地址空间，在 CPU0 与桌面轮流运行。此配置未验证正式生产布局、完整进程沙箱、AI 关闭基线或可发布性。正式 `layout-check` 仍有 9 个阻塞项。

在 MacData 工作树准备好 `artifacts/sysroot/aarch64-musl` 中的 `Xcyxia`、`twm` 与更新后的 `x11-inspect`、`x11-probe`。使用前一轮的 [V5 介质构建流程](../2026-12-13-chromium158-launch/README.md#复核与重跑)。`QEMU_SRC` 指向固定的 QEMU 源码及构建目录，`MEDIA` 指向 `browser.v5`，`OUT` 设为新的外置输出目录。

```sh
git cyx-run cargo build --locked --offline --release -j10 --no-default-features \
  -p cyxia-kernel --target aarch64-unknown-none-softfloat --target-dir "$OUT/target" \
  --features v0303-browser-x11-selftest
for n in 1 2 3; do
  git cyx-run env PATH="$QEMU_SRC/build:$PATH" python3 -B tools/chromium_x11_session.py \
    --qemu-source "$QEMU_SRC" --image "$MEDIA" \
    --kernel "$OUT/target/aarch64-unknown-none-softfloat/release/cyxia-kernel" \
    --capture "$OUT/run$n" || { status=$?; test "$status" = 2 || exit "$status"; }
done
git cyx-run python3 -B docs/handoffs/2026-12-13-chromium158-x11/recheck.py \
  "$OUT/run1" "$OUT/run2" "$OUT/run3"
```

运行器返回 0 表示页面验证通过，2 表示已连接但受阻，1 表示证据不完整。复查脚本返回 0 仅说明上述阻塞现象得到复核。QEMU 自身退出 0 也不能用作浏览器退出结果。

## 排障与后续工作

- 一次并行负载下，检查器早于 TWM 注册，浏览器尚未启动。现在只在检查器明确报告窗口管理器未就绪时有界重试，遇到非空桌面就停止。独立 Xlib 探针也改为等待实际映射、最后一次曝光事件和 `IsViewable`，解决初次绘图偶发读回黑色的问题。完整 Xlib 对照验证了像素读回、重挂接、拖动、点击、键盘和资源回收。
- 一次浏览器运行在 `absl::Mutex::LockSlowWithDeadline` 读取虚拟计数器时发生 `ESR=0x6234f801` 陷入。试验配置现仅处理 `MRS CNTVCT_EL0`，其余系统寄存器操作仍按原路径处理。主机测试覆盖所有目的寄存器和异常编码反例。最终三次串行复测均未再次命中这条偶发指令，尚缺少修复分支的来宾执行记录。
- 独立的 `runtime-arena` 签名用例在 PR 基线 `0deb5db0` 和早期版本 `535f2660` 均因内核元数据 562,411 字节超过 524,288 字节而拒绝启动。复用保留完整句柄代际的紧凑存储后，2,048 个稀疏页槽占用减少 81,920 字节，总计为 480,491 字节。未调整配额。最新代码在本机通过了 `runtime-arena` 完整 CI 用例，三进程全部回收。该用例只覆盖原生进程和资源管理。
- 在其他构建占用 CPU 时，另一次同会话运行虽已完成拖动，但触及 45 秒时限并报告 `V5_STOP a=3 b=110`。这次记录单列在[对照结果](controls.json)中。没有调整试验时限。
- 下一步需要为图形、网络服务提供经过授权的独立进程，实现 Zygote 描述符移交、失败回收和 renderer 的隔离启动，再复验首帧及可信页面输入。试验没有启用单进程、关闭沙箱或将 GPU 合并到浏览器进程。
