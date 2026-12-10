# V0.30.3 原生 Owner 执行端候选

日期：2026-12-10。基线：`91d2883bf7551dc92e82d233546441c47eed5c8e`（PR #297 合并）。设计包：同版 `browser-lac-candidate-integration-r2`。工作分支：`work/v0303-native-owner-executors-20261210`。

状态：**已实现本地候选；原生 Rust 构建、QEMU 执行、Chromium/V8 完整运行尚未验证。** 本候选将上游调用桥接到实际内核作用点，并提供独立的原生验证入口。受限静态进程模型、运行中 V8 代码退休和完整动态运行时闭包仍有明确边界，不能据此把 BrowserProfile、BP-T17 或 G0–G5 提升为通过。

## 入口与身份

`ports/chromium/native/native_owner.cc` 提供 `GetRuntimeOwner`、`GetJitOwner`、`ExpectedRuntimeIdentity` 三个强定义。目标分支使用真实 AArch64 `svc #0`，进入现有 Linux `ioctl` 调用号 29。描述符 1023 只是固定入口选择值；权限来自已停止的原生进程根、注册身份、真实代际和启动时验证的签名配置。

内核入口位于 `task_services/native_owner.rs`。它在执行前复制完整 4096 字节请求，验证固定格式、请求序号、保护会话、运行时 manifest 摘要、实际当前 actor 和存活 epoch。调用参数不能建立 PID、根页表、运行时资格或新权限。原生 19 个调用号及旧 reserved 空间保持原有分配。

运行时资格绑定三个实际摘要：已签名启动配置、实际 Linux ELF、128 字节 native-owner manifest。manifest 带独立签名域、模板代际、角色派生图和容量上限。加载器再次解析实际 ELF；动态解释器、动态段、ELF TLS、错误 ISA、重叠或 W+X 段都会拒绝。测试生成器只使用公开 RFC 8032 测试密钥，产物明确标记无生产授权。

默认构建关闭 `v0303-native-owner-trial`。Chromium GN 也需显式开启 `cyxia_native_owner_trial`，且必须选用 native runtime。宿主测试 transport 与 native target 宏不能同时启用；非 AArch64 原生目标直接编译失败。

## 请求完成与重试

入口把每个请求区分为未受理拒绝、原生完成、已受理待确认。待确认请求保留原始快照、VM 请求号、真实 actor、捕获根与停止上下文；下一次 owner turn 继续同一操作。Busy、缺 ACK、部分作用和回复前失败不会产生新的请求号，也不会把未知结果改写为无效果失败。

子进程先以 blocked 状态完成原生调度准入。fork 子进程回复、父进程回复完成后，入口才允许释放子进程；释放暂不可确认时，父上下文和原始请求继续保留。标准 Linux VM 与 Owner Memory 共用原进程的内部请求号分配器，避免两个入口使用同一事务编号。

受保护 self-exec 会生成新会话。入口只有观察到内核已更新的会话时才重置该上下文的外部请求序号；用户填写一个新 token 不会触发重置。JIT 的对象、内容和 fence 代际继续单调推进，旧会话的回执不能兑现新会话请求。

## JitOwner 的实际作用

详细状态机见 `v0303-native-jit-executor.md`。

| 操作 | 实际执行路径 |
|---|---|
| 写入准备 | 核对真实执行集合已停止，关闭重新进入门，原页 BBM，等待目标 CPU 的代际回执，再建立 RW/NX |
| 物理别名排斥 | 同一 canonical FrameMeta 的 JIT custody 排斥新增 Mapping、Share、DMA 引用；检查高半部直接写别名不存在 |
| 发布代码 | 撤销所有 RW 页，完成 TLB 确认，以只读维护窗口执行 DC CVAU，再建立 RX |
| 跨 CPU 发布 | 单独分配发布 fence；每个实际目标 CPU 自己执行缓存/屏障操作并写 ACK，旧 TLB ACK 无法代替发布 ACK |
| 进入控制 | writer scope 只允许实际 writer 运行静态代码，JIT 页保持 NX；其他同地址空间线程暂停 |
| 对象退休 | 不可复用对象代际、受保护显式引用 token、未发布对象退休；完整进程退休复用原 VM 失效与物理回收路径 |

后续页缓存清理遇忙时，前面的页也仍未发布 RX；同一请求可以恢复。普通 VM protect/unmap 对已登记 JIT 范围的操作被拒绝，不能从另一入口绕过执行端。

当前对象只接受已驻留的私有匿名页，不支持共享/跨进程 JIT 别名。运行中 V8 的旧栈、返回地址和回调引用尚无完整原生终结证明。对于已发布对象的 live-process retire，执行端保留义务并关闭执行；它不能用 unregister、超时或 PC/LR 检查伪造安全退休。需要原生生命周期所有者完成进程退休，或后续补齐可靠的 V8 safepoint/引用终结协议。

候选继续受现有 VM 的 8 个物理数据页上限约束，JIT 元数据固定为 32 个对象和 64 条完成回执。这些是小型原生机制验证的实际容量，尚未扩大为正常浏览器运行所需的资源配置。

实际 CPU 集合与 ACK 已接入现有 owner/mailbox；当前受保护进程组仍采用串行上下文保管。通用多核同时执行时的主动抢占停止与完整浏览器负载尚未获得本候选的运行证据。

## RuntimeOwner 的实际作用

`task_services/native_runtime.rs` 使用已有 D01/D02 调度 owner、原生子上下文槽、受保护 Linux 注册、页表和 POSIX OFD/pipe 后端。

| 路径 | 已写入的候选实现 | 范围 |
|---|---|---|
| 角色派生 | 签名角色关系、资源限额、独立注册、blocked 准入与释放 | 静态已资格化镜像；一个原生子槽 |
| fork | 复制实际可写镜像与栈，独立子页表，保留父/子不同返回值 | 静态映像；动态 VM fork/COW 拒绝 |
| exec | `/proc/self/exe` 的真实映像重置、参数栈、CLOEXEC、TLS/信号等状态清理、新会话 | 相同签名静态镜像；其它镜像和动态闭包尚未接入 |
| 线程 | 同根实际整数/FP/SIMD 上下文，独立 TID，TLS 寄存器，clear_tid/robust-list 清理 | 进程组最多两个实际上下文 |
| futex | 真实用户内存值检查、按 root/物理页身份等待和唤醒、超时与重映射检查 | 有限 WAIT/WAKE/bitset 子集 |
| FD/IPC | 实际 OFD 引用、FD 映射、CLOEXEC、pipe 读写、关闭和继承 | 当前资源后端为 pipe IPC，尚未完成通用文件/socket 闭包 |
| 沙箱 | 在受保护入口执行有限的内核调用与角色策略，释放子进程前建立其资源边界 | 原生静态 trial 策略，不能当作全部 Chromium SandboxTemplate 已验收 |

容量受签名 manifest 与实现同时约束：最多两个进程、每进程最多两个线程，但整个原生进程组最多两个执行上下文；每进程最多 16 个 FD、最多 8 个 pipe IPC 对象。当前镜像映射窗口为 64 KiB。放宽 manifest 的数字不会自动扩充实际执行器。

强 C++ provider 已交叉编译；当前 provider 的 TLS/标准库需求与静态 ELF trial 的接纳边界不同。本次小型汇编用例直接执行同一内核端点。不能把小型用例、C++ 对象文件或宿主 bridge 通过表述为正常多进程 `content_shell` 已运行。

## 验证与复现

`.github/workflows/native-owner-executors.yml` 为本候选准备了固定源码提交、固定 Rust/Clang/QEMU、公开测试签名、实际内核双构建、Guest 报告与失败产物保留。独立的 `tools/native_owner_native_ci.py` 校验实际机器码契约、签名 manifest、ELF、最终内核、源码清单和原始报告，保持原 Linux VM 用例的判定不变。

原生 JIT 用例真实生成返回 42 的 AArch64 代码，发布后调用，再改写为返回 7，重新发布调用；同时检查普通 VM 路径绕过拒绝和完整进程退休。原生 runtime 用例分别覆盖受保护 fork/FD/IPC 与线程/TLS/futex/self-exec，具体计数由各用例的机器码和独立报告约束。

本地已执行的宿主测试、交叉编译命令、源码摘要和结果记录在 `evidence/native-owner-executors-local/validation.json`。它们属于宿主/编译证据。以下状态必须分别报告：

- 新原生 Rust 内核构建：NOT_RUN；当前本地没有 Rust/Cargo。
- 实际 Rust JIT/FrameMeta/进程行为测试：NOT_RUN；已添加源级测试和 CI 入口。
- 新实现 QEMU Guest：NOT_RUN；模拟器可用，但没有本次 Rust 内核产物。
- 正常 V8 JIT、动态 RuntimeBundle 与多进程 content_shell：NOT_RUN，且仍受上述实现边界约束。
- 正式验收结论：未提升。

## 发布状态

代码在本地分支提交。自动审批审查拒绝了向公开 `cyllor/CyxiaOS` 发布本轮新增代码的 git push；确认登录用户具有仓库所有权后，审批仍要求本轮明确的公开发布授权。因此没有通过其他通道替代推送，也没有启动本轮 Actions 或创建远端 PR。

获得明确授权后，先发布这条有限工作分支，执行已准备的实际 Rust 与 QEMU 验证，处理构建/运行问题，再依据真实结果更新候选结论。原生验收通过以前，不能把本次代码实施计为用户要求的两条完整浏览器运行链已经关闭。
