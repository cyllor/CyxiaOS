# V0.30.3 原生 Owner 执行端候选

日期：2026-12-10。基线：`91d2883bf7551dc92e82d233546441c47eed5c8e`（PR #297 合并）。设计包：同版 `browser-lac-candidate-integration-r2`。工作分支：`work/v0303-native-owner-executors-20261210`。

本页保留 `7aec86a5` 及此前三个原生用例的历史实现和验证范围；下文的 TLS 拒绝、单次子槽与 provider 编译边界对应当时的执行模型 1。本轮后续增量见 [停止与续执行实施说明](v0303-native-owner-continuations.md)、[静态 TLS 与真实 provider](v0303-native-static-tls-provider.md) 和 [原生停止协议](v0303-native-stop-protocol.md)。新增模型 2、线程复用与强 C++ provider 已取得 `b2970e0` 五组独立原生 PASS，详见增量说明；本页旧 PASS 不转移到后续实现，历次失败也继续保留。

状态：**候选已发布；代码提交 `7aec86a5` 的 core/POSIX、原生构建、fork、thread/exec、JIT 与 Foundation 回归均取得通过结果。** fork、thread/exec 与 host 来自第三轮 attempt 1，JIT 来自同一源码的 attempt 2；attempt 1 的 JIT 启动恢复超时仍作为真实失败保留。本候选将上游调用桥接到实际内核作用点，并提供独立的原生验证入口。受限静态进程模型、运行中 V8 代码退休和完整动态运行时闭包仍有明确边界，不能据此把 BrowserProfile、BP-T17 或 G0–G5 提升为通过。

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

- 新原生 Rust 内核构建：Actions 三个用例的 unsigned/signed 双构建全部通过，固定 Rust 1.95.0、AArch64 softfloat 目标，最终 ELF 摘要分别保留在对应 summary 中。
- 实际 Rust JIT/FrameMeta/进程行为测试：最新被测代码提交 `7aec86a5794fa1e9c80a0307c3f6811c91ac48fb` 的 core 1,253 项、POSIX 551 项以及实际方法/宿主验证组 61 项通过；core 另有 1 项 ignored，不计为通过。61 项已包含执行 9 个实际 JIT 方法用例的 harness，不再次累加。rustfmt 补丁为零字节，host job 通过。
- 新实现 QEMU Guest：分轮结果见下表；不能把不同提交各自通过的用例拼接成同一提交全部通过。
- 正常 V8 JIT、动态 RuntimeBundle 与多进程 content_shell：NOT_RUN，且仍受上述实现边界约束。
- 正式验收结论：未提升。

### 首轮 Actions 实际证据

源码提交 `44119c10e3806176fe90d891b7b4825b5d748a65`，run `48458999191`。证据索引为 `evidence/native-owner-executors-ci/44119c10-ci.json`，小型原始报告包同时保留成功和失败快照；完整内核、QEMU、公开签名输入与失败磁盘位于该 run 的 artifact。

| 验证项 | 首轮实际结果 |
|---|---|
| core / POSIX / 实际方法 | 1,253 / 551 / 57 项通过；core 另有 1 项 ignored。host job 最后因格式差异失败 |
| runtime-thread | PASS；clone=1、exec=1、child EL0 entries=5、futex waits/woken=1/1、clear_tid=1；OFD refs、pending waits、VM pages、reservations 全部归零，exit=0 |
| runtime-fork | FAIL；launch=1、child entries=0；单轮实际 2,656,655 ns 超过 2,000,000 ns 预留，保守关闭 exit=125，随后资源退休完成 |
| jit | FAIL；EL0 phase 3 首次 BeginWrite 未完成，exit=3；尚未分配/发布代码页，退出后 VM 资源已退休 |
| Foundation 回归 | native-build 与 native-window 通过；source-and-host 仅格式检查失败，后续宿主链未运行 |

修复保留首轮失败记录：应用 CI 真实格式补丁并重绑受影响的源码摘要；JIT 端点对原生 `Again` 保管原请求到下一 owner turn；fork 准备按有界批次续执行。修复效果须由新源码提交的原生矩阵重跑证明，首轮通过数不继承为新提交的通过结果。

### 第二轮 Actions 实际证据

源码提交 `c6fb2ffca64306da158a9afeb2b3fad58aaa8fbc`，run `48460992808`；索引为 `evidence/native-owner-executors-ci/c6fb2ffc-ci.json`。Core 1,253、POSIX 551、方法/工具组 61 项通过，rustfmt 补丁为空。Foundation run `48460992828` 的 source-and-host、native-build、native-window 全部通过。

| 原生用例 | 第二轮结果与范围 |
|---|---|
| jit | PASS；Begin/End 各 2 次、真实 clean=2、PTE break=3、内容代际=2，执行返回 42 后重写并返回 7；最终无未决请求、物理退休完成。实际执行集合与 ACK mask 均为 4，仅证明 CPU2 这一实际目标，不能扩展成多目标同时执行的验证 |
| runtime-fork | PASS；子 EL0 进入=7、pipe 读/写各 1、子退休=1，所有 FD 引用/等待/VM 页/预留归零、exit=0。最后退出 turn 的 112,566 ns 不是全部 fork turn 的最大耗时 |
| runtime-thread | FAIL；clone、futex 唤醒、clear_tid 与 exec 提交已有实际计数，最后捕获的 turn 耗时 4,070,605 ns 超过 2,000,000 ns 预算，保守关闭 exit=125。原通用诊断没有最后 syscall 字段，不能单凭 exec 计数将这段耗时精确归因到 exec；也不能沿用首轮线程通过结果 |

JIT 新诊断记录了 EndWrite 请求 6 在 metadata gate 返回原生 `Again=-13`，随后同一请求完成；该观察没有改变成功判据。源码核对发现 self-exec 仍在单个 turn 内重置全部可写映像与栈，属于明确的剩余同步热点。线程修复将原 argv/actor/session/FD 与页游标保管到后续 owner turn，映像重置、参数安装和最后状态提交分阶段执行，并记录实际 native syscall/阶段以支持后续归因。修复后的第三轮结果如下。

### 第三轮同源码 Actions 实际证据

实际测试源码为 `7aec86a5794fa1e9c80a0307c3f6811c91ac48fb`，源码树为 `1a8177981db246d79bfffde505d6690ead79464a`。Native run `48464188053` 最终为 success，attempt 2 只重跑 JIT；host、fork、thread 的成功证据仍来自 attempt 1。证据索引为 `evidence/native-owner-executors-ci/7aec86a5-ci.json`，每份 artifact 的官方 ZIP SHA-256 均与下载原件核对，三个成功用例的二进制报告均由独立 `verify-report` 再次校验通过。

| 验证项 | 第三轮结果与证据边界 |
|---|---|
| host | attempt 1 PASS；core 1,253、POSIX 551、方法/工具组 61 项通过，core 另有 1 项 ignored，格式补丁为空 |
| runtime-fork | attempt 1 PASS；launch=1、子 EL0 进入=7、pipe 读/写各 1、子退休=1；exit=0，OFD refs、等待、VM 页和预留全部归零 |
| runtime-thread | attempt 1 PASS；clone=1、exec=1、子 EL0 进入=5、futex waits/woken=1/1、clear_tid=1、子退休=1；exit=0，OFD refs、等待、VM 页和预留全部归零 |
| jit，attempt 1 | FAIL；启动恢复阶段出现 `V020_SEC_D_BOOT_RECONCILE_REFUSED` 和 `V020_SIGNED_RESIDENT_DEADLINE`，进入 `SECURE_DEGRADED`。Linux/JIT 报告全零，JIT 错误诊断 `recorded=false`，当次未进入 Owner 程序 |
| jit，attempt 2 | 同源码 PASS；Begin/End 各 2、clean=2、PTE break=3、内容代际=2，执行返回 42 后改写并返回 7；执行集合/发布 ACK mask 均为 4。最后请求 9 完成、无未决请求或显式引用、VM 物理退休=1、exit=0 |
| Foundation | run `48464188026` 的 source-and-host、native-build、native-window 三项全部 PASS |

JIT attempt 1 的启动完成观测为 3,261,807,024 ns，截止为 3,250,179,760 ns，超出 11,627,264 ns。重跑没有修改源码、fixture、预算或成功判据；attempt 1 的原始失败报告单独保留，不能因复跑成功而抹除，也不能据此宣布启动稳定性已验证。该失败发生在 Owner 入口之前，尚不能归因于 JIT 发布/退休路径；源码布局、启动调度和运行环境对时限的影响仍需单独分析。

成功 JIT attempt 2 保留的最后错误为 BeginWrite 请求 7 在推进阶段返回 `Again=-13`，其后继续原请求并最终完成第二次发布。诊断仅解释实际续执行，不参与成功判定。三项 Guest 通过证明当前有限静态路径可执行；没有覆盖全部 turn 的性能分布、多个同时执行 CPU 的停止/发布确认，或完整 Chromium 的运行时闭包。

## 发布状态

用户已明确授权“允许推送并运行 Actions”。实现及两轮修复已发布到 `work/v0303-native-owner-executors-20261210`，实际测试的最后代码提交为 `7aec86a5794fa1e9c80a0307c3f6811c91ac48fb`。后续实施文档和证据归档提交只更新本目录，不改动上述被测内核、crate、provider、fixture、判定器或工作流。发布使用非强推和预期分支头校验，远端树与本地提交树逐次核对。

- [已测试代码](https://github.com/cyllor/CyxiaOS/commit/7aec86a5794fa1e9c80a0307c3f6811c91ac48fb)。
- [Native owner executors](https://github.com/cyllor/CyxiaOS/actions/runs/48464188053)。
- [Chromium port foundation](https://github.com/cyllor/CyxiaOS/actions/runs/48464188026)。

当前结论保持 `IMPLEMENTED_CANDIDATE`、`native_ready=false`、`production_acceptance=false`、`browser_execution=NOT_RUN`。原生有限用例的通过结果、历次失败记录和完整浏览器缺口分别保留，正式设计与验收状态未提升。
