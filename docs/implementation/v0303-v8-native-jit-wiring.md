# V0.30.3 V8 正常 JIT 原生接线

本增量基于集成提交 `af39191ee6028e7fddd29835e881681ea7e6ca1f`。上游保持 Chromium `03768130ff041b65ae5b9ec12e4f1902756ffb44`、V8 `87d7094b57ea42ac78cc43b88db46808eca9829f`；先应用现有两个 V8 sandbox 补丁，再应用 `ports/chromium/patches/chromium/0003-cyxiaos-native-jit.patch`。原始输入、逐阶段 preimage、最终 postimage 与三个新增文件由 `ports/chromium/jit_adapter.json` 绑定。

## 已实施的调用链

`cyxia_native_runtime` 默认为 false。启用时，仅目标 Linux ABI/AArch64 工具链编译 `CYXIAOS_BROWSER_NATIVE`；x64 宿主 snapshot 工具继续使用宿主实现。当前拒绝宿主和目标 OS/CPU 都相同的配置，防止上游复用 `current_toolchain` 的 `mksnapshot` 误接目标 provider。正常 JIT 和原有 Wasm 构建选择保留。目标 `ThreadIsolation::Initialize` 与写入 scope 拒绝 `jitless`，不能用诊断模式取得本适配的运行通过结论。

| 真实上游接点 | 本次行为 |
| --- | --- |
| `src/common/code-memory-access-inl.h` 的 `RwxMemoryWriteScope` | 首层进入原生 writer transaction；嵌套配对；最后一层完成发布后返回。现有 `WritableJitAllocation`、`WritableJitPage`、`WritableJumpTablePair` 和 Wasm `CodeSpaceWriteScope` 消费此路径。 |
| `src/common/code-memory-access.cc` 的 allocation register / unregister / range / keep / page unregister | 在修改 V8 对象登记前通知唯一原生所有者绑定或退休具体代码对象。整页 GC 与 Wasm 模块释放可绕过逐对象 unregister，因此 `UnregisterJitPage` 在任何 split/erase 前单独取得原生 `RetireRange` 终结回执，覆盖范围内剩余对象；旧引用、局部对象切割或结果未知均阻断后续元数据删除及物理释放。 |
| `gin/v8_platform_page_allocator.cc` | 接通 Chromium 实际提供给 V8 的 allocator，包括 allocate、free、尾部 release、protect、recommit、discard、decommit、seal。它原本通过 PartitionAlloc 绕过 V8 的 POSIX allocator，仅修改 V8 的 `mprotect` 路径不足以接通 `content_shell`。 |
| `src/base/platform/platform-posix.cc` | V8 默认 allocator、共享映射、地址空间子预留、权限与释放均通过相同原生 owner。 |
| `src/base/platform/platform-linux.cc` | 共享重映射与 builtin 重映射交给原生 owner；共享重映射保留源对象的真实权限。可选 profiler 的假可执行 mmap 标记不在目标执行。 |
| `FlushInstructionCache` 与 ARM64 `CpuFeatures::FlushICache` | 接通同一发布事务。写事务内的 flush 不开放执行；最终发布仍由最后一层 `EndWrite` 完成。目标不直接用 EL0 `__clear_cache` 充当全 CPU 发布证据。 |

原始 ARM64/Linux 上游的 RWX 意图显式转换成 `JitPermission::kManagedJit`。这只是内部 C++ 枚举，不是原生权限位；原生所有者必须按当前事务实现 RW/NX 或受控 RX，不能安装任何可写可执行物理别名。

## 内部接口与责任

`ports/chromium/native/jit_owner.h` 依赖共享 `runtime_owner.h` 的 `OwnerSession` 与 `RuntimeIdentity`。`GetJitOwner`、`GetRuntimeOwner`、`ExpectedRuntimeIdentity` 都是强链接符号，没有 weak 定义、普通 Linux shim 或默认成功实现。没有真实 provider 时，目标最终链接必须失败。

每次调用都消费已经登记的受保护进程 session，并核对非零 owner、owner generation、session、authority generation，以及固定 RuntimeBundle manifest SHA256 和 generation。argv、Linux UID、FD 数值和用户填写的身份字段不生成权限；native provider 必须在实际受理门重新验证来源和对象，不能把调用侧的这些检查当作授权。

`jit_bridge.cc` 只有线程内配对状态：`Idle → Opening → Writing → Publishing → Idle`，最多 64 层嵌套。没有第二份页或资源账本。第一次进入取得原生 request/content-generation ticket，嵌套进入不创建新键；最后一层离开提交同一个 ticket。session、权限或运行时代际改变、重入未完成 native 回调、无匹配退出、过深嵌套及不匹配回执均停止调用侧。fork 复制的 writer TLS 不能在新 owner session 下继续使用。

目标 provider 必须接入已有原生 VM、FrameMeta、调度器、BBM/TLB、授权及预算所有者，并具体完成以下工作：

1. 受理前预留普通执行、完成和恢复供给，保存一次受理的原键及稳定输入。
2. 写入前关闭相关新入口，可靠停止所有受影响执行者，处理共享物理页的全部别名与地址空间，并完成所需描述符失效。普通 C++ 锁不提供这些保证。
3. 写入结束冻结全部写源、撤销写别名、重新检查当前授权，再完成平台缓存、页表与 TLB 发布，以及实际执行 CPU 集合的代际 ACK。缺 ACK、超时和撤权均保持不可执行。
4. 对二次改写、优化、去优化、重定位、Wasm lazy/tier-up/并发 jump-table patch 保持同样约束。旧返回地址、栈、回调、入口及共享引用的结束证明不能由 scope 退出代替。
5. 对象退休和物理页/结果收据退休分别完成。`Free`、`Decommit`、`Discard`、重新提交和重映射不得越过尚存引用或未决受理责任。

返回状态分成 `Complete`（匹配的终结回执）、`Rejected`（可证未受理/无副作用）和 `Retained`（已受理或结果未知）。只有确定的普通内存请求拒绝可向 V8 返回 false/null。未知结果、writer 失败和对象退休失败终止调用侧，不创建重试键、不回落 Linux、不自行释放可能仍被原生所有者保管的资源。

4 KiB 对齐和 64 层嵌套是本源适配器的有限约束，未提高当前内核的页 grant、部署容量、执行预算或 2 ms 单次派工阈值。

`Decommit` 明确保留 VA 预留，在真实停止/引用条件满足后解除旧 backing（包括共享 OFD），转成不可访问、后续提交为零的私有匿名 backing。这对应 `AddressSpaceReservation::FreeShared` 的原 `MAP_FIXED|MAP_ANONYMOUS|MAP_PRIVATE, PROT_NONE` 语义；仅改成 `PROT_NONE` 不能算完成。`Discard` 保持现有映射身份及权限契约，两者都不能丢弃仍被执行或引用的代码。

## 验证及适用范围

`python -m unittest tools.test_chromium_jit_bridge -v` 编译真实 `jit_bridge.cc`，使用 `tests/host/chromium_jit_bridge_harness.cc` 的显式宿主 fixture 检查：

- 嵌套 writer 只取得一次 ticket、最外层退出才发布；新事务获得新 ticket；对象 register/retire 和 flush 保持同一事务。
- 实际内存请求保留 ManagedJit 意图、范围、对齐、共享 FD/offset、fixed 语义与源权限保留语义；无效/溢出范围不进入 provider。
- 确定拒绝只调用一次；不另行 free 或重试。
- 整页退休在仍有已登记对象时必须进入原生 range-retirement；范围仍有引用时不能返回到 V8 的 page-map 删除、发布或物理 free。
- 缺少三类强 provider 符号时链接失败。
- 16 类运行负例：未登记、运行时代际不匹配、空摘要、错误 ticket、begin/end/flush 未决、发布撤权、仍被引用的退休、未知内存结果、坏地址回执、无匹配退出、session/权限/owner 变化和嵌套溢出。均须停止，不发生自动重放。

这套宿主测试证明适配器的调用配对、输入和错误传播，**不证明** native provider 的页表操作、物理别名 W^X、执行停止、缓存发布或 CPU ACK。固定 GN 工具解析修改后的两个 `BUILD.gn` 只证明语法。完整上游目标编译、V8 JS/Wasm 执行及 CyxiaOS Guest 运行分别取得后续证据。

另外使用锁定的 Chromium Clang 24、AArch64 sysroot、固定 libc++/libc++abi 头及 Chromium `__config_site`，以 `--target=aarch64-linux-gnu -std=c++23 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -nostdinc++` 交叉编译真实 `jit_bridge.cc`。产物由 `readelf` 确认为 ELF64/AArch64 relocatable object；三个 provider 符号保持 `GLOBAL UND`。该检查使用目标 libc++ 头，没有宿主 libstdc++ 替代；它只证明适配器目标编译，不代表已链接、执行了 V8 或 `content_shell`。

| 正式子场景 | 当前实现消费点 | 当前运行状态 |
| --- | --- | --- |
| BP-T17-01 首次编译/发布 | allocator → register → writer → flush → EndWrite | NOT_RUN |
| BP-T17-02 优化/重编译/去优化 | 现有 WritableJitAllocation / writer 与当前权限复核 | NOT_RUN |
| BP-T17-03 重定位/代码回收 | register/retire、range/keep、free/decommit | NOT_RUN |
| BP-T17-04 并发执行/迁核 | 原生 provider 的实际执行 CPU 与代际重新确认 | NOT_RUN |
| BP-T17-05 ACK 缺失/超时/退出 | 原键保留、关闭执行及独立完成恢复供给 | NOT_RUN |
| BP-T17-06 Wasm lazy/tier-up/并发 patch | CodeSpaceWriteScope / WritableJumpTablePair 的同一 writer 路径 | NOT_RUN |

## 尚缺的实际后端

本提交交付实际上游接点及调用侧实现。当前集成分支的受保护 Linux 进程仍是有限单进程 VM 运行链，没有能兑现上述契约的 native JIT provider。现有 `Publication` / `CodeLifecycle` 候选是宿主记账对象，不能直接冒充本接口的 HAL、停止或发布实现。本提交没有把它们接成默认成功 provider，也没有新增 syscall 编号或改用原生旧调用号。

因此本批状态为 `SOURCE_WIRING_NATIVE_PROVIDER_UNBOUND`。正常 JIT 原生执行、完整 `content_shell` 和 BP-T17 六项继续为 `NOT_RUN`；需要先实现真实 provider，再在匹配 SDK/RuntimeBundle、构建、Profile 和有限容量上取得目标证据。正式 A53 缓存发布还须按 F01 获取对应实体证据，QEMU 流程结果不能代替。
