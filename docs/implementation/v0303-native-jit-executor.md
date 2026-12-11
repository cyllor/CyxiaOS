# V0.30.3 原生 JIT 执行端候选

最新实际结果：代码提交 `7aec86a5794fa1e9c80a0307c3f6811c91ac48fb`、Actions `48464188053` 的 JIT Guest 在 attempt 2 通过，并从下载的二进制报告独立复核。Begin/End 各 2、clean=2、PTE break=3、代码实际返回 42/7，最终 VM 物理退休=1、未决请求/引用/页/预留全部归零。实际 seen/ACK mask 都是 4，即 CPU2；四个 vCPU 的配置本身不是多目标 ACK 的证据。9 个实际方法测试也已由该提交的 host job 执行通过。

同一源码的 attempt 1 在启动恢复阶段超出截止 11,627,264 ns，尚未进入 Linux/JIT Owner，报告全零，结果保持 FAIL；其原始证据与复跑 PASS 分开保存于 `evidence/native-owner-executors-ci/7aec86a5-ci.json` 及对应报告包。复跑只重启失败 job，未更改代码、预算或成功判据，不能据此宣布启动稳定性通过。第二轮 `c6fb2ffc` 的 JIT PASS 作为历史结果单独保留。

基线：`91d2883bf7551dc92e82d233546441c47eed5c8e`，当前同版设计包 `browser-lac-candidate-integration-r2`。新增代码保持 `v0303-native-owner-trial` 显式启用，不分配新的 native syscall，不改变原生 19 个调用号、旧 wire 或 reserved。该候选不提升正式 BrowserProfile、G0–G5 或全部 BP-T17。

## 实际作用点

`kernel/src/arch/aarch64/production/signed_business/task_vm/jit.rs` 直接操作该进程现有 `Vm`，复用同一 FrameMeta、页表、BBM `TransitionPage`、`ExecutionSet` 与实际 SGI/TLB mailbox。

`BeginWrite` 在实际执行集合已经停止后受理，先关闭进入门，保留同一个请求，将已登记 JIT 页的旧叶子打断，取得各实际 CPU 代际的 TLBI/DSB/ISB 回执，再安装 RW/NX。此后调度入口只允许受保护 writer 线程执行静态代码；其他线程保持停止。CPU 亲和、在线掩码、通知发送和超时都不产生停止证明或 ACK。

`EndWrite` 冻结 writer，撤销全部 RW 页，等待第一轮目标 TLB 确认。只读 copy window 对实际 pinned 页执行 `DC CVAU`；全部 fallible 清理窗口完成后才批量安装 RX，后页窗口 Busy 不会留下不可恢复的部分发布。随后使用新的 fence key 开始代码发布轮，每个实际目标 CPU 自己执行失效、`IC IALLUIS`、DSB 和 ISB，自己写 ACK。原 TLB 轮回执不能冒充代码发布轮回执。全部目标确认和当前授权检查完成后才开放执行；Busy、撤权、缺 ACK 和转换错误保留原 key、上下文及必要 pin。

物理 W^X 由 canonical FrameMeta 的内部 `JIT_EXCLUSIVE` custody bit 约束，不增加物理分配器或第二账本，不改变 40 字节行布局。登记必须是 resident private anonymous 页，恰有一个 Mapping，且没有 Share/DMA/外来 Pin、高半部写别名或 file/shared lease。custody 期间禁止新增 Mapping、Share、DMA；必要 Pin 和 RO copy-window 由 native owner 管理。普通 Linux `mprotect` / `munmap` 对登记对象重叠范围拒绝，不能绕过 JitOwner。

## 停止、退休及支持边界

本候选依赖当前调度 owner 对同一地址空间的串行上下文保管；`running_mask != 0` 不会伪造停止成功。跨 CPU 执行历史与确认使用真实代际，但尚未证明多个同时运行 writer/executor 的通用抢占停止。

代码对象有不可复用的对象代际。原生显式引用使用单次单调 reference token，重复释放不能消耗另一条引用。部分对象切割拒绝；未发布对象可在 writer scope 内、引用条件成立后退休，物理页仍由 VM 正常回收。

请求去重绑定受保护 session 与原始 request key；exec 产生新 session 后不复用内容代际、fence 或旧收据槽。真实 exec 在任何 writer、对象、显式引用或未决 JIT 义务存在时拒绝。最终 VM 退休另取自己的 pin，并在原 JIT pin 排空、NX/TLB 确认及最后独立 pin 排空后进入 FrameMeta quarantine/reclaim；JIT alias guard 不会提前开放新 Mapping/Share/DMA。

元数据竞争或本次调度预算到期可在 VM 接受转换前返回 `Again`。受保护 endpoint 仍保留原始已验证请求和停止上下文，在下一轮预算内重试同一 key；不会分配新用户请求或重新进入 EL0。在元数据门前拒绝不会占有 fence 或改变内容代际、writer；一旦受理，则沿现有 pending 转换继续。`Busy` 等确定性拒绝不被无条件升级为可重试。

**V8 unregister 和 PC/LR 快照不能证明旧栈、返回地址及回调引用全部终结。** 已发布代码的这些不透明引用继续保留；live-process `RetireObject` / `RetireRange` 保留原请求并关闭执行。请求者阻塞后不能再靠自身后续 exit 解除这条义务；须由原生生命周期所有者发起完整进程退休。完整进程上下文销毁后，原 VM 退休路径完成实际 NX、TLB 回执和 FrameMeta 回收；仍有显式 native 引用时继续等待。精确 V8 safepoint/stack/callback 退休接线尚未完成，不能称为完整 V8 GC 支持。

共享/跨进程 JIT 别名、外部 remap、未驻留对象的自动提交及浏览器规模不在本候选可执行范围。

## 验证入口

- `tests/host/test_native_jit_owner.py`：9 个行为测试执行实际 native 方法，在明确的硬件/账本 seams 下验证发布与重写、缺远核代码 ACK、仍运行上下文拒绝、VM 绕过拒绝、exec 会话分代、后页 clean 失败重试、退出时两类 pin 排空、部分切割及未知引用保留、单次原生引用释放和未发布对象退休。第 9 项覆盖元数据竞争及预算耗尽产生 `Again` 后无 VM 副作用、原 key 在新预算内完成，且错误诊断不改变结果。它不证明实际缓存/TLB 指令或真实 FrameMeta。
- `tests/host/test_process_vm_owner.py`：执行实际 registry/mailbox，覆盖独立代码发布轮和删除同步操作的 mutation。
- kernel-core FrameMeta：真实账本的 Mapping/Share/DMA 排斥及 Pin 边界。ExecutionSet：第一轮完成不开放入口，第二轮不能继承 ACK。
- `tools/fixtures/v0303-native-jit.S`：17 个顺序断言；实际发布并执行 `mov w0,#42; ret`，原地址改写为 `mov w0,#7`，再次发布执行；普通 mprotect/unmap 绕过拒绝；exit(0) 走实际退休。成功路径 13 个 SVC：9 次 owner ioctl 和 mmap/mprotect/munmap/exit。

fixture 已由固定 Clang/LLD 编译并链接为 5,520 字节的 ELF64/AArch64 静态 PIE。源码 SHA-256 为 `e8e68a9049d111f3d106825619a444c50495e9bd60565264032e67d52fd95915`，本地 ELF SHA-256 为 `b2fc6a2ad2db283d9d0cd7fdc4465ea77618c7ae0922626681f2e389ff91d55d`。`jit-compile.json` 保存完整命令、编译器/链接器身份与解析结果，并明确 `guest_execution=false`；这仅是 fixture 构建证据。Rust 构建、host 行为测试、QEMU 和实体正确性须逐项引用本次实际产物，不能从汇编或链接成功推断 guest PASS。

`V0303_NATIVE_JIT_REPORT` 为 16 个 u64 的非授权观测，依次为 magic、version、完成 Begin 次数、完成 End 次数、登记对象数、退休完成数、clean 页数、PTE break 数、实际执行历史 mask、最近发布 ACK mask、内容代际、未决请求、最近完成请求、保留退休请求、显式引用数、VM 物理退休标记。magic 为 `0x4359584a49543131`，version 为 1。报告仅由实际作用点更新，不反向产生权限、停止或 ACK。

`V0303_NATIVE_JIT_DIAGNOSTIC` 另占 72 字节并计入现有 native owner 元数据账。9 个 u64 依次保存 magic/version 标识 `0x4359584a44473131`、请求 key、session、wire command、错误阶段、原生 RPC Errno（有符号 i64）、本次进入与退出观测时间、本次传入 deadline。仅在实际 `Vm::jit` 返回错误时覆盖；之后成功也不会擦除最后错误。全零表示尚无返回错误。阶段 1 为前置/收据检查，2 为容量预留，3 为叶子/别名预检，4 为 metadata gate，5 为 ledger gate，6 为 admission/deadline，7 为 transition gate，8 为真实 CPU freeze/BBM batch，9 为受理后打断，10 为推进原转换，20/21/22 为 Register/Flush/Retire。这些时钟读数只用于诊断，不延长预算或影响控制逻辑。成功判据仍使用原始进程退休报告、执行返回值及 128 字节 JIT 作用点计数。

首次公开 CI `48458999191`（源码 `44119c10e3806176fe90d891b7b4825b5d748a65`）已经实际通过原有 8 项 JIT 方法测试、FrameMeta/ExecutionSet 测试和 native kernel 构建。其 JIT guest 在第一次 BeginWrite、EL0 phase 3 失败，未执行发布。该轮只保留阶段与作用点计数，不能追认失败 errno 或把它认定为缓存/ACK 失败；新增错误诊断及第 9 项测试已由后续同源码 CI 分别验证。

第三轮 attempt 2 的最后错误观测为 session 1、BeginWrite 请求 7、推进阶段 10、`Again=-13`；之后同一请求恢复并完成。报告中的 `retire_complete=0` 与 `vm_physically_retired=1` 必须分别解读：本用例证明完整进程的实际物理退休，没有证明运行中已发布 V8 对象的精确引用终结。各轮结果与源绑定见 `v0303-native-owner-executors.md`。
