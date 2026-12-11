# v0.30.3：有界 JIT 页退役与交付回执回收

此实现提供独立的 `v0303-jit-tombstone-trial` 候选。它允许进程退役一组完整的私有 JIT 页，回收其物理页，保留这些页的旧虚拟地址，并继续执行、改写其他 JIT 页。该 feature 依赖有界 `v0303-browser-capacity-trial`；它不是正常 Chromium 或 BR-17 / BP-T17 的通过声明。

## 已修复的原生路径

原来的已发布对象包含 `untracked_references` 义务。一次退役请求会永久关闭整个 VM 的 JIT 入口，直到完整进程退出；V8 的同步退役调用无法正常返回。单次 BeginWrite / EndWrite 也把全部 JIT 映射塞入八项数组，出现第九页便拒绝。

新策略不把 V8 提供的“引用为零”声明转为内核证据。它使用页级强制隔离：关闭实际执行集合的入口，停止所有实际运行 CPU，撤销旧 PTE，等待原生目标 CPU 的 TLB 回执，保留旧 VA，最后回收实际引用已终结的物理资源。旧的栈、返回地址和回调指针可以仍存在，但不能通过原地址访问旧物理页，也不能通过原地址复用指向新对象。再次使用旧指针仍会故障；本策略不证明语言运行时不存在这些指针。

调用链已由现有生产代码消费：

1. 固定 V8 补丁的 `ThreadIsolation::UnregisterJitPage` 调用 `cyxia::RetireJitRange`；单对象回调调用 `RetireJitObject`。
2. `ports/chromium/native/jit_bridge.cc` 调用强链接 `JitOwner`，由 `native_owner.cc` 发出受保护的原生 owner 请求。
3. `task_services/native_owner.rs` 保管原请求和停止的 Context，推进 `Vm::jit` 的后续阶段；Pending 不会返回为用户成功。
4. 原生 `task_vm/jit.rs` 执行本协议。成功之后，现有 gin FreePages / Memory / Linux munmap 路径确认已退役地址的释放，但保留 VA 排除记录。

## 原请求、多批次、同一停止门

退役先验证范围、对象归属、权限、真实私有页和物理账本。只读预检分批进行，每批最多八页；后续批的失败不会使前面任何页发生物理退役。未触碰的匿名空页没有物理回收义务，但仍纳入 VA 排除。范围中的私有 header 页须通过 canonical ledger 的唯一 Mapping / 无其他引用核验，再在接受批内取得幂等 JIT 排他 guard。申请进程不得用子页请求撤销同页的其他已登记对象。

所有实际运行的 CPU 停止后，整个请求继续持有入口关闭状态。每个失效批次最多八页，独立取得新的 fence key；每次 fence 都绑定原地址空间代际和实际执行 CPU 代际集合。前一批的 ACK、停止 ACK 或请求者的本地屏障不能替代后一批的 TLB ACK。

失效批次完成后，每个 owner turn 最多回收一个物理页。真实 native reference token 未释放时，物理页继续保留。Pin、JIT 排他引用、Mapping 和清零/回收游标分别推进；Busy 不会重复释放引用。后续批次沿用原请求、原停止门和整个范围的 VA 保管义务。

全部物理清理结束后才发布完整 tombstone，删除覆盖范围的对象记录，结束最后一个 fence，并恢复其他代码的入口。VA 排除记录一直保留到完整地址空间销毁。普通 mmap、mprotect、重新登记以及 demand fault 都不能复活这些地址；对已完整退役范围的 munmap 是保留 VA 的终态确认。

BeginWrite / EndWrite 同样分批扫描最多八个 sparse metadata 槽、操作最多八个 PTE。扫描和物理批次数不再等同于整个 VM 的 resident 容量。不同批次之间不交付写票据或发布成功回执；只有整个请求完成，写线程或其他执行线程才取得入口。

这不代表总 CPU 时间已经合格。底层 sparse 查找、全局叶核验以及部分资源计账仍可能扫描其有限容量；本实现没有把八项 PTE 上限当作延迟证明。

## 只有确实交付的回执才回收

原来的 64 项 JIT receipt 数组会在累计 64 次操作后耗尽。现在 endpoint 仅在终态成功且 `owner_copy_out` 确实成功后，调用 `jit_receipt_delivered(session, request)` 回收对应的一项回执。

Pending、失败 copy-out、错误 session / request，以及更早仍未知的结果均不会被丢弃。VM 另保留当前受保护 session 的 `last_request` 完成水位；数组槽归还后，旧请求仍被拒绝，不能再次产生物理副作用。session 的切换仍由原有受保护运行时授权，不接受用户更换 token 来清除保管义务。

## 有界范围与尚未解决的约束

| 项目 | 本候选的实际边界 |
|---|---|
| 页表失效批次 | 八页；不扩大栈数组 |
| 物理回收 | 每 turn 最多一页 |
| 退役范围 | 不超过当前 `SPARSE_PAGE_SLOTS` 的完整页范围 |
| tombstone | 每 VM 最多 64 条；耗尽时在副作用前拒绝 |
| 已登记对象 | 每 VM 最多 32 个 |
| 单个 RegisterObject | 仍最多覆盖八页；多个对象可覆盖大于八页的 code range |
| 未交付 JIT 回执 | 最多 64 项；已确认交付的项可归还 |
| 退役物理页 | 要求私有、resident、唯一 Mapping，无共享或文件 backing；未映射的已承诺页仍拒绝 |
| 旧 VA | 当前 VM 生命周期内不再复用，继续计入虚拟地址义务 |

此策略不能关闭完整 V8 引用终结缺口。同页仍存活对象不能被子对象 GC 请求连带撤销；V8 的对象 free-list、code-range 地址分配器、单个大对象登记，以及超出上述有界元数据的长期运行还需要对应适配。正常 V8 代码对象回收、Wasm、并行 GC 和实际 Chromium 工作负载仍需按固定源码接点和正式矩阵验证。未据此修改正式设计的 NOT_RUN 状态。

## 验证入口

`tests/host/test_native_jit_tombstone.py` 源执行实际原生 VM / JIT 方法，显式替换硬件、账本和目标 CPU 运输边界；它不代表真实缓存/TLB 或 V8 执行。十项用例覆盖整页退役、子页邻居拒绝、真实 reference 保留、停止与 TLB 回执区分、其他代码继续执行、17 页多批退役、后续批不能继承旧 ACK、晚批预检失败无物理副作用、96 次交付回执循环，以及包含空页 / 私有 header 的完整范围退役。

`tools/native_owner_native_ci.py --case jit-tombstone` 编译并独立签署 AArch64 EL0 输入。它登记十页代码，执行两个对象，在一个原请求中退役九页，确认旧 VA 不可重新保护或固定映射，确认 munmap 不解除 VA 排除，再改写并执行剩余页。受保护退出、物理清理报告、JIT 计数、实际 CPU ACK 集合、工具与输入哈希共同决定 verdict。

`tests/host/test_native_jit_tombstone_ci.py` 的合成报告只验证该 judge 的拒绝路径，不是 guest 证据。实际执行结果以保存的原始 guest 报告为准；脏工作树调试运行也不替代最终冻结提交的 exact-source 验证。
