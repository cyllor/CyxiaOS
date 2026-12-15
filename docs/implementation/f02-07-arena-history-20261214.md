# F02-07：arena 的已确认历史退休

日期：2026-12-14。公开集成基线：`84b29337b4dd4bb91e1a57afbbc5094f13a6c43f`。

**本项把 arena 子进程的完整退休、原父进程 wait 返回值提交，以及原 D02 owner 的历史确认接通。** 这是 F02-07 的一个独立实施步骤；32 个 boot-local child 身份的上限没有改变，原生 actor incarnation 复用和长期运行验收继续 OPEN。

实际源码检查点为 `5065debefe4a3f58a16e781923225c41d2a4993f`。本项已有实际生产方法的宿主组合验证和 AArch64 signed 构建证据。单次 QEMU 运行在启动预算阶段失败，本项 arena 确认路径 **NOT_REACHED**，不能将本项标记为原生生命周期验收通过、Linux L2 或正式门通过。

## 缺口及接线

原 `runtime_wait_status` 在状态复制成功后立刻 reap 并释放本地子进程槽。这一时刻，返回 PID 可能还只是等待被发布的值，或仍在 `wake_result` 中等待父进程重新获得执行机会。状态缓冲区复制不能证明原调用者的返回寄存器已经提交。同时，释放本地 Child/birth 信息会丢失确认原 D02 Request 所需的关联。

现在将这几个事实分别保管：

| 阶段 | 生产状态与动作 | 保管边界 |
| --- | --- | --- |
| 物理退休 | 原 VM/root/finalizer、scheduler remove、D02 exit 已完成，子进程成为 Zombie | Child/birth、ProcessKey、ContextKey 和原回执仍在 |
| wait 取走终态 | 完成状态复制，记录原父 ProcessKey 和原 recipient ContextKey | `reaped` 只表示终态已经分配给该 wait；不允许退休历史 |
| 原返回值提交 | 实际 immediate syscall 或 resumed wait 将 PID 写入原借出 Context 的 x0，再调用 `runtime_commit_arena_wait` | 这是内核保护状态的提交，不声称 EL0 已经观察到返回 |
| 原 owner 确认 | 后续有界 `runtime_release_zombies` 调用 `runtime_acknowledge_arena_history`，进入已有 scheduler/D02 gate | 完整证据和原 Request 都匹配后，只退休一条 D02 行 |
| 本地槽释放 | 确认成功后更新父进程 request frontier，再释放 Context/Process 本地槽 | 任何失败均保留原 Child/birth 和身份；不以缺失状态推断成功 |

`runtime_commit_arena_wait` 核对真实 wait4 trap、返回值、原 Context 指针、选中的完整 ContextKey、该 Context 的 loan、同一父 ProcessKey，以及 wait/wake/retained/pipe 保管状态。它只能标记分配给这个 recipient 的子 Zombie。正常 immediate 返回接线位于 `runtime_syscall`，唤醒后的返回接线位于 `runtime_complete_wait`。状态复制失败、单纯发布 wake、scheduler Busy 或另一个 Context 都不能替代该提交。

实际 D02 接线位于 `runtime_acknowledge_arena_history`，由正常 arena wake 和关闭组的 paid recovery 路径中的 `runtime_release_zombies` 调用。不是新增一个无人调用的确认 API，也没有改变 `d02_owner_v0199` 的既有协议。

## 原回执的确认条件

确认要求原子进程精确处于 Zombie、已分配 wait 且已有提交/监督者确认，原 address-space 关联已清、scheduler remove 与 D02 exit 标记都已存在、finalizer 与描述符表已清、Linux pending 请求已消失。保留任何非 Vacant descendant 时，父进程身份继续保管。

唯一对应的子 Context 必须属于同一个 ProcessKey/actor，并且是未借出的 Zombie；saved Context、wait、wake result、pipe operation、interrupted syscall、retained continuation、exit pending、clear_tid、robust list 都必须清除。native IPC profile 的 input、poll 和临时 signal mask 也要清除。Child/birth 必须保持原 mode、role、sandbox、request ID、digest 和终态状态。

全组 native endpoint pending、constructor 或 exec 保管期间不进行该确认。由原父 actor、原 child epoch、签名 grant 中的 package/group 以及 birth 中的原 request/digest 重建 Request；在现有 scheduler gate 中，再验证旧 actor 确实不存在。调用不变的 `Owner::retire_acknowledged(request, Created(actor), ...)`。即使是完全相同的确认重试，也先重新检查原 scheduler 事实。

在 D02 确认与本地父 frontier 更新之间没有新的等待、用户返回或可能失败的操作。D02 锁忙、身份/摘要不匹配、Unknown、停止证据不完整、摘要容量耗尽，都会保留完整原行和本地 birth。单独的 D02 exit 不构成确认。

### 父进程退出后的监督者

一个 Closing 父进程不足以消费尚未返回的 wait。监督者只在原父进程已经成为完整 Zombie、root/FD/finalizer/scheduler 和原 Context 全部退休、Linux/native endpoint 请求均不再 pending 时确认其孤儿结果。父 Context 的 wake、retained、interrupted syscall、clear_tid/robust list 等未清状态会阻止确认。

每次 owner 调用最多尝试一条 D02 确认，包括失败的 try。嵌套后代必须先释放，原父身份才可以在后续调用中释放。关闭组的 recovery 会继续保管未清历史；`runtime_root_retired` 不再把仍持有子 Zombie 历史的组解释为完整退休。所有循环仍受原三槽和原 D02 固定数组约束，没有按累计历史长度增长的工作。

## request frontier 与 exec

每个原 ProcessRecord 保存 `spawn_frontier`，与完整 ProcessKey 和实际 D02 caller Identity 一起校验。确认 request N 后，不接纳该 caller 的新 ID ≤ N。exec 只更换原 endpoint session，不能重置这个 frontier。

`runtime_arena_launch` 先核对原在途 constructor 的完整 caller ContextKey、parent ProcessKey、request 和 digest。完全相同的原构造继续回放，冲突仍被拒绝；只有新请求才经过 frontier 检查。检查位于新 actor ID 消耗、VM key/root 或 FD 构造之前。没有把 frontier 解释为该范围所有旧请求都已完成。

原 D02 owner 对现存 Queued/Unknown/Created 行的原请求回放和冲突优先级保持原样。native 不会仅凭一个新 session 清除旧回执，也不会因摘要满而丢弃完整行。新的 ProcessKey 只在原本的 vacant-slot reserve 中取得内部 generation；这不等于 actor incarnation 换代。

## 容量、profile 与完整计量

| 项目 | 本项结果 |
| --- | --- |
| signed wire | CYXOWNR1/CYXGRP01 字节布局及授权内容不变 |
| 只读实现 profile | revision 3；已验证 arena group 显示 `retire_acknowledged_arena_receipt=true`，普通线程 profile 仍显示原线程能力 |
| child namespace | 每组每 boot 32 个身份，不增加、不复用旧 actor |
| D02 完整行 | 128；未确认、未知、在途及失败构造继续占有原行 |
| D02 历史摘要 | caller 16，retired actor ID 64；均不扩容、不自动驱逐 |
| D02 Owner 完整费用 | 原基线已整体收费 24,608 B，本项不重复收取 |
| ProcessRecord | 实际宿主 64-bit 布局 104 → 136 B；三槽增加 96 B |
| AArch64 完整 KernelMetadata | **512,323 / 524,288 B**，余 **11,965 B** |

完整 native 数字来自 signed ELF 的 `V0303_KERNEL_METADATA_REPORT`，而且原编译期 512 KiB gate 实际通过。数值较公开基线的 512,227 B 精确增加 96 B，没有删减数组、少算旧 Owner 或放宽费用上限。

最初在压缩前基线 `d50bbe6` 上编译，真实 metadata gate 失败；该失败保留。之后将本项移植到公开 `84b29337`，使用其已独立发布的 sparse-row 表示压缩。压缩前失败不能被后续通过的结果覆盖。

## 验证及其边界

| 验证 | 结果与证明范围 |
| --- | --- |
| 行为 RED | 在旧实际 `runtime_wait_status` 执行状态复制后、原父 Context 返回值尚未提交时，新增合同期待 Zombie；实际得到 Vacant，1 例预期失败 |
| 新真实调用者 + D02 Owner | 10 个 Rust 用例通过；生产 arena 判断、wait 提交和原 D02 状态机组合执行 |
| 负向变异 | 将复制当提交、移除原 Context 指针校验、移除 finalizer 校验、忽略关闭 request frontier，4 个 mutant 各自按预期失败 |
| 受影响宿主回归 | 14 个 Python 方法通过，含原生命周期 14 例、root-retired、paid recovery、退出预算、admission、abort、sandbox、progress 和完整静态费用检查 |
| 原 owner 与容量 | D02 历史退休 12 例、生命周期容量 6 例通过 |
| 签名 profile | 12 例通过，含通过真实签名 group qualification 获取 arena 能力及旧 wire/domain 隔离 |
| 格式与 native 构建 | `cargo fmt --all --check`、干净检查点的 unsigned/signed AArch64 release 构建通过 |
| 单次原生 Guest | FAIL，启动预算阶段即 SECURE_DEGRADED；本项路径 NOT_REACHED |

新组合用例覆盖状态复制和原 x0 提交的区别、调度器 Busy、错误/旧 Context、保管中的回执和资源、父进程完整退休、16 个摘要 caller 耗尽、exec 后 frontier、已有 constructor 原请求例外、嵌套后代与每次一条确认、Unknown 以及晚到确认重试。消除保护条件的反例执行的是变异后的实际方法，不修改测试预期。

Scheduler 亲和性/锁返回、物理 VM/root/FD 退休、user-copy 和时钟是明确的外部 host seam；这些用例不证明实体资源已在 QEMU 中退休。原 root-retired/recovery 夹具中“子进程只成为 Zombie 就可完成根退休”的旧预期已相应更新，初次夹具失败与最终通过日志分别保留。一次 Rust 测试 target 名拼写错误产生 CLI 失败，也单独保存，不计为行为 RED。

### 原生捕获

一次、独立、与其他 agent 串行的 `runtime-arena` QEMU 运行使用源码检查点 `5065deb`。prepare、unsigned build、生命周期签名和 signed build 都成功。kernel SHA-256 为 `f00b5983b309d83b56580a25386acdf967372ed9bae50ec2bf3e8e8c2e557577`。

受保护 UART 记录：

```text
V020_SIGNED_RESIDENT_OVERRUN a=0 b=51005979 c=8000000
V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status
```

该值表示观测到的 actor 0 turn 使用 51,005,979 ns、原预付 8,000,000 ns。原始 budget trace 未封口，header 的 magic/version/count 均为零；不能把它重放为完整连续账本。Linux/runtime/arena/wait 相关报告均未记录，本项未获得原生路径通过的证据。未扩大原 8 ms、70 ms 或 512 KiB 上限，也未无变更重跑寻求一次通过。

## 仍未关闭

- 原生 child actor incarnation 复用及跨 boot/D01 epoch 的完整所有权协议。内部 ProcessKey/ContextKey generation 不能直接当成 actor generation。
- 失败构造 NoEffect/Rejected 的 native 原接收方确认。原 D02 API 的能力不代表这些调用者已经接通。
- 摘要容量或 boot-local ID 耗尽后的有界维护，以及原生长周期创建/退出循环。
- 本次新增 arena 确认路径的 QEMU 成功验收、并发退出时序和物理平台证明。

## 可复核材料

材料位于 [`evidence/f02-07-arena-history-20261214/`](evidence/f02-07-arena-history-20261214/)。`manifest.json` 绑定源码检查点、15 个变更源码/测试/CI 文件的精确散列、测试结果、完整元数据及证据文件。`source-checkpoint.bundle` 是以公开 `84b29337` 为前置的增量源码 bundle；`raw-evidence.tar.gz` 保存 RED/GREEN、4 个 mutant 的实际源码/日志、早期失败、最终回归、native 签名输入、ELF、原始报告与 QMP/UART 日志。大块可再生的 disposable/seed 磁盘镜像只保留其原 manifest/hash，未复制进提交。

最终 amendment 仅增加本说明、历史说明链接和证据；上述源码、测试、workflow 与 `5065deb` 逐字节相同。后续集成会在新的公开提交上刷新 source binding 并复核组合门；本记录不将后续不同组合的结果倒填为此检查点的原生通过。


## 公开分支组合验证

在 `30203c45` 之后组合本项，保留已发布 PRIVATE futex、完整 D02 收费及浅克隆历史控制修复，并刷新实际源码绑定。109 个 Python 方法、实际 AArch64 arena release typecheck 和格式门通过。组合源码未追加 Guest 运行；上述 `5065deb` 的原始启动失败及 NOT_REACHED 范围保持。日志与精确源散列见 `evidence/f02-07-arena-history-20261214/integration/validation.json`。
