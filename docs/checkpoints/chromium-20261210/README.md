# CyxiaOS Chromium 续接检查点 — 2026-12-10

## 读取顺序与事实边界

用户要求停止本会话开发并保存信息，在新会话继续。此前已授权修复、提交、推送和运行 Actions，无需再次询问相同授权。当前保存是 WIP 检查点，禁止把它当成已通过集成验证的发布版本。正常 Chromium / 多进程 content_shell 仍是 **NOT_RUN**；动态运行时闭包、通用 fork/COW、完整 V8 不透明引用终结均未完成。

任务原文：当前仍阻断正常 Chromium 运行的首要结构问题，是串行 Group 保管和有限进程/内存容量；其后还需要动态运行时、通用 fork/COW 与 V8 引用终结协议。解决问题。使用 cyxdev。

已停止所有 agents 的新实现/测试。没有正在运行的 v10 build、Guest 或 exec cell。用户现在只要求保存并切换会话。

本检查点包含两条独立开发线：

1. **该 Git 树的实际源文件**：等待路径修复 + 256 B 非权威 wait/child 诊断。聚焦 host tests 已通过；v10 source rebind 和 AArch64 build 尚未开始。
2. **arena-wip.patch.gz**：三进程共享 VM 池/注册表改造的完整 WIP 差异，针对旧 base tree 应用。当前不能编译，部分新文件只实现了接口/方法的一部分。不要把它直接叠加在第一条修改上而忽略冲突。

manifest.json 给出基线、补丁、证据和 arena tree 的 SHA。evidence.tar.gz 是本轮读取与验证证据，保留 PASS 和 FAIL。另有三个分工 checkpoint JSON。

## 仓库与身份

- Repository: https://github.com/cyllor/CyxiaOS
- Draft PR: https://github.com/cyllor/CyxiaOS/pull/298
- PR head branch: work/v0303-group-concurrency-capacity-20261210
- PR base: work/v0303-unified-integration @ 9feb227e84c753ea39db4c03a7281b69288837a9
- 最后已发布 head: 8690ce65278720703730df5fcd8197e1c866c87e
- 其本地对应提交: 2b39c6583ceab8e964fc971fc4b8b45f56bb2ccb
- 两者完整 Git tree 一致: d1ef155a7e5df82854a5f2b58953e14b0a61d434
- 不要为了让提交 SHA 相同而 reset/cherry-pick 已存在的同树修改。
- 本地 arena 冻结提交: a3b3206b57a04bed0087578c49a93041e45faf5e
- arena tree: 4ef9fda61d7c352b8ba1af2ea4b010f2dc3aaa0f
- arena 本地分支: wip/v0303-group-arena-20261210

## 主线下一轮：等待责任与真实诊断

实际修复 runtime_wait4 / runtime_wake：临时 RuntimeError::Retained 或 Rejected(-11) 必须保留原 Wait、status 地址、futex key/bitset/deadline；真实状态 copyout 成功前不得 reap；永久错误和 WNOHANG 无终态语义保留。旧源码在新增实际方法测试中 3 PASS / 4 FAIL；修复后原 7 Rust case PASS，四项旧行为回退负对照按预期 FAIL。

新增符号 V0303_NATIVE_RUNTIME_WAIT_DIAGNOSTIC：32 AtomicU64，实际 256 B，并计入 METADATA_BYTES。独立记录真实 receipt.terminal actor/generation/code/time、wait4 请求、立即返回、validation/copyout 的错误域、wake 结果、resume 实际写入 regs[0] 的交付。首尾序列须相等且偶数；身份不匹配显式返回 false。它是 optional observation，缺失/损坏/传输失败不改变现有成功 oracle。

最终聚焦 suite：90 Python PASS，58 Rust case executions PASS；新诊断 6 Rust PASS，新 parser/oracle隔离 7 Python PASS；3 项删除诊断钩点的负对照按预期 FAIL。具体原始方法、seam、命令及 SHA 见 wait-observation/verification.json 和 ci-posix-checkpoint。

冻结源 SHA256：
- native_runtime.rs: 5b6be682f134d864fa8b5bb9d1bdb79e76d8e0bb8be7d1e54989065ee74e26e8
- task_services.rs: 850cfa0fdd608f7c2e368f70749f480751143fe4849e5131a607289803702e47
- tools/native_owner_native_ci.py: 643525d9337a6f1ee6bf75d6a48c84f1b075351f5d291a902e83d3f40d8b0534
- wait-observation/verification.json: 7de161fbcdb77123842758fa2bc48dcf6fada32d43e2117fffca280d09312869

Workflow 已接入 test_native_owner_wait_custody。两个 Chromium source pin 仍待更新。**v10 尚未 source rebind、未 build、未执行 Guest**。恢复后先完成此小改动的最终绑定和构建，推至原 PR 再运行 Actions 取得失败时真实 child code/wait return。不得称等待缺陷已解释先前 fork-vm exit8：旧证据没有这些值。

## 第四轮 Actions：实际已发布源码 8690ce65

push run 48549018253，PR run 48549030026。

- runtime-parallel：push job149160699268 / PR job149160737396 均 SUCCESS。已取得 push 原始报告且原 oracle PASS：CPU2/CPU3 entered/returned mask=0xC、max contexts=2、overlaps=2、JIT execution/ACK mask=0xC、最终 pending/VM/live FD 为0。
- fork-vm：push149160699145 FAIL（parent phase8/exit8）；PR149160737578 SUCCESS。同一内核 48b56f29e6378c9725a452ec3bf269cd9841d8a6121cec09bdf05616fc96d780，同一实际已验签 owned1/vm5 grant。不能用旧预算不足解释该 push 失败，也不能由现有日志推出 child 的真实退出码。
- jit-tombstone：push149160699069 SUCCESS，实际已验签 owned1/vm10；PR149160737606 FAIL before Linux/JIT，启动阶段 signed resident deadline 进入 SECURE_DEGRADED，同 kernel/grant。
- jit：push149160699123 FAIL before Linux/JIT，SIGNED_RESIDENT_DEADLINE actor0 后 SECURE_DEGRADED；PR149160737667 SUCCESS。
- provider-dynamic：push149160699154 在 C++ 源获取 HTTP503、Guest/QEMU前失败；PR149160737767 SUCCESS。
- runtime-continuation/thread/fork/provider 在原轮 push/PR 对应目标通过；host、foundation、development、Linux process、target SDK workflows 通过。

原 provider-dynamic 失败保存后仅请求过一次该 job 的 rerun API。后来 latest-attempt 返回整套新 job IDs，因此不能写成实际只重跑了一个 job。观察到：provider-dynamic149168543186 SUCCESS、jit149168544579 FAIL、fork-vm149168628847 FAIL，其余 host/parallel/continuation/provider/fork/thread/tombstone SUCCESS。这些新失败尚未提取 artifact，不允许臆断原因。

重要纠错：native RPC enum Auth=-1、Again=-13。旧 JIT diagnostic 的 raw -13 是 Again，不是 Auth；成功的 parallel 也可保留这个历史 last-error。不要把 last-error 当最终根因。纠错记录已保留，既有 raw evidence 不改写。

FrameMeta 启动的3批总时长不能与单批8ms上限直接比较。jit push 第四轮实际 deadline failure 位于 signed resident，不是由 total > one-batch 得到的结论。

## 上一份完整 AArch64 构建 v9

- ELF SHA256: 8c2be567a3e047e2b0f29cd1ac2bee067475dbace2b3e373f30759f6ee06c6ba
- ELF bytes: 2,629,080
- KernelMetadata: 522,547 / 524,288，headroom1,741B。
- VM: 397,001B；sparse2048、mutation batch8。
- 所测 startup chain: 132,928 / 262,144；不等于完整 IRQ 链证明。
- 构建使用 runtime-thread owned1/vm4 catalog，只证明编译与布局，不证明新 fork5/tombstone10 运行。
- 新诊断增加256B，新的合并总量需 v10 实测，不能把预计522803当已测值。
- 对此前已发表源码，195 Chromium host tests PASS。后来的90项聚焦结果是不同统计口径，不相加冒充总套件。

## Arena WIP：已经落盘的范围

1. ProcessRuntime/ContextRuntime 分离，157个实际消费者切换，先保留2槽；该阶段 actual-source 7 Python/54 Rust PASS，8个host adapters适配。它不证明后续WIP整体可编译。
2. 独立 CYXGRP01 256B signed group policy，旧 CYXOWNR1 128B parser、max2、reserved-zero/domain 保留。新feature v0303-group-arena-trial，显式 Browser→Zygote/Network/GPU、Zygote→Renderer 派生角色，aggregate VM quota，3 process/context、fixed15+dynamic113 table pages。实际新旧验签13Rust PASS。
3. 一个VmPool、临时Vm<'_>投影、共享2048 SparsePages/64regions/128memory receipts/64JIT receipts/113dynamic table nodes；旧profiles同一实现但保持各自配置。删除Snapshot大数组的消费者迁移仍在进行。核心实际SparsePages/TableBudget测试38Rust PASS；未形成完整kernel build。
4. root新建 runtime_registry.rs / root_provenance.rs / managed_roots.rs；owner_context、stop/tlb mailbox reader pin和代际接入在WIP；FrameMeta新增owned_allocation。**这些root变更尚未测试，ManagedRoot不完整**。
5. Group/Runtime/dispatch 三槽真正消费者还没有接完。native_runtime/arena.rs 与cfg字段已落，但 runtime_arena/runtime_checked_context 未定义、Group::prepare尚未传root_key。signed_business outer dispatch仍需携带完整 ObjectKey，而非继续把第三context误认parent/child。

### 关键接口/约束（需继续实现并复核）

- AddressSpaceKey.generation是Pool槽代际；OwnerBinding.asid_generation是runtime registry的独立incarnation；Identity.generation依旧boot epoch，不能混用。
- 旧boot OWNERS不覆盖、不清REGISTERED复用；runtime slots13..15，ASID0xC0+index；reader/activation/IRQ pin必须跨真正return/ACK生存。
- reserve_runtime -> RuntimeReservation -> canonical RootLease -> complete_runtime -> PreparedRegistration；with_prepared仅metadata；endpoint/FD/D02绑定后publish_runtime；Closing拒绝新EL0；FinalizerToken仅清理；RootRetired+mailbox+reader全部drain后才能复用slot。
- RootProvenance区分Fixed/Managed，绝不扩大fixed_tables::known_backing接受任意PA。Space.tables类型、modules、fixed↔enum消费者还未完整迁移。
- RootLease持真正canonical image/stack frames与RootDataCharge；至少每个动态AS的image16页+stack页须计入同一Group committed quota。RootDataCharge drop不退款；实际回收后显式release。
- RootLease当前仅struct、部分Token validation/fragment和begin骨架，image_flags/prepare_step/unlink_root/reclaim_step/错误回滚未完成；部分模块尚未声明。不可当成已可用组件。
- **P0纠正：dynamic VM旧ACK不能证明后来root unlink完成。root unlink后必须在仍关闭的ExecutionSet上next_phase(old,new)，新key获取实际目标CPU新ACK；禁止重用旧completed mask。** 早期聊天建议沿用旧key不充分，必须按此纠正。
- RootToken在第一帧canonical reclaim之前应被root_gone撤销；registry record仍保留给旧IRQ/Finalizer完成责任。字段已起草，需验证所有路径。
- 所有metadata仍受524288B硬上限约束。原估算余量不是实际测量，复用ordinary structs也不能忽略复制RootToken/Context/registry字段产生的开销。
- Live-process V8代码仍有不透明旧栈、return address、callback引用终结问题，不得用已验证的完整进程退休冒充通用live retire。

## 新会话恢复顺序

1. 读取本README、manifest和三个分工JSON。保留PR #298 Draft与未通过状态，先fetch核对远端有没有他人更新。
2. 主线以本检查点实际源码为基础，先完成两个source pin更新；沿v9 exact脚本准备v10，保持9 CANDIDATE/29 UNBOUND/default revision1/NOT_RUN。
3. 单次AArch64最终构建/布局+必要host验证后，再发布原PR并观察真实wait诊断。HTTP失败只分类，不修改oracle放过；boot deadline失败保留原值证据。
4. Arena应从8690ce65（与本地2b39同树）新worktree恢复arena-wip.patch.gz。用git apply --check后apply --index；git write-tree应等于4ef9fda61d7c352b8ba1af2ea4b010f2dc3aaa0f。然后按模块完成，之后再手动移植主线wait修复到新的字段布局。
5. 完成全真实消费者→有意义actual-source tests→新profile完整AArch64编译/layout→签名三角色native fixture Browser→Zygote→Renderer→全部真实退出/回收/槽重用/拒绝旧代际。每一步保留同源证据；失败不能只重试抹掉。
6. 三进程是下一结构切片，不等于正常Chromium容量。随后继续动态loader/libc/libc++/TLS、通用fork/COW/FD/IPC、V8引用终结与完整content_shell运行。

## 原环境（仅方便同工作区恢复）

workspace=/workspace/scratch/a1c55827eee0
main=CyxiaOS；arena=CyxiaOS-arena；common git=/workspace/scratch/9091a09814a8/CyxiaOS。
Rust/Cargo/rustfmt=/workspace/scratch/9091a09814a8/toolchain/bin（1.95）。
Clang=/workspace/scratch/9091a09814a8/native-sdk/sdk/clang/bin/clang。
Host target=runtime-target；AArch64 target=capacity-validation/target；CARGO_INCREMENTAL=0。
v9脚本=capacity-validation/rebind-final-v9.py、measure-final-v9.py。已保留精确kernel-v9-8c2be567a3e0.elf；清掉3个可再生host exe后剩约113MiB。不要下载完整40MB native ZIP或512MiB seed；用已保存extract_native_ci_ranges.py的有界Range提取，CRC/206验证，禁止打印signedURL。
旧本地Guest即使跑已知PASS artifact也不稳定；可靠native执行证据来自Actions，不要把本地环境失败直接归成代码错误。

Git push无凭据；此前通过GitHub connector create_blob/tree/commit/update_ref发布，强制核对完整tree并用expected_sha租约，force=false。本地/远端commit可不同但tree必须一致。不要探查凭据。export_group_publication.py可导出已提交差异；二进制base64 blob先建、text tree分批，最后verify exact tree。保存检查点不等于通过集成门禁。

补充具体WIP断点：task_vm/tables.rs Header::prepare的泛型 `{ pool::TABLE_ACCOUNTS }` 被旧脚本误认函数体，impl边界落入参数；先修该语法与旧root_entry调用。详见vm-pool-CHECKPOINT.md。较早38个core PASS不覆盖后续未复测的reserved-capacity/limit-cap/group-capacity改动。
