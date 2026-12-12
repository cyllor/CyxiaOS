# R4 leaf validation：实际 AArch64 栈帧与调用边界

## 结论与范围

实际 R4 signed ELF 中，新增 `Tables::validate_expected_leaves` 的函数栈帧是 **4,304 B**，包含一份 4,096 B expected PTE image 和 64 B seen bitmap。`expected_leaf_table` 已内联在这一帧中，没有第二份 image；逐 L3 table 循环重用同一帧。正常返回子树的最深位置合计 **4,992 B**。前向 `Vm::validate_leaves` 的 160 B 帧在尾调用前已释放，不再叠加。

本 ELF 的 `smp::STACKS` 是 **8 ×（4 KiB guard + 64 KiB execution）**。选定 CPU2 Linux `munmap` 到 image 校验的实际链接链合计 **28,544 B**，距 64 KiB 的算术余量为 **36,992 B**。这是选定调用区间的帧相加，不是整个内核或所有异常路径的最大栈证明。

未经状态条件裁剪的 NativeOwner continuation 候选链合计 **65,024 B（63.5 KiB）**，只剩 **512 B**。固定 dynamic workload 的初始化、分派和退出不变量排除了这条链的有效 NativeOwner pending 入口；单凭“stage 7”并不足以排除。其他 NativeOwner feature 变体不能套用这个排除结论，也不能套用本 ELF 的帧数。

本次没有编译、运行 QEMU、改生产代码或预算。R4 guest 在 startup Recovery 停止，未进入 dynamic runtime，因此这是实际 linked-code 的静态证据，未构成运行时高水位测量，也没有证明进入 `main` 或通过 120 s gate。

## 固定对象

| 项目 | 值 |
| --- | --- |
| ELF | `/workspace/scratch/a31a9061ea46/evidence/native-vm-preflight-r4/kernel.elf` |
| ELF SHA-256 | `fcbb8617e55dfe7264a54e371ed758fec7002f7001b754d08c917af05cec4f07` |
| Source commit | `67e12acc6e904df999d948a480bafae4c2930f90` |
| Source tree | `cf18df0b43812c7c9558fe82c1561fa5a24efbe4` |
| 工具 | 已安装 Rust 1.95.0 toolchain 的 `llvm-objdump`、`llvm-nm`；Python 只读 ELF program headers/跳表 |

检查时相关生产文件相对该 commit 的 `git diff` 为空。不同 feature、编译选项或源码产生的 ELF 仍需独立量取。

## 实际 image 帧和生命周期

`Tables::validate_expected_leaves` 位于 `0xffffffc0404ce464`。Prologue 分配 96 B、4,096 B、112 B，总计 4,304 B。最终 SP 相对布局：

| 区间 | 大小 | 用途 |
| --- | ---: | --- |
| `SP + 0x0000 .. 0x002f` | 48 B | 临时值和 spills |
| `SP + 0x0030 .. 0x102f` | 4,096 B | `[u64; 512]` expected PTE image |
| `SP + 0x1030 .. 0x106f` | 64 B | `[u64; 8]` seen bitmap |
| `SP + 0x1070 .. 0x10cf` | 96 B | 保存的寄存器 |

`expected_leaf_table` 没有独立 linked symbol，其 checked page/address 运算、state 遍历、seen bit 和 descriptor 构造均在这一函数内。L3 循环从 `0xffffffc0404ce8d4` 跳回 prologue 之后的 `0xffffffc0404ce4d8`，不再分配 image。

前向 `Vm::validate_leaves` 位于 `0xffffffc0404aef34`，独立帧 160 B；在 `0xffffffc0404af1dc` 恢复 SP，然后于 `0xffffffc0404af1e0` 用 `b` 尾调用 image 校验，故其 live contribution 为零。

最深正常子树是 `validate_expected_leaves` 4,304 B → `validate_tree` 240 B → `Tables::context` 432 B → `owner_context::binding` 16 B，合计 **4,992 B**。`RootProvenance::validate_binding` 的 16 B 是 context 下另一条分支，不再重复相加。`middle` / `leaf_frame` 各 64 B；实际 memcpy/memset 不分配栈。Terminal panic/stop 分支不纳入正常返回子树。

## 选定 CPU2 Linux munmap 链

| 调用节点 | image 存活时的帧 |
| --- | ---: |
| `secondary_entry` | 32 B |
| `signed_business::worker` | 4,240 B |
| `Group::resume_linux` | 12,992 B |
| `VmPool::with_space` closure `h3c92ddd3de1af528` | 2,960 B |
| `Vm::linux_vm` | 1,824 B |
| `Vm::unmap_owned` | 1,504 B |
| `Vm::validate_leaves` | 0 B（尾调用） |
| image 校验及最深正常后代 | 4,992 B |
| **合计** | **28,544 B** |

精确地址、prologue、SP 恢复和调用点见 `r4-stack-analysis.json`、`r4-stack-disassembly.txt`。这条链只覆盖所列 image-live 位置，不把尚未执行或已经返回的其他分支临时帧相加。

## Checkpoint、重复 image 与间接调用

从 image 校验展开完整直接后代图共 26 个符号（含 terminal 路径）：无 checkpoint、无返回 image 校验的环、无 BR/BLR 间接边。Closure 已静态实例化并内联，没有 runtime callback pointer。

正常源码路径只读取 owner binding、fixed-root provenance、表项和 sparse state，不进入 metadata admission 或调度器。`unmap_owned` 在校验返回后才执行 `receipts.prepare` 和 `begin_unmap_batch`。当前 dynamic 构建没有 group-arena managed-root 变体。因此这份 image 存活期间，没有已链接的 checkpoint 路径再次嵌套另一份 image。

所选 Linux 链及下节 NativeOwner 候选链上的函数没有 BLR。`resume_linux` 仅有两处 `br x10`，已读实际只读跳表：

| Branch | 跳表 | 项数 | 目标 |
| --- | --- | ---: | --- |
| `0xffffffc0404d81fc` | `0xffffffc0405bd614` | 15 | 全部在 resume_linux 内 |
| `0xffffffc0404d9ac4` | `0xffffffc0405bd5d4` | 16 | 全部在 resume_linux 内 |

第一处有 `cmp index, #14`；第二处索引是 `control_rpc_v1::Error` 连续的 `#[repr(i32)] -16..=-1` 值加 16。每项为 ADR base 加 signed i32 offset，所有目标均在 `[0xffffffc0404d63b0, 0xffffffc0404d9d40)`。这是函数内控制流，不是漏算的间接 callee。全部 offsets/targets 见 `r4-resume-linux-jump-tables.json`。

不将此扩展成整个 ELF 无间接跳转的声明：例如另一入口 `runtime_syscall` 有三个 BR，不在这里两条选定的 image-live 链中，未对所有入口进行完整求解。

## 65,024 B 候选链及 dynamic 排除不变量

| 候选节点 | 帧大小 |
| --- | ---: |
| `secondary_entry` | 32 B |
| `worker` | 4,240 B |
| `resume_linux` | 12,992 B |
| `resume_native_owner` | 5,376 B |
| `native_owner_call` | 4,624 B |
| `owner_accept_message` | 15,408 B |
| `owner_execute` | 12,576 B |
| `with_registration` | 128 B |
| `with_space` closure `ha6d7ca46f2abfe21` | 1,328 B |
| `linux_vm` | 1,824 B |
| `unmap_owned` | 1,504 B |
| `validate_leaves` 尾调用 | 0 B |
| image 校验及最深正常后代 | 4,992 B |
| **合计** | **65,024 B** |

主要大帧是 `resume_linux`、`owner_accept_message`、`owner_execute`。是否经过 `with_registration` 取决于 owner scope；省去该 wrapper 的同类拼接为 64,896 B。仅 512 B 的算术余量必须保留为风险边界，但不能据这条未经状态裁剪的拼接直接判 overflow。

固定 dynamic single-process workload 的可达性排除依赖完整不变量：

1. `Group::prepare` 初始化 `native_owner::State::new()`，其中 `pending=None`；`Runtime::new()` 的 `child=None`。
2. dynamic feature 下，父进程 `Group::syscall` 的直接 `native_owner_call` 入口被 `cfg(not(feature="v0303-dynamic-runtime-trial"))` 排除。
3. `runtime_syscall` 优先交给 `dynamic_syscall`。Stage 7 的 syscall 29 在 dynamic 层处理，59/220/221/260 返回 -95，不进入 endpoint、不创建 native child。其他保留的 native-owner 调用点属于 child 驱动，而 child 从初始化起不存在，dynamic 路径也不能创建。
4. `resume_native_owner` 首先判断 `pending_for(current_actor)`；由于没有入口创建 pending，该检查返回 None。**stage 7 本身不足以排除**：无 pending 的 `dynamic_resume` 可以返回 None，`resume_linux` 仍可能执行这个检查，但不会进入深层 native-owner 链。
5. 正常 exit 93/94 进入 stage 8；stage 8/9 只允许 exit。`dynamic_fail` 恢复自身 context 并进入 exit，不创建 native-owner pending。`runtime_finish_exit` 对 dynamic parent 先调用 `dynamic_exit_step`，由它执行 VM retirement、FILE drain/release 后进入 stage 9；最后 worker retirement 同样不创建该 pending。

因此，在上述固定 feature、初始化和受保护 Group 状态完整的前提下，正常、退出及退休路径均不能进入这个深层 fallback。这只排除该链，不是 dynamic 全树栈证明。NativeOwner 专用变体可有合法 pending，须使用它自己的 ELF 和入口条件评估，本报告不宣称那些构建溢出或安全。

## IRQ 与异常边界

这段正常 EL1 foreground VM 处理保持 IRQ masked：

- `cyxia_secondary_start` 执行 DAIFSet #15；business secondary_entry 直接进入 worker，不经过非 business 的 IRQ-enable parked 分支。
- worker 的 sleep_until / poll_later 只在 WFI 等待期间 DAIFClr #2，恢复工作前 DAIFSet #2 并关闭 timer。实际指令与源码一致；worker 唯一不成对的 enable 是不返回的 parked loop，不能继续进入 VM。
- EL0 运行允许 IRQ，但 cyxia_user_return 先 DAIFSet #15，再恢复原 EL1 DAIF；Rust enter_inner 如改变过 mask，再恢复自己的调用前 mask。EL0 一次 IRQ 不会让后续 foreground VM 留在 unmasked 状态。
- with_registration、with_space、linux_vm、unmap_owned 至正常 image 子树不调用 enable_irqs。相关 copy-window/ledger helper 保存 DAIF 后设全 mask，返回时恢复原值。Image 子树本身无 unmask。

因此这一个正常 image-live 位置没有额外可嵌套的普通 IRQ handler 帧。源码同时显示 IRQ vector 5/9 选择独立 exception-stack bank，本次没有继续对那个 bank 求最大值。

**同步异常不受 IRQ mask 阻止。** Panic、同步 fault、terminal/emergency 路由，以及恢复性异常的栈转移，不属于 28,544 B / 65,024 B 的正常调用链求和。尤其不能把 512 B 描述为“已保证的异常余量”。Vectors 的 checked selection 和 emergency stack 切换可见，但未据此证明所有异常嵌套安全。

DAIF 指令索引在 `r4-all-daif-writes.json`、`r4-irq-instructions.txt`。这是源码及实际指令支持的控制流结论，不是停于 startup 的 R4 guest 所采集的运行时 DAIF 样本。

## 64 KiB 与默认 16 KiB 配置边界

实际 smp::STACKS 地址 `0xffffffc0409d8000`，大小 `0x88000`；源码 C=8，每 slot 为 guard 4 KiB 加 SMP_EXEC_STACK_BYTES。因此每 slot 0x11000，execution 容量确定为 0x10000=65,536 B。init_secondary_stacks 解除 guard 映射，将 SP 设置于各 slot 顶端。

`kernel/src/arch/aarch64/mod.rs` 的 BOUNDED_DEFAULT_STACKS 仅在以下条件全部满足时为真：v020-production、非 diagnostic、非 panic-stop-selftest、无 cyxia_startup_catalog、无 debug assertions。为真时 SMP execution 为 16 KiB，否则为 64 KiB。Linux-process/native-owner feature 名称不在这个条件中，**仅启用这些 feature 不能推导 64 KiB**。

当前三个 native CI driver（linux_process_native_ci.py、native_owner_native_ci.py、native_dynamic_sdk_ci.py）都配置 CYXIA_STARTUP_CATALOG_DIR；正常 catalog 构建产生 cyxia_startup_catalog，因此这些配置选择 64 KiB。signed-scratch 虽产生其他 cfg，当前 signed-resident 的 diagnostic feature 链也会使 bounded 条件为假。该配置结论不等于量取过其他 feature 的实际函数帧。

默认 16 KiB release resident 是另一编译配置。不能把当前 dynamic/native-owner 函数帧直接套过去，也不能用当前 64 KiB ELF 的局部余量证明它安全。本次未重编译默认配置，也未扩大栈安全声明。

## 证据文件与限制

- r4-stack-analysis.json：对象身份、帧指令、layout、选定链、stack 符号。
- r4-stack-disassembly.txt：相关实际函数反汇编。
- r4-buffer-callers.json：直接调用者、SP 调整及间接跳转索引。
- r4-resume-linux-jump-tables.json：两个跳表的全部 offsets/targets。
- r4-all-daif-writes.json / r4-irq-instructions.txt：实际 DAIF 写指令。

新 image 仅有一份，checkpoint 不会在它存活时再嵌套；选定 Linux 链有明确算术余量。深层 NativeOwner fallback 需由完整 dynamic 不变量排除。以上不证明所有入口、异常和 feature 的全局最大栈，不解释另一个 CPU 的预算故障；本轮到此结束，不再扩大静态分析。
