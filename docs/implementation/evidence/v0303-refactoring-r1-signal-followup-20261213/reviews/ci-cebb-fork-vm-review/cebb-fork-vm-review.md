# cebb runtime-fork-vm：原 60 秒超时只读复核

日期：2026-12-13（Asia/Shanghai）。本次复核没有修改 CyxiaOS 仓库、运行 Guest、编译或执行测试。只读取原 artifact、固定源码，并运行原判定器的纯离线输入/报告解码检查。

## 结论与证据强度

**原始首个失败判据是：受保护进程在原 60 秒总期限内仍未完成物理退休。进一步定位到父 actor 258/gen1 在 fixture phase 8 的 `wait4(288, status, 0, 0)` 等待，而 child 288/gen1 尚无首次 EL0 entry。** 父进程已经成功写入一字节 pipe；等待状态地址验证成功；没有 child terminal、wait wake、状态 copyout 或返回交付。

可以从实际源码证明一个相关的执行器生命周期缺口：**非 arena fork-VM 的 CPU3 普通 base task 一旦进入 `retire()`，worker 会在仅退休自身之后永久 park，而它还承担已受理 child 的唯一执行供给。该分支没有关联 Group 的义务转交。** 这是可达代码路径，**当前 capture 尚不能证明 CPU3 实际因何停止，也不能将该缺口直接声明为本次最终根因**。缺少的正是 CPU3 的停止时 PC/SP、最后 base dispatch/settlement 和 scheduler quarantine/执行器可用性记录。

本轮已通过签名启动并进入业务；不是旧 RT Controller readiness 或 startup budget 失败。不能归咎新 epoll：对照 fd159 原始 source manifest，kernel/crates、fork-VM fixture 和本 case 的 runner/判定器字节均未改。

## 1. 实际来源、原配置与未变的门限

| 项目 | 本次实际值 |
| --- | --- |
| CI 提交 | `cebbf0cbee1268c8b4390328bc6211b067987a34` |
| CI tree | `a3ec8692c878acd02806c3bd9caf23a894cd3e5d` |
| 独立核对的本地提交 | `a68af0b58ce78a147859a59f7047f1690c7e7b94`，tree 完全相同，工作树 clean |
| 原完整源码清单 | 3,498 项全部重新算 SHA-256，缺失 0，不匹配 0 |
| 清单 SHA-256 | `dfe9c48661d8a70c79969e4ccd10a4dcc00aed5aff299b0178c008232f605e80` |
| 原 ZIP SHA-256 | `17a0039e8bc5c380e88ad0a97ad3349046774a420bfee06b9256f2ff2ea5c342`，本次独立重算匹配 |
| 实际 kernel SHA-256 | `8581cc117746399d9d8850df8f21c294f3b938b1c9afe19b916afb4c147a94fc`，与 signed build 和 run.json 同时匹配 |
| 应用 ELF SHA-256 | `0061ec475f831de86761f9aa85ad8813dfbbe2ee68417aba45a6e92a1bf5bbcb` |
| Guest 期限 | **60 秒**，包括启动；外层 guest 命令的 120 秒不是 Guest 期限 |
| D01 最大 dispatch | 原 `MAX_SLICE_NS = 2,000,000 ns` |
| 原退出余量 | 普通 base task 100,000 ns；parallel task-service turn 500,000 ns |
| 原 child 窗口预算 | 签名 task grant 中 **20,000,000 ns**；没有增额 |
| 原 VM supply | owned_pages=1、vm_pages=5、committed_page_limit=6 |
| 原执行 profile | static self-contained；两进程、两 context、单个 child；CPU2 parent / CPU3 child |
| 实际 feature | `v0303-native-fork-vm-trial`，含 group-parallel，**不含 group-arena、native-ipc 或 dynamic-runtime** |

原 run status=FAIL、guest_execution=true、qemu_exit=0，error 为 `protected Linux process did not retire before the capture deadline`。退出码 0 是 QEMU 被正常停止/quit，并不使业务通过。`control_plane` 结果字段仍是 UNVERIFIED，因为 runner 只在完整 PASS 路径赋值；原 CRC 有效 UART 明确有 `CYXIA_CONTROL_PLANE a=0 b=0 c=1` 和 BUSINESS_READY，不能把结果字段误读成尚未启动。

## 2. 实际阻塞点：父 wait4 与未执行 child

| 原证据 | 解读 |
| --- | --- |
| report state=2，task=258/gen1，syscalls=2，request_id=2，exit_code=u64::MAX | 尚未到原 state=4 物理退休；原 verifier 的首个拒绝仍成立 |
| native runtime launches=1、bytes_written=1 | owner launch 与父 phase 7 的 pipe write 已返回成功 |
| wait serial=1，wait actor=258/gen1，expected child=288/gen1，pid=288，options=0 | 父 phase 8 真正执行了 wait4，并等待这个受保护 child |
| status_pointer=27,764,207,632；validation completed；immediate pending | 状态缓冲验证成功，等待还没有 child terminal 可消费 |
| terminal/wake/delivered 均无 valid bit；copyout completed/retry/retained/permanent 均 0 | 当前不是 terminal 之后的 status copyout 重试或错误 |
| child_entries=0，bytes_read=0，retired_children=0 | 子分支 phase 10–14 未获运行证据 |
| parallel entered mask=4、returned mask=4、max_contexts=1、overlaps=0 | 只观察到 CPU2 的实际 entry/return，没有 CPU3 child entry |
| child-failure 和 admission-diagnostic 全零 | 没有记录对应观测；不能由观测缺失推断所有 admission/调度条件健康 |
| 最新父 D01 diagnostic：stage=0x100，value=260，reserved=2,000,000，actual=342,750，settled=1，finished=55,689,548,496 ns | 最后记录的是父 native syscall 260 的成功结算，**不是 CPU3/child 最后 grant** |

fixture phase 7 在 owner launch 后才执行写 pipe，phase 8 才调用 wait4，phase 9 在 wait 返回后；child 从 phase 10 开始。因此最窄证据边界是 **“child 已建立，父等待它；child 实际执行供给未形成”**。不能把此 capture 描述为 child 私有页数据校验失败、lazy-page fault 卡死、child 退出回收卡死或 wait status copyout 死锁。

state=1 的 runtime 累计报告中 `pending_waits/live_ofd_refs` 为零，state=2 的基础报告中 VM 退休字段为零，均不能当作运行中没有责任的证明。终止资源清点只在原 state=4 验收语义下有效。

## 3. CPU 进度和观测缺口

十份 `V020_SIGNED_BUSINESS_PROGRESS` 均为 **478 / 15 / 562**。对应 `signed_business::TURNS` 的 CPU1/CPU2/CPU3 base-task 已执行轮数，**不是 FILE 操作数、VM 页数或剩余 grant**。resident window 从 562 继续到 598，CPU0 继续报告 CPU 计费。

原 IRQ 记录为每 CPU 独立行，sequence 均为偶数、invalid=0；下列只是最后完成的 IRQ 时刻，不是 CPU 停止证明：

| CPU | 已记录 IRQ 样本 | 最后 completed（guest ns） | timer samples | lower-EL samples |
| --- | ---: | ---: | ---: | ---: |
| CPU0 | 132 | 60,000,106,848 | 132 | 3 |
| CPU1 | 584 | 55,673,321,728 | 584 | 0 |
| CPU2 | 2634 | 60,002,906,688 | 2634 | 1 |
| CPU3 | 583 | 55,688,329,584 | 583 | 1 |

CPU1/CPU3 的最后 IRQ 停留在约 55.67/55.69 秒，CPU0/CPU2 继续到约 60 秒。它与 CPU3 被退休/park 相容，也与该 CPU 在 IRQ 屏蔽的 EL1 路径阻塞相容；当前不能区分二者。CPU0 budget trace 不计量 CPU3 的 base/child D01 grant，不能用它排除或证明 CPU3 overrun。

四份 terminal-cpu 原始记录全为零，含义是未产生该异常终止记录；不是四核 PC/SP 均为零。此 case 没注册 `failure_register_cpus`，QMP 没有任何 `info registers`，也没有 terminal stack 样本。**当前不能声称有 CPU3 停止寄存器或可靠 backtrace。**

原 QMP 共 1,181 次 ringbuf-read、87 次 active report 读取、19 次 pmemsave、1 次 stop、1 次 quit；全部 pmemsave 位于 stop 成功之后，无 cont/reset。87 份 report 只呈现三个不同阶段：state=1；state=2/syscalls=1；state=2/syscalls=2/faults=4/pending_resumes=6/request_id=2；之后保持到超时。首份 report 到 stop 的 host QMP 间隔约 4.483862 秒。启动确实已消耗大部分原总期限，但这不消除已经观察到的 child 不进展，也不是延长期限的依据。QMP 时钟没有原 launch/deadline anchor，不能替代 Guest CPU 时间或精确总时限重建。

## 4. 源码可证的相关缺口：base task 退休会停掉共享执行器

实际依赖链为：

1. `native_runtime::runtime_child_cpu()` 将此 fork-VM child 放到 CPU3；`runtime_admit()` 建立其 D01 scheduler record；`runtime_release_child()` 置 runnable 并发布 released。
2. `signed_business::worker(3)` 同时驱动 CPU3 普通 base task 与 `parallel::owns(dispatch.thread)` 的 child。group-parallel 的 `task_services::take()` 返回 None，Group 以短期 metadata 借用共享。
3. 普通 base task 的非 Busy dispatch 错误、失败 settlement 或自身 Exit 都能进入 `retire(slot=3, base_actor, ...)`。
4. `retire()` 的关联 Group recovery 分支只在 group-arena 编译。此 case 不含该 feature；非 arena 分支仅对 CPU2 调用 `parallel::retire()`，CPU3 没有关联 child 义务转交。
5. CPU3 清除自己的固定 root、移除传入的 base actor，最后调用不返回的 `park()`。park 只等 IRQ，不再次调用 scheduler dispatch；child 的 scheduler/VM/FD 责任不会因此自动消失。
6. `layout()` 仍取 `BUSINESS_MASK` 与 `ONLINE`；它不把 base actor 的退休等同于执行器可用性的关闭。若在 child admission 前发生 base retirement，原子发布与 admission 边界仍需阻止承诺无供给的 child。

**已证实的是这条源码可达路径；未证实的是本次 CPU3 是否走了该路径以及具体触发错误。** 特别地，原 Scheduler 在真实 CPU overrun 时会保留实际成本并 quarantine CPU；不能删掉错误、清零 spent、恢复 runnable、提高门限或直接继续在隔离 CPU 上执行来“修复”本例。没有足够证据批准一行式行为补丁。

最小修正边界应是 `signed_business::retire()` 的执行器生命周期与 Group 既有责任交接：在仍获准执行时分开退休 base task 与保留 child executor；必须停掉/隔离执行器时，先关闭新受理并把既有 Group 责任交给获准完成/恢复供给，实际停止、结算、回收后才交付 terminal。**这不是简单追加 `parallel::retire()` 一行**，其所有权、借用、CPU 隔离和计费前提必须单独核对。

可用真实 Scheduler 构造定向 host seam（本次未运行）：准备 CPU3 base actor 与 released child 288，在 child admission 前/后分别注入 base Exit、失败 settlement，调用实际退休决策；断言不会留下“child 已受理、无 terminal、唯一 executor 已 parked”的组合。原预算错误、quarantine、request identity 与全部真实成本必须保留。该 seam 证明生命周期性质，不能代替固定源码的原 Guest 验证。

## 5. 最小下一观测

最小且无需增加运行中 kernel 观测负担的措施，是只为 runtime-fork-vm 注册现有 `failure_register_cpus=(1,2,3)`，让 `capture_stopped_worker_registers()` 在原 stop 后、原共享 5 秒诊断 allowance 内读取停止 PC/SP/PSTATE；不增加 Guest 时限、active polling、重试或 resume，不进入 PASS 判据。

若实际 PC 在 park/retire，再捕获 CPU3 base worker 的首个 dispatch/settlement 原因与 protected quarantine/可用性状态。若在 WFE、锁或 VM 路径，则按真实 PC/stack 对应的 owner/grant 边界继续查。当前先补这个最小区分，避免把“永不首次 entry”无证据定性成某个锁死或预算失败。

## 6. fd159 对照范围

使用 fd159-thread 原 source-inputs.json 作**同提交源码身份对照**，不是重新验证历史 fork-VM PASS。两份清单均 3,498 项，只有以下六项变化，无删除项：

- `.github/workflows/native-owner-executors.yml`
- `tests/host/native_epoll_phase10.py`
- `tests/host/test_native_owner_epoll_fixture.py`
- `tests/host/test_native_owner_native_ci.py`
- `tools/fixtures/v0303-native-epoll.S`
- `tools/native_owner_epoll_fixture.py`

kernel/crates、`v0303-native-runtime-fork-vm.S`、`v0303_linux_process_fixture.py`、`native_owner_native_ci.py` 均相同。本 case 不编译新 epoll fixture 或 native-ipc/dynamic-channel feature。历史 PASS 是时序回归线索，不继承为此次 PASS，也不能凭时间先后归因新 epoll。

## 7. 本次离线核对范围

- 原 ZIP SHA、完整 source manifest、实际 kernel/应用 ELF/config 的字节与嵌入关系通过；`NativeWorkload.validate_inputs()` 原输入、公开测试根签名、task grant 与 runtime manifest 绑定检查通过。
- 原 `contract()` 从实际应用 ELF 重算结果与 prepare/run 完全相同。
- 实际 kernel ELF 的基础/extra/terminal/stack bounds 地址与 capture 描述相同；19 个 pmemsave 原地址/尺寸/stop 顺序和原文件均核对。
- UART 由 QMP 返回逐字节重建，再由原 FrameDecoder 解码；86 帧，lost/corrupt/pending=0，文本完全一致。
- 原 observation decoder 与 run.json 完全一致；原 verify_report 离线再次拒绝：`native process has not completed physical retirement with a protected identity`。
- 没有解压/重建 gzip 磁盘、重跑完整 seed/capture verifier，或重执行原 QEMU。QEMU binary hash 仅为原 runner 收据值。没有最终修复声明、性能改善声明或生产/完整浏览器验收提升。

### 关键源码 SHA-256

| 源文件 | 匹配原 capture 的 SHA-256 |
| --- | --- |
| `tools/fixtures/v0303-native-runtime-fork-vm.S` | `ccb02b9ed81d3817d6e2a92b320c8dd93610307bc29cdeb89d5039aae6c5162b` |
| `tools/fixtures/v020-task-vm.S` | `4909c0c7e349a299e779a978d6ac9f99843c5c62bf7640a02fe3abdfde904ae4` |
| `tools/native_owner_native_ci.py` | `4fc47a0546e77eaaa7732252c1f4323203147fb5a7bc8deb4dc3f543881d1e08` |
| `tools/v0303_linux_process_fixture.py` | `c0fb2659c537c09010106d3a9752ccba69dc7a5932944044c5d84d65e73d0e4f` |
| `tools/elf64.py` | `3b88aae8100d8232950dee77dc6c96e8f1e7c22e4abfc9a2c982f81d34864e9e` |
| `tools/transport.py` | `4f17133307b73751e0f0f2c26009b68813327998fff9ee70d2397117f2dde9ba` |
| `kernel/src/arch/aarch64/production/signed_business.rs` | `35c943b855b0104be86de05d5d4672a19e9a9576f244f1f02cd7dde3609cb730` |
| `kernel/src/arch/aarch64/production/signed_business/task_services.rs` | `6d4a933335a00d7c2fdc98f4bb1e4584479e529d5be73a4472013d997029256e` |
| `kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs` | `75308bfcc6a47cfc8306125fb74577b047708f5fd97e992026fc84adb9618bd6` |
| `kernel/src/arch/aarch64/production/signed_business/task_services/parallel.rs` | `1e64598839af044c9d988b497e45f5ac6233fbda1d16cf14f8b060afe797358d` |
| `kernel/src/arch/aarch64/production/signed_business/task_services/group_custody.rs` | `e8a17186510fdd3e9ad2c705da52bdcfd2e933ef6b2dbfbda24babb94e1d6c79` |
| `kernel/src/arch/aarch64/smp/irq_timing.rs` | `4dc19066efb66e317f4870e8025f69455442e3b7ee19caf5fea23388fc3bc43b` |
| `crates/prototype/src/domains/tasks/scheduler.rs` | `0cbc5d6ebfe50edab51945e73bf0927d5cd2d459f5941a7f0a8a2d5c269fd9f4` |

### 原始证据 SHA-256

根目录：`/workspace/scratch/4f7e794cfa2e/continuation-input/cebb-fork-vm/trial`。机器可读 JSON 保存绝对路径、大小、哈希、原字段和逐项 pmemsave 清单。

| 原件相对路径 | SHA-256 |
| --- | --- |
| `summary.json` | `926d59955e7b1405d63720bb323bce0a4eacbcdb7521c6bb3828884a4082df46` |
| `source-inputs.json` | `dfe9c48661d8a70c79969e4ccd10a4dcc00aed5aff299b0178c008232f605e80` |
| `kernel.elf` | `8581cc117746399d9d8850df8f21c294f3b938b1c9afe19b916afb4c147a94fc` |
| `fixture/prepare.json` | `bebbae8666a60c959bc628083eb0fe4883b1f96f7929c6ed32dc55e39c8f7df7` |
| `fixture/catalog/linux-process.elf` | `0061ec475f831de86761f9aa85ad8813dfbbe2ee68417aba45a6e92a1bf5bbcb` |
| `fixture/catalog/business-task-services.bin` | `d23c5947ef81e012fc5de92088e9f78b11ee0447ed9fd8b3fd26b4e25997adc5` |
| `guest/run.json` | `c74e8f700a5605b74b3274cad277cc30db996a8976c5b244518943ffa4bc8e2f` |
| `guest/serial.bin` | `aaf727fd0e9636a0aa3f68a695f469088d715a99a88a879d8563dfcdd128ea41` |
| `guest/serial.txt` | `bcb51c71337ba2ef1cf19cefb995cf3b492f862ea35fc7e45e1964311d9d7337` |
| `guest/qmp.jsonl` | `ca544f4ce329624a366cb8b0abdac594db6e8485da8e0daa8c0ae2a08fffab78` |
| `guest/qmp-host-timing.jsonl` | `6d46b1cd030410bf39f024a8a8db7475b0bcd7538088da1d4979f2935b8e11fc` |
| `guest/report.bin` | `412f2d4fe37136c218cc718dca01054c28a69a89ddf9097fa609b30a5a2a4034` |
| `guest/report-latest.bin` | `412f2d4fe37136c218cc718dca01054c28a69a89ddf9097fa609b30a5a2a4034` |
| `guest/diagnostic.bin` | `0fb0b284ab2fbc673220219ae8ef988260055a8f6ee703bdd1843705fa6275d5` |
| `guest/native-runtime.bin` | `f6894b993a0be58ef658f14efb9e0fa5bdb6a9e62254d1933260e0b7f1f339cb` |
| `guest/native-parallel.bin` | `6ae8226b680b3a1153c26b293ba31eae9d2a03f6e3194e3aaeb963b658110eb9` |
| `guest/native-runtime-wait-diagnostic.bin` | `ea21bbf588d06cfb07cebaa11321f98e1dddad05f27788bcc194c9e3f2aa2b94` |
| `guest/native-runtime-admission-diagnostic.bin` | `834a709ba2534ebe3ee1397fd4f7bd288b2acc1d20a08d6c862dcd99b6f04400` |
| `guest/native-child-failure-diagnostic.bin` | `5341e6b2646979a70e57653007a1f310169421ec9bdd9f1a5648f75ade005af1` |
| `guest/failure-irq-timing.bin` | `8ed8fc80e623605ba74f8401ec21a2e07f7fb6ff472e6b08a537ce8c5234a4de` |
| `guest/failure-cpu0-budget-trace.bin` | `30a9dfb32a06e9ea2ade20d144a40aff32c812b6e74ad32c493c82fbf7609084` |
| `guest/failure-startup-wait-trace.bin` | `8419c8e745e9f9b6df66e146f088cb841e0944b9fef4da49dfd6dd92e97d948b` |
| `guest/failure-block-budget-observation.bin` | `f3c9863bc53537f4eb63367ae9b300d94836c26a2d0d5e60af8829a59a462e53` |
