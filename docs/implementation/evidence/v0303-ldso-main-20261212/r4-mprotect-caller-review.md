# R4 mprotect 首故障与首次 Pending 调用者审查

审查日期：2026-12-12。审查方式：读取固定 CI 原始证据、当前生产源码与固定 SDK ELF；本审查未修改生产源码或测试，未启动 guest 或编译。输入的精确字节数与 SHA-256 见 `inputs.json`，结构化结论见 `summary.json`。

基线提交 `9e0824d4fff38f6d9b1e9da6301a756901fb37e6`，树 `cf18df0b43812c7c9558fe82c1561fa5a24efbe4`。本报告评估的候选改动仅为：`protect_owned` 成功建立 `pending_protect` 后返回 `Err(Again)`，由现有 Linux 包装转换为 `Outcome::Pending`；不在同一次调用中立即 `advance_protect`。没有 pending 的 metadata/count-zero 完成仍直接成功，既有 advance/retire 算法不变。本报告不是修改后的 native 性能验收。

保存输入清单时，实施者已在主树放入上述同一 `protect.rs` 改动；本审查逐字核对其 diff，仅包含 `self.advance_protect()` 改为 `Err(Errno::Again)` 与解释注释。其余 11 个所审源码文件与基线一致。`inputs.json` 同时保留每个文件的当前和基线 SHA-256，以及该候选 diff，避免把修改后源码当作失败样本的原始构建输入。

## 1. 本轮真实边界

原始目录：`/workspace/scratch/a31a9061ea46/runtime_evidence/ci-9e0824d4/artifact/extended-diagnostic`。签名 kernel 位于相邻 `trial/kernel.elf`。这是独立 extended diagnostic，不是把标准 120 秒超时改成通过。

- request 7 的 munmap 已完成：unmap observer 记录两轮，所选最后一轮 213,581 ns，`return_state=completed`、`remaining_pages=0`。
- 最新 syscall 为 226，mprotect 地址 `0x200319c000`，长度 `0x11000`，prot 0；最新 VM request ID 为 8。
- CPU2 首次 worker retirement observer 为 `settlement_failed / Budget`，epoch 仍为 1，finished time 为 164,438,365,216 ns。
- 原始 9 个 diagnostic u64 为 `(2, 1, 2000000, 2786089, 164438365216, 2, 7036, 2784414, 1)`。
- 实际 CPU 2,786,089 ns，预算 2,000,000 ns，超出 786,089 ns。`before_settle - setup = 2,777,378 ns` 覆盖完整 continuation/VM 路径；采样之后至成本结算增加 1,675 ns。没有 protect 子阶段计时。

`linux_process::observe_vm` 把 `Outcome::Complete(_)` 编码成 1，而不是将 Linux 标量返回值写为 1。mprotect 的 native 成功分支返回 `Complete(0)`。此外，本次 226 在透传给 Process 之前，`runtime_syscall` 会先发布 `observe_native_runtime(0x100, 226)`；最终 2/1 不是先前 munmap 的遗留 stage。

因此 native VM 已把此次操作报告为完成。`Process::resume` 随后恢复原 Context、写 x0=0、清 pending、返回 Runnable；`signed_business` 的 continuation 分支设置 `entered=false` 并直接结算，未在这一轮重新进入 EL0。不能据此声称 ld.so 已经观察到成功返回或执行了下一条指令。

`pending_resumes=9` 是全局累计值；raw 没有进入本轮时的 `accepted` 或 `pending_protect` phase。因此仍不能区分本轮是首次 `protect_owned` 全 preflight→begin→inline advance，还是已有请求的最后一次 advance，也不能将全部 2.777 ms 归到最终八页循环。`dynamic.last_result` 仍是早先 mmap 的返回基址，不是本次 mprotect 的返回寄存器。

## 2. 固定 libc gap：17 个 VA 页，8 个初始文件映射页

固定 libc SHA-256 为 `8ca3645e66bacafe8f1f0d3a1919ec2b1f3931ec99015beec432a88ec5a4704e`，文件长度 `0x1a3188`，页对齐上界 `0x1a4000`，基址 `0x2003000000`，保留窗口长度 `0x1bf000`。

| 相对 libc 基址的范围 | 页数 | 由安装代码重建的初始状态 |
| --- | ---: | --- |
| `[0x19c000, 0x1a4000)` | 8 | 文件页被真实发布，最后一页尾部清零 |
| `[0x1a4000, 0x1ad000)` | 9 | 整页超出 EOF，保持不可访问 |

这张表是固定输入与生产代码重建，不是 raw 逐页快照。依据如下：

1. `runtime_reserve_image` 对 libc 整个窗口设 `Protection::None`；启动 stage 5 只安装 executable 和 loader，不提前安装 libc PT_LOAD。
2. `Work::Map` 对文件页执行 `runtime_install_file_page → runtime_publish_page`，仅返回 true 后推进 cursor 与 `map_calls`。返回 true 前真实执行 `publish_leaf` 并更新 `PageState.mapping`。
3. `offset + cursor >= object_bytes` 时只推进 cursor，跳过安装。初始 linear RO/RX 可以覆盖整文件，但不能让 EOF 后九页获得映射。
4. 固定第二 PT_LOAD 从 `+0x1ad080` 开始；合法后续 RW/BSS 替换不覆盖 gap。普通 fault 在 `Protection::None` 下返回失败，不能默默补匿名页。
5. request 7 的 alignment slack 按固定窗口与加载路径重建为 `[base+0x1bf000, base+0x1cf000)`，与 gap 不相交；raw 的 16 页、零数据页退休与此相符，但 observer 未保存 absolute VA。

request 8 的停止期间，动态 pending 为空；`finish_owner_work` 看到 Linux pending 立即返回。本 feature 没有 group-parallel，是单 Context 路径。未找到除当前 protect 外会在该期间修改 gap PTE 的内部路径；预算失败后的 retirement 是之后的独立阶段。

## 3. 候选分段改动的全部生产调用者

仓库内对 Rust 生产代码完整搜索 `protect_owned(`、`linux_vm(`、`runtime_prepare_replace(` 与 `advance_protect(`。`protect_owned` 只有一个直接调用点：`task_vm/linux.rs::linux_vm_inner` 的 Mprotect 分支。`linux_vm` 有四种生产入口，均已保留合法 Pending。

| 调用者 | Pending 的现有处理 | 原请求与副作用边界 |
| --- | --- | --- |
| `linux_vm_inner::Mprotect` | `Err(Again)` 且有 `pending_protect` 转为 `Ok(Outcome::Pending)` | 下次先检查 pending ID 和完整 operation，再调用 `advance_protect`；不重复进入 fresh prepare/break |
| `linux_process::Process::resume` | 设置 `accepted=true`，返回 Blocked | 原 binding/root/request/call/完整 Context 保留；Complete 才恢复 Context 并清 pending；accepted 后错误仍 fail closed |
| `dynamic_runtime::dynamic_work / Work::Vm` | Pending 或 Again 返回 `Ok(None)`，`dynamic_resume` 保持 Blocked | 保留原 `Work{request,call,brk,reply}` 与 Context；只有 Complete 才更新 brk/placeholder 或生成用户返回值。现有 Work::Vm 构造点是 brk mmap/munmap 与对齐占位 mmap，本次保护改动不会新增对这些调用的影响 |
| `runtime_image::runtime_prepare_replace` → `dynamic_work / Work::Map` | wrapper 原样返回 `linux_vm` Outcome；Pending/Again 在 Map 中立即 `Ok(None)` | `prepared=false`、原 request、cursor 不变；Complete 后才设 prepared=true，并先返回让出；下一轮才安装新文件/BSS 页，故不会在 BBM 未完成时重复发布页 |
| `native_owner::owner_memory` → endpoint | Pending/Again 转为 `Ok(true)`；accept/resume 保留 endpoint Pending 并 Blocked | 已复制 message、原 Context、actor/root/space/session、一次分配的 `vm_key` 全部保留；resume 直接 `owner_execute` 原 key，不再次分配。Complete 才写 message[21] 的确切范围并复制回复 |

**结论：未发现任何生产调用者将这次新增的首次合法 Pending 变成永久错误、遗失原请求或重复首次副作用。**

### 包装、唤醒和 ABI

- 非 parallel 的 `linux_vm` 直接调用 inner。parallel 包装对 Pending/Again 立即返回 Pending，保留 `pending_vm_stop`、execution stop 与原 call；完成后才走既有 `mutation_resume`。候选改动不增加外部 ABI 状态。
- `Group::wake` 对 Linux pending 与 NativeOwner pending 均调用 `wake_retained`。调度 Busy 保留 wake 意图，下次重试。
- `dynamic_wake_ready` 对 Work::Vm、`Work::Map{prepared:false}` 不等待 FILE readiness，直接允许本地 continuation；不会因为新 Pending 永久睡眠。
- Chromium `ports/chromium/native/native_owner.cc::Call/Memory` 使用既有 Linux ioctl。合法 native Pending 留在内核，不提前恢复 EL0，所以不会作为新增用户 errno 交给 C++ adapter。最终回复仍校验原 request、operation 与 session。
- native ABI3 的 `native_syscall` VM 分支是 reserve/map/unmap，不调用 `protect_owned` 或 Linux mprotect。本候选不要求 native ABI3 新增 Pending 协议。

### 退役保持原逻辑

`task_vm.rs::try_retire_inner` 设置 retiring 后仍调用同一个 `advance_protect()`，保留现有 pending、ACK、transition/pin 收尾；已完成的 Auth/Stale 拒绝只有在 pending 已空时才允许继续退役。候选没有修改这个函数、advance 或 deadline 参数，不能复用过期用户 deadline 饿死退役。

## 4. 需要保留的验证边界

这是 source/caller review，不是新行为测试或 native pass。本次未运行测试；测试实现由另一工作线负责。

- 真实 production-block RED/GREEN 应覆盖 17 VA 页、前八映射/后九 None：fresh begin 必须保留真实 custody 后 Pending；旧 inline 完成行为应被反例检测。count-zero/no-mapping 分支仍 Complete。
- 各次 Pending 保留 ID/call/fence/pins/tickets；不提前恢复 Context/EL0，不重复 break，不提前发布全范围最终权限。
- 缺失/错 generation ACK、make 前 epoch 关闭、后续批次失败、replay 与 retirement 原负控不得弱化。
- 现有 host fixtures 中“首次 mprotect 立即 Complete”或固定轮数假设需要迁移到新阶段；只能更新前置推进与观测位置，保留原最终权限、拒绝与资源断言。
- 当前 fresh deadline 进入 begin 的 metadata/admission，但已有 advance 无 deadline 参数、下一批 begin 使用 u64::MAX；候选仅分开两段工作，不能宣称任何单独段必然低于 2 ms。必须以新 native 样本验证原预算。

## 5. 仍未达成的验收

本次 outer Process state 4、VM live pages 0、reservations 0 是预算失败后 native VM 退役的真实最终发布；它先于 `dynamic_finish_retirement`。动态报告仍 phase 2、stdout 0、fd 4、lease 6、reservation 3，未完成 stage 9 的 FILE/动态资源清理守卫。默认动态 exit_code 0 不是正常退出证据，当前也没有完整 ld.so→libc→main→13-byte stdout→exit→资源归零的成功样本。

## 6. 主要源码位置

所有相对路径基于 `/workspace/scratch/a31a9061ea46/CyxiaOS`。

- `kernel/src/arch/aarch64/production/signed_business/task_services/linux_process.rs`：observe_vm、syscall、resume、vm_retired、finish_retirement。
- `kernel/src/arch/aarch64/production/signed_business/task_vm/linux.rs`：linux_vm 包装、pending 分支、Mprotect。
- `kernel/src/arch/aarch64/production/signed_business/task_vm/protect.rs`：protect_owned、begin_protect_batch、advance_protect。
- `kernel/src/arch/aarch64/production/signed_business/task_services/dynamic_runtime.rs`：Work::Vm、Work::Map、dynamic_resume、dynamic_wake_ready、dynamic_finish_retirement。
- `kernel/src/arch/aarch64/production/signed_business/task_vm/runtime_image.rs`：runtime_reserve_image、runtime_install_file_page、runtime_prepare_replace、runtime_publish_page。
- `kernel/src/arch/aarch64/production/signed_business/task_services/native_owner.rs`：owner_memory、owner_accept_message、resume_native_owner。
- `kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs`：runtime_syscall、runtime_vm_call。
- `kernel/src/arch/aarch64/production/signed_business/task_services.rs`：wake、finish_owner_work、resume_linux、native_syscall。
- `kernel/src/arch/aarch64/production/signed_business/task_vm.rs`：fault、try_retire_inner。
- `kernel/src/arch/aarch64/production/signed_business.rs`：paid continuation 与 scheduler settlement。
- `ports/chromium/native/native_owner.cc`：Call、NativeJitOwner::Memory。
