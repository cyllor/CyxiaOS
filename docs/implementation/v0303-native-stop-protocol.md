# V0.30.3 原生主动停止协议增量

基线：`f6a2f097f7c2cc340db40310a0432a12c4a41562`，继承实际代码 `7aec86a5794fa1e9c80a0307c3f6811c91ac48fb`。日期：2026-12-10。

本切片实现停止请求、目标实际返回和停止回执的独立状态机，并接入已存在的 AArch64 进入/返回路径。现有 `Group` 仍由一个 CPU 独占保管；本切片没有把该 Rust 可变对象交给多个 CPU，也没有建立第二调度器。**多 CPU 同时运行同一地址空间的完整 RuntimeOwner 集成和对应 QEMU 结果仍未完成。**

## 代码路径与不变量

- `crates/kernel-core/src/security/memory/process_owner.rs` 的 `request_stop` 在停止前关闭新进入，保留原请求、真实运行集合和 CPU 代际。`acknowledge_stop` 只能消费 native adapter 已核验的目标回执；通知、在线掩码、超时和发起者自身返回均不形成远端回执。
- `task_services/stop_requests.rs` 为每个不可变 owner 登记提供独立停止请求和每 CPU lane。SGI13 路由使用各 CPU 从 GIC 自己发现的硬件目标位；发送失败保留原 key。它与 SGI14 的 TLB/代码发布请求使用分开的存储和状态。
- `task_vm::Vm::observe_enter` 接入真实 entry lane，`signed_business::enter_tracked` 在 `user::enter_owned_until_retired` 返回、完整 Context/FP/SIMD/TLS 已保存且捕获的 root/ASID 已核验后，调用 `Group::acknowledge_stop_capture` 清除本 CPU lane。IRQ handler 在这之前看到 running lane 时不会写停止 ACK。
- 无运行 lane 的历史目标也必须在该目标 CPU 上观察关闭的进入门并执行停止屏障，再写自己的 ACK。IRQ 不借用 `Group`、VM 或页账本，不修改其他 CPU 的 lane。
- entry gate 和 running lane 使用 `SeqCst` 防止“进入方看不见关闭、停止方同时看不见进入”的 store-buffering 漏洞；其它发布和回执使用明确的 Release/Acquire。尚未执行正式弱内存模型检查，不能据此宣称 MODEL_CHECK PASS。
- `freeze_after_stop` 无开门间隙地转入既有 BBM。停止 ACK 不消除 TLB 债务，TLB ACK 也不消除随后代码发布的独立 ACK 债务。native stop gate 保留到最终 `finish_execution_fence`；尚未发布 invalid PTE 的失败可经 `cancel_stopped_execution_fence` 在全部目标已停后释放。缺回执保持原键和保管义务。

元数据为 16 个 owner、每 owner 4 个 CPU lane 的固定容量，使用真实 `size_of` 纳入现有 native owner 元数据收费。该容量不是浏览器部署规模承诺。

## 本地验证

以下命令在 Rust 1.95.0 上实际执行，属于宿主原码行为和架构 seam 证据：

```bash
RUSTC=/path/to/rustc python -m unittest discover -s tests/host -p test_native_owner_stop.py -v
RUSTC=/path/to/rustc python -m unittest discover -s tests/host -p test_process_vm_owner.py -v
RUSTC=/path/to/rustc python -m unittest discover -s tests/host -p test_chromium_native_vm.py -v
RUSTC=/path/to/rustc python -m unittest discover -s tests/host -p test_chromium_page_tables.py -v
```

| 验证入口 | 本地结果 | 证明范围 |
| --- | --- | --- |
| `test_native_owner_stop.py` | 1 个包装测试通过；实际版本通过，3 个变异版本在预期断言失败 | 实际 native mailbox/registry；两个模拟运行 lane；IRQ 尚未完整返回时无 ACK；捕获 root 错配、CPU 代际错配、未执行 CPU、发送失败、重复与迟到回执 |
| `test_process_vm_owner.py` | 5 个包装测试通过 | 实际 ExecutionSet/BBM/owner registry 与 TLB mailbox；新增异步停止和停止→TLB→发布三类回执隔离 |
| `test_chromium_native_vm.py` | 8 个包装测试通过 | 既有 VM 方法与故障/回收负控回归 |
| `test_chromium_page_tables.py` | 16 个包装测试通过 | 既有实际进入、捕获 root、窗口和页表方法及变异负控回归 |

测试中的 CPU slot、GIC、停止屏障和完整 Context 返回是明确的宿主 seam；它们不能替代 AArch64 多核 Guest 或实体缓存/时序证明。目标构建、最新合并树的 QEMU 结果由集成记录另行绑定。原来 `0x4` 的真实 seen/ACK mask 保留原适用范围，不改写为多核通过。

修复后提交 `b2970e0` 的五组原生 QEMU 用例已通过，见
[实现与原始证据索引](v0303-native-owner-continuations.md)。JIT 与真实 C++ provider
均完成两轮发布，但实际 seen/ACK 仍为 `0x4`；这次结果继续只覆盖 CPU2，不提升
本节所列并行停止的验收范围。

## 设计追踪与尚待接入

本增量为 BR-17 / `BP-T17-04`（并发执行/迁核）、`BP-T17-05`（ACK 缺失/超时/退出）以及 BR-26 / `BP-T26-02`、`BP-T26-04` 提供实现部件和宿主负例。它不提升这些 case 的原生运行状态、BrowserProfile、正式 G0–G5 或生产资格。

完整并行执行仍需把当前永久 `&'static mut Group` 保管重构为唯一 owner 及多个有界执行租约，由原 D01 调度器分别给实际线程授予派发预算，跨核 syscall/返回只交还私有 Context 和原请求，不同时借用 Group。随后须在两个以上实际 CPU 同时运行共享 root 的条件下，证明 SGI13 使每个目标完整返回、缺一个停止回执不能进入 BBM、缺一个发布回执不能恢复 EL0，并保留相应预算、失败和退出证据。不能仅开放 affinity、允许重复 activate 或复制 Group 来达到该目标。
