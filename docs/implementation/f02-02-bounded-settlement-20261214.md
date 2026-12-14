# F02-02：停止后的有界结算与受保护续体

日期：2026-12-14。审核基线：`4cbf7c5a946ab036a4cd0b1545e7dace2f9e500d`。

本项修复正常 `signed_business` 的跨 CPU 结算等待：普通、parallel 和 network 三条返回路径都只尝试一次 Scheduler 门；争用时保留停止后的完整请求，回到 worker 循环，由独立付费的 Recovery 回合推进。原有 `claim_settlement` 无限循环、IRQ-masked WFE 及动态 WFI 重试已删除。

**状态：实现和主机行为验证已完成；原生时间安全验收仍 OPEN。** 固定的一次默认 signed RT 原生运行在业务发布前失败，不能用本次运行证明实际 IRQ-off 区间、结算延迟或 RT 进度。F02-01 的统一 CPU 调度和 F02-03 的退休队列分别跟踪，不由本提交声明关闭。

## 1. 责任、计量与推进方式

执行 CPU 在原生返回检查及已有停止处理完成后，捕获原 `Dispatch`、实际 CPU 消耗、执行结果、是否进入负载、失败状态、Sleep 完成事实和后续诊断所需标量。它随后调用 `settlement::submit`：

- 一次门获取成功，立即调用原 Scheduler/RT 结算适配器，返回回执。
- 获取失败，将请求放入该执行 CPU 的预分配邮箱。调用返回 `None` 的含义是“已保管”，调用方不得重交或再执行负载。
- worker 保留原生命周期 `Gate::Permit`，在循环顶部优先消费完成回执；没有回执则使用现有 `poll_later`，其 secondary idle 路径在等待前恢复 IRQ。没有 Scheduler guard、Group 元数据 guard 或普通互斥锁跨过此等待。保留 Permit 的含义是原任务尚未完成记账，不是再次进入 EL0 的许可。

邮箱按执行槽 `0..4` 预分配，包含 CPU0；不使用“三个根镜像”的 `BUSINESS_CORES` 作为执行槽数量。此容量为当前 AArch64 profile 的内部表示，不声称当前正常业务入口已经支持 CPU0 或任意拓扑。

业务 CPU 消耗只使用执行 CPU 捕获的原值。等待时间、另一个 CPU 的 PMU 计数和恢复工作不会再写入该值。结算 wall time 仍在实际 apply 时读取，因此延迟不会被伪造成早完成；GENERAL 跨窗计费及 RT 作业期限、迟到、隔离、periodic Sleep 仍由原适配器决定。

## 2. 邮箱所有权与恰好一次

`settlement/mailbox.rs` 用固定状态和 acquire/release 发布形成单一所有者：

| 状态 | 所有者和允许的下一步 |
| --- | --- |
| EMPTY → WRITING → PENDING | 一个生产者发布原请求；已有请求时拒绝覆盖。 |
| PENDING → CLAIMED | 一个消费者经一次 CAS 获得不可克隆的 `Claim`。 |
| CLAIMED → APPLIED | 消费该 Claim，保存结算结果和原请求，不能再次 claim。 |
| APPLIED → COMPLETE | 消费不可克隆的 `Applied`，且调用方必须先成功结算独立服务 grant。 |
| COMPLETE → READING → EMPTY | 一个接收者取回回执；之后第二次读取返回空。 |

中途丢失 Claim 或服务 grant 结算失败会保留 CLAIMED/APPLIED，不回到 PENDING，不退还未知占用，不重做结算。全局普通 Scheduler 获取也会避让尚未消费的邮箱，包括已应用但未发布的回执。异常停止不强行解锁或清邮箱。

原 Scheduler 返回错误时，回执保留原错误；它不替代 Scheduler 的活动 grant、隔离或恢复责任。parallel 中原有“先发布整组退休请求，再释放 Scheduler”的顺序仍位于 apply 内。原 worker 的 CPU1/2/3 诊断发布 guard 保留；需要的四个 Scheduler 标量和观察 epoch 在原 apply 门内冻结，回到原 CPU 后发布，不在 CPU0 假冒原 CPU 写诊断。

`settlement_finish.rs` 保留原有成功、失败、进度和退出分支。与 F02-03 的新 generic child retirement mailbox 集成时，child 原退出码的原子发布必须位于 Permit 释放之前；整个可能进入 `retire(!)` 的收尾不能移到 Permit 释放之前，否则会等待自己的未释放许可。该组合交接由 F02-03 集成补丁处理。

## 3. 完成供给与边界

`signed_resident::settle_pending_business` 在普通 Recovery 选举、角色和 console 获得本轮机会之后，向现有 CPU0 Recovery 账本实际申请一个 grant。一次服务最多检查四个固定槽、尝试一次 Scheduler 门并推进一个请求；没有可用额度或 checkpoint 拒绝时保留原请求。

当前服务准入量为 **100 µs CPU / 2 ms wall**。它是独立服务预算，不是 IRQ-off 许可，也不是 WCET、50 µs 契约或端到端延迟的证明。服务实际消耗仍经 `Budget::settle`，成功后才发布 COMPLETE；失败时原 APPLIED 保管不解除。

SEV 只作为提示，不能保证唤醒 WFI。resident 在业务开放或仍有保管记录时使用有限 2 ms 定时轮询，空闲由既有连续计量路径排除，前台开销照常计入 Coordination。未提高原 Coordination/Recovery 总额或放宽任何失败阈值。所有邮箱和轮转游标都计入 `kernel_metadata_charge`。

本项不声称已证明 F12 的 REF-A53-QEMU-4 45/5/50 µs 候选门槛。Scheduler 锁内有限扫描、整个连续 IRQ-off 区间、长期争用供给和实体平台 WCET 仍需按 G1 分别测量和核验。

## 4. RED / GREEN

工具链为 Rust/Cargo 1.95.0。原生编译目标为 `aarch64-unknown-none-softfloat`。

### RED

在原基线实际 `settle_scheduler`/`claim_settlement` 源码上，仅将架构等待 seam 替换为失败断言，预先占有 Scheduler 门。`f02_02_contended_settlement_must_yield_without_waiting` 到达等待点并以 101 退出：

```text
F02-02: cross-CPU wait while worker IRQ is masked
test result: FAILED. 0 passed; 1 failed
```

它复现实际源码选择了禁止的等待分支；主机 seam 本身不测原生 IRQ 时间。原基线自身的旧 settlement suite 在此前正常通过，说明这条 RED 不是构建失败。

### GREEN

```bash
python3 -B -m unittest \
  tests.host.test_signed_scheduler_settlement \
  tests.host.test_signed_worker_dispatch \
  tests.host.test_file_worker_observation_writer \
  tests.host.test_native_arena_recovery

python3 -B -m unittest \
  tests.host.test_signed_scheduler_settlement \
  tests.host.test_realtime_worker_settlement \
  tests.host.test_signed_recovery_admission \
  tests.host.test_signed_runtime_recovery \
  tests.host.test_signed_resident_fence \
  tests.host.test_native_fork_recovery \
  tests.host.test_native_fork_observation \
  tests.host.test_native_fork_supply \
  tests.host.test_native_fork_drain \
  tests.host.test_native_fork_error_observation
```

分别为 **22 个、24 个 Python 测试方法通过**（两组含相同的 settlement 方法，不相加冒充独立用例）。方法内继续编译并执行真实 Rust 源码和原有 mutation 负向控制。新的 settlement 可执行文件有 22 个 Rust 用例，逐例独立进程，终态保管不使用重置 API。

新增行为覆盖包括门争用返回、原 Dispatch 和 Permit 保留、不同 CPU 的计量不混入、重复发布拒绝、重复回执/重放不重复计费、服务结算失败保留 APPLIED、checkpoint/预算耗尽、终态封闭、4 CPU 槽、实际超支隔离、跨窗原账、丢失 Claim、并发消费者/接收者恰好一次和完整元数据尺寸。原 observer/fork/arena 的第一记录、真实退出码和付费恢复顺序负向控制保留。

合法签名 PUBLIC catalog 的编译检查通过：

- 默认 profile：AArch64 release check，及下述原生试验的 unsigned/signed 两次完整 release build。
- `--features v0303-group-parallel-trial`：AArch64 release check。
- `--features v0303-group-parallel-trial,v0303-dynamic-channel-trial`：AArch64 release check，使用与该四对象清单匹配的配置。

## 5. 原生结果与未关闭证据

使用仓库现有 `verify_v0303_realtime_default.py run --case periodic-off`，冻结原 90 秒观察窗、一次运行、原阈值和已验证的 production PMU/CNTPCT QEMU。实际完成 unsigned/signed 构建并启动 Guest，结果 **FAIL**：

```text
V020_SEC_D_BOOT_RECONCILE_REFUSED a=1 b=6 c=0
V020_SIGNED_RESIDENT_COORD_OVERRUN a=2002448 b=10104375872 c=1
V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status
```

该运行未到业务发布/周期进度，不能给本次 completion 路径原生 PASS。修复前同一基线的固定运行也在业务发布前出现 Coordination overrun（`a=2026030 b=20903121952 c=1`），但没有证据证明两次前序故障根因相同，不能据此归因或豁免。

剩余验收应包含真实多核同时返回、持门持续竞争、旧唤醒、持门者异常、停止证明未知，并分别量出锁内工作和完整 IRQ-off 区间。E02-01/E02-02 和 F02-02 的原生时间安全关闭条件保持 OPEN。

## 6. 本地原始证据绑定

原始 host 日志、RED 源码、native source/plan/result、构建日志及完整捕获日志与 probe 已封装为 `evidence/f02-02-20261214/original-evidence.tar.gz`；逐文件摘要见同目录 `manifest.json`。ELF 仅记录摘要，不包含在小型证据包内。以下散列绑定本次原始结果；源身份 JSON 记录了当时未提交工作区的逐文件散列，不能冒充后来合并提交的原生运行。

| 文件 | SHA-256 |
| --- | --- |
| `red.log` | `0396af4519c73efad4b28f1806a598415e67a72bc40445a565ba6db405fcc54e` |
| `final-core.log` | `e66e9fec16b6ad415674d760955c4c442c9fa7f1f5042d27796b119902e778a1` |
| `regressions.log` | `5b2e70b3f7d1b35d5ec687ac3c574b5f84ecced5275281a86dac1282c026daf2` |
| `check-parallel.log` | `67359500637596658f4e9c737401ee5f73d11e59208ce30534c61c0edfc5f53a` |
| `check-dynamic-channel.log` | `21bf1e3d19de9820fc072b5b3f9234260d6b7c1c203a15c6cfbdedf9548eeb41` |
| `plan.json` | `39cc87bf176a5d82d133f7e0f2ec2e1c0860caac9ce41f92311248be4fc59b83` |
| `source.json` | `97470bb226a4b33d827245d5766bc5b8752c79213cb2d432b47e478f2451791b` |
| `result.json` | `b828ae5198ac32836f2644bb043ea9f3ec4b67b39cdd85f286011883fedb7ea1` |
| `periodic-off/capture/run.json` | `f00fbea61fe8782f4a4352e3497d31a2cd5ad58555e1f7ec2170e60c00c5ca5c` |
| `periodic-off/capture/serial.bin` | `471f841224d52e066a824cfaca927ad91d4c281f237077ddd0f9dc07bcd6b0b0` |
| `periodic-off/kernel.elf` | `3ed55fc6fc500e26e9d6a249358c9f1149a878dfd32a15e7206d0f1d5a305d73` |

## 7. 原生启动存储宿主检查的 CI 补充

在集成提交 `a43a40aa1a6e606ac3e1ab97136cbf1403e4e0f5` 上复现
`test_process_vm_owner::test_actual_frozen_startup_storage_contracts` 的两种变体
编译失败：存储检查的 `signed_business` facade 缺少新增的
`SETTLEMENT_METADATA_BYTES`，Rust 报 `E0425`。这是检查器接线遗漏，不能用零值
代替实际常驻结算存储。

该宿主检查现在从生产源码提取 `Origin`、`Request`、`Receipt`、四槽数组、游标
和原有尺寸表达式，并直接编译真实 `settlement/mailbox.rs`。原 `3494` 字节 owner
差分和 `13862` 字节其他固定元数据差分保持；后者独立扣除真实新增结算字节。
512 KiB KernelMetadata 和 4096 字节 BBM 的冻结限制不变。

Rust 1.95.0 下运行
`python3 -B -m unittest tests.host.test_process_vm_owner.ProcessVmOwnerTests.test_actual_frozen_startup_storage_contracts`
通过。实际布局正常通过；原超大 BBM 负向控制和新增漏计结算存储负向控制均编译
成功后在断言处按预期失败。这只补齐真实类型的宿主容量检查，不改变上述原生
运行 FAIL，也不补足 IRQ-off 或停止时序证据。

完整回归 `python3 -B -m unittest tests.host.test_process_vm_owner` 的 5 个 Python
方法通过，继续覆盖原有 BBM 身份/代际与目标 CPU 失效处理负向控制。
