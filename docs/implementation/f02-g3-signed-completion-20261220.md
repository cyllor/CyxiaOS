# F02 G3 签名根任务的独立完成供给

基线为 `1508a7a9`。本项覆盖原生普通 ABI3、移动根任务和 RT_SOFT。完整验收仍以[缺口清单 G3](f02-gap-register-20261219.md)为准。

## 调用与计费

1. [业务包构建](../../kernel/build/business_package.rs)对单独签名、无任务服务、FILE 与网络所有者的普通根任务启用 `cyxia_completion_supply`。冷构建传入 `CYXIA_COMPLETION_SUPPLY=0` 可回到原结算路径。混合部署保留原路径，强制开启会被拒绝。实验特性 `unified-cpu-pool` 缺少受保护资格来源时保留原派发额度与原路径。
2. [root_turn 和 worker](../../kernel/src/arch/aarch64/production/signed_business.rs)在同一调度锁下调用 [completion_supply::dispatch](../../kernel/src/arch/aarch64/production/signed_business/completion_supply.rs)。当前签名配置把每窗 90 ms 中的 1 ms 留给完成服务。单次预付 250 µs，与现有 Recovery 轮次等额。已签 RT 作业预算不变，超出剩余 89 ms 的合同不能准入。物理余量、控制额度或下一次 RT 事件前的时间不足时，推迟新工作。选择后未交付的短片在原锁下核实未进入，撤销两笔预留。
3. 经实际返回或确认未进入后，原 CPU 将原始派发、预付凭证、停止时刻及业务 PMU 测量交给 [settlement::submit](../../kernel/src/arch/aarch64/production/signed_business/settlement.rs)。一次取锁成功便执行 `apply_local`。该路径依次调用 `confirm_dispatch_stopped`、`begin_completion`、`settle_dispatch`、`complete_completion`，分别扣除业务和服务测量。CPU0 的 `finish_cpu0_turn` 从外层协调区间一次扣掉两段实耗。
4. 锁竞争时冻结原请求并发布到既有独立邮箱。[settle_pending_business](../../kernel/src/arch/aarch64/production/signed_resident.rs)先取得真实 Recovery 额度，再由 `recover_current` 领取请求。核实原派发及停止事实后，只释放未启动的本地服务预付，原业务仍按实耗入账。只有 Recovery 结算后才交付邮箱回执。
5. [调度器](../../crates/prototype/src/domains/tasks/scheduler.rs)保持停止事实不可变。缺失停止依据、缺失执行耗时、服务读数为零或倒退时保留对应责任。已测超额完整收费并隔离。RT 作业只扣业务实耗，成功退出与周期 Sleep 要等到完成服务回执，不能用更早的业务停止时刻追认。错过截止期会关闭合同。

## 可复查测试

旧实现运行新增的 RT 共存用例时，`supply_rt_boundary` 有 5 项、`stopped_completion_supply` 有 1 项命中 `Unsupported`。修复后下列第一组 80 项、第二组 129 项通过，第三组 22 个 Python 测试方法通过。第三组实编原生适配器和邮箱，使用宿主时钟样本。1、2、4 CPU 错相释放、用尽作业预算后的独立服务、迟到和缺失凭证、并发邮箱争用、撤回、重放、跨窗与迁移债务均有覆盖。

```sh
git cyx-run cargo test --locked --offline --target-dir "$T/target" -p cyxia-prototype \
  --test supply_rt_boundary --test stopped_completion_supply --test completion_supply_wiring \
  --test cpu_pool_exchange --test f02_pool_budget --test completion_window_boundaries \
  --test supply_migration_debt --test f02_scheduling_profile_behavior \
  --test f02_scheduling_profile_validation --test group_scheduling_observation --no-fail-fast
git cyx-run cargo test --locked --offline --target-dir "$T/target" -p cyxia-prototype \
  --test domain_tasks --test realtime_scheduler
git cyx-run python3 -B -m unittest tests.host.test_f02_completion_supply_native \
  tests.host.test_a09_r2_w09_completion_unified tests.host.test_signed_worker_dispatch \
  tests.host.test_signed_scheduler_settlement tests.host.test_realtime_worker_settlement
```

`T` 指本次独立临时目录 `tmp/f02-g3-g8-1508a7a9/g3`，位于版本工作区。宿主记录保存在 `red.log`、`green-final.log`、`rt-reg.log` 和 `native-final.log`。

AArch64 另对 RT 冷 OFF 且显式关闭完成预付、移动根冷 OFF 且显式开启完成预付两种配置执行 `cargo check`，均通过。原生适配器追加连续用完整个服务留量、无回退和下窗补充测试，配套两个宿主套件的 4 个 Python 方法再次通过。

## 签名原生路径的四核冷启动

在共享树继续编辑前冻结本项产品文件及当时的 G7 亲和性裁剪。独立快照的 `trial1/source.json` 记录基线、状态与各输入摘要，文件 SHA-256 为 `a1e9881c5450eeb9ab8a0a83a1cf21e506b8992844276961b0fc0d726f7a4199`。该诊断不覆盖随后变动的集成树。

临时目录中的 `qemu.py` 分别调用 [RT_SOFT 验证器](../../tools/verify_v0303_realtime_default.py)和[CPU 池验证器](../../tools/verify_v0303_cpu_pool.py)。五组各自准备一次性测试签名目录和磁盘，每组的预签名与签名构建均核实 `cyxia_completion_supply` 开启，迁移样本另核实 `cyxia_mobile_roots`。两轮执行使用相同的已签内核，每次从独立磁盘冷启动。原始 UART、QMP、EL0 探针和结果保存在 `trial1/<用例>/capture` 与 `trial1/<用例>/diagnostic`。脚本退出码只说明采集过程结束，判定读取每组 `run.json`。

参考 QEMU 的 SHA-256 为 `94f258d4beff561841bf15bf344e375db7355395702100cb83448d609435fae9`。五组均实际启动且 QEMU 正常退出，原始结果均为 **FAIL**。每次 QMP 的四个 vCPU 索引互异，但宿主线程号全部相同，命中 `duplicate CPU or shared MTTCG thread`。保留全部原始失败。另行使用 Darwin 诊断 QEMU，SHA-256 为 `e8106fb5ddf50581f945235add2e08804de7d6fcb095cfb76d23e81240fae065`。

| 签名样本 | 内核 SHA-256 前 16 位 | Darwin 诊断及回放 |
| --- | --- | --- |
| periodic-off | `4adcdb0952f6d548` | PASS，完成 4 个周期作业 |
| budget-off | `51181654dcf648c9` | FAIL，RT 停后两次 GENERAL 进度采样相同 |
| cpu0-rt | `159fea10d991470a` | PASS，CPU0 完成 3 个周期作业 |
| migration | `a4ff7200349b8fa2` | PASS，4 个根任务最终执行掩码均为 15，各观察到 7、10、8、5 次迁移 |
| periodic-on | `ab2b2f0a8bef2ac1` | PASS，完成 3 个周期作业 |

首次 Darwin 预算样本的 `RT_STOP` 原因为 7，业务实耗 27,139,497 ns，取消尾片 2,860,503 ns，合计恰为合同的 30 ms。停后两次进度均为 `(365, 21, 832)`，未满足两项普通工作继续推进的判据。参考 QEMU 相同内核的停后进度为 `(587, 21, 531)` 与 `(760, 21, 664)`，拓扑门仍失败。

## 预算样本复测与隔离原因

两个快照均有 3,195 个构建输入。第一份以 `1508a7a955540b52eb1d7f7c820678156295eb67` 为基线，覆盖原型 `scheduler.rs` 及其 `completion_supply.rs`、`realtime.rs`，内核 `build.rs`、`build/business_package.rs`、`signed_business.rs` 与其下 `completion_supply.rs`、`settlement.rs`、`realtime.rs`、`pool.rs`、`pool/affinity.rs`。第二份 `trial2` 的产品输入只改原生 `completion_supply.rs` 一个常量，把每窗预留改为 4 ms，业务上限相应降到 86 ms。此对照只存在于临时目录。其 `source.json` 的 SHA-256 为 `457b59d934a3f7f7ba1b49e876b306de91cef2386996dc41a121123cd7e48e1b`。

在 Darwin 诊断机上按 1 ms、4 ms 交错冷启动各 3 次。每次冻结 EL0 样本后、最终拓扑查询前，另读 4 个 CPU 的调度账、调度器索引、延期标量和锁。原始 QMP 含全部命令，按原判据判定，所有通过样本均经独立回放。记录位于 `trial{1,2}/budget-off/replicate-{1,2,3}/`。

| 轮次 | 1 ms 初始配置，镜像 `51181654dcf648c9` | 4 ms 对照，镜像 `300f4644c3d07ebe` |
| --- | --- | --- |
| 1 | FAIL，(113,17,107) → (113,17,107) | PASS，(530,18,455) → (674,18,573) |
| 2 | PASS，(558,17,481) → (694,17,603) | PASS，(528,17,424) → (662,17,545) |
| 3 | PASS，(597,18,541) → (732,18,641) | PASS，(556,18,442) → (691,18,558) |

复测首轮失败触发 `GENERAL tasks did not continue executing`。用冻结代码交叉编译 AArch64 的 `size_of!`、`offset_of!`，核对 ELF 中 Scheduler 长度 71,584 字节。CPU 数组偏移 20,352，步长 528，`recovery_after` 在每项偏移 520。该轮 `cpus.bin` 的 SHA-256 为 `375ccb3bf40055a7f1dd608040b5953c644fa7686d97ef48da2216e2c2ab55d1`。

| CPU | 窗口 | 物理累计 ns | 服务累计 ns | 隔离代次 | 最早恢复 ns |
| --- | --- | --- | --- | --- | --- |
| 1 | 108 | 21,953,534 | 57,123 | 1 | 10,849,830,992 |
| 3 | 108 | 21,324,991 | 68,920 | 1 | 10,849,996,992 |

两核的 `home_slots` 为 0，未结清业务和服务位图、调度锁与延期标量均为 0。两次恢复时刻都落在窗口 108 内。调度器的完成服务、控制费用或业务跨窗失败均把恢复点向上对齐至窗口边界。只有同窗业务在 `settle_dispatch` 命中 `actual_ns > reserved_ns` 才能留下这种非边界值。该配置下原生普通根预付 2 × 2 ms，短片在交付前撤销，所以这次复现表明两个普通根执行超出 4 ms 后被隔离。服务累计仍分别小于单次 250 µs 预付。

业务 PMU 区间从尝试一次普通调度锁之前开始，覆盖设置、进入与返回，在 `settlement::submit` 前封存。实际本地服务从成功取得结算锁后另取 PMU 样本。若锁竞争，停后等待由付费邮箱处理。EL0 计时器最多申请 1 ms，触发后仍需等待 IRQ、保存上下文和实际返回。墙钟延迟本身不折算为 PMU 实耗，跨窗只按实测数保守结转。未逐段观察设置、实际执行与 IRQ 延迟，无法进一步断定哪一段导致这次超额。首次 Darwin 失败没有这组冻结账，也无法据复测推断首轮原因。

新增真实适配器宿主测试覆盖延后取锁、跨窗抢占与业务和服务的不同恢复边界。最终 15 个 Rust 用例通过，见 `quarantine-host.log`。另以 `unified-cpu-pool` 运行 `supply_rt_boundary` 和 `unified_completion_supply` 共 10 项通过，见 `unified.log`。

保留原 1 ms 预留、4 ms 执行预算、计时器和隔离规则。4 ms 留量样本无法证明扩大预留能修复业务超额，且会额外占用 3 ms 普通额度。原生 1、2 CPU 未验证，参考四核拓扑门失败，预算样本仍有间歇性失败。G3 保持待验，未获得硬件或严格实时资格。
