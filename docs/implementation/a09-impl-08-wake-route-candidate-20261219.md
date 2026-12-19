# A09-08 唤醒路由统一资格候选（A09-07 S2d）

日期：2026-12-19。工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-08-wake-route-20261219`，
分支 `work/a09-impl-08-wake-route-20261219`，起点
`fb6e0482db6916b4b799490afd7df9b0ede4b096`。

> **状态：PARTIAL / NATIVE_BLOCKED。** 本轮只新增默认关闭的纯 route model 和
> host/编译测试；默认路径没有行为变化，没有生产调用者。没有修改 `docs/design` 或
> `contracts/g1` 的状态，没有 commit。G1-IF-01 仍是 `NOT_READY`，8 个 gap 仍为
> `OPEN`；本文不是 G1 通过，也不是原生/验收证据。

## 1. 结论

- 实现了默认关闭的纯模型
  `crates/kernel-core/src/security/unified_cpu_wake_route.rs`：输入已经评估好的
  eligible CPU 集合（`CpuId` 不透明定位符，支持 `CpuId(0)` 与稀疏 ID）和每 CPU
  自报的 GICv2 target 位，输出 `WakeHintPlan`（仅通知类别、接收者、硬件 target 位联合）。
- 该模型明确**只是提示**：没有 token/grant/dispatch/budget/receipt，不把唤醒、SGI 发送或
  IRQ 消费变成进入/返回/完成/停止证明。五个通知类别使用同一套 eligibility 规则，没有
  control/business CPU 分类，也不按 CPU 编号决定角色。
- `signed_business.rs` 的 `WAKE_TARGETS`、`realtime_routes`、`register_realtime_wake`、
  `valid_realtime_wake`、`valid_settlement_wake`、`notify_settlement`、SGI11/12 及
  SGI13/14/15 全部保持原样；`unified-cpu-pool` 默认关闭且无生产引用。
- **把模型接到实际中断控制器/SGIR 仍是 blocked**：固定 SGI 编号与其槽位分类启用/校验
  是跨模块现状，且 settlement wake 有 CPU0 单写者/单消费者假设；不属于本轮可单独改变的边界
  （详见 §4）。因此本 lane 不能宣称统一 wake route 已接入。

## 2. 检查到的现状（默认路径，未改）

| 位置 | 现状 |
| --- | --- |
| `signed_business.rs` `WAKE_TARGETS` | 单个 `cyxia_driver_gicv2::CpuTargets`（slot 0..7 → 单 bit target）。`CpuTargets::register` 拒绝 slot≥8、非单 bit、重复 target/slot。 |
| `register_realtime_wake(gic, slot)` | 要求 `slot <= BUSINESS_CORES`（3）且 `cpu::registered_slot()==Some(slot)`；slot 0 使能 SGI11，其他 slot（仅 realtime 特性）使能 SGI12；然后登记 target。 |
| `realtime_routes()` | 要求 exception admission 未关闭且 CPU0 route 存在；返回 `[u8; BUSINESS_CORES]`，即 slot 1..3 的 target；缺任一登记则 `NotReady`。 |
| `valid_realtime_wake(slot, token)` | 接收者必须是 slot 1..3、`on_signed_cpu(slot)`，发送者必须是 CPU0 的 target。 |
| `valid_settlement_wake(slot, token)` | 接收者必须是 slot 0、`on_signed_cpu(0)`，发送者是 slot 1..3 任一 target。 |
| `notify_settlement()` | 只向 `WAKE_TARGETS.target(0)` 发 SGI11，`SETTLEMENT_NOTIFY_SEQ` 递增；`SETTLEMENT_*` 观测/等待词是 CPU0 单写者。 |
| `smp.rs` 注册/派发 | CPU0/slot 入参调用 `register_realtime_wake`；IRQ 分支按 `SETTLEMENT_WAKE_IRQ`/`REALTIME_WAKE_IRQ` 区分并做上述校验。 |
| SGI13/SGI14 | `task_services/stop_requests.rs`、`tlb_requests.rs`：`CPUS=4` 的 lane 表 + `TARGETS: CpuTargets`，`READY` 位图，`target_mask(remote)` 发 SGI13/14；中断仅提示目标 CPU 服务，完成来自各目标自己的回执。 |
| SGI15 | `panic_stop.rs`：`CPU_CAPACITY=4`、`STOP_SGI=15`，`TARGETS.target_mask(expected & !(1<<slot))`。 |

这些是必须在同批（A09-07 S2b/S2c/S2f）改动的固定假设，本轮没有动它们。

## 3. 候选模型（默认关闭）

文件：`crates/kernel-core/src/security/unified_cpu_wake_route.rs`，由
`crates/kernel-core/Cargo.toml` 新增的非默认特性 `unified-cpu-pool = ["v0303-realtime"]` 门控，
`security/mod.rs` 用 `#[cfg(feature = "unified-cpu-pool")]` 导出。

- 输入 `WakeRouteTable::new(version, &[WakeTargetRegistration])` 校验：单一支持版本、
  最多 8 个 target、每行 `cpu_generation != 0`、target 必须恰为 1 bit、CPU 与 target 均不重复。
- `plan(kind, &[WakeEligibleCpu], WakeAudience)` 的 eligible 集合必须非空且 CPU 不重复，
  每个 eligible CPU 必须有匹配 `cpu_generation` 的登记行；**缺少任何一个登记行会拒绝整条路由**，
  不会静默漏掉某个合格 CPU，也不会回退广播。
- `WakeAudience::{AllEligible, AllEligibleExcept(CpuId), EligibleSubset(&[CpuId])}` 都只从
  eligible 集合选择；显式子集含非 eligible 项会被拒绝。`AllEligibleExcept` 的 sender
  不必自身 eligible（保留旧 RT wake 中 CPU0 作为发送者而不在 3 个业务槽的情况）。
- 输出 `WakeHintPlan` 只有 `kind()`、`target_mask()`、`recipient_count()`、
  `recipient(index)`、`recipients()`、`includes()`；接收者顺序确定（eligible 顺序），
  target 完全来自登记行，绝不使用 `1 << cpu_id`。
- 没有分配、重映射或改中断控制器编号；没有 `unsafe`、原子状态、MMIO、`send_sgi`、预算或
  回执 API。默认构建完全没有编译这个模块。

## 4. 为什么原生接入仍是 blocked（精确阻断）

1. **固定 SGI 编号与按槽位分类的中断接线。** SGI0/11/12/13/14/15 的编号和默认
   `smp.rs` 分支被现有代码、panic_stop 与平台 path 共同占用；SGI11 只有 slot0 使能，
   SGI12 只有非 0 槽使能，`valid_*_wake` 按 1..=3 / slot0 校验发送者与接收者。统一资格
   要求任一 eligible CPU 都可能是发送者或接收者（例如 CPU0 作为业务/消费者），必须同一批改
   `register_realtime_wake` 的使能分支、`smp.rs` 的 IRQ 分类、接收端校验以及 resident/worker
   入口。只改编号不能解决这些假设；而编号本身是跨模块固定分配，本轮不改，也不新增未登记的
   SGI 号。
2. **settlement wake 是 CPU0 单消费者/单写者协议。** `SETTLEMENT_WAKE_OBSERVED`/
   `SETTLEMENT_WAIT_*` 仍是 CPU0 唯一写入，`settlement::recover` 仍要求
   `registered_slot()==Some(0)`，`settlement_finish` 仍有 `slot-1`。在 S2f（任意合格 CPU
   在自有供给下消费 mailbox、并发安全轮转）与 S2b/S2c 落地前，把 SGI11 路由给任意 eligible
   集合会产生多写者/无消费者的不可靠协议，不能做。
3. **生产侧没有统一 eligible 集合/代际的权威来源。** `signed_business` 仍用
   `BUSINESS_MASK`/`on_signed_cpu` 和固定 3 个业务槽；`CpuLayout` 只有 business/healthy
   mask + generation。资格模型/观察层（A09-02/01 方向）尚未接入，G1-IF-01 仍 NOT_READY；
   本轮没有自创并冻结 wire 字段，也没有新增生产调用者。
4. **`WAKE_TARGETS` 是 slot 索引的 `CpuTargets`，不是 CPU 标识表。** 稀疏 ID（如 7/40/65535）
   不能直接索引它或 `realtime_routes` 的 `[u8; 3]`；要等 CPU 对象/槽位模型（S2a）给出显式
   映射。本模型故意用不透明 `CpuId` 查登记行，不把定位符当槽位或 mask 位。

同批（S2b/S2c/S2f、B3/B4）落地并通过相应 G1 复核前，上述接线的任何默认改动都越界；本 lane
保持 `WAKE_TARGETS`、SGI 编号与所有默认路径只读不变。

## 5. 改动文件与验证（均在本工作树运行，经 `git cyx-run`）

- 新增 `crates/kernel-core/src/security/unified_cpu_wake_route.rs`
- 新增 `crates/kernel-core/tests/v0303_unified_cpu_wake_route.rs`
- 新增 `tests/host/test_a09_impl_08_wake_route.py`
- 修改 `crates/kernel-core/Cargo.toml`（仅新增默认关闭 `unified-cpu-pool = ["v0303-realtime"]`）
- 修改 `crates/kernel-core/src/security/mod.rs`（仅 feature 门控的模块导出）
- 新增本文档

| 命令（工作树内） | 退出码 | 结果摘要 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_impl_08_wake_route -v` | 0 | Ran 7 tests, OK：feature 默认关闭/门控、无生产引用、旧常量与函数体、SGI11–15、纯 hint API 边界；静态检查，不是行为验收 |
| `git cyx-run cargo test -p cyxia-kernel-core --features unified-cpu-pool --test v0303_unified_cpu_wake_route --locked --offline` | 0 | 9 passed：CPU0/稀疏 ID/空集/缺登记/重复/版本/生成期/target 位与类别无关/determinism |
| `git cyx-run cargo check -p cyxia-kernel-core --locked --offline` | 0 | 默认 profile 编译不变（该特性未启用） |
| `git cyx-run cargo check -p cyxia-kernel-core --features unified-cpu-pool --locked --offline` | 0 | 候选门控下编译通过 |
| `git cyx-run rustfmt --edition 2024 --check crates/kernel-core/src/security/unified_cpu_wake_route.rs crates/kernel-core/tests/v0303_unified_cpu_wake_route.rs` | 0 | 格式干净 |

**未运行（NOT_RUN）**：QEMU/signed resident/signed_business 原生启动、1/2/4 CPU 与 CPU0 业务
实测、SGI/IRQ 时序或 PMU 计费、独立 oracle、全 workspace 测试、Chromium、实体 A53。
没有改 `docs/design`/`contracts/g1`，没有 commit。
