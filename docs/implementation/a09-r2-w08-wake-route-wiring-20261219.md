# A09 R2 W08 wake-route adapter 与受保护资格输入接缝（默认关闭）

日期：2026-12-19。工作树
`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-r2-w08-wake-route-20261219`，
分支 `work/a09-r2-w08-wake-route-20261219`，起点
`fb6e0482db6916b4b799490afd7df9b0ede4b096`，并带有从
`work-a09-int-20261219` 复制的 51 项默认关闭候选改动。未 commit。

> **状态：PARTIAL / CANDIDATE_ONLY / default-off。** G1-IF-01 仍 `NOT_READY`，
> 8 个 gap 仍 `OPEN`；未修改 `docs/design`、`contracts/g1` 或任何正式门状态。
> 默认唤醒路由、`BUSINESS_MASK`、CPU0 拒绝和默认 `Cpu0BudgetLedger` 均未改变；
> 未新增或修改任何中断编号。新增代码全部由非默认 `unified-cpu-pool` 门控。

## 1. 结论与实际边界

本轮把 `WakeRouteTable` 的输入接到了 A09-02 eligibility 模型的
**model-minted verdict**（`EligibilityCpu::authorize` 的返回）上，并补上
`EligibilityObservation` 的重评估适配和 `signed_business` 的默认关闭接缝：

* 新增纯 host 可测的 route adapter（`crates/kernel-core/src/security/unified_cpu_wake_route_adapter.rs`）：
  从 `EligibilityObservation` + 当前 epochs + 每 CPU request 重新评估，或从
  已由模型 mint 的 `EligibleCpu` verdict 出发，只把通过者交给 `WakeRouteTable::plan`；
  epoch 过期、profile generation 混用、定位符宽度溢出、缺登记/代际不匹配都 fail closed。
* 新增 `kernel/src/.../signed_business/wake_route_candidate.rs` 接缝：
  `protected_settlement_input()` 当前没有受保护来源，返回 `None`；
  `notify_settlement()` 在 `unified-cpu-pool` 下尝试 `settlement_wake_target()`，
  为 `None` 时原样走旧的 `WAKE_TARGETS.target(0)` / SGI11 路线。
* **没有把候选路由真正接到 SGIR 发射**：现有 SGI 使能/校验与 `CPU0` 单消费者
  约束无法在不改同批 S2b/S2c/S2f 语义、或新增 F01 SGI 编号的情况下安全扩展；
  受保护资格输入源在树中也不存在。因此本 lane 是 partial，不是统一 wake route
  已切换。

## 2. 检查到的硬件使能约束（默认路径，未改）

| 位置 | 约束 |
| --- | --- |
| `signed_business.rs:64-66` | `REALTIME_WAKE_IRQ=12`，`SETTLEMENT_WAKE_IRQ=11`；`WAKE_TARGETS: CpuTargets` 是 8 槽、按 slot 存 self-reported GIC target 位的单原子表。 |
| `signed_business.rs:92-106` `register_realtime_wake` | 仍要求 `slot <= BUSINESS_CORES (3)` 且 `cpu::registered_slot()==Some(slot)`；只有 slot 0 使能 SGI11，其他槽只在 `cyxia_business_realtime` 下使能 SGI12；随后 `WAKE_TARGETS.register(slot, gic.local_target_mask())`。 |
| `signed_business.rs:153-162` `realtime_routes` | 固定返回 `[u8; 3]`，即 slot 1..3 的 target；CPU0 target 必须存在，否则 `NotReady`。 |
| `signed_business.rs:165-170` `valid_realtime_wake` | 接收者只能是 slot 1..3 且 `on_signed_cpu(slot)`；发送者 token 的 GIC source bit 必须等于 slot 0 的 target。 |
| `signed_business.rs:172-176` `valid_settlement_wake` | 接收者只能是 `slot == 0 && on_signed_cpu(0)`；发送者 source 必须是 slot 1..3 中任一 worker 的 target。 |
| `signed_business.rs:183-196` `notify_settlement` | 只向 `WAKE_TARGETS.target(0)` 发 SGI11；先 `SETTLEMENT_NOTIFY_SEQ.fetch_add(1, Release)` 再 SGIR；只是提示。 |
| `smp.rs:516-535` | SGI11/12 的 IRQ 分支在取 `observe_settlement_wake`/EOI 前调用上述 `valid_*_wake`，不合法直接 fatal。 |
| `smp.rs:801, 963` | CPU0 与每个 secondary 在 ONLINE 前都调用 `register_realtime_wake(gic(), slot)`，使能掩码与 target 登记属于启动硬约束。 |
| `task_services/stop_requests.rs:13`、`tlb_requests.rs:13`、`panic_stop.rs:25` | SGI13/14/15 已有固定 owner；各自使用 `CPUS=4` lane 表/`CpuTargets`、`READY` 位图和 slot 掩码。SGI0 仍是 `domain_platform/ipi.rs` 的 domain wake。 |

因此现有可用的 SGI 是 0、11、12、13、14、15，归属全部已定，没有可不登记
新占用的 F01 编号；F01 要求中断编号/分组/优先级属于其唯一所有者。更关键的是：

1. **使能不一致**：SGI11 只在 slot 0 使能，SGI12 只在 worker 槽使能；给任意
   eligible CPU 发当前编号，会落在未使能的接口（丢失）或命中
   `valid_settlement_wake`/`valid_realtime_wake` 的 fatal 分支。把任一现有编号
   改成"任意 eligible CPU 都可收发"会同时改动默认路由与接收校验，属于 S2b/S2c/S2f
   的同批工作（以及 G1-IF-01 的冻结），本 lane 不能单边做。
2. **SGI11 settlement 是 CPU0 单写者/单消费者的可靠唤醒协议**：
   `SETTLEMENT_NOTIFY_SEQ` / `SETTLEMENT_WAKE_OBSERVED` / `SETTLEMENT_WAIT_*` 仍由
   CPU0 单写；`settlement::recover` 仍要求 `registered_slot()==Some(0)`。在任意
   eligible CPU 可消费 mailbox 的 S2f 落地前，把 hint 路由到任意集合会破坏协议。
3. **`WAKE_TARGETS` 是 slot 索引的 `CpuTargets`，不是 CPU 身份/代际表**。
   `WakeRouteTable` 要的是 `cyxia_contracts::CpuId` + `cpu_generation` + 每 CPU
   的 GIC target 行；当前没有把 slot→`CpuId`/generation 的生产映射接入
   （`CpuSlotTable` 只有候选模型，未接生产），不能把 slot 或 `1<<slot` 当 locator。
4. **没有受保护资格输入源**：`unified_cpu_observation::OBSERVATION_GAPS` 的 6 项
   （无 protected CPU inventory、无权威 qualification、无 frozen capability
   catalogue、无 coherent epochs、无 placement policy source、模型缺少 A09-01
   predicates）仍 OPEN；`CpuLayout` 只有 dense mask 与 generation，没有 per-CPU
   generation/health/admission，不能制造 `UnifiedCpuRecord`。把 `BUSINESS_MASK` /
   `WAKE_TARGETS` / slot 位当 eligibility 会违反"hint 不是授权/停止证明"。

## 3. 本次改动

### 3.1 route adapter（`crates/kernel-core/src/security/unified_cpu_wake_route_adapter.rs`）

仍为 `#![forbid(unsafe_code)]` 纯模型，由 `security/mod.rs` 的
`#[cfg(feature = "unified-cpu-pool")]` 导出：

* `WakeRouteAdapterError`：`StaleObservation(field)`、`LocatorOutOfRange(u32)`、
  `TooManyEligible`、`TooManyRequests`、`UnsupportedEligibilityVersion`、
  `MixedProfileGeneration`、`Route(WakeRouteError)`；均为 fail-closed 拒绝，
  不是授权/回执/停止事实。
* `wake_cpu_from_eligible(verdict: EligibleCpu) -> Result<WakeEligibleCpu, ...>`：
  受保护输入接缝。`EligibleCpu` 的字段私有且没有公开构造器，只能由
  `UnifiedCpuProfile::authorize` / `EligibilityObservation::authorize` 产出；
  校验模型 schema version，把 32-bit eligibility locator 用 `u16::try_from`
  校验到 wake route 的 16-bit `cyxia_contracts::CpuId`，超界返回
  `LocatorOutOfRange`，绝不截断。
* `plan_from_eligible(table, kind, &[EligibleCpu], audience)`：只接受同一
  `profile_generation` 的模型 verdict；调用原 `WakeRouteTable::plan` 的
  全部规则（eligible 非空、登记 generation 必须等于 verdict 的
  `cpu_generation`、缺任一登记拒绝整条路由、target 必须来自自报单 bit 行）。
* `plan_from_observation(table, kind, &observation, current_epochs, &requests, audience)`：
  先校验 topology/config/snapshot epoch 与观测快照一致（任一变化返回
  `StaleObservation`，不返回旧 allow），再逐 request 调用
  `EligibilityObservation::authorize`（每次重评估、不缓存）；被模型拒绝的
  CPU 只是不属于 eligible 集合，绝不扩大 audience（显式子集点名它会在 route
  模型返回 `RecipientNotEligible`）；没有任何 admitted verdict 时返回
  `Route(EmptyEligibleSet)` 而不是广播。`MAX_WAKE_TARGETS` 之外的 request/
  verdict 直接拒绝。
* 输出仍是 `WakeHintPlan`（kind、opaque recipients、target_mask），没有 token、
  grant、budget、dispatch、receipt、completion 或 stop-proof 字段；不调用
  `send_sgi`，不访问 GIC，不写原子状态。

### 3.2 `signed_business` 的默认关闭接缝

* `kernel/Cargo.toml`：默认关闭的 `unified-cpu-pool` 现在显式联动
  `cyxia-kernel-core/unified-cpu-pool`（仍不在 `default` 中）。
* `kernel/src/arch/aarch64/production/signed_business/wake_route_candidate.rs`（新，
  仅 `#[cfg(feature = "unified-cpu-pool")]` 编译）：
  - `ProtectedSettlementWakeInput` 捆绑一份 coherent observation、当前
    epochs、每 CPU request 与 hardware target registration；没有从
    `CpuLayout`/`BUSINESS_MASK`/`WAKE_TARGETS`/slot 位推理出记录的构造。
  - `protected_settlement_input()` 是留给未来 G1-IF-01 受保护 observation
    owner 的接缝；本树没有该来源，函数**恒返回 `None`**（fail closed）。
  - `settlement_wake_target()`：要求当前执行 CPU 是已登记的 worker sender
    （`1..=BUSINESS_CORES`，保持旧 `valid_settlement_wake` 能接受）；用
    `WakeRouteTable::new(UNIFIED_CPU_WAKE_ROUTE_VERSION, input.registrations)`
    建表后调用 `plan_from_observation(..., WakeNoticeKind::SettlementHint,
    ..., WakeAudience::AllEligible)`；只有 `recipient_count()==1` 且 target 恰好
    等于 `WAKE_TARGETS.target(0)`（SGI11 已使能的唯一 settlement consumer）
    才返回 target。其他计划会被当前硬件静音或触发 fatal，一律拒绝。
  - 不分配/重编号 SGI，不调用 `send_sgi`，不改 `valid_*_wake`。
* `signed_business.rs:224-225`：新模块仅在 feature 下声明。
* `signed_business.rs:183-196` `notify_settlement`：feature 下先算
  `candidate_target`；原有 `let target = WAKE_TARGETS.target(0)...` 与原
  `send_sgi(SETTLEMENT_WAKE_IRQ, target)` **逐字保留**，候选为 `Some` 时仅在
  `#[cfg]` 行后 shadow target，`None` 时走原路线。序列递增、SGIR 位置、
  `SETTLEMENT_NOTIFY_SEQ` 语义不变；wake 仍只是 hint。

### 3.3 测试与 tripwire

* 新增 `crates/kernel-core/tests/v0303_unified_cpu_wake_route_adapter.rs`
  （`#![cfg(feature = "unified-cpu-pool")]`，7 个 host tests）：观察值只选合格
  记录并路由；旧 epoch 三字段分别拒绝；错误/未知 CPU generation 不变成
  eligible；登记 generation 不匹配/缺登记拒绝；32-bit locator 溢出拒绝不截断；
  不同 profile generation verdict 拒绝；request/verdict 上限与空输入拒绝。
* 新 `tests/host/test_a09_r2_w08_wake_route_wiring.py`（6 个静态测试）：feature
  默认关闭、adapter 纯函数边界与 `EligibleCpu` 唯一构造、seam 恒 None 且不读取
  mask/slot、固定 SGI11/12/15 与 receiver/sender 约束仍在、旧 notify 行逐字保留、
  adapter 测试 feature gating。
* 更新 `tests/host/test_a09_impl_08_wake_route.py`：原先"候选模块不得被任何
  生产文件引用"的断言改为"只有 W08 adapter 与 feature-gated seam 可以引用，且
  所有引用都在 `#[cfg(feature = \"unified-cpu-pool\")]` 后"；其余旧 SGI/slot
  tripwire 断言不变。
* 更新 `tests/host/test_signed_scheduler_settlement.py` 对 kernel feature 行的
  唯一字面断言（`unified-cpu-pool = []` -> `["cyxia-kernel-core/unified-cpu-pool"]`）；
  默认关闭断言仍保留。

## 4. 实际运行的窄验证（工作树内 `git cyx-run`）

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `cargo test -p cyxia-kernel-core --features unified-cpu-pool --test v0303_unified_cpu_wake_route --test v0303_unified_cpu_wake_route_adapter --locked --offline` | 0 | 9 + 7 passed |
| `cargo check -p cyxia-kernel-core --locked --offline` | 0 | 默认构建通过 |
| `cargo check -p cyxia-kernel-core --features unified-cpu-pool --locked --offline` | 0 | 候选编译通过 |
| `CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l09-catalog cargo check -p cyxia-kernel --target aarch64-unknown-none-softfloat --features unified-cpu-pool --locked --offline` | 0 | `cyxia_business_package` 生效，实际编译 `signed_business.rs` 与 seam |
| 同上但去掉 `--features unified-cpu-pool` | 0 | 默认 kernel 构建不变（12 个既有 warning） |
| `python3 -B -m unittest tests.host.test_a09_impl_08_wake_route tests.host.test_a09_r2_w08_wake_route_wiring` | 0 | 12 tests OK |
| `python3 -B -m unittest tests.host.test_signed_scheduler_settlement tests.host.test_a09_impl_10_default_boundary_tripwire` | 0 | 11 Python tests OK + 嵌入 Rust harness 通过 |
| `python3 -B -m unittest tests.host.test_a09_impl_02_cpu_ref_owner tests.host.test_a09_impl_10_unified_acceptance_harness` | 0 | 24 tests OK |
| 三个新 Rust 文件 `rustfmt --edition 2024 --check` | 0 | 格式干净；`signed_business.rs` 整文件现有格式并非 rustfmt-clean，未整文件重排 |
| `git diff --check` | 0 | 无 whitespace 错误 |

**未运行（NOT_RUN）**：QEMU、实体 A53、native signed resident/signed_business
启动、真实 1/2/4 CPU 与 CPU0 业务/settlement 实跑、SGI/IRQ 时序或 PMU 计费、
正式 oracle/TestRegistry、全 workspace、Chromium。未 commit，未改主检出/
其他 worktree、`docs/design` 或 `contracts/g1` 状态。

## 5. 仍未闭合的具体缺口（合并前必须处理）

1. **受保护资格输入源不存在**：`protected_settlement_input()` 必须由未来的
   G1-IF-01 owner 用受保护 live CPU inventory + online/health/admission
   observation + 非零 coherent `topology/config/snapshot` epochs + per-CPU
   generation + 每 CPU self-reported GIC target 行填充；当前恒 `None`。
2. **SGI 使能与接收校验仍是按 slot 分类**：要真正路由到统一 eligible 集合，
   必须同批改 `register_realtime_wake` 的 SGI11/12 使能、`smp.rs` 的 IRQ 分派、
   `valid_settlement_wake`/`valid_realtime_wake` 的 sender/receiver 约束；
   涉及 S2b/S2c/S2f 与 G1-IF-01 冻结。本轮不能只改编号或只改一个常量。
3. **slot↔CpuId↔generation 的生产映射缺失**：`WAKE_TARGETS` 只按 slot 存在，
   `WakeRouteTable` 需要 opaque `CpuId`+generation+target 行；`CpuSlotTable`
   候选尚未接生产，不能用 `1<<slot` 或 slot 充当 CpuId。
4. **SGI11 settlement 仍是 CPU0 单写者/单消费者**：`settlement::recover` 的
   `registered_slot()==Some(0)`、`SETTLEMENT_*` 唯一写者和 `settlement_finish`
   的 `slot-1` 索引都还在；任意 eligible CPU 消费 mailbox 的 S2f 未落地。
5. **当前候选只能回到旧单 target**：`settlement_wake_target()` 为保硬件可服务性
   只接受 worker sender 且 plan 恰为 slot-0 已登记单 target，所以即使将来
   填入受保护输入，也尚未形成"多 eligible 收件人"的实际路由；routing 行为
   需与 S2b/S2c/S2f 同批重做并需 native 证据。
6. 本 lane 只有 host 模型/编译/静态证据，不是 G1/G2/G3/G4/G5 通过，也不是
   wake 交付已切换的证据。
