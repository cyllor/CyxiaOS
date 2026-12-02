# CI-004 施工计划：F12 §7.5.3.1 有界原子发布与锁预算（16 动作跨域组合）

目标：实现 16 动作跨域计划的有界原子全组发布——按资源键推导真实锁集合、去重稳定排序、预检≤8 把实际锁且同一 IRQ-off 预算内可完成；合法组合原子成功、非法组合受理前 E_CAPACITY/E_BUDGET 且无部分发布、保留旧合法根；失败全组不发布并退还未用预留。落在 **opt-in 候选路径**（`v0301_candidate`），不改默认 D01 生产路径（F12 §7.5.5 禁止新旧双写同一资源）。

基线：commit 481ad300 · 设计 DRAFT/G1 NOT_READY · 模式：direct（编辑在树，opt-in feature 门控，不提交 git 除非用户要求）。

## 已有积木（复用，不重建）
- `crates/kernel-core/src/v0301_candidate/locks.rs`：`Key{class:Class,id}`、`Class::{Family,Root,Shard(u16),Policy,Task,RunQueue,AddressSpace,PageMeta,EndpointDeviceQueue}`（Ord 先 class 后 id）、`LockSet::preflight(input,overhead_ns,work_ns)`（去重 binary_search、稳定排序、≤MAX_LOCKS_PER_IRQ_OFF=8、overhead≤ACQUISITION_BUDGET_NS=5μs、work≤WORK_BUDGET_NS=45μs，超限 Error::Exhausted；Root/Policy 必须 id==0）。
- `v0301_candidate/versions.rs`：`Snapshot<T>::capture/revalidate`（根+3 片、2 次尝试、版本重验）。
- `control_plane/policy_lock_v0199.rs`：常量 MAX_LOCKS_PER_IRQ_OFF=8、ACQUISITION_BUDGET_NS=5_000、WORK_BUDGET_NS=45_000、IRQ_OFF_BUDGET_NS=50_000、MAX_TRY_INTERVALS=4。
- `control_plane/plan_wire_v2.rs`：Plan v2（≤16 动作、total≤6464）。
- `control_plane::Error`：Invalid/Exhausted/Stale/Conflict/Busy/NotReady 等（映射 ABI：Exhausted→Capacity/Budget）。

## 固定 API（Step 1/2 共同契约，并行依据）

新模块 `crates/kernel-core/src/v0301_candidate/publish.rs`（`#![forbid(unsafe_code)]` 继承 mod.rs；纯有界、无 I/O/分配/锁获取，真实门由回调提供，风格同 versions.rs）：

```rust
pub const MAX_ACTIONS: usize = 16;

#[derive(Clone, Copy)]
pub struct Reservation { pub id: u64, pub kind: u16, pub amount: u64 }

/// 一个动作的发布需求：真实锁键 + 已准备预留 + 目标/代际 + 登记固定依赖。
#[derive(Clone, Copy)]
pub struct Action<'a> {
    pub keys: &'a [Key],            // 该动作所需真实锁（root/family/shard/policy/object/queue）
    pub reservation: Reservation, // PREPARE 已预扣（未授予）预留
    pub target: u64,
    pub target_generation: u64,
    pub dependency: Option<u64>,  // 仅登记固定依赖（D03→D04/D09→D04/D05→D08·D10/D13→D01）；None=独立
}

pub enum Reject { Capacity, Budget, Stale, Conflict, Busy, Expired, Invalid }

/// 推导全组去重排序锁集合并预检≤8+预算。>8 或超预算 → Reject::Capacity/Budget。
pub fn group_lock_set(actions: &[Action], overhead_ns: u64, work_ns: u64)
    -> Result<LockSet, Reject>;

/// 原子全组发布。锁内重验+建根+切根由回调在真实有序锁链内完成；
/// 本编排器保证：预检通过才进入；任一步失败全组不发布、退还未用预留、保留旧根。
/// revalidate：持有序锁链重验 rules/mode/deadline/base_plan_version/依赖授权/对象健康/片容量/准备预留，
///             返回锁外已构建的不可变新根（ opaque u64 根标识 + desired 版本由 commit 分配）。
/// commit：原子切根 + 登记 desired_plan_version，返回新 plan_version。
/// release：失败时按权威记录退还未用预留（回调）。
pub fn publish_group(
    actions: &[Action],
    base_plan_version: u64,
    overhead_ns: u64,
    work_ns: u64,
    revalidate: impl FnOnce(&LockSet) -> Result<u64, Reject>,
    commit: impl FnOnce(u64) -> Result<u64, Reject>,
    release: impl FnOnce(&[Reservation]),
) -> Result<u64, Reject>;
```

语义要点（§7.5.3.1/§7.3）：
- `group_lock_set`：汇集所有 action.keys → `LockSet::preflight`；空/超 MAX_INPUT_KEYS→Invalid；>8 锁或超预算→Capacity/Budget（受理前拒绝，不进入 revalidate）。
- 依赖校验：仅登记固定依赖；必须原子联动的依赖集合不得拆开；独立无依赖动作可独立 APPLY。非法依赖边→Invalid/Conflict。
- `publish_group`：先 group_lock_set 预检；通过后 revalidate（锁内重验，失败→release 未用预留+返回 Reject，旧根保留）；再 commit（原子切根，失败→release+Reject）；成功返回 plan_version。**任一步失败绝不部分发布**。
- base_plan_version 增量合并：未涉及对象保留配置/desired/租期（由 revalidate/commit 回调的真实根实现负责；编排器传递 base）。
- 4 次尝试失败让出：由生产回调层（policy_lock transfer_bounded）负责；编排器单次尝试，Busy→调用方外层重试。

## 步骤与依赖图

- **Step 1（核心，强模型，critical path）**：实现 `publish.rs`（上述 API + 语义）。写域：`crates/kernel-core/src/v0301_candidate/publish.rs` + `mod.rs` 增 `pub mod publish;`。验证：`cargo test -p cyxia-kernel-core --features v0301-candidate publish`（编译+单测）。退出标准：API 编译通过、group_lock_set/publish_group 语义符合、forbid(unsafe_code)。
- **Step 2（测试，可与 Step 1 并行——API 已固定）**：`crates/kernel-core/tests/v0301_publish_group.rs`（host 集成测试，feature v0301-candidate）。覆盖 §7.5.3.1 必需用例：①同片 16 动作合法→原子成功；②跨片可支持依赖组合→成功；③故意>8 锁组合→Capacity/Budget 且 revalidate/commit 零调用（无部分发布）、旧根保留；④撤销/完成与发布竞争（revalidate 返 Stale）→无部分发布+退还预留；⑤commit 失败→全组不发布+退还；⑥合法组合不得用全部拒绝伪装通过（至少一个合法组合成功）；⑦依赖集合不可拆；⑧空/超 16 动作→Invalid。写域：仅该测试文件。验证：`cargo test -p cyxia-kernel-core --features v0301-candidate --test v0301_publish_group`。
- **Step 3（生产接线，依赖 Step 1，最高风险，touches unsafe aarch64）**：把编排器接入 aarch64 opt-in 候选发布路径，revalidate/commit 回调由真实 policy_lock transfer（IRQ-off 计量 45/5/50μs fail-closed）+ 资源账本提供；release 接权威预留退还。门控 opt-in（v0301-sharded-tickets 或新 cfg），不改默认 D01 路径。写域：`kernel/src/arch/aarch64/production/signed_control/`（opt-in 分支）。验证：构建 opt-in + 既有测试不回归。**本步骤在 Step 1 落地、API 稳定后单独执行/复核**。
- **Step 4（复核门）**：对 Step 1–3 diff 跑 `/code-review`（Standards + Spec 两轴并行，Spec=F12 §7.5.3.1/§3.2）；运行 host 测试；确认无 Critical/High。

## 六任务并行分解（用户指定，实际执行）

| 路 | 写域（不相交） | 内容 | 依赖 |
|---|---|---|---|
| Lane 1 | kernel-core `v0301_candidate/publish.rs` + mod.rs 加 `pub mod publish;` | 编排器 group_lock_set/publish_group | 固定 API |
| Lane 2 | kernel-core `tests/v0301_publish_group.rs` | §7.5.3.1 必需测试集 | 针对 Lane1 API（并行编写，落地后编译） |
| Lane 3 | kernel-core `v0301_candidate/action_keys.rs` | Plan v2 动作→真实锁键 Key 推导（有界 KeyList） | 复用 locks.rs Key/Class |
| Lane 4 | kernel-core `v0301_candidate/dependency.rs` | 登记固定依赖图（D03→D04/D09→D04/D05→D08·D10/D13→D01）+ 原子集合不可拆校验 | 独立 |
| Lane 5 | kernel-core `v0301_candidate/reservation.rs` | PREPARE 逐项预留 all-or-nothing + release_unused（inflight 不退） | 独立 |
| Lane 6 | kernel `signed_control/group_publish.rs`（新 opt-in 文件，cfg v0301-sharded-tickets） | 生产接线：编排器+helper→真实 policy_lock transfer（IRQ-off 计量）；不改默认 publish | 针对 Lane1/3/4/5 API（并行 scaffold，落地后编译） |

**mod.rs 收口（协调者）**：Lane 1 自行加 `pub mod publish;`；Lane 3/4/5/6 **不改 mod.rs**，由协调者在各自文件落地后统一加 `pub mod action_keys; pub mod dependency; pub mod reservation;` 与 kernel 侧 opt-in mod 声明，避免并发编辑冲突。

**收口后核验（协调者）**：①统一 mod 声明；②`cargo test -p cyxia-kernel-core --features v0301-candidate`（编排器+helper+测试编译与通过）；③核对 Lane1 编排器与 Lane3/4/5 helper 接口一致、Lane6 接线针对正确 API；④opt-in 构建检查（默认路径不回归）；⑤Step 4 `/code-review` 两轴并行（Spec=F12 §7.5.3.1/§3.2）+ 对抗复核。

并行：Lane 1–6 同时跑（写域不相交，接口已在计划固定）；落地后协调者收口 mod.rs + 编译核验 + 接口对齐 + /code-review。

## 实施结果（2026-12-02，六路完成 + 协调者收口 + /code-review）

**候选/契约层：完成并验证（49 测试绿，默认构建干净）**
- publish.rs 编排器（group_lock_set ≤8锁/预算预检、publish_group 原子全组/失败退还、check_dependencies 结构校验）：9 单测 + 12 集成。
- action_keys.rs（§7.1 域→锁键推导）9 单测；dependency.rs（5 固定边/D14拒绝/D05原子集合不可拆）7 单测；reservation.rs（PREPARE all-or-nothing/release_unused 仅退未用）12 单测。
- mod.rs 挂载 publish/action_keys/dependency/reservation；kernel-core 默认 check 干净，全量候选套件 exit 0。

**生产接线 group_publish.rs：scaffold 已挂载（native.rs cfg 双门控 mod + Cargo.toml v0301-sharded-tickets→v0301-candidate），协调者修复 2 项：**
- 修复 Spec(c)1 真实 bug：publish_once 回调成功后 lookup_mut 可失败 → 原 `rejected.is_none()⇒release_unused` 会错误退还已提交组预留；改为 `published.is_some()` 分支 commit_all+Io（UNKNOWN 不退，§7.2/L132）。
- 加 `const _: () = assert!(MAX_ACTIONS == publish::MAX_ACTIONS)` 防漂移（Standards 异味4）。

**剩余生产缺口（G1 待冻结 + 需签名夹具，非候选层问题）：**
- a1 单一 IRQ-off 区间全有序锁链未实现（现逐 transfer 独立区间持1锁，family/root/shard/对象锁未真正获取）——§7.5.3.1/§3.2 核心生产语义，需真实多锁 IRQ-off 基础设施 + G1 冻结可达锁集合。
- a2 集成点未接：opt-in dispatch 分支、GroupActionFacts 供给、GROUP_PROTECTED_BYTES 保护池计账、take_released 权威退还门、group replay 终态历史。
- a4 revalidate 缺前置 APPLIED/权威所有权/真实占用/片原始容量活体核验（仅结构在场）。
- c3 预算预检用规范上限作声明估计（恒不 Budget），IRQ-off≤50μs 仅逐区间计量 fail-close，无全链实测证据（G4）。
- 旧根回收测试缺失（推迟生产接线）。

**结论**：CI-004 的有界原子发布机制在候选/契约层完整实现并测试验证；生产 opt-in 接线为已修复 bug 的 scaffold，完整 §7.5.3.1 单区间全链语义 + 集成 + 活体核验 + 实测证明属 G1 待冻结/签名夹具后续工作。**不声明 G1 冻结或运行验收 PASS。**

## 剩余任务 a1–a4 并行实施（用户授权，2026-12-02）

a1 可行性评估：现有 policy_lock 是单锁单根 transfer；policy_lock_v0199.rs SCOPE 明确多锁 try_lock/DAIF 强制/4次让出/锁链冻结是 G1 交付物。用户授权在 opt-in 候选下构建（G1 前不声明冻结）。

| 路 | 写域（不相交） | 内容 |
|---|---|---|
| a1-core | kernel-core `v0301_candidate/multi_lock.rs` | 纯有界多锁单区间排序器：IntervalBudget（acquisition≤5μs/work≤45μs/total≤50μs 共享）、acquire_ordered（顺序获取+失败逆序释放）、AttemptLoop（≤4次让出）。host 可测。 |
| a1-prod | kernel `native/multi_lock_interval.rs`（协调者亲自，待 core 落地） | 真实 DAIF 屏蔽多锁获取 unsafe 包装，用 a1-core 排序器+真实锁+物理计数器计量。最高风险。 |
| a2 | kernel `native/group_dispatch.rs`（新 opt-in） | dispatch 入口（VerifiedSpan 拷贝）+GroupActionFacts 受保护登记供给+take_released 权威退还门+group replay 有界终态历史。 |
| a4+c2 | kernel `native/group_publish.rs` revalidate | 活体核验（前置 APPLIED/所有权/真实占用/片容量）+ D04 双前置实校全部登记边。 |
| T | kernel-core `tests/v0301_multi_lock.rs` | a1 排序器测试 + §7.5.3.1 旧根回收语义测试。 |

收口：协调者统一加 mod 声明（multi_lock/group_dispatch/multi_lock_interval）+ dispatch 挂载；host 测试验证 a1-core/T；生产路（a1-prod/a2/a4）需签名夹具编译验证，默认构建不回归。已修：GROUP_PROTECTED_BYTES 计账（默认 check exit 0）、c1 退还 bug、MAX_ACTIONS 断言。

## a1–a4 实施完成状态（2026-12-02，全部 lane 落地 + 协调者收口）

**已落地并验证：**
- 候选层：publish/action_keys/dependency/reservation/multi_lock 五模块挂载，**host 测试 81 绿**（49+multi_lock 10+T 11+旧根回收），默认 kernel-core check 干净。
- a1-core `multi_lock.rs`：IntervalBudget（5/45/50μs 共享）/acquire_ordered（逆序释放）/AttemptLoop（≤4），10 单测。
- T `tests/v0301_multi_lock.rs`：11 集成（含旧根回收合取门），闭合 Spec a3。
- a4+c2 `group_publish.rs` revalidate：全 registry 前置走查（D04 双前置）+活体核验（desired 一致/所有权/真实占用），rustfmt 干净。
- a2 `group_dispatch.rs`：dispatch 入口+register_group facts 供给+replay 16 槽终态环+drain_group_refund，7 unsafe SAFETY，rustfmt 干净。
- CL `chain_locks.rs`：Key→AtomicBool 注册表（5 结构门预登记+id 类 register()），容量 37 const assert，CPU0 SAFETY。
- **MI `multi_lock_interval.rs`（a1 核心，522 行）逐行审查通过**：DAIF 一次屏蔽/恢复包裹 acquire_ordered+work+逆序释放，每锁仅计数器括弧不二次写 DAIF（asm 去 nomem 作屏障），before 屏蔽前/after 恢复后读，IrqOffTiming+一 tick 余量绑定裁决，acquired_ok 防双重释放，work FnOnce 恰一次，超限 sticky fail-closed 不强制解锁，已完成 work 保留状态仅 fence 下一次，≤4 Busy 重试。**a1 单区间全链机制闭合**。
- 收口：native.rs 挂 chain_locks/group_dispatch/group_publish/multi_lock_interval（双 cfg 门控）；PROTECTED_BYTES 计账 GROUP+CHAIN+INTERVAL+GROUP_DISPATCH。**默认 aarch64 kernel check exit 0（9 既有警告），host 候选套件无回归**。

**唯一剩余：INT 集成（需签名夹具验证，未盲目重构）**
把 group_publish::publish_group_opt_in 的 revalidate/commit 接入 MI run_interval 单区间。精确设计：
1. verify_all 闭包内：`group_lock_set` 得 LockSet → 逐 action.keys `chain_locks::register`（id 类否则 try_lock Invalid）→ `run_interval(&locks, || publish_group(...))`。
2. **必须移除 revalidate/commit 的嵌套 policy_lock::copy/replace**，改为链 Policy 锁 held + IRQ 屏蔽下的直接根访问（`*addr_of!(GROUP_POLICY_ROOT)` 读 / `*addr_of_mut!(...) = Some(anchor)` 写）——否则 8 链锁+POLICY_LOCK=9 锁违反 §3.2 ≤8。原子性/计量改由 run_interval 单区间承载。
3. Reject↔Error 映射经 run_interval work（Error 归并 Capacity/Budget，需 rejected:Option<Reject> 旁路保留区分，沿用现有 reject_rpc/reject_error）。
4. dispatch 挂载：signed_control.rs 服务分发加 opt-in 分支调 group_dispatch::publish_group_dispatch；权威 F→P 退还门消费 take_pending_group_refund。
**为何未盲目做**：opt-in 路径需 cyxia_startup_catalog 签名夹具才可编译；INT 是对安全关键原子发布路径的实质 unsafe 重构（改根访问安全模型），无编译/运行验证下盲改风险过高。机制（MI）已建并审查，INT 接线待夹具验证后闭合。

**验收状态**：CI-004 候选机制完整+host 测试绿；a1 单区间全链机制（MI）已实现审查；生产 INT 接线+实测 IRQ-off≤50μs 全链证明需签名夹具（G4）+G1 冻结可达锁集合。**不声明 G1 冻结或运行 PASS。**

## INT 闭合（2026-12-02，最小 dummy 夹具编译验证）

**突破**：build 脚本只校验启动目录资产尺寸（签名在 guest 运行时验证），正确尺寸 dummy 目录（.qwen/tmp/min-catalog：pubkey 32B/offline-config 576B/rule-profile 32B/security-profile 256B/key-manifest 1B/key-generation "1\n"/business-package.elf 64B/.sig 64B）即发射 cyxia_startup_catalog+cyxia_business_package cfg，opt-in 模块可编译验证。

**INT 已落地并双编译门验证**：
- group_publish.rs：预检捕获 LockSet + 逐 action.keys chain_locks::register（幂等、失败退还）；verify_all 内 publish_group 包进 multi_lock_interval::run_interval（单 IRQ-off 区间持≤8 全链）；revalidate/commit 移除嵌套 policy_lock::copy/replace，改链锁 held+IRQ 屏蔽下直接 *addr_of!(GROUP_POLICY_ROOT) 读 / *addr_of_mut!(…)=Some(anchor) 写（消除 8 链锁+POLICY_LOCK=9 违反≤8）；rejected/published 旁路+c1 修复沿用。
- native.rs：cfg 门控 pub(super) 薄桥接 publish_group_dispatch（解 E0364/E0603，native 私有 mod 必需）。
- signed_control.rs：opt-in dispatch 分支（SubmitPlan && args[3]∈1..=16）调组发布；默认单动作路径不动。
- **验证**：opt-in check exit 0（dead_code 61→5）、默认 check exit 0（9 既有警告无回归）、host 候选套件 42 ok 无 FAILED、rustfmt 三文件干净。

**a1 单区间全链：生产路径闭合**（机制 MI + INT 接线 + 编译验证）。§3.2"单/多锁共用一个区间预算"、§7.5.3.1"持完整有序短锁链…原子切根"在 opt-in 组发布路径落地。

**剩余（非 a1，a2 权威集成 + 运行验收）**：register_group 受保护供给、take_pending_group_refund 权威 F→P 退还门消费、group_root apply 读取路径仍 dead_code（需权威账本实例化，G1/夹具）；实测 IRQ-off≤50μs 全链证明需真实签名夹具运行（G4）+G1 冻结可达锁集合。**仍不声明 G1 冻结或运行 PASS。**

## 不变量（每步后核验）
- 默认构建（无 v0301-candidate）不受影响；候选 forbid(unsafe_code)。
- 非法组合零部分发布（revalidate/commit 在预检失败时零调用）。
- 失败必退还未用预留；UNKNOWN 在途继续占用（不退还在途）。
- 锁数≤8、overhead≤5μs、work≤45μs 预检；实测 IRQ-off≤50μs 由 Step 3 生产计量证明（host 不判运行 PASS）。

## 风险与回退
- 候选选型 G1 未冻结：实现落 opt-in，不声明 G1 冻结/验收 PASS；登记为候选实施证据。
- Step 3 unsafe 接线风险最高：单独步骤 + 对抗复核；失败回退仅影响 opt-in，默认路径不动。
- 回退：删除 publish.rs + mod.rs 行 + 测试文件即恢复（opt-in，无默认依赖）。

## G4 真实夹具运行验收尝试（2026-12-02，② agent 完成 + 协调者抽查）

**已完成并抽查核实：**
- **真实签名 opt-in 内核构建成功**：复用 `artifacts/v0301-d01-20261129` 真实签名目录（公开 RFC8032 测试锚；config/business/task-services 签名经 openssl 独立验签通过），`build_v020_role_recovery_fixture` driver 追加 `v0301-sharded-tickets` 与 business-task-services 对，exit 0。kernel.elf 2,209,232B；`V0301_SIGNED_MULTI_LOCK_INTERVAL` 恰好嵌入一次（协调者 strings 抽查=1）；8 角色 ELF+全部签名嵌入。注意：scratch config 资产哈希绑定 20/23B 内容，不满足 build 脚本尺寸（rule≥32/security=256），不能用于构建。
- **QEMU 10.2.2 stock 冒烟＝部分启动后静默 fail-closed**（设计 argv：virt-10.2/gicv2/cortex-a53/smp4/1G/virtio-blk+rng）：BOOT_ENTRY→PLATFORM_OK→HIGH_VA_OK→WALL_CLOCK_READY→SMP_BOOT_OK(4,15,0)→V020_SIGNED_RESIDENT_RECOVERY a=0（1.76–1.89ms≤8ms）后无输出；resident_roles=0、business_ready 空、multi_lock_lines 空、status 无响应。summary 自述 `SMOKE_ONLY_NOT_ACCEPTANCE`、`qemu_pmu_patched=false`。icount 对照同样 9 行静默。
- **根因（agent 痕迹分析 + 协调者代码佐证）**：stock PMCCNTR 为全局虚拟时钟，把兄弟 vCPU/空闲/翻译计入 CPU0 账本 → 单窗口 debit ≈93.9ms≫8ms quota（budget-trace.bin，agent 解码，协调者未独立重解码）→ console turn Exhausted 永久静默。QMP 示 guest 存活、PC 停 `serve_with_queue` WFI、IRQS=17816 正常计数。代码自身明确要求 pinned PMU 后端（signed_resident.rs:6/2915、v0199_control_bringup.rs:6、domain_control.rs:112），补丁在仓：`tools/qemu/cyxia-per-vcpu-pmu.patch` + `cyxia-mttcg-cntpct.patch`。**非夹具/签名/新代码缺陷。**
- **阻塞**：磁盘 97%（余 6.0Gi）；从源码构建 pinned QEMU（upstream v10.2.2 f8ed8165 + 两补丁，thread=multi，哈希钉死）超出仓库现有工具，未蛮干。一次性磁盘副本已清理；内核/种子/目录/日志/痕迹保留 `.qwen/tmp/ci004-g4/`（未提交）。

**结论：真实签名构建 PASS（编译/链接/嵌入证据）；运行验收 NOT_RUN，不判 PASS。** 实测 IRQ-off≤50μs 全链证明（G4）仍需：
1. pinned QEMU 构建后重跑 `verify_v020_signed_resident`/`verify_v0301_d01_startup` 完整生命周期冒烟；
2. 新 EL0 Publisher guest 夹具：16 动作 Plan v2 + 16 decision sidecar、SubmitPlan args[3]=16，及 >8 锁/stale/replay 负例（现有 sec_s_control 仅 1 动作 212B plan，args[3]=1 在 opt-in 进 group dispatch 但恒被拒）；
3. G1 权威事实实例化：`supply_group_registration` 现供 EMPTY_FACTS→fail-closed Auth，需 shard/family/PREPARE 预扣/frozen-candidate 账本；
4. 权威 F→P 退还门消费（现仅 retain）+ opt-in apply turn（`group_root` 仍 dead_code）；
5. IRQ-off 实测读回 `V0301_SIGNED_MULTI_LOCK_INTERVAL`@0x40823000 + 串口证据 + G1 冻结可达锁集合。

**仍不声明 G1 冻结或运行 PASS。**

## D01 签名组授权候选与冷启动复测

2026-12-02，本地候选新增默认关闭的 `v0301-signed-group-grants`。启动包把组授权签入已验证的部署配置和八角色 roster。当前原生所有者支持一个 D01 普通组动作、CPU0 根上的一个发布引用。真实调度目标、冻结候选、授权家族和实际计划槽的预扣全部齐备后，Publisher 才可尝试取得组锁。完全相同的重试复用原版本，执行结果未知时保留引用，独立终态证据可归还对应占用。CPU2 页代际与 VM 额度仍由 FrameMeta 和 CPU2 地址空间所有者核验。[签名格式](../crates/kernel-core/src/security/startup_catalog_v0199/group_grants.rs) · [登记与资源核对](../kernel/src/arch/aarch64/production/signed_control/native/group_dispatch.rs)

固定 QEMU、签名 roster、磁盘种子和镜像 `56a1e360…` 做了 12 次独立冷启动。11 次通过介质恢复，3 次 Controller 就绪且三个业务核有进度。2 次从 IRQ 开启状态尝试取得四锁，均在持锁工作开始前关闭准入，开销和总时长均为 54.016 µs。另一次独立冒烟为 61.008 µs。12 次中没有 APPLIED 回执，完整 G4 运行验收仍待通过。普通 D01 的 PMU 回合在这组运行中最高为 Controller 153.251 µs、Publisher 276.568 µs，预算为 400 µs。启动阶段还观察到已签快照在跨窗登记时超过 100 ms 有效期。[本机 12 次冷启动记录](../artifacts/v0301-runtime-rounds-20261202/group-snapshot-cold12/aggregate.json) · [独立冒烟](../artifacts/v0301-runtime-rounds-20261202/group-snapshot-smoke/summary.json)

诊断镜像 `b04906aa…` 第 4 次启动保留了首次拒绝的 40 字节原始记录。CPU0 已取得四锁中的第一把家族锁。62.5 MHz 计数器从屏蔽前到取得该锁后的读数经过 1,750 ticks（28.000 µs），超过累计获取上限 312 ticks。反序释放并恢复 DAIF 到最后一次读数又经过 1,750 ticks，含一个计数节拍余量的总上界为 56.016 µs。持锁工作未执行，准入闩关闭。[原始拒绝记录复算](../artifacts/v0301-runtime-rounds-20261202/group-refusal-repro/boot-04/multi-lock-replay.json)

登记重试使用实际持有者、规则、快照和仍冻结的登记记录，沿用原有预扣。主机整链测试覆盖首次登记、重试、发布、执行、独立终态核验和精确归还。单锁或组锁超限都关闭新的 D01 登记与发布，已受理操作仍能查询终态。中途回退后又恢复的物理时钟使该区间记为未测量，原始计数保留。主机默认配置通过 1,218 项、候选配置通过 1,490 项，各有一项显式忽略的夹具导出测试。Python 回归通过 176 项。[登记整链回归](../crates/kernel-core/src/control_plane/registered_gate_v3.rs) · [主机默认结果](../artifacts/v0301-runtime-rounds-20261202/host-regression/default.log) · [候选结果](../artifacts/v0301-runtime-rounds-20261202/host-regression/candidate-final.log) · [Python 结果](../artifacts/v0301-runtime-rounds-20261202/host-regression/python-final.log)

最终签名镜像 `8c3f8eb4…` 在屏蔽前解析锁地址，按进入时的 DAIF 选择临界区。固定原 QEMU、签名 roster 和磁盘种子，再做 12 次独立冷启动并从停止后的 QMP 与串口复算。12 次介质恢复与 Publisher 启动均成功，6 次控制与业务就绪。第 1、2、12 次从 IRQ 开启状态尝试四锁，均在取得第一把家族锁后触及获取预算。逐次证据如下。[12 次原始读回复算汇总](../artifacts/v0301-runtime-rounds-20261202/group-final-cold12/aggregate.json) · [最终 ELF 临界区指令](../artifacts/v0301-runtime-rounds-20261202/group-final-pinned-build/multi-lock-boundaries.md)

| 冷启动 | 屏蔽前至取得首锁后的计数 | 拒绝、释放及恢复至末次计数 | 含计数余量的开销与总时长 |
| --- | ---: | ---: | ---: |
| 1 | 16.000 µs | 19.008 µs | 35.024 µs |
| 2 | 16.000 µs | 18.992 µs | 35.008 µs |
| 12 | 15.008 µs | 20.000 µs | 35.024 µs |

三个样本的开销均超过 5 µs，三个准入闩均关闭，整链获取和持锁工作次数均为零。其余九次无组锁区间。12 次均未取得 APPLIED，完整 G4 运行验收仍为 `NOT_RUN`。普通 D01 的 PMU 实扣累计覆盖 Controller 819 个回合、峰值 158.415 µs，Publisher 1,101 个回合、峰值 278.036 µs，均为零次超支。单独的普通签名对照曾观测到 Publisher 对已冻结计划返回过期，未取得该次提交的精确时间。[原生拒绝读回](../artifacts/v0301-runtime-rounds-20261202/group-final-cold12/boot-12/multi-lock-replay.json) · [普通过期对照](../artifacts/v0301-runtime-rounds-20261202/ordinary-role2-expiry-proof.json)

六次控制未就绪的启动都保留了 Controller 登记返回的 `Stale`。其中第 3、5、7、9 次的受保护调度记录还覆盖了原决策过期后的执行回合；第 8、10 次缺少这段调度记录。[逐次决策与调度读回](../artifacts/v0301-runtime-rounds-20261202/group-final-cold12/controller-readiness.json)

同一份内核源码关闭组授权，用普通签名输入构建出 `8d9ab6d3…`。一次冷启动通过标准四轮 `applied` 验收。计划序号 204、223、302、320 各有一份来自执行者的 APPLIED，对应的计划版本依次为 1 至 4。Controller 和 Publisher 的 PMU 峰值分别为 119.546、151.588 µs，均为零次超支。该镜像的八个普通单锁样本均继承进入时已屏蔽的 IRQ。四锁组发布的验收记录见上表。[默认签名镜像四轮完整回执](../artifacts/v0301-runtime-rounds-20261202/ordinary-final-smoke/summary.json)

可用 `tools/package_v0301_group_grants.py` 从部署 roster 生成规范授权内容及待签消息，用 `tools/verify_v0301_d01_startup.py` 的 `group-observation` 模式保存停止后的 QMP 物理读回，用 `tools/verify_v0301_multi_lock.py` 再核对原始计数、UART、锁获取结果与准入闩。
