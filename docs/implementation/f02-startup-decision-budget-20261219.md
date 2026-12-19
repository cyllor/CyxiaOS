# F02 DF05：rt-default 启动期 500µs Decision overrun 归因与 owner 决策选项

日期：2026-12-19。工作树 `/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-df05-decision-budget`，
分支 `work/v0303-f02-df05-decision-budget`，起点 `a4f7d2b3`。

本文只读诊断 + `tests/host` 证据回放。**未改产品源码，未改 500µs/90s/30ms 阈值或设计，未改
`signed_resident.rs`/console/resident/smp/verifier**。新增的确定性回归不改变任何判定：
捕获的 `actual > reserved` 仍然是 `overrun=true` / `Fault::Budget`。

## 1. 结论摘要

1. 三次失败（a4 attempt 1/3/4，periodic-on）都是**冷启动 staged Decision 阶段**的
   `V020_SIGNED_RESIDENT_OVERRUN`：`V020_SIGNED_RESIDENT_TURN_PHASE_NS b=0`（该 turn 没有
   EL0 入口，`ret=0`）→ `V0301_SIGNED_SERVICE_PHASE` 指向 0x50 ServiceCall 的
   **Controller Resolve**（att1/att4）或 **Publisher Ingress**（att3）。
   失败 turn 在新鲜 100ms 窗口里是**唯一** Decision 扣账，`quota=500000` 就是整个
   `DECISION_DOMAIN_LIMIT_NS`；`actual` 超支 185,344 / 10,963 / 46,721 ns。
2. 不是 wall deadline 或窗口跨越 fault：`deadline = start_wall + 50ms`，而 turn 的 wall 只走了
   3.8–6.1ms；串口没有 `V020_SIGNED_RESIDENT_DEADLINE`/`COORD_OVERRUN`；失败发生在
   `RT_ADMIT`/`RT_LIMIT`/`RT_COMPLETE` 之前，是启动阶段而不是 RT 预算违约。
3. 超支几乎全在 0x50 的 EL1 处理里：`slowest_svc = 0x50` 为 650,778 / 470,634 / 532,669 ns；
   整个 turn 的其余部分只有 34,566 / 40,329 / 14,052 ns。
4. 同 kernel/同源码的 **attempt 2 启动成功**（之后才因 `RT_TRACE_LOST` 失败）显示正常余量
   很薄：20 个启动 Decision turn 里最大 **352,256 ns**（Controller 最后一步 Resolve），
   已吃掉整个 500µs 窗口的 **70.4%**，只剩 **1.42×** 余量；Publisher 第一个延续 turn
   （按阶段序为 Ingress）222,282 ns，只剩 2.25× 余量。
   同样的 turn 在慢宿主上被放大 1.55×–1.95×（Controller Resolve）/ 2.30×（Publisher
   Ingress）就会越界。**慢宿主是触发器，固定 500µs 全窗口额度 + 较重的保护区路径是结构性
   贡献因素**；不存在“源码逻辑算错”的证据。
5. 允许 DF05 写的小集合（`signed_control.rs`、`signed_control/native.rs`、
   `svc_bridge_v3.rs`、`role_budget` 测试）内没有“删掉即可显著降本”的重复重活；最重的
   开销在 `registered_gate_v3.rs`（plan SHA-256、Pending 拷贝）、`window_path.rs` /
   `window_maintenance.rs` / 机器 `copy_window.rs`（copy window 扫描与切换）、
   `signed_d01::recheck`。动它们需要 owner、测量与安全复核，不属于“明确小优化”。
   **因此本 lane 没有产品改动，只交付证据回放和下面 owner 决策清单。**

## 2. 证据与身份

- run **50442654053**，periodic-on；attempt 1/2/3/4 的 artifacts 分别解压在
  `/tmp/cyx_d_rt_default_art`、`/tmp/cyx_d2_rt_art`、`/tmp/cyx_d3_rt_art`、
  `/tmp/cyx_d4_rt_art`（`.../artifacts/realtime-default-host/run.txt` 的 run/attempt）。
- 所有 attempt 的 `kernel_sha256` 相同：
  `c4c4bdd8eaeccef93d909d5ceb3dbdbb3cf2600f24dd685a7b77f46d18d441ed`；
  artifact `source.json` head `749769d76bfe1fe70753a3e429276be4d0bacec4`，诊断报告 §3.2
  已核对 3147/3147 文件与候选树 `a4f7d2b3` 一致。
- QEMU binary：att1/att2/att3 = `8d168e11…`，att4 = `db4f1673…`（二进 hash 非确定性见 D05；
  失败并不是固定 binary 因果，见诊断 §3.7）。
- 串口证据（`.../periodic-on/capture/serial.txt`）：
  - att1: L81 `TURN_PHASE a=2 b=0 c=650778`, L83 `SLOWEST_SVC a=2 b=80 c=650778`,
    L85 `SERVICE_PHASE a=2 b=2 c=650778`, L89 `OVERRUN a=2 b=685344 c=500000`, L91 `SECURE_DEGRADED`。
  - att3: L81/83/85 同上但 `a=8`、`b=1`、`c=470634`；L89 `OVERRUN a=8 b=510963 c=500000`。
  - att4: L81/83/85 `a=2`、`b=2`、`c=532669`；L89 `OVERRUN a=2 b=546721 c=500000`。
  - att2: L105 `RT_ADMIT`、L385 `RT_TRACE_LOST`；启动阶段没有 `OVERRUN`/`SECURE_DEGRADED`。
- `V020_SIGNED_CPU_BUDGET_TRACE` 行格式（`signed_budget_trace.rs:226-283`）：头 20×u64，行 8×u64
  `[end_wall, end_cpu_tick, quota, deadline, scope, end_before, id, generation]`；
  `scope` 低 8 位 = class+1（Decision=3），bits 8..15 = manifest slot+1
  （3=Controller actor2，4=Publisher actor8），domain 在 bits 16..31，EL0 返回次数在 bits 32+；
  `actual = 本行 cpu_tick − 上一行 cpu_tick`。
- 夹具：`tests/host/f02_startup_decision_budget_20261219.json`（保存每个失败窗口的
  前一行 + 整个窗口的行、串口解析值、trace/serial sha256；att2 保存 20 个启动 Decision
  turn 的 row/wall/used/quota/returns/slot/actor）。回放：
  `tests/host/test_f02_startup_decision_budget.py`。

## 3. 观测事实

### 3.1 失败 turn（全为“全窗口预付”的延续 turn）

| attempt | 失败 row | actor / 阶段 | actual | quota | 超支 | 0x50 slowest | turn 其它 (`actual−svc`) | 窗口内 gap 合计 | deadline |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| att1 | 2361 | 2 / Resolve (phase 2) | 685,344 | 500,000 | 185,344 | 650,778 | 34,566 | 181,624 | start+50ms |
| att3 | 2415 | 8 / Ingress (phase 1) | 510,963 | 500,000 | 10,963 | 470,634 | 40,329 | 192,434 | start+50ms |
| att4 | 1968 | 2 / Resolve (phase 2) | 546,721 | 500,000 | 46,721 | 532,669 | 14,052 | 91,387 | start+50ms |

- `scope >> 32 == 0`，且串口 `TURN_PHASE b=0`：失败 turn 没有进入 EL0，是已俘获 0x50 的
  continuation（`signed_resident.rs:2873-2934`）；所以 EL0 代码不是本次超支来源。
- 失败窗口 rows 中只有该行 `class+1==3`；此前只有 gap（Coordination）行，`quota=0/scope=0`。
  窗口初始 `decision_credit(1, start.wall)=500000`（`role_budget_v0199.rs:240-253`），
  实际 `settle` 把 685,344 etc. 全部记到 `decision_spent[0]`。
- 该 turn 的 `quota=500000` 来自 staged 分支 `turn_limit = credit`
  （`signed_resident.rs:2322-2328`；`minimum_decision_grant` 对 Controller Resolve
  要求 `DECISION_DOMAIN_LIMIT_NS`，`signed_resident.rs:1996-2000`；对 Publisher 任意
  phase 要求 `DECISION_DOMAIN_LIMIT_NS`，`:1980`）。即**把一个 100ms 窗口的全部 Decision
  域额度预付给这一个 turn**；`actual > reserved` 时 `settle_observing` 走
  `Fault::Budget`（`:1391-1396`），`fence` 打印 `V020_SIGNED_RESIDENT_OVERRUN`
  （`:4288`）。这是合同要求的 fail-closed，不是误报。
- `deadline` 校验：`deadline == 前一 row end_wall + 50_000_000`，失败行 end_wall 仍远小于
  deadline（att1 wall 差 6,063,072 ns，att3 3,811,920，att4 4,610,080）；失败行与上一行同
  窗口。`Fault::Budget` 先于 `Fault::Deadline`（`:1391` 在 `:1398` 前）。
- 窗口内 gap 仅 0.09–0.19ms，且 `account_coordination_gap` 未 overrun（< 2ms kernel 协调上限），
  不是触发因素；`V020_SIGNED_CONTROL_UNREADY a=1 b=0 c=0` 是
  `await_deterministic_control` 返回 Fault 后、`fence` 前打印的状态行
  （`signed_resident.rs:4692-4694`），不是故障原因。

### 3.2 attempt 2 的正常启动基线（同 kernel/同源码）

`/tmp/cyx_d2_rt_art`：periodic-on 的启动已完成，之后因 `RT_TRACE_LOST` 失败
（`bounded real-time trace overflow`）；串口没有 `OVERRUN`/`SECURE_DEGRADED`。

20 个启动 Decision turn（fixture `startup_decision_turns`）中：

| 项 | row | used (ns) | quota | 占比 |
| --- | ---: | ---: | ---: | ---: |
| Controller 最后一步 Resolve（最大） | 1028 | **352,256** | 500,000 | **70.4%**（余量 1.42×） |
| Controller 前一个 continuation（Ingress） | 1022 | 54,189 | 323,423 | 16.9% |
| Publisher 第 1 个 continuation（Ingress） | 940 | 222,282 | 500,000 | 44.4%（余量 2.25×） |
| Publisher 第 2 个 continuation（Resolve） | 946 | 156,579 | 500,000 | 31.3% |
| Publisher 第 3 个 continuation（Copyout） | 952 | 131,783 | 500,000 | 26.4% |

- 对 pass 的 attempt 没有 `V0301_SIGNED_SERVICE_PHASE`，所以 pass 侧 turn→phase 的对应是
  **按代码顺序推断**：一次 0x50 的 continuation 依次为 Ingress→Resolve→Copyout
  （`signed_control.rs:507-539`，phase 枚举 `:463-470`）；Publisher 恰有 3 个 ret0 turn，
  Controller 在 runtime 前恰有 `Ingress(54,189) → Resolve(352,256)` 两个 ret0 turn，
  与 att1/att4 失败前 `ret1 → Ingress → Resolve` 的结构一致。失败行的 phase 是串口直接给的。
- 同源码的慢宿主放大（对 attempt 2 基线）：Controller `Ingress 54,189 → 87,120 (1.61×) /
  68,853 (1.27×)`、`Resolve 352,256 → 685,344 (1.95×) / 546,721 (1.55×)`；
  Publisher `Ingress 222,282 → 385,917 (1.74×) / 336,151 (1.51×) / 510,963 (2.30×)`。
  即慢宿主把 Resolve 推到 >1.42× 或把 Ingress 推到 >2.25× 就会失败。
- 宿主速度代理（诊断报告 §3.6）：a4 att1/3/4 的 63-test 套件 23.36–28.63s，快组
  （937、b555、att2、att5）20.47–21.34s；att2 自身是 20.53s 的“快组”。这是相关证据，
  不是因果隔离；先前提到的“att1 的 Publisher Ingress 385,917 未越界”也说明慢宿主下每个
  Decision turn 都贴近上限。

### 3.3 保护区路径拆解（按代码，不是逐子相位 PMU 测量）

**Controller Resolve（att1/att4 的失败 turn）**：`advance_decision_service` Resolve 分支
（`signed_control.rs:525-528`）→ `dispatch_copied_service`（`:582-609`：`DecisionRecordV3::decode`、
`VerifiedSpan::verify_signed(output,8)`）→ `native::register`（`native.rs:963-1031`）→
`register_prepared`（`:1033-1154`）：

- `signed_d01::recheck`（`:1059`，经 `signed_business::try_scheduler` 拿 scheduler gate）；
- 快照/候选查找、`ActionV2::decode`、`encode_single_action_validated`（`:1095`，含一次
  `PlanV2::decode`）；
- `bridge.register_encoded_rule_only`（`:1136`）→ `svc_bridge_v3.rs:542-599` → gate
  `register_rule_only_decoded`（`registered_gate_v3.rs:631`）→ `validate_rule_only`
  （`:714-838`：**`sha256(plan.canonical_bytes())`** `:750`、`ActionV2::decode` `:784`、
  `profile.match_candidates` `:816`、并把 `Pending`（含 `decision_bytes` 与
  `claimed: [Option<ClaimedWork>; 16]`，`registered_gate_v3.rs:166-235`）构造/写入
  `insert_frozen` `:439-445`）；
- `copy_out(&output, &record.decision_seq[..8])`（`native.rs:1026`）走 copy window；
  最后 `with_control` 写 `startup_decision`（`:1027-1029`）。

**Publisher Ingress（att3 的失败 turn）**：`advance_decision_service` Ingress 分支
（`signed_control.rs:508-517`）→ `copy_service_input`（`:564-572`）→
`VerifiedSpan::verify_signed`（`production/copy_window.rs:95-114` → `role_loader.rs:746-...`
的 leaf PTE 检查）→ `copy_in`（`production/copy_window.rs:255-268`，`copy()` `:288-314`）→
机器侧 `copy_window::copy_in`（`kernel/src/arch/aarch64/copy_window.rs:73-82` →
`copy_buffer` `:191-225` → `copy_fragments` `:332-...`，`CopyWindow::open` /
`authorize_copy` / `begin_teardown`，`window_maintenance::with_slot`
`window_maintenance.rs:135-...`；其中 `current()` 与 `require_state` 会反复
`checked_slots`/`checked_geometry`，`window_path.rs:270-...`、`:316-...`）；
最后把 `DecisionServiceBinding` 写进 `input.binding`（`:510-515`）。

现存可观测字段不足以把 650,778 / 470,634 再拆到子步骤：
`V020_SIGNED_TURN_PHASE_NS`/`SLOWEST_SVC_NS`/`V0301_SIGNED_SERVICE_PHASE` 只在 fault 时打印
（`signed_resident.rs:2395-2419`）；`V0301_SIGNED_DECISION_TOTALS` 存在（`:311-349`）但
rt-default 的 verifier/evidence 没有消费，而且只保留 max 总计。**因此本文不声称某个
子步骤占多少；只给出代码路径与“0x50 总时长占 90–97%”的观测。**

## 4. 为什么 DF05 没有实施产品代码优化

- 允许写的 4 个文件里没有明显重复的重活：`advance_decision_service` 的 Ingress 就是
  必需的复制+绑定；Resolve 只是转调 `native::register`；`register_encoded_rule_only`
  已经省掉一次 canonical parse（`svc_bridge_v3.rs:538-555`）；`native.rs` 的
  digest/recheck/gate/copy_out 都在别处实现。
- 最可疑的降本点都越界或不是“无风险”：
  - 复用 plan digest（`registered_gate_v3.rs:750` 的 `sha256(plan.canonical_bytes())`）
    需要给 gate 增加“携带已校验 digest”的 API，且必须证明 digest 仍绑定同一段字节；
  - `Pending` 的构造/拷贝（约 10KB 量级，16×ClaimedWork + decisions）在 gate 内部
    （`registered_gate_v3.rs:166-235, 439-445, 693-706`），改布局/路径是 gate owner 的事；
  - copy window 的 `checked_slots` 扫描（7 页、含 special indices 与分组 XOR）是安全
    边界（`window_path.rs:316-...`），不能为降 µs 弱化；
  - 硬件 SHA-256（`crates/arch-aarch64/src/sha256.rs`）要求 `ID_AA64ISAR0_EL1.SHA2 != 0`；
    当前 QEMU `-cpu cortex-a53` 不能假定有 SHA2（`timer.rs:40-43` 也要求显式校准），不能当
    作可用优化；
  - `signed_d01::recheck` 要拿 scheduler gate（`signed_business.rs:1002`），去掉它会破坏
    “登记时重验当前权威”的不变量。
- 之前已经有过几轮 perf（`baf7a7e3`、`511e86b4`、`4ea55931` 等），其中 `baf7a7e3` 的提交
  信息明确说做了优化后本地 QEMU 冷启动仍超 CPU0 coordination budget。没有测量就不该假设
  “再抠一点”已足够。

## 5. Owner 决策选项

> 下面都**没有**动阈值/设计。改任何一项都需要对应 owner 明确批准并同步
> 02/F02/F11/F15/manifest/验收；不能把 QEMU 单次结果升格为硬件最坏界。

### A. 启动期 Decision headroom（最直接，非代码算法修复；需 owner）

- 现状：staged 冷启动把整个 `DECISION_DOMAIN_LIMIT_NS=500_000` 窗口额度预付给一个 turn；
  正常 Controller Resolve 352,256ns（70.4%）→ 1.42× 慢即越界。
- 选项：为 staged 启动设置**独立于稳态**的 Decision 预算（例如启动期 Decision 域额度
  X µs/100ms，或一个 startup-only profile 字段），稳态 500µs/100ms 不变。
  观测最大 685,344ns；取 1ms 给 1.46× 余量，1.5ms 给 2.19×（仅为数量级示例，不是建议值，
  owner 要结合统计与门禁选择）。必须同步：`DECISION_DOMAIN_LIMIT_NS`/`decision_spent`
  的判定（`role_budget_v0199.rs:240-253, 728-732, 886, 898-906, 835-839`）、staged
  `minimum_decision_grant`（`signed_resident.rs:1974-2031`）、设计 F02/F11 的
  “裁决/登记/核验/发布 ≤0.5ms”与门禁、host 测试、manifest/verification。
- Owner：**F02**（CPU 调度）、**F12**（唯一账本）、**F11**（控制面单次预算）、**F15**
  （验收/证据）；设计包与 manifest 同步。风险：把宿主抖动吸收到设计额度的“放宽阈值”
  观感；若无实体 WCET，仍不能宣称硬实时；RT-T37 “不删失败或改阈值”要求正式裁决。
- 若 owner 不批准任何额度变化，则现状就是“host 慢时 fail-closed”，继续 FAIL 是合同行为。

### B. 拆分 turn / 把工作挪到更早的 turn（协议级，需 owner）

- 一个窗口内拆分不增加可用额度：Decision 域额度是**每 100ms 窗口**总计 500µs
  （`decision_credit` 从 `decision_spent` 扣，`reserve` 拒绝超过剩余 credit 的请求），
  单 turn 的 quota 只是把剩余 credit 全给它；拆成两个各 ≤credit 的 turn 总耗时仍不能
  超过 500µs。
- 跨窗口拆分要过 `sample.at + MAX_AGE_NS(100ms)` 的 freshness 与
  `record.decision_expires_ns`（`native.rs:1047-1058`；gate `check_current_context`
  `registered_gate_v3.rs:590-610`）；必须重读/重验快照，改动状态机与一次性 registration
  的原子/幂等性（`registered_gate_v3.rs:644-710` `register_checked_rule_only`）。
- **F02:154 明确要求“冷启动时 Publisher 陷入后的请求复制必须一次完成”**，所以
  Publisher Ingress 不能拆；Controller Resolve 的“登记”是 gate 的一次 completed
  写（单 owner 借用在 `native.rs:1131-1142`），拆分要定义“先准备、后提交”与中间态
  拒绝/重试语义。
- 把 plan digest/候选检查挪到前一个窗口：Controller Ingress 的最低门槛是
  `CONTROL_STARTUP_REGISTER_INGRESS_NS=200,000`，但 staged 实际 quota 是窗口剩余 credit
  （att1 211,637、att2 323,423）；att1 的 Ingress 只用 87,120、att2 只用 54,189，确有
  剩余空间可做预计算。但这需要在 gate 侧增加带 digest 的登记入口并由 owner 重新论证
  “digest 仍绑定同一字节”，不属于可随手做的小改。
- 结论：**不是“拆一下就安全”**；需要 F11/F12/F04 与 F02 的设计裁决。

### C. 精确降低保护区开销（必须先拿到子相位测量，再谈安全）

- 候选（仅列方向）：给 gate 传已验证的 plan digest 避免重复 SHA-256；减少单 record
  `Pending` 构造/拷贝；把 copy-window 的验证扫描改成一次性证明或缓存（安全复核）；
  评估 QEMU CPU 模型/硬件 SHA-256 的可用性（当前 cortex-a53 不可假定）；
  去掉重复 `DecisionRecordV3::decode`/`ActionV2::decode`（小头）。
- 这些都在 `registered_gate_v3.rs`、`window_path.rs`、`window_maintenance.rs`、
  `copy_window.rs`、`candidate_registry_v0199.rs` 等 DF05 写集之外；需要各自 owner
  （F11/F12/F03/F04）批准，且要先证明测量收益（下面的 D）。否则属于“凭空改”。

### D. 可观测性（owner 批准的最小增量；配一次 RT rerun）

- 现在 fault 串口只给 phase+slowest 总数，pass 的启动 turn 只有 trace quota/used；
  `V0301_SIGNED_DECISION_TOTALS` 只存在、不被 rt-default 消费。
- 可做：在 `native::register` / `advance_decision_service` / copy window 边界记录
  少量 PMU 子相位（例如 decode、recheck、candidate/encode、gate register、copy_out），
  或让 `V0301_SIGNED_DECISION_TOTALS` 进入 rt-default evidence/verifier；以及成功启动
  turn 的 actual 也保留。**必须**：这些记录本身占用该 turn 的预算（要计入并测量），
  最好在诊断 profile 下；verifier/证据合同由 DF01/DF09 + owner 同步；然后重跑 RT。
- 这是把“该动哪里”从推断变成测量的一步；在拿到数据前，A/B/C 的任何具体数值都只是
  观测上界/推断。

### E. 明确不做

- 不改 500µs / 90s / 30ms、不把 `RT_TRACE_LOST` 改 warning、不重试、不把慢宿主判 PASS、
  不静默改 `DECISION_DOMAIN_LIMIT_NS` 或 `minimum_decision_grant`。
- 如果 owner 决定“保持 500µs 不变、只改运行环境/统计协议”：那属于新协议（受控 runner、
  N 次采样、坏样本分类），需设计/验收 owner 登记，不能由本 lane 偷换成“通过”。

## 6. 残余 / 未验证

- 没有本地 QEMU 冷启动复跑：现有 a4 artifact 的 QEMU 是 x86-64 Linux build，本机是
  arm64；没有做新的 PMU 采样或子相位插桩，所以 §3.3 是代码路径而非耗时占比。
- 数值是锁定的 QEMU PMU 补丁下的 “CPU 时间”（1GHz `PMCCNTR_EL0`，`timer.rs:40-58`），
  不是物理 WCET/硬件证据；`QEMU 的 CPU 费用与响应时间只描述本次模拟运行`。
- att2 的 turn→phase 映射是按阶段序**推断**（pass 侧无 phase 串口）；失败侧 phase 由
  `V0301_SIGNED_SERVICE_PHASE` 直接给出。
- 夹具只存解码后的行与 sha256，不内嵌原始 266KB trace/serial；原始件在 `/tmp` artifacts，
  其 sha256 记录在 fixture。生成脚本未纳入仓库（可由 `/tmp/df05_gen_fixture.py` 复核）。
- 其它 case（periodic-off / budget-off）不在本 lane；`budget-off` a1 的 actor11 超支是另一个
  问题（诊断 §3.5）。
- 正式门仍为 Proposed / G0 REVIEW_PENDING / G1 NOT_READY；本文不改变任何门，
  `RF-T02`/`RT-T36..38` 仍 NOT_RUN。

## 7. 复现

```sh
git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest \
  tests.host.test_f02_startup_decision_budget -v     # 6 tests OK（内置 rustc 4-test 账本回放）
git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest \
  tests.host.test_f02_startup_debits tests.host.test_signed_startup_wait \
  tests.host.test_rt_default_media_topup_replay tests.host.test_signed_recovery_admission
# 13 tests OK
```

## Addendum（2026-12-19，OW04）

Owner 已批准并实施 O1：仅 staged cold-start 的 `await_deterministic_control` 启动期将 Decision 域上限设为 1.5 ms/100 ms，稳态仍 500 µs，退出该范围恢复；任何测得超支仍完整保留。实现提交 `a5edcac85f53878a02782f9c8890acf70da62616`；设计同步见 F02:154、F11:154、F13:557、03 RT-T36/T37 注、04 与[owner 决策记录](f02-owner-decisions-20261219.md)。本文 §5 的 owner 选项、a4 旧观测与 500 µs 失败结论保留为历史，不重判、不改写；未跑 native 复跑，正式门状态不变。
