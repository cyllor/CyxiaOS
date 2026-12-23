# V0.30.3 G1-IF-01 authority 解耦准备审计（A09）

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-03-authority-decouple-20261219`
- 分支 / 起点：`work/a09-03-authority-decouple-20261219` / `fb6e0482db6916b4b799490afd7df9b0ede4b096`
- 性质：只读源码审计 + 准备文档。**未改** `docs/design`、`contracts/g1`、生产代码、默认调度语义或既有断言/测试；**未 commit**。
- 门状态（原样）：V0.30.3 / consolidated-r1 / `Proposed`；G0 `REVIEW_PENDING`、G1 `NOT_READY`、G2/G3/G4-QEMU/G5-ARCH `NOT_RUN`。`contracts/g1/freeze_register.json:515-520` 的 G1-IF-01 为 `g1_status: NOT_READY`，`:549-605` 的八类 gap 全部 `OPEN`，authority gap 在 `:556-562`。
- 本轮结论：**prepared，不是 closed**。本文只准备可审查的替换面、前提与最小验证切片；没有证明任何正式 G1、A02、V302-UT01 或 V302-IT03 通过。

## 0. 不能跳过的边界

1. F01/F02 仍把“实际资格、统一 CPU 身份、配置准入”标为 Draft，新增 Schema/HAL 后端/字节布局须 G1 冻结后才开放（F01:229）；G1-IF-01 的八类退出要求是整组要求（`freeze_register.json:612-617`）。只补 authority 一项不能改变 G1 状态。
2. “CPU ID 不授予角色权限”不能只删 `cpu == 0`。必须同时把三件现在混在 CPU0 上的东西分开：
   - **角色/能力授权**：受保护主体与角色实例代际、capability、authority 范围；
   - **对象执行所有权/发布权**：唯一合法写者及其 `owner_epoch`；
   - **CPU 资格与放置**：当前 `CpuRef`、`cpu_generation`、`topology_epoch` 与资格快照。
3. F02:779 明确：普通迁核推进的是任务的 `owner_epoch`，**不更换 controller/advisor/consumer 或发布 authority 任期**；F11:483、489 再次把 `authority_epoch`、`controller_epoch`、`config_epoch`、`topology_epoch`、`owner_epoch` 分开。因此发布授权不能拿“迁核后的任务 owner_epoch”做唯一判据；角色发布权也不能依赖 CPU 编号。
4. 任何生产改写仍须满足 `freeze_register.json:607-611` 的 `disabled_when`，并保留 F01:261 的停止/所有权顺序：“删除核号检查不得先于状态所有权、异常/页表、停止证明及计费迁移”。
5. 本轮没有运行 QEMU、实体 A53、全 workspace 或 Chromium 构建；没有新增或删除任何生产断言。

## 1. 合同锚点（唯一规范来源）

| 位置 | 约束摘要 |
| --- | --- |
| 01:31 | 统一 CPU 池；CPU0 引导后与其他合格 CPU 同等；可调度集合 `A = online ∩ healthy ∩ admitted`。 |
| 01:403 | 引导后不得继续按 CPU 编号授予业务资格，也不得恢复控制核/业务核分工。 |
| 01:467 | CPU 不设控制/业务类型；编号、NUMA、SMT、ISA、热插拔由能力发现和部署配置描述。 |
| 01:836 | CPU 可调度由 online、healthy、admitted、亲和、ISA、分区共同决定；CPU0 仅引导编号。 |
| 01:937 | CPU0 完成引导后没有永久控制角色；亲和是工作负载放置约束，不改权限。 |
| 02:235 | “CPU0/C/B 固定角色”是旧语义废止；全部健康合格 CPU 可执行业务。 |
| 02:281 | CPU 资格进入每个声明支持的编译/签名启动组合；CPU0 与其他 CPU 采用同一主体授权；迁移须源停止、唯一所有权交接、推进 `owner_epoch`。 |
| 02:317 | G1-IF-01 所有者 F01/F02，消费方 F02/F08/F09/F12，关联 A01/A02/V302-UT01/V302-IT03，当前 8 OPEN。 |
| F01:229 | `HardwareCapabilities`/`DeploymentProfile` 分开；变化由 `topology_epoch`、`config_epoch` 及对象 generation 标识；**不能借用 `controller_epoch`，不能把 `cpu_id` 当授权**。 |
| F01:231 | CPU 对象须经预留元数据/栈/完成与恢复额度、自检、原子发布；热移除先 drain、停止新派发、取得可信停止和引用证明再退休。 |
| F01:233 | CPU0 只是参考命名，实际启动 CPU 的 opaque ID 可不为 0；任何合格 CPU 可承载普通业务；可选亲和不得创建控制/业务分类或授予权限。 |
| F01:259 | CPU 资格必须接入编译特性、签名目录、加载器、授权门、运行队列和 worker；缺接线不得用无签名路径掩盖。 |
| F01:261 | 历史上依赖 CPU0 单写者的持久保管、恢复、共享可写状态，先定真实逻辑所有者、短临界区、引用与故障接管协议；每 CPU 栈/scratch/fixmap 仍受实际执行 CPU 约束。 |
| F02:70 | `Eligible(t) = A ∩ affinity(t) ∩ feature_compatible(t) ∩ partition_allowed(t)`；无控制/业务核集合；CPU0 只可作引导编号，不具授权身份。 |
| F02:83 | 迁移先预留目标、关闭源派发、确认唯一执行所有者停止，再切 `owner_epoch` 与当前 CPU；预算/债务/周期锚点保留。 |
| F02:707 | 成功 `RUNNABLE` 是唯一发布点，CPU0 无例外。 |
| F02:719 | 迁移与 spawn/并发：在资源预留和最终发布点重验健康/资格/代际；未证源停止不得重复运行。 |
| F02:779 | 迁核推进对应 `owner_epoch`，**不更换发布 authority 任期**；ATTACH/DETACH 不推进执行或权威代际。 |
| F11:202 | 每个 scope/object-generation 在任一 `authority_epoch` 只有一个逻辑有效裁决权及发布权；物理 CPU 不参与授权。 |
| F11:214 | 发布前核验真实能力、scope/subject/object-generation、`config_epoch`、`authority_epoch`、规则/预算/期限；CPU 编号/驻留位置不授提交权。 |
| F11:298 | 发布者权限按真实 capability 及 `ControlBinding.authority_epoch`；CPU 编号/驻留位置不授提交权。 |
| F11:479 | `ControlBinding` 至少绑定 scope、subject/object generation、`config_epoch`、`authority_epoch`、相关 `owner_epoch`/`topology_epoch`、预算与依赖版本；仅 CPU 观测字段不进入授权判据。 |
| F11:483、489 | 普通迁移只移动唯一 task owner，不改发布权或控制 epoch；`authority_epoch`、`controller_epoch`、`config_epoch`、`topology_epoch`、`owner_epoch` 互不替代。 |
| F11:602 | controller/advisor/security 实例代际、接入会话、设备/任务 `owner_epoch` 分别表示不同生命周期，不能互换。 |
| F12:73 | 任意 CPU 失联/控制角色故障依据 CPU、角色、`owner_epoch` 和权威账本确认真实停止与恢复；角色恢复不以 CPU0 编号为前提。 |
| F12:104 | CPU 资格来自 `HardwareCapabilities`、健康状态与 `topology_epoch`；含 CPU0 均可运行业务或合法系统角色；无 C/B 分区。 |
| F12:191 | 新内部语义分别使用 `config_epoch`、`topology_epoch`、`authority_epoch` 和 `owner_epoch`；只有影响该权威范围的变化才推进相关版本。 |
| F12:213 | 资源索引以稳定 `shard_id` 和 `owner_epoch` 标记委托；禁止用 CPU1/2/3 的 2bit 编码或旧位图作通用表示。 |
| F13:33 | `AuthContext` 含 `boot_epoch`、真实 holder/cap generation、scope、subject/object generation、`config_epoch`、`authority_epoch`、实际 owner/topology 依赖、预算、deadline；**不能以 `cpu_id` 推导授权**。 |
| F13:512、514 | CPU 上下线按 `(boot_epoch,cpu_id,cpu_generation)` 保存原段；CPU0 无特殊地位；`cpu_id/cpu_generation` 是真实事件来源与拓扑关联，不授予角色/恢复权限。 |
| 03:823（A02） | 业务可合法运行于 CPU0 及其他合格 CPU；伪造控制角色、scope 或 CPU ID 授权应被拒；合格 CPU0 可运行业务；普通任务即使与控制角色同核或迁至其原 CPU，也不能取得控制 capability/地址空间/发布权限。 |
| 03:928（SEC-P06） | DRAIN 与 spawn/迁移并行；资格受限 CPU 不接新任务；合格 CPU0 可运行普通业务；迁移期间同线程不双核运行。 |
| 04:150-151 | WP-03 统一就绪/抢占；WP-04 所有权与共享服务（独立上下文/地址空间保管、有界同步、逐 CPU 结束后才解除 barrier）。 |
| 04:159 | 不能直接删整批屏障、改优先级或把 `max_parallelism` 设为核数来冒充统一调度。 |

## 2. 替换事实模型（提案，非冻结）

### 2.1 必须分清的代际

| 事实 | 用途 | 现有/候选载体 | 不能替代它的东西 |
| --- | --- | --- | --- |
| `boot_epoch` | 本次持久启动代际 | `ConfirmedBootPolicy::boot_epoch`（`durable_role_epoch_v0199.rs:126-155`） | 时间、CPU 编号 |
| `Identity.actor.id/generation`、`service_generation(role)` | 角色实例身份与角色生命周期代际 | `Identity`、`ConfirmedBootPolicy::service_generation` | `cpu_generation`；任务 `owner_epoch` |
| `authority_epoch` | 某个 scope 的授权持有者代际 | F11:202/214/479/489；候选 `v0302::authority::BindingFacts`（feature `v0302-candidate`） | 任务迁移的 `owner_epoch`、`controller_epoch`、CPU 编号 |
| `controller_epoch` | scope 内 controller 实例代际 | `Epochs`/`TrustedRegistrationScope` 中已有；F11:285/298 | 普通迁核不改变它 |
| `owner_epoch` | 任务/资源**实际执行所有权**代际 | 候选 `v0302::scheduling::Owner`、`v0302::budget`；F02:83/779 | 发布权限；`authority_epoch`；普通角色调用不因迁移换权 |
| `config_epoch` | 已提交配置代际 | F13:33；F12:191；当前多数 authority API 缺少 | `topology_epoch`、`controller_epoch` |
| `topology_epoch` | 实际资格/online 拓扑代际 | 候选 `v0302::topology::CpuTopology::epoch()` | `controller_epoch`；`resource_epoch` |
| `CpuRef { id, generation }` | CPU 实例身份与生命周期代际 | 候选 `v0302/topology.rs:12-24`（`CpuRef`），`CpuTopology::discover/qualify/retire` | `cpu` 稠密槽位/位图位置；`id == 0` 不是身份 |
| `Qualification` / `CpuState` / `Requirements` | 自检、健康、code ACK、特征/亲和/分区 | 候选 `v0302/topology.rs:29-69`；`permits` 在 `:243` | 仅凭“在线”；缺省不得当作合格 |

### 2.2 三件事的判据

1. **能力/角色授权**（`capability`、角色权限、发布权）
   `caller Identity(id,generation)` 与授权 holder 相等；manifest 中 actor/role/caps/endpoint 匹配；当前 capability/记录 generation 与对象 generation 有效；scope 的 `authority_epoch`/`controller_epoch`/`config_epoch` 和 `boot_epoch` 有效；必须由受保护 EL1 适配器建立证据，不能由 EL0 字节或角色号自报（F13:33、F11:479）。**CPU 不是输入。**

2. **对象执行所有权 / 发布写权**
   以真实逻辑 owner + `owner_epoch` + 当前受保护对象的版本/引用证明唯一写者；交接前必须先停止源写者并取得可信停止证据（F01:261、F02:83/779、F12:185/191）。普通迁核推进任务的 `owner_epoch`，但**不**推进发布 authority 任期（F02:779、F11:483）。
   `owner_epoch` 只在对象/任务确实更换执行 owner 时推进；不能用 `service_generation` 或 `cpu_generation` 顶替。

3. **CPU 资格与 CPU 本地上下文**
   调度派发前按版本化资格快照核 `CpuRef`（含 `cpu_generation`）、`topology_epoch`、健康/资格/代码 ACK/ISA/亲和/分区；CPU 本地栈、scratch、fixmap、mailbox、ASID、IRQ 目标另须核对实际执行 `CpuRef` 及 `cpu_generation`。这是**执行条件**，不是角色授权；任何 CPU（含 CPU0）满足即可。
   当前默认路径缺少生产级 `CpuRef`/`cpu_generation`/`topology_epoch` 接线；现有唯一 CPU 事实通常是 `usize` 槽位、`registered_slot()` 或固定 `cpu_mask`。

### 2.3 当前字段缺口（需所有者冻结后才能命名/编码）

- `NativeRole` 有 actor generation、`cpu_mask`，没有 `authority_epoch`/`owner_epoch`（`role_manifest_v0199.rs:129-158`）。
- `ProtectedRole` 只有 identity/generation（`security/syscall.rs:140-153`）。
- `VerifiedNativeCaller` 只有 identity/package_abi/endpoint_cap/cpu（`control_plane/svc_bridge_v3.rs:31-36`），无 authority/config epoch。
- `TrustedRegistrationScope` 有 boot/controller/rules/ledger/core generation，但没有 `authority_epoch`/`owner_epoch`（`registered_gate_v3.rs:70-81`）。
- `ViewGrant` 有 cap/holder/endpoint/view/selector/domain/target/allowed_fields，没有当前授权代际（`snapshot_store_v3.rs:24-33`）。
- `Turn` 有 actor/role/domain/deadline/reserved，但无 CPU 引用、`owner_epoch`/grant id（`role_budget_v0199.rs:85-94`）；`settle*` 才发现传入 `cpu`。
- `Limits`/`Snapshot` 有 `generation`、`resource_epoch`（`cores.rs:35-60`），没有分开的 `topology_epoch`、`config_epoch`、`cpu_generation`。
- `ConfirmedBootPolicy` 有 `boot_epoch`、`config_digest`、`service_generation(role)`（`durable_role_epoch_v0199.rs:126-155`），可作为角色实例代际的现有锚点；不能把它当作 CPU 资格或对象 `owner_epoch`。

### 2.4 现有候选模型的位置与限制

- `crates/kernel-core/src/v0302/topology.rs` 已有 `CpuRef {id,generation}`、`CpuState {Verifying,Online,Draining,Suspect,Quarantined}`、`Qualification {protection_verified, clock_verified, resources_reserved, code_ack}`、`topology_epoch`、`Requirements`、`permits/eligible`。它**未接入默认生产门**（`grep` 只见 host tests；默认 `fixed`/signed 路径用 `usize`/固定掩码）。
- `crates/kernel-core/src/v0302/scheduling.rs:10-17` 已有 `Owner { task, task_generation, cpu: CpuRef, owner_epoch }`；`v0302/budget.rs` 已有 grant 的 `owner_epoch`；`v0302/authority.rs`（`v0302-candidate`）已有 `BindingFacts` 的 `authority_epoch`/`owner_epoch`/`topology_epoch` 字段。它们可作为最小切片的现有类型，但当前是候选/测试面，不能据此宣称默认门已统一。

## 3. authority 相关位置清单

分类标记：**A=角色/能力/发布授权**，**Q=CPU 资格/放置/IRQ**，**W=共享对象唯一写者/生命周期所有权**，**L=本地 CPU 上下文（不是授权，迁移时保留语义）**，**X=旧/非默认/仅测试**。
前置缩写（除特别注明外，owner 均为 G1-IF-01 的 F01/F02；跨册所有者另列）：

- `S`=semantic_fields，`A`=authority，`L`=lifecycle_and_linearization，`E`=encoding_and_compatibility，`F`=finite_capacity，`V`=positive_negative_vectors，`O`=independent_oracle，`M`=migration_and_retirement（`freeze_register.json:549-605`）。
- `F11`=scope/authority epoch 与发布权禁令（F11:202/214/298/479/483/489）；`F13`=AuthContext/capability/cpu_generation 审计语义（F13:33/512）；`F12`=ledger owner_epoch/拓扑账（F12:73/104/191/213）；`F08`=IRQ/设备路由；`F15`=A02/SEC-P06/V302-UT01/V302-IT03 验收更新。
- 任何生产改写还受 `freeze_register.json:612-617` 的整组 freeze_exit 和 `:607-611` disabled_when 约束。

### 3.1 `crates/kernel-core/src/security/syscall.rs`

| 位置 | 现在的前置 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `154-158 can_publish` | caller == publisher，identity/generation 非 0 | **保留**。这是与 CPU 无关的主体不变式，可作为新授权判据的一层。 | — |
| `164-177 can_publish_fixed` | `executing_cpu == fixed::CONTROL_CPU` 且 `control_mask == CONTROL_MASK` | **A**。把固定 CPU/掩码当作发布授权前提。替换：caller/publisher `Identity` 相等 + 当前 Publisher 角色/`PUBLISH_PLAN` capability + `authority_epoch`/`controller_epoch`/`config_epoch` 有效；`control_mask` 仅可用于 CPU 资格快照，不得决定角色权限。 | S/A/E/F11/F13/F15；先有 `BindingFacts`/AuthContext 字段冻结 |
| `181-194 can_publish_cpu0_v0199` | 同上，`cpu0_v0199::CONTROL_CPU/MASK` | **A**。与上一条形成双重固定 CPU 门；两条最终须统一到一个与 CPU 无关的发布授权谓词。 | 同上 |
| `437-477` 两个旧测试 | 明确断言只有 CPU0、mask=1 可发布 | **不能先删**。它们是当前默认行为的可执行契约；须 F15/F01/F02 接受 A02/SEC-P06 的新反例后再以新向量替换（CPU0 及 CPU1/3 合法；伪 CPU ID 不增权）。 | V/F15；S/A/E 冻结 |

### 3.2 `crates/kernel-core/src/security/cap_record_v3.rs`

| 位置 | 现在的前置 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `358-421 issue_checked` / `issue_root`，尤其 `396` `manifest.can_act(role, r.holder, authority, 0)` | 把 `cpu` 实参写死为 0 以满足 `can_act` 的 CPU0 门；没有 issuer 的受保护身份/authority epoch 参数 | **A（缺口）**。`issue_root` 的权限实际落在“谁持有 `&mut StaticControlCaps`”上，而非显式受保护主体。替换：受保护 issuer/本机管理入口的 `Identity` + `authority_epoch`/配置上下文 + manifest 角色/caps 校验；去掉字面量 0 与 CPU 参数。 | S/A/E、F13/F11、F13 authority 记录；O 需证 issue 只能由受保护入口调用 |
| `426-446 lookup`，`436` | `cpu != rm::CONTROL_CPU` 直接 `Unauthorized` | **A**。capability 使用被 CPU0 编号勒索；CPU0 上冒名也不能因位置获权。替换：holder/cap/target generation + label/rights + manifest actor/role + 当前授权/配置代际；`verify_live` 去校验对象 generation。CPU 只可作为审计源。 | S/A/E/F13/F11；`ProtectedRole`/`ValidatedRoleManifest` 需带 authority/config epoch 或外部传入已冻结证据 |
| `470-484 lookup_current`，`483` | 把 `cpu` 传入 `manifest.can_act`，再用 `policy.service_generation(role)` | **A**。保留 `boot_epoch`/`service_generation`/manifest 检查；从授权判据中移除 `cpu`；增加当前 `authority_epoch`/`config_epoch` 与 cap record 状态。 | 同上 |
| `540-...`、`638-...` 等测试（如 `587 cpu_mask: 1`） | 夹具以 CPU0 placement 为有效记录 | **X/A 测试面**。不可先改；补 A02 反例：同一 holder/cap 在合格 CPU1/3、单核、稀疏 ID 上同权；伪 `source_role`/旧 generation/旧 cap 在 CPU0 仍拒。 | V/F15；S/A/E |

### 3.3 `crates/kernel-core/src/control_plane/role_manifest_v0199.rs`

| 位置 | 现在的前置 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `14-17` | `CONTROL_CPU=0`、`CONTROL_MASK=1`、`BUSINESS_MASK=0b1110`、`REQUIRED_ONLINE_MASK=0b1111` | **A/Q**。固定四核、CPU0 控制/业务分区。替换：从已冻结的 `QualificationSnapshot`/DeploymentProfile 派生；不得把 15 硬编码为“全部在线”。 | S/E/F/F01/F02 |
| `148-158`（`NativeRole`） | `cpu_mask` 是角色记录字段，注释称“per-role CPU budget debit, all on CPU0” | **A/Q**。`cpu_mask` 若保留只能表达放置策略，不能参与角色权限；角色资格应由 actor generation + caps + manifest 版本/摘要决定。 | S/E/F；F01:233 |
| `205-208 LifecycleBinding::new`；`242-244 linux_candidate` | `member.cpu_mask != CONTROL_MASK` → Denied | **L/A**。角色生命周期注册绑定到 CPU0。替换：生命周期 owner/事务代际 + actor generation + verified root/ASID/ABI；placement 单独检查。 | S/A/L/E；F01/F02/F12；M |
| `276-284 authenticate_binding`，`277` | `cpu != CONTROL_CPU` → None | **A**。ABI 绑定认证不得由放置决定。保留 actor+root/ASID+ABI 的 same_registration 与 live registration；对 CPU 本地页表/ASID 另核对 `CpuRef`/`cpu_generation`，而不是 0。 | S/A/E；测试 A02 |
| `341-364 validate_inventory`，`362` | 强制 `online_mask == REQUIRED_ONLINE_MASK` 且每个 `entry.cpu_mask == CONTROL_MASK` | **Q**。把角色清单存在性绑到固定 4 核且 CPU0 独占。替换：按部署 Profile 的必需 CPU 集合和已冻结资格快照校验；缺失/未知资格 fail closed。 | S/E/F；F01:231；F02:70 |
| `418-424 endpoint_holder`，`418` | `cpu != CONTROL_CPU` 才做角色/endpoint 匹配 | **A**。`check_aux`/`check_snapshot_view` 的角色权限被 CPU0 限制（且 `check_aux` 还校验 role/cap 位）。替换：actor + registered_endpoint + role/caps + 当前授权代际；CPU 不参与。 | S/A/E；F11/F13 |
| `525-534 can_act_validated` | `cpu != CONTROL_CPU` 先于 role/cap 检查 | **A**（中心门之一）。替换：actor/role/cap/authority 证据；`cpu` 不作为参数；调用方以当前资格快照验证执行位置。 | S/A/E；F01/F02/F11/F15；影响 A02 |
| `545-580`、`651-700` 等测试 | 断言 CPU0-only 角色、拒绝业务 CPU placement | **V/X**。必须保留到所有者接受新 A02/SEC-P06 向量，不能作为“已证解耦”改掉。 | F15 + S/A/E |

### 3.4 `crates/kernel-core/src/control_plane/svc_bridge_v3.rs`

共同模式：`VerifiedNativeCaller.cpu != 0` 作为决策/发布前的第一道拒绝；即使 identity、package ABI、endpoint cap、role 均正确也拒。
共同替换：从 `VerifiedNativeCaller` 去掉 CPU 授权位（保留为受保护审计来源 `CpuRef`）；验证 `identity/generation`（目前 identity 是 Identity，需确保完整 generation 有效）、`endpoint_cap`、args[0]、role/publisher/decision endpoint、调用对象的 gate publisher/owner、当前 `authority_epoch`/`controller_epoch`/`config_epoch` 与冻结 scope；新增/冻结 `authority_epoch` 字段（当前 `VerifiedNativeCaller` 和 `TrustedRegistrationScope` 都没有）。`caller.cpu` 不能证明调用者，由 EL1 受保护入口建立。前置统一要求 S/A/E、F11/F13/F15；下列各行共享该替换，不再重复。

| 位置 / 函数 | 当前 CPU0 门及附加检查 | 需要绑定的事实 |
| --- | --- | --- |
| `69 read_snapshot_rpc` | `caller.cpu != 0`；args[0]==endpoint_cap | bucket view grant + holder identity + cap + current authority/config epoch |
| `256 authorize_decision_reader` | `native.cpu != 0`；`caller.role == 8`、holder/cap 相等 | decision scope authority + publisher/reader cap + controller_epoch/authority_epoch |
| `565 check_rule_only_input` | `caller.cpu != 0`；identity、endpoint cap | decision binding/current authority |
| `613 register_assisted_one` | `caller.cpu != 0` | decision ownership + authority epoch + frozen scope |
| `667 register_rejected_fallback_one` | `caller.cpu != 0` | 同上 |
| `713 publish_rejected_fallback_one` | `caller.cpu != 0` | publisher identity/cap + authority epoch + current gate owner |
| `749 register_trial_one` | `caller.cpu != 0` | trial scope authority + current grant |
| `793 publish_trial_one` | `caller.cpu != 0` | trial publisher + authority/`controller_epoch` |
| `834 publish_assisted_one` | `caller.cpu != 0` | assisted scope authority + gate owner |
| `869 publish_plan` | `caller.cpu != 0`；publisher cap | `BindingFacts`/authority epoch + current publisher owner |

### 3.5 其它控制面发布/读取/预算 authority 面

#### `control_plane/manager.rs`

| 位置 | 现在的前置 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `41-49 new_fixed`、`52-66 new_v0199_cpu0` | 只接受 `fixed_control`/`native_cpu0_v0199` 固定布局 | **Q**。构造时固化了 C={0}/B={1,2,3}。替换：按 `QualificationSnapshot`/DeploymentProfile 构造；旧构造仅保留历史测试。 | S/E/F |
| `94-118 review_brains` | 按 ownership 变体选 `control` mask/CPU，再要求 `snapshot.permits(cpu, Control)` | **A**。把“CPU0 是控制 CPU”当审核权前提。替换：主体角色/advisor/scope authority；审核入口能力由当前授权和 scope 绑定，不由 CPU 决定。 | S/A；F11/F13 |
| `177-202 actor` | `can_publish_fixed/cpu0_v0199` + `snapshot.permits(cpu, Control)` | **A**。默认 manager 的发布授权由 CPU0 掩码 + 固定常量决定。替换：与 3.1 同一发布授权谓词 + 当前 qualification。 | S/A/E/F11/F13/F15 |
| `220-247 submit`、`249-275 drain`、`277-290 select` | 经 `actor(cpu)` 或 `bank.select(...cpu...)` | **A**。`submit`/`drain` 继承 3.1；`select` 应按任务/资源域 owner 与资格判；CPU 仅观测。 | 同上 |
| `293-319`、`339-360`、`364-381`、`383-401`、`396-403`、`405-430`、`438-452` | `acknowledge_drain/handoff`、`publish`、`expire`、`fault`、`acknowledge_recovery`、`restore`、`replace_controller`、`update_limits` **没有 caller 身份/authority 参数** | **A（资格变更入口缺口）**。只靠 `&mut self`/`Ticket`/`publisher: Identity` 参数，不是“只有本机平台管理入口与获准执行器可改变实际资格”。需要受保护 `AuthContext`/平台管理 capability 检查 caller identity、scope、`authority_epoch`，ticket 还需绑定 `owner_epoch`/CPU `CpuRef`。`replace_controller` 仅凭传入 `publisher: Identity` 就替换 publisher 字段（:415-429），不能证明原授权。 | A/S/L；F01/F02 + F13/F11；O 独立 oracle；可用现有 `manager` 不默认接线为进一步门 |
| `373-381 fault`、`405-430 replace_controller`、`438-452 update_limits` | 无受保护 caller；`replace_controller` 可改 `self.publisher`/epochs，`update_limits` 可改预算 | **A**。这三处直接改变资格/权威输入，但无权限门；必须在生产启用前补“本机平台管理入口”能力与审计。 | A/L/E/F13/F11；需 F14/F13 审计确认 |

#### `control_plane/cores.rs` 与 `cpu0_v0199.rs`（资格所有权模型）

| 位置 | 当前行为 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `cores.rs:308-334 validate_partition` | 以 `protected_control/protected_business`、`online` 和 `groups` 校验分区 | **Q**。C/B 保护掩码是新旧分区模型；替换为 DeploymentProfile + qualification snapshot 的 admitted/容量/亲和约束，不把 control/business 类型带入统一池。 | S/E/F；F01/F02 |
| `cores.rs:357-367 begin` | 任何 `ScaleProposal` + `Limits` 都可申请改变 control 分区；无 caller | **A/Q**。改变资格/分区无受保护调用者/authority_epoch；应只允许本机平台管理入口（授权主体+scope）发起，并绑定资格/停止/容量依据。 | A/L/S/F；F01/F02/F13 |
| `cores.rs:430-498 acknowledge_drain/publish`、`547-552 fault`、`564-588 acknowledge_recovery`、`589-... restore` | `Ticket`/`cpu`/`Proof` 足以改写状态；无 caller；`fault` 接受任何 `cpu` | **A/L/Q**。替换：受保护 caller/authority + `ticket.owner_epoch` + 每 CPU `CpuRef/generation` + 真实停止证明；`fault` 是平台/硬件事件，不成为普通调用者的资格改写 API。 | A/L/E/F12/F13；需 F02/F08/F12 裁决 |
| `cores.rs:206-218 new_fixed`、`221-247 new_v0199_cpu0` | 强制固定布局和 `protected_control` = CPU0 | **Q**。替换同 3.3/2.4；在 G1 语义/编码可用前保留旧构造，但不得据此证明目标满足。 | S/E/F |
| `cpu0_v0199.rs:14-22`（注释） | 自述默认构建仍固定 `cpu0` 控制、未把 CPU0 业务/迁移/1-2-4 CPU 统一放置接入 | **Q**，是当前基线的诚实结论；证明不能把 selftest/候选模型当默认已就绪。 | 仅记录 |
| `cpu0_v0199.rs:28-29,42-45` | 常量 + `fixed_masks` 必须等于 `ONLINE/CONTROL_MASK/BUSINESS_MASK` | **Q**；替换为 Profile/资格快照。 | S/E/F |
| `cpu0_v0199.rs:48-65 permits_business` | `cpu == 0` 返回 false；限制位图=业务核掩码 | **Q**。CPU0 业务禁区，直接违反 F01:233/F02:70；替换为 `CpuTopology::permits(CpuRef, Requirements)`（含 online/healthy/admitted/ISA/亲和/分区）。 | S/E/F；F02:70；V/F15 A02/SEC-P06 |
| `cpu0_v0199.rs:66-90 validate_snapshot` | 强制 CPU0 仅控制、CPU1-3 业务 | **Q**。同上。 | S/E/F |
| `cpu0_v0199.rs:87-105 ControlWindow`，`:96` | budget window 的 `cpu` 必须 `CONTROL_CPU` | **W/A**。控制预算窗口被 CPU0 独占。替换：ledger owner/grant + `owner_epoch` + `CpuRef/cpu_generation`；预算跟 owner/资源域，不跟控制核。 | S/A/E/F；F12 预算/owner；F02 |

#### `control_plane/desired_plan_v0199.rs` / `snapshot_store_v3.rs`

| 位置 | 当前前置 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `desired_plan_v0199.rs:241-263 publish_registered`，`248` | `actor != publisher \|\| cpu != 0 \|\| scope.boot_epoch != boot \|\| scope.controller_epoch != controller` | **A**。发布权由 CPU0 前置；需同时补 `authority_epoch`/config 绑定。替换：actor/publisher Identity + publisher role/cap + `TrustedRegistrationScope` 的 boot/controller/ledger/core 代际 + 已冻结 `authority_epoch`；CPU 只作观测。当前 `TrustedRegistrationScope` 无 authority_epoch（`registered_gate_v3.rs:70-81`），须先补规范字段。 | S/A/E/F11/F13；编码 |
| `snapshot_store_v3.rs:510-534 read_protected_into`，`526` | `cpu != 0` 直接 Denied | **A**。读取快照的 view grant 检查（cap/holder/selector/domain）之外加 CPU0 前置。替换：ViewGrant 校验 + holder/cap/selector + 当前 `authority_epoch`/config；CPU 不参与。 | S/A/E；F13/F11；V |

#### `control_plane/role_budget_v0199.rs`

该模块注释自称 “CPU0-only shared control accounting”；`Turn`（`:85-94`）无 CPU/owner epoch/grant id。以下 **10 个** API 的 `cpu != CONTROL_CPU` 都使账本只能由 CPU0 记账：

| 行 / 函数 | 判定与替换事实（共同） |
| --- | --- |
| `184 start_continuous`；`208 start_continuous_after_bootstrap_recovery` | **W/A**。初始化/连续记账的 owner 是 CPU0 前台。替换：ledger owner（grant/domain 对象）+ `owner_epoch` + boot epoch；启动/接管时由受保护 recovery owner 持有；非 CPU 编号。 |
| `303 account_coordination_gap`；`378 account_exact_coordination` | **W**。间隔记账绑定 CPU0。替换：价格归属 owner/grant 与 `Turn` 同一证据；允许任意 `CpuRef`；按实际执行 `CpuRef`+`cpu_generation` 检查测量来源，不因 CPU0 才有效。 |
| `539 reserve_validated_role_with_wall`；`573 reserve_indexed_role_with_wall`；`628 reserve_kernel_with_wall`；`646 reserve_readonly_diagnostic` | **W/A**。角色/内核/诊断额度都只能从 CPU0 账本预留。替换：每 grant/资源的 owner+`owner_epoch`；角色只能从其授权 scope/预算预留；不存在 CPU0 专属内核账。 |
| `774 settle_measured`；`876 settle` | **W**。结算只在 `cpu == 0` 有效。替换：`Turn` 绑定 ledger/grant/owner_epoch 和派发时的 `CpuRef`/`cpu_generation`；结算须匹配同一 owner 的 Turn，而不是“恰好在 CPU0”。 |
| 共同前置 | S/A/L/E/F（finite capacity/profile 的额度与字段宽度）+ F12 预算/owner 语义 + WP-02；O（独立守恒）；V（V302-UT01 的跨 CPU 预留/结算/迁移/抢占守恒）。不能把 `owner_epoch` 改成按 CPU 增加，也不能复制每核 70ms 额度。 |

### 3.6 CPU 资格、业务派发和 IRQ 路由

| 位置 | 当前前置 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `security/process.rs:69-81 Permit::permits` | `cpu` 位移非 0 + matches `permits_business` + owner/group/package/masks | **Q**。业务准入绑固定 C/B 划分、SMT/掩码与 package 相等。替换：`CpuTopology::permits(CpuRef, Requirements)` + 当前 Qualification/`topology_epoch`；主体仍用 owner/package/generation。 | S/E/F；F02；F15 A02/SEC-P06 |
| `security/process.rs:88-106 authorize_business_core`，`:99 cpu == 0` | CPU0 一律 `Unauthorized` | **Q**。删除的是“CPU0 不能业务”的禁区，不是资格检查；替换为统一 `CpuRef`/资格快照 + target 预留；真正不合格仍拒。 | 同上 |
| `security/process.rs:114-125 authorize_business_core_v0199` | 委托 `permits_business`，核 `core_generation` 和掩码 | **Q**。`core_generation`→已冻结 `topology_epoch`/`CpuRef`；不再有 `BUSINESS_MASK`。 | 同上 |
| `security/device.rs:236-259 validate_irq_route`，`:249 target_cpu == 0` | 普通 VirtIO SPI 不得路由 CPU0；healthy_business 必须限定 `BUSINESS_MASK` | **Q**。替换：IRQ 目标为已合格且允许该设备/IRQ 的任意 `CpuRef`（含 CPU0），重验在线/健康/suspect/draining/设备安全亲和、代码 ACK、路由表；由 F08 Profile 与本机 HAL 给出。 | Q/S/E/F08/F02；F15 J07/SEC-D06（03:858/870） |
| `security/device.rs:263-... validate_irq_route_v0199` | 同一旧边界 | **Q**。同替换。 | 同上 |
| `role_manifest`/`fixed` 的 `cpu_mask`、`BUSINESS_MASK` | 已在 3.3 列出 | 同理。 | — |

### 3.7 原生角色授权与 ABI 绑定：`signed_control.rs` / `role_loader.rs`

#### `kernel/src/arch/aarch64/production/signed_control.rs`

| 位置 | 当前前置 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `81-108 authorized`，`:92` | 粗准入含 `member.cpu_mask != CONTROL_MASK`；之后按 role/cap/selector 分派 | **A**。角色权限由 actor generation + role + caps + selector + operation 已有检查；CPU placement 不应再参与。替换：移除 `cpu_mask` 作为授权输入，保留角色/actor/cap/selector 与当前 service generation；把 CPU 放置交给调度资格。 | S/A/E；V A02 |
| `168-173 with_rpc`，`:169` | `cpu::slot() != 0` 才可访问 `CONTROL_RPC` 可变表 | **W/A**。单写者被写成 CPU0。替换：audit/decision RPC 表的受保护 owner/session（按 actor generation/service generation + authority epoch）+ 独占门；CPU 只记录；旧 owner 被 fence。 | A/L；F11/F13；M |
| `189-211 bind_audit`，`:189` | 只有 CPU0、Supervisor、authorized 才可注册 audit transport | **A/L**。替换：当前 Supervisor 角色实例身份/代际 + audit capability + 当前 authority/接入会话；`AUDIT_TRANSPORT` owner 不按 CPU 选择。 | 同上 |
| `215-238 retire_role`，`:216` | CPU0-only，另核 `ROLES[index]` | **L/A**。改为由角色恢复事务 owner + 可信 stop/proof 驱动；角色 index 与 old identity/gender 比较保留；不再以 CPU0 作权限。 | L/A/M/F12；需实际恢复链 |
| `243-262 restore_role`，`:245` | CPU0-only；核 old/new role、id、generation+1、policy.service_generation | **L/A**。保留代际连续性检查；把“CPU0 前台”替换为 recovery owner token/`owner_epoch`；由调度器在合格 CPU 上执行。 | 同上 |
| `signed_control/native.rs:199-206 with_control`，`:200` | `assert_eq!(cpu::slot(), 0)` 后直接取 `NATIVE` 可变引用 | **W/L**。共享 native control 状态被隐含为 CPU0 单人所有；替换为受保护 owner gate + `owner_epoch`，并保留对象当前唯一写者；不能只删 assert。 | A/L；F13/F11；WP-04 |
| `signed_control/native.rs:758,858,1337` | 以 `cpu: cpu::slot()` 填 call/证据 | 若仅观测则保留为 `CpuRef` 源；若进入授权判断则按 3.4/3.7 移除。需要按调用点逐一复核。 | S/A/E |

#### `kernel/src/arch/aarch64/production/role_loader.rs`

| 位置 | 当前前置 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `1-4`（模块注释） | “Shared CPU0 loader… CPU0 is the only writer of role backing and page tables” | **W/L**。这是架构前提，非可删断言。需要把“装载/页表唯一写者”从 CPU0 改成受保护 loader/role-recovery owner；每 CPU 页表仍以 `CpuRef`/`cpu_generation` 约束。 | A/L/M；S/E；F01:261；WP-04 |
| `366-391 load_role_with_identity` 的 lifecycle 分支，`:368` | 生命周期 ASID/restart 只在 `registered_slot() == CONTROL_CPU` 时允许 | **L/A**。替换：loader/recovery 事务 owner（`owner_epoch`）+ 角色 actor generation + ASID/root 绑定；只能重装已证停止的旧代际（现有 `Retired`/`generation+1` 检查保留）。 | L/A/S/M；F12/F13 |
| `511-518` 构造 `NativeRole` | 硬填 `cpu_mask: profile::CONTROL_MASK` | **Q**。角色记录不再嵌入固定 CPU0 放置；若保留 placement 字段，由 DeploymentProfile 指定并明确其非授权性。 | S/E/F |
| `588-604 registered_role_binding`，`:594` | `cpu != profile::CONTROL_CPU` 直接 None；再核 role index、Registration::Live、TTBR0/ASID | **A**。角色入口/ABI 认证被 CPU0 限制。替换：actor、root/ASID、ABI 与 live registration 校验；CPU0 以外合格 CPU 可进入同一角色授权；绑定需加服务 generation/authority epoch（若冻结）。 | S/A/E；F11/F13；V |
| `616-651 admit_linux_runtime_candidate`，`:637` | 非 CPU0 拒绝，即便 candidate 已验证 | **A/L**。候选入口尚未接线；替换为 owner/candidate 受保护约束，不按 CPU。 | 同上 |
| `655-693 retire_stopped_role` / `role_stop_verified`，`:685` | 只有 CPU0 可 retire/验证 stop；注释称 CPU0 sole writer | **L/A**。需要以真实 stop proof（调度器对 old owner/`owner_epoch` 已停止）替代 CPU0；`retire_stopped_role` 仍要求唯一写者并 TLB/页表可证；CPU 只作为当前执行上下文。 | L/M/A；F12/F13；O（独立停止判定） |
| 旧测试中 CPU0-only 角色装载 | 以固定 CPU0 manifest 生成 | 不可先删，补 sparse CPU/single CPU/CPU0 角色重启正反用例后再改。 | V/F15 |

### 3.8 默认 signed 路径的生命周期/发布所有权：`signed_resident.rs` / `signed_business.rs`

这两份文件不是只有几个 `== 0`。默认签名路径把**整套前台生命周期**都假设成 CPU0 单循环；仅修改一个 gate 会让授权层和调度层不一致。

| 位置 | 现状 | 判定与替换事实 | 解锁前提 |
| --- | --- | --- | --- |
| `signed_resident.rs:1-10`、`:1169-1174 Budget.ledger: Cpu0BudgetLedger`、`:4138-4144 run() assert_eq!(cpu::slot(),0)` | 所有 8 个角色在同一 CPU0 前台顺序运行，只有一份 `Cpu0BudgetLedger` | **W/L（顶层阻塞）**。替换：每个角色/任务 owner 的调度实体、`Owner{task,task_generation,cpu:CpuRef,owner_epoch}`、每 grant/域预算账本；可按 F02 在合格 CPU 上并行/迁移。发布 authority 与角色 generation 不随迁核变化。 | S/A/L/E/F/M；WP-03/WP-04；F02/F12；O |
| `signed_resident.rs:929 with_recovery_reports`、`:3833 pause_scratch_read`、`:385 verify_captured_role` | 用 `cpu::slot()==0` 区分前台报告、scratch 读取、角色捕获路由；这些不是单独的能力判据，但与 CPU0 前台绑定 | **W/L**。`with_recovery_reports` 的共享恢复报告队列按当前前台 owner + `owner_epoch` 串行化；report 中的 CPU 记录带 `CpuRef/generation`；`pause_scratch_read` 保留“该 owner 当前在该 CPU”的物理约束，用 `CpuRef` 判定而非 0；`verify_captured_role` 捕获命中 owner 后按角色/root/ASID 核对。 | L/S/M；WP-04；不能单独删 |
| `signed_resident.rs:1090-1105`、`:1130-1160`、`:1180-1235`、`:1260-1275` | `ledger.account_*`/`start_continuous`/`settle` 直接传 `cpu::slot()` | **W（连锁到 3.5 role_budget）**。与 role_budget 同步迁移到 owner/CpuRef+generation 证据；不能仅放宽 budget CPU 门。 | 同 3.5；WP-02/WP-03 |
| `signed_resident.rs:2156-2400 turn()`、`:3205 run_tasks()` | 没有 per-role placement/CPU owner 参数；`turn` 只拿 `&Turn` + current task | **L**。替换为可验证的每角色调度 owner 与资格快照/L1 状态，当前 `Turn` 不应是全局 CPU0 租约。 | WP-03/WP-04 + S/A/L/M |
| `signed_business.rs:305 BUSINESS_CORES=3`、`:411-434` 数组、`:552-553`、`:1273`、`:1360`、`:1377`、`:1444`、`:1455` | 业务数组只按 slot-1 的 3 个业务核分配；所有业务门按 1..=3 | **Q（结构性）**。CPU0 业务、单核、稀疏 ID 无法仅改 `BUSINESS_MASK` 得到；需按部署 Profile 映射 dense slot→`CpuRef`，数组上界由 profile 给出（不是 4 核参考常量）。 | S/E/F；F01:231/F02:70；V A02 |
| `signed_business.rs:968-977 prepare` | `on_signed_cpu(0)` + slot 1..=3；签名包只在 boot CPU0 准备 | **W/A**。启动准备仅由受保护 boot owner 做；替换为 boot owner token/`owner_epoch` + target `CpuRef` 资格；不能由任意调用者做。 | A/L/S；F02/F12 |
| `signed_business.rs:1463-1481 arena_recovery_step`，`:1469` | `registered_slot() != Some(0)` 则非授权 | **W/L**。并行 trial 回收只允许 CPU0 前台；替换为 recovery owner（group recovery transaction/`owner_epoch`）+ 当前停止/引用证明；每个 group 自己的唯一写者。 | L/A/M；F12；O |
| `signed_business/settlement.rs:356-363 recover`，`:361` | 完成恢复只能 CPU0 | **W/L**。替换为受保护 recovery owner/`owner_epoch` + 完成记录/真实停止证据；调度到任意合格 CPU。 | L/A/M；F12 |
| `signed_business/task_services/parallel/{arena.rs:46,70; fork_retirement.rs:119,149,158; legacy_retirement.rs:143,166,179,246,260}` | 8 个并行/ fork/ legacy 回收入口均 CPU0-only，另带 `authentic(epoch)` 等 | **W/L**。保留 epoch 校验与 custody；CPU0 gate 换成受保护 owner+`owner_epoch`；在 `complete_retirement`/`settlement_failed` 等终态处不得把 CPU 编号当证明。 | L/A/M；F12/F13；verify |
| `signed_business/fixed_tables.rs:124 staging_context`、`:552 seal_boot_with_anchors`、`:709 seal_ram_mapping_with_anchors` | CPU0-only 的 staging/seal | **W**。引导期一次性写者/封存入口；替换为 boot owner token + `owner_epoch`；CPU 本地页表操作用 `CpuRef/generation`。 | A/L/S；F01:261 |
| `signed_business/task_vm/tables.rs:483-489 prepare` | fixed provenance 只能在 `registered_slot()==0`、`EPOCH==0`、`PUBLISHED==0` 时准备 | **W**。同上；`EPOCH`/`PUBLISHED` 的“未发布/未开启”状态检查保留，CPU0 换成 boot owner 身份。 | A/L；WP-04 |
| `signed_business/task_services/owner_context.rs:98-102 staging` | `registered_slot()==Some(0) && PUBLISHED==0 && EPOCH in {0,CLOSED}` | **W**。同上；`staging()` 是 owner-context 的未发布状态门，不是能力。 | A/L；WP-04 |
| `signed_business.rs:1469` 以外，`signed_business.rs:93,264,271,1563,1643,1676` 等 | 这些多是“当前执行 CPU 必须等于正在服务的 per-slot mailbox/IRQ slot”的 **L** 检查（如 `registered_slot()!=Some(slot)`），slot 可非 0 | **L，不是 CPU0 授权**。应保留物理本地性，改为 `current_cpu_ref == mailbox.cpu_ref[with generation]`；其中 `slot==0` 的 idle 特例/角色 entry 特例（`:1579` 等）随 WP-03 统一调度迁移。不能因为它们含 `0` 就删除。 | S/L；WP-03 |

### 3.9 文件、持久状态、网络与恢复的 CPU0 单写者门

这些是 F01:261 / WP-04 所指的“共享可写状态先确定真实所有者、短临界区、引用与故障接管协议”的面。它们不是角色 capability 授权，但同样把 CPU0 当唯一 owner；若只删 CPU 门会导致并行双写。共同替换：为每个对象建立受保护 owner（service identity/generation 或资源 grant）+ `owner_epoch`/`owner_generation`；旧 owner 的停止证明和引用关闭先于交接；CPU 本地页表/队列/计数器以 `CpuRef`/`cpu_generation` 绑定。前置共同为 **A/L/M + WP-04 + F12/F13（对应 F05/F07/F08 各自所有者）**；不能作为 G1-IF-01 authority 单方面关闭依据。

| 文件 | 位置（函数） | 当前 CPU0 门 / 备注 |
| --- | --- | --- |
| `signed_business/file_owner.rs` | `103-114 prepare` | boot 阶段 file owner 与 config digest 门；CPU0 换 boot owner |
| `signed_business/file_owner/client_read.rs` | `395-403 release`、`439-445 snapshot_maintenance`、`480-486 snapshot_fence`、`523-529 update_snapshot_view`、`600-606 qualify`、`644-650 stage`、`890-896 snapshot_rebind`、`984-991 bind_client`、`1022-1029 bind_owner` | 维护/绑定/恢复七处；替换 owner + `MaintenanceBinding`/selector + 当前 `owner_epoch`；`release` 保留 quiescence 检查 |
| `signed_business/file_owner/durable.rs` | `229-235 retire_before_view_change`、`368-374 turn` | durable 队列 single writer；替换 durable owner + stop proof；禁止 CPU3 旧 owner 并发 |
| `signed_business/file_owner/execution_bridge.rs` | `119-129 bind_runtime_client` | boot 阶段绑定；换 boot owner token |
| `signed_business/file_owner.rs:108` 与 `client_read.rs` 中 `qualify/stage` 等 | 同一族 | 共享同一 owner/`owner_epoch`；W |
| `recovery.rs` | `init:150`、`record_role_failure:236`、`record_unattributed_sync:286`、`with_gate:320`、`takeover_stopped:394`、`handed_off_proofs:436`、`publish:453` | 恢复累加器初始化/故障记录/接管/封存均 CPU0-only；每 CPU 段已用 `cpu_id`（:221/256/272），但缺 `cpu_generation`。替换：恢复 authority owner + 旧 writer stop proof + `CpuRef`/`cpu_generation`；`record_business_failure`（:255-264）拒绝 i==0 是旧业务分区，随 3.6 一并改 |
| `recovery/durable.rs` | `57 open_durable`、`89 with_custody`、`183 supervisor` | durable recovery custody/supervisor 只 CPU0；替换受保护 recovery owner/epoch |
| `media_staging.rs` | `212 runtime_history_owns`、`317 current_runtime_mount`、`342 with_runtime_writer` | media/runtime 单写者；替换 mount owner/epoch；F06/F12 |
| `media_staging/role_restart.rs` | `120 rebind_checkpoint`、`151 advance` | 角色重启检查点/推进只 CPU0；替换 role-recovery owner/epoch |
| `snapshot_catalog.rs` | `329 drive` | snapshot catalog 单写者；替换 snapshot authority owner/epoch（F06） |
| `file_durable.rs` | `215 new` | file durable supervisor 前置；替换 owner |
| `file_read.rs` | `282 drive` | file read driver 单写者；替换 owner |
| `file_receipt.rs` | `153 drive` | receipt driver 单写者；替换 owner |
| `network_worker.rs` | `39 stage`、`73 admit` | 网络 worker 装载/准入只 CPU0；替换 network profile owner/epoch（F07/F08） |
| `net_entropy.rs` | `44 attach` | entropy attach 一次性 owner；替换 owner token |
| `net_resident.rs` | `202 start` | net resident 启动 owner；替换 owner/epoch |
| `sec_n_broker/signer.rs` | `91 load_deployed` | signer 装载只 CPU0；替换受保护 key authority/owner |
| `signed_business/realtime.rs` | `345 queue_trace` | RT trace 队列 CPU0-only；替换 trace owner/CPU 记录 |
| `signed_business/task_services.rs` | `585 prepare`、`785 prepare_child`、`829 prepare_child` | group/native owner 准备；替换 staging owner/epoch |
| `signed_business/task_services/browser_profile.rs` | `86 stage`、`108 take` | browser profile staging；替换 owner/epoch（F03/F12） |
| `signed_business/task_services/dynamic_runtime.rs` | `58 stage_entropy`、`227 prepare` | dynamic runtime staging；替换 owner/epoch |
| `observations.rs` | `205 prepare` | observation catalog 初始化；替换 owner/epoch |
| `meter.rs` | `112 commit` | meter commit 仅 CPU0；替换计量 owner/`owner_epoch`（F12） |
| `signed_resident/fence_observation.rs` | `71 record` | fence observation 写入仅 CPU0；替换 observer owner/CPU 记录 |
| `scratch_blk.rs` | `155 bind_confirmed_epoch`、`190 take_terminal_custody`、`376 attach_with` | scratch block 全局唯一 writer；替换 owner/epoch + `CpuRef` |
| `scratch_blk/g1_shared_io.rs` | `83 start` | shared IO 启动；替换 owner |
| `virtio_dma_stop.rs` | `24 register` | DMA stop inventory 登记只 CPU0；替换 boot/设备管理 owner；`reset_registered_dma` 仍须真实 stop ACK |
| `kernel/src/arch/aarch64/production/copy_window.rs:86`、`copy_window.rs:35` | diagnostic vector path 的 CPU0-only `matches_root` / `cpu0_closed` | 属 `v020-production-diagnostic` 旧路径，不是默认授权门；若保留，用 `CpuRef`/generation；否则随旧路径退休（X） |

### 3.10 非默认 / 仅测试 / 非授权的命中

- **L（必须保留语义，不能当 CPU0 特权删）**：`signed_business.rs:93 register_realtime_wake`（`slot > BUSINESS_CORES || registered_slot != Some(slot)`：当前 CPU 必须为其注册 slot）、`:264/271` TLB/stop IRQ handler 同型、`:1563 verify_tracked_capture`、`:1643-1660` idle timer 的 `Some(0)`/business slot 区分、`:1676 with_fixed_table_ledger` 的 busy poll；`signed_resident.rs` 中 `cpu::slot()` 传入账本的行（归入 3.5，不单独视为能力要求）；`kernel/src/arch/aarch64/production/frames/dense/retirement.rs:167` 以 `cpu::slot()` 写 per-CPU word。这些是 CPU 本地状态/当前 slot 不变量；替换只应是 `CpuRef`+`cpu_generation` 与 owner 归属，不是删除。
- **X（legacy/非默认）**：`kernel/src/runtime/tasks/domain_tasks.rs:1465 begin_control`（slot != CONTROL_CPU）、`:1485 verify_control_credit`、`:742 can_control_move_locked`（slot==0 && service_admitted）；`domain_tasks/service_authority.rs:22,25`；`domain_tasks/owner_gate.rs:138`；`kernel/src/runtime/control/prototype_runtime/*` 的 `cpu==0/1` 假设。这些路径在默认 AArch64 signed composition 中未由默认 `main.rs→composition/aarch64.rs` 编入（或仅在 `prototype-runtime`/legacy/host harness），不能作为默认满足依据；若重新启用，必须同样按本表处理。
- **X（仅测试/夹具）**：`security/memory/transitions.rs:736` 的 `if cpu == 0 { first = tickets[0]; }` 只是测试取样；`syscall.rs`、`role_manifest_v0199.rs`、`cap_record_v3.rs`、`process.rs`、`role_budget_v0199.rs`、`v0302_cpu` 等中 CPU0 placement 夹具；`v0199_*`/`window_selftest`/`production.rs`/`virt prototype_storage` 的 selftest 假定。它们需要新向量但不构成生产授权实现。
- `signed_resident.rs:1925` 的 `retirement_cpu != 0` 是**CPU 纳秒计量值**（bucket count），不是 CPU 编号；不要把该行误列入。`security/trial_permit_v1.rs:395` 的 `cpu == 0` 是**CPU 时间预留量**为 0 的参数，也不是 CPU 编号；排除。`security/memory/transitions.rs:736` 同理只是测试取样。
- 其它 CPU 编号命中（如 `cpu::slot()==0` 的 idle 特例、只做性能分支的 `slot == 1`、只在 IRQ handler 比较当前 slot）不是“用 CPU ID 授予角色权限”；但默认 signed 路径的整体单 CPU0 调度假设仍归入 3.8 顶层阻塞。

## 4. 当前无法证明的 gap 清单（供所有者处理）

| 编号 | 缺口 | 对应 G1/gap / 所有者 |
| --- | --- | --- |
| G-A01 | 生产默认没有 `CpuRef {id,generation}` / `Qualification` / `topology_epoch` 接线；只有 `usize` slot、固定 `cpu_mask`、`core_generation` 和常量。候选 `v0302/topology.rs` 未接默认门。 | G1-IF-01 `semantic_fields`（549）、`encoding_and_compatibility`（570）、`finite_capacity`（577）；F01/F02 |
| G-A02 | `ProtectedRole`/`VerifiedNativeCaller`/`ViewGrant`/`TrustedRegistrationScope`/`Turn`/`NativeRole` 没有 `authority_epoch`/`config_epoch`/`topology_epoch`/`owner_epoch` 等全量绑定；F11/F13 的 AuthContext/ControlBinding 仍未在默认路径落地。 | `authority`（556）、`semantic_fields`、`encoding`；F11/F13/F12/F01/F02 |
| G-A03 | 资格/权威变更入口没有受保护 caller：`Ownership::{begin,publish,fault,...}` 只接受 `ScaleProposal`/`Ticket`；`Manager::{fault,acknowledge_*,publish,replace_controller,update_limits}` 无 caller/authority 参数；`issue_root` 无 issuer。 | 这是 authority 缺口核心：“只有本地平台管理入口与获准执行器可改变实际资格”；F01/F02 + F13/F11 + F14 审计 |
| G-A04 | 共享状态没有独立 owner/`owner_epoch`：`signed_resident`/`signed_business`、`role_loader`、`signed_control`、`file_owner`、`recovery`、`media_staging` 都以 CPU0 前台作隐含唯一写者；CPU0 停止/迁移时无第二写者证明和新 owner 交接协议。 | `lifecycle_and_linearization`（563）、`migration_and_retirement`（598）；F01/F02/F12；WP-04 |
| G-A05 | 角色发布权、控制权与任务 `owner_epoch` 尚未分清；`authority_epoch` 转移 fence、`controller_epoch`、`owner_epoch`、`service_generation` 的对应关系没有生产字段；`TrustedRegistrationScope` 缺 `authority_epoch`。 | F11/F12/F13；`authority` / `migration` |
| G-A06 | 默认角色/生命周期仍是 CPU0 单前台：`signed_resident::run` assert、单个 `Cpu0BudgetLedger`、`signed_business` 以 3 核 / slot-1 稠密数组索引；不能证明单核/CPU0 业务/稀疏 ID / 任意合格 CPU 可迁移。 | `positive_negative_vectors`（584）、`independent_oracle`（591）、`finite_capacity`、`encoding`；F01/F02/F12；WP-03/WP-04；03 A02/SEC-P06/V302-IT03 |
| G-A07 | 当前测试只证明旧边界（如 `syscall.rs:437-477` 的 CPU1-3 拒绝、`role_manifest_v0199.rs:545-580/651-700` 全八角色 CPU0、`process.rs:687-773` CPU0 不能业务）；没有在正式 TestRegistry/独立判定器中证明“伪 CPU ID 不授权、合格 CPU0/1/3 同权、迁移不改发布权、停止前不重叠执行”。 | `positive_negative_vectors`、`independent_oracle`；F15 + F01/F02/F12；A02/SEC-P06/V302-UT01/V302-IT03 |
| G-A08 | 默认资格没有从 G1 冻结 `HardwareCapabilities`/`DeploymentProfile` 派生有限容量；`ONLINE=0b1111`、`BUSINESS_CORES=3`、`BUSINESS_MASK=0b1110`、`CONTROL_NS_PER_100MS` 等仍是固定参考值。 | `finite_capacity`/`encoding`；F01/F02/F12 |
| G-A09 | 本审计没有运行 QEMU/实体/全 workspace/Chromium；没有运行任何正式门/判定器或独立 oracle；所有候选模型只是 host 级或静态检查。 | 本轮未证明；不是 G1 evidence |

## 5. 建议的最小可验证 authority 切片

### 5.1 选择

**不建议**现在删除任何默认门或改 production `can_publish*`。最小可审查切片应是 **P0 host-only evidence model**，不进入默认构建行为，不改生产语义；等 G1 语义/编码/生命周期冻结后，再做 P1 生产接线。

建议新增（仅候选，不在本文实施）：`crates/kernel-core/tests/authority_decoupling_candidate.rs`。使用已有候选类型：

- `v0302::topology::{CpuRef, CpuTopology, Qualification, Requirements, CpuState}`（`:12-69`、`:243`）
- `v0302::scheduling::Owner`（`scheduling.rs:10-17`）
- `v0302::authority::BindingFacts`（如启用 `v0302-candidate`；`authority.rs:110-123`）
- 现有 `Identity`/`Error`。

测试内部只定义 `GrantFacts`（holder/role/capability/`authority_epoch`/`service_generation`）和 `may_publish(...)` 纯函数；**不**给默认模块新增生产入口，**不**把测试命名/结果宣称为 G1 或 A02 通过。

切片的目标只验证一个判据：“发布授权与 CPU 编号无关；CPU 资格、任务执行 owner_epoch 与角色 authority_epoch 分开”。覆盖下面 4 个文件/语义面即可，先不碰 role loader、file owner、恢复账户：

1. 发布授权（替换 `syscall.rs:164-194` 的谓词形状）；
2. CPU 资格（复用 `CpuTopology` 的 `CpuRef`/`requires` 检查）；
3. 任务执行 owner（`Owner.owner_epoch` 迁移）；
4. 角色 authority epoch（`BindingFacts`/scope 的 `authority_epoch`；明确迁移不推进它）。

### 5.2 正负向量（建议名称，不是正式测试 ID）

| 序号 | 条件 | 期望 |
| --- | --- | --- |
| 1 | 单 CPU，`id=0` 或 opaque `id=7`，合格，valid publisher grant | allow（F01:233；F02:70） |
| 2 | 多 CPU（含 id 0 和稀疏 id 5/9）均合格，同一 holder/role/cap/authority_epoch 在 id 0、5、9 | 都 allow；返回不因 `id==0` 改变 |
| 3 | 同一 grant 执行于 CPU0，但 CPU0 仅 `suspect`/`draining`/`offline`/`Quarantined`/code ACK 过期 | dispatch 阶段拒绝；发布角色授权本身仍不因 CPU ID 失权 |
| 4 | 正确 identity/generation/cap/authority_epoch，但 CPU 为 `CpuRef` 旧 generation（同 id 重新上线） | 资格拒绝（不能拿旧 CPU 本地 evidence 授权） |
| 5 | 伪造 caller id 或 generation；caller 不是 publisher；cap 缺失/错误；角色不是 Publisher | deny；同时 CPU0 位置不改变结论 |
| 6 | 旧 `authority_epoch`/旧 `service_generation`/旧 `config_epoch` 或 `topology_epoch`；scope 错；`controller_epoch` 错 | deny（`Stale`/`Denied`）；不以任务 `owner_epoch` 替代 |
| 7 | 同一 task 从 CPU0 迁移到 CPU5：`Owner.owner_epoch` +1、`cpu:CpuRef` 变；角色 grant/`authority_epoch` 不变 | 旧 owner 的 dispatch 被拒；新 owner 在合格目标 CPU 合法；同一发布 grant 仍有效（F02:779/F11:483） |
| 8 | 角色实例真正重建：actor generation/`service_generation` 推进；旧 generation 的 publisher | 旧凭证拒；新 generation + 同 authority epoch 规则按所有权所有者的协议允许/拒（需 owner 裁决） |
| 9 | 普通 ATTACH/DETACH/控制面不可用（模型关闭） | 不改 `authority_epoch`/`controller_epoch`/`owner_epoch`，本地 publisher 仍按原权限工作（F11:483/602） |
| 10 | 两个同时宣称同一 scope/authority_epoch 的 publisher，或伪造 CPU ID 与角色位 | 最多一个合法发布主体；伪造 CPU 值不改变授权或资格；不能双主 |
| 11 | `Qualification` 缺 protection/clock/resource/code_ack 任一项或 `topology_epoch` 不匹配 | 候选资格拒绝；不得以“默认 false/CPU0 可用”放行 |
| 12 | 同一 grant 在 CPU0、CPU1、CPU3 交错预留/结算/迁移，但额度按 owner 共享 | 累计消费守恒、不按核复制额度、不因迁移清零（F12:104/213；V302-UT01，不在 P0 必然跑） |

建议至少包含一个**负对照**：把 `may_publish` 的角色/代际比对临时挪出后，伪造 caller/旧 authority epoch 用例必须失败；测试本身必须能触发 fail，防止“只跑正例”。任何候选用例都必须保留 `NOT_RUN`/host-only 标识，不能写入正式通过数。

### 5.3 P1 生产接线顺序（须先有 G1 与所有者裁决）

1. F01/F02/F11/F12/F13 接受 `CpuRef`、资格快照、`authority_epoch`/`config_epoch`/`topology_epoch`/`owner_epoch` 进入冻结语义与编码；F15 更新 A02/SEC-P06/V302-UT01/V302-IT03 的向量；
2. 先把 `ProtectedRole`/`VerifiedNativeCaller`/`TrustedRegistrationScope` 的授权判据从 `cpu==0` 迁到身份+cap+当前 authority，并保留 CPU 观测字段；
3. 再接 `cap_record_v3::lookup*` → `role_manifest::can_act/authenticate_binding` → `svc_bridge_v3` 的发布/决策 RPC → `manager::actor`/`desired_plan::publish_registered`，使同一路径每层使用同一证据；
4. 再把 `role_budget`、`signed_resident` 单前台、`role_loader`/`signed_control` 生命周期改为 owner/`owner_epoch` + 资格快照；
5. 最后按 WP-04 逐服务处理 file owner、recovery、media、network 的 owner/epoch/停止证明，不能倒序（F01:261）。

## 6. 本轮实际执行的审计/验证

仅静态源码阅读、行号核对和 `git diff --check`；未运行任何构建或运行测试。建议以后在对应工作树用 `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --test <候选>`（随后才扩展 AArch64 check；不要跑全 workspace/QEMU/实体/Chromium）。本节不把这些建议命令记作已通过。

## 7. 结论

- **prepared, not closed**：本文给出可审查的 authority 解耦替换面、按行证据、事实模型和最小候选切片建议；它不是生产改动，也不是 G1/验收批准。
- **不可现在交付的实现判断**：在正式 G1 字段、角色/对象 owner epoch 与生命周期停止/Schema 编码未由 F01/F02（并 F11/F12/F13/F15）裁决前，删除 CPU0 gate 会改变默认语义、绕过现有断言并留下双写者/双授权风险。应维持 `G1=NOT_READY`、G1-IF-01 八项 `OPEN`。
- **需要所有者裁决的最小问题**：①谁是有权改变 CPU/资格快照的本地平台管理入口（需 AuthContext）；②各受保护对象的逻辑 owner 与 `owner_epoch` 归属；③`authority_epoch`/`service_generation`/`owner_epoch` 对发布权与任务迁移的绑定；④单核/CPU0 业务/稀疏 ID/迁移的 A02/SEC-P06 正式向量。上述任一未冻结，本文所有生产改写建议都只是待审候选。

---

### 复现审计的选取方法（只读）

在本工作树以 `grep -rnE` 对 `crates/kernel-core/src`、`kernel/src/arch/aarch64/production`、`kernel/src/platform`、`kernel/src/runtime` 检索：

```
registered_slot\(\) *(==|!=) *Some\(0\)
cpu::slot\(\) *(==|!=) *0
cpu *(==|!=) *(profile::)?CONTROL_CPU
cpu_mask *(==|!=) *CONTROL_MASK
cpu *(==|!=) *0\b
CONTROL_MASK/BUSINESS_MASK/CONTROL_CPU
```

并人工排除：`tests/`、`selftest`、`prototype-runtime`/`production-diagnostic` 的旧路径，以及只记录 CPU 纳秒量或 CPU 时间预留量的同名变量（见 3.10 的 false-positive 说明）。候选 `v0302/topology.rs`、`v0302/scheduling.rs`、`v0302/authority.rs` 的命中单独作为“已有候选事实”引用，不当作默认接线。
