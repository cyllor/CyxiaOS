# A09-impl-03 role authority 解耦默认关闭候选（I03）

- 日期：2026-12-19。
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-03-role-authority-20261219`。
- 分支 / 起点：`work/a09-impl-03-role-authority-20261219` / `fb6e0482db6916b4b799490afd7df9b0ede4b096`。
- 状态：**CANDIDATE / DEFAULT_OFF / HOST_ONLY / NOT_RUN**。G0 `REVIEW_PENDING`、G1 `NOT_READY`、
  `G1-IF-01` 八个 gap 仍全部 `OPEN`。本切片不关闭任何 gap，不是 A02/SEC-P06/V302-UT01/V302-IT03
  通过证据，不是生产接线，也不宣称 G1 通过。
- 未修改 `docs/design`、`docs/design/v0.30.3/contracts/g1` 或任何合同状态；未 commit。

## 1. 需求 / 合同映射

- 任务依据：A09-03 准备文档（`work-a09-03-authority-decouple-20261219/docs/implementation/v0303-g1-if-01-authority-decouple-preparation-20261219.md`）
  §2.2、§3.3、§5.1、§5.2；S3“授权解耦”同批要求见 A09-07 准备文档 §4（S3）。
- 设计锚点（只读引用）：01:31/403/467（统一 CPU 池、CPU0 引导后同等、编号不授予类型/权限）；
  F01:229/233（`HardwareCapabilities` 与 `DeploymentProfile` 分离、`cpu_id` 不是授权）；
  F02:70/779（`Eligible(t)`、普通迁核推进 `owner_epoch` 但不更换 authority 任期）；
  F11:202/214/298/479/483/489（scope authority、发布权、`authority_epoch` 与 `owner_epoch` 分离）；
  F12:191/213（epoch 区分、稳定 shard/owner_epoch）；F13:33/512（AuthContext、不能以 `cpu_id` 推导授权）；
  03:823（A02）、03:928（SEC-P06）。
- 本切片只证明一个可审查判据：角色授权由 holder identity+generation、capability/object
  generation、capability 状态/撤销 fence、`authority_epoch`（以及已有 manifest 角色/endpoint/cap 位）
  决定；CPU 编号不进入授权谓词，单独的 placement verdict 不是授权。
- 不变量 / 非目标：默认构建行为不变；不删除或改动任何旧 CPU0 检查（`CONTROL_CPU`/`CONTROL_MASK`、
  `validate_inventory`、`can_act_validated`、`endpoint_holder`、`LifecycleBinding` 等）；
  不降低 holder/角色/endpoint/cap 位检查；不引入新 syscall/wire/ABI；不接入生产调用者；
  不改 manifest 的固定 inventory 规则；不实现新的 CPU 资格模型或冻结任何新字段编码。

## 2. 改动

| 文件 | 内容 |
| --- | --- |
| `crates/kernel-core/Cargo.toml` | 新增默认关闭 feature `unified-cpu-pool = ["v0303-realtime"]`（`default` 不变；显式开启该 feature 时会传递启用 `v0303-realtime`）。 |
| `crates/kernel-core/src/control_plane/mod.rs` | 仅当 `unified-cpu-pool` 开启时声明 `role_authority_candidate` 模块。 |
| `crates/kernel-core/src/control_plane/role_authority_candidate.rs` | 新增纯验证层（`#![forbid(unsafe_code)]` 所在 crate 内，无堆/无 I/O/无静态状态）。 |
| `crates/kernel-core/src/control_plane/role_manifest_v0199.rs` | 新增 `#[cfg(feature = "unified-cpu-pool")]` 的 `authorize_role(grant, snapshot)` 候选方法（`ValidatedRoleManifest` 与 `NativeRoleManifest`）；默认方法原样保留。 |
| `crates/kernel-core/tests/role_authority_candidate.rs` | 仅 feature 开启时编译的 8 个 host 测试。 |

纯验证层的判据（`role_authority_candidate::authorize_role`）：

- 输入 `RoleAuthorityGrant`：`role`、`holder: Identity`（id+generation）、`endpoint_id`、
  `capability: Identity`（cap id+record generation）、`object: Identity`（object id+generation）、
  单一位的 abstract manifest `right`、`authority_epoch`、`boot_epoch`。
- 每个 use 重新比对当前 `RoleAuthoritySnapshot`：`authority_epoch`、`boot_epoch`、
  capability/object 当前 id+generation、`capability_state == Live`、`holder_fence`。任一 generation/
  epoch 不匹配返回 `Stale`；零 generation/epoch、零 endpoint、非单一位或未知权限返回 `Denied`。
- 仍要求 `ValidatedRoleManifest`（通过既有 `validated()` 完整 inventory 检查）、manifest 中
  `entry.actor == holder`（含 generation）、`entry.endpoint_id` 相等、`entry.caps` 含该单一权限位。
- 撤销/状态不被放宽：`Fenced`/`Retired` capability 拒绝；同 holder id 上 `fence.generation >=
  holder.generation` 拒绝（旧于当前 manifest generation 的 fence 不抹掉新 generation，与既有 fence
  语义一致；跨 id fence 不适用）；非法 fence 拒绝。
- **`authorize_role` 没有 CPU 参数**。CPU 只通过独立 `Placement { cpu, eligible }` 由
  `placement_permits` 判断执行放置；`eligible` 是外部 G1 资格层给出的 verdict（本候选不定义其
  证明方式、不是冻结字段），`placement_permits` 的 `Ok` 不是角色授权，`authorize_role` 从不接受
  `Placement`。CPU0 不获得任何特权，`eligible=false` 时 CPU0 也被拒。
- 候选方法先调用既有 `self.validated()`，因此仍需满足旧的 `online_mask==REQUIRED_ONLINE_MASK`、
  `cpu_mask==CONTROL_MASK` 等 inventory 约束；**没有**用候选绕过旧 manifest 校验。非 CPU0 角色
  放置所需的 manifest/资格派生仍是后续同批工作（见 §4）。

## 3. 测试 / 命令 / 结果

均从上述工作树执行，使用 `git cyx-run`，target 为外置 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/archopt-target`。

| 命令 | 退出码 | 结果摘要 |
| --- | --- | --- |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --features unified-cpu-pool --test role_authority_candidate` | 0 | 8 passed, 0 failed（host-only 候选测试） |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --lib control_plane::role_manifest_v0199` | 0 | 8 passed, 0 failed；默认 feature，旧 CPU0-only manifest 测试不变 |
| `git cyx-run cargo check --locked --offline -p cyxia-kernel-core --lib` | 0 | 默认 feature 编译通过（未启用候选模块） |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --no-default-features --features unified-cpu-pool --test role_authority_candidate` | 0 | 8 passed, 0 failed；`--no-default-features` 只关闭 `default`，候选 feature 仍通过 `v0303-realtime` 传递启用观察层依赖 |
| `git cyx-run rustfmt --edition 2021 --check crates/kernel-core/src/control_plane/role_authority_candidate.rs crates/kernel-core/tests/role_authority_candidate.rs crates/kernel-core/src/control_plane/role_manifest_v0199.rs` | 0 | 格式干净（首次未格式化退出 1，格式化后复检 0） |
| `git diff --check` | 0 | 无空白错误 |

测试覆盖：CPU0/1/3/7/u64::MAX 的 placement 分离；旧 `can_act(..., 0)` 仍 Ok、`can_act(..., 1/7)` 仍
`Denied`；holder id/generation/endpoint/manifest 角色与 cap 位负例；capability/object generation、
capability id、authority_epoch、boot_epoch 过期负例；`Fenced`/`Retired`、holder fence（同代/更新/
更旧/不同 id/非法）；旧 `validate` 对 `cpu_mask`、`online_mask`、越权 caps 的拒绝；负对照（仅比较
holder id 的弱化谓词会接受 stale generation，而候选函数拒绝）。

## 4. 需要 F01/F02/F11/F12/F13 冻结的事项（本候选不自定）

- **F01/F02**：`QualificationSnapshot`/`CpuRef`/`cpu_generation`/`topology_epoch` 的生产来源与
  放置判定；manifest `cpu_mask`/`online_mask` 如何由冻结 `DeploymentProfile`/拓扑派生；哪些 CPU
  是 `Eligible(t)`。本切片只把 placement 留成外部 verdict，且候选仍要求旧 `validated()`。
- **F11**：`authority_epoch` 的 scope 归属、有效期、推进/转移条件；与 `controller_epoch`、
  `config_epoch`、`owner_epoch` 的互斥语义；唯一逻辑有效发布权与 fence/transfer 的线性化；
  capability/object generation 与 scope/authority 记录的绑定；revocation fence 的权威表示。
- **F12**：多 CPU 共享 capability/manifest/fence 表的受保护读与撤销线性化（当前 `StaticControlCaps`
  是 `&mut self` 单写者）；`owner_epoch` 资源托管与 `authority_epoch` 的区分；跨 CPU 实际计费/
  迁移不重置与撤销生效的同步协议。
- **F13**：`AuthContext`/`ControlBinding` 字段全集与编码（`boot_epoch`、holder identity+generation、
  capability record generation、object generation、scope、`config_epoch`、`authority_epoch`、相关
  `owner_epoch`/`topology_epoch`）；受保护 EL1 adapter 如何建立这些证据；本轮结构体只是候选
  host 形状，**不是 wire/schema 冻结**。
- **F15 / 03**：A02、SEC-P06、V302-UT01、V302-IT03 的正式负向量（伪 CPU ID 不增权、CPU0 旧
  role 拒绝仍在、迁移不改 authority_epoch、同任务不双执行）与正式 TestRegistry 身份。本文件与
  host 测试不能替代其 NOT_RUN 状态。

## 5. 未运行（NOT_RUN）

QEMU、实体 A53、原生 signed resident/business 启动、1/2/4 CPU 运行、迁移/停止/IRQ 时序、
PMU 实际计费、独立 oracle、全 workspace 构建、Chromium 构建/运行、任何正式 G1/G2/G3/G4/G5 门。
