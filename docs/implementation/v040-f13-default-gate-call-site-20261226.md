# V0.4 F13 CapabilityValidate — 默认门调用点审计与 lookup_current 候选 wrap（2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计 `docs/design/v0.4/r7.10` 仍 **Proposed / NOT_RUN**；本切片未改 `docs/design` 与
ledger，未新增 syscall 号、wire 字段或权限位，不提升任何门。沿用工作树中既有的未提交
改动，未回滚。

## 结论

- **没有找到可直接挂接的默认/内核调用点。** `StaticControlCaps` 在 `kernel/src` 中出现
  0 次；`StaticControlCaps::new` 的调用点只有 host 测试
  `crates/kernel-core/tests/media_staging.rs:1510`（本轮新增 `:1699`）。`lookup_current`
  的唯一源码消费者是 `crates/kernel-core/src/security/ipc_receive_v3.rs:590`
  （`svc::authorize`，定义 `:556`）；`svc::send/receive` 只有 media_staging 测试调用。
  因此 `StaticControlCaps` / `lookup_current` 仍是 host 模型路径，不是内核 syscall 路径。
- 真正的内核 snapshot-view 能力检查在
  `kernel/src/arch/aarch64/production/signed_control/native.rs:853` 的 `read_snapshot`
  （dispatcher `kernel/src/arch/aarch64/production/signed_control.rs:369`）。它读
  `NativeControl.views: [Option<CapRecordV3>; ROLE_COUNT]`（`:145`）里的 record，调
  `CapRecordV3::check_snapshot_view`（`:870`，定义
  `crates/kernel-core/src/security/cap_record_v3.rs:142`）。这里没有 `StaticControlCaps`、
  没有按 root 的 watermark，也没有可传给 `validate_static_root_current` 的 handle；
  `bind_view` 把 `record_generation` 设为 `boot_epoch`（`native.rs:271`），
  而 `issue_checked` 只收 `record_generation == 1`（`cap_record_v3.rs:477`）。
  本轮没有改这条路径（见“阻断 / 需要 owner 决定”）。
- 本轮做的**最小候选 wrap**：在既有 `StaticControlCaps::lookup_current` 的
  snapshot-view 分支、所有旧检查通过之后，feature
  `v040-cap-validate-bridge-trial`（默认关闭）下额外调用
  `static_root_gate_current` → `validate_static_root_current` → `admit_static_root_current`
  （`cap_record_v3.rs:638-659`）。默认构建、ABI、权限位及 `lookup_current` 的旧检查顺序
  不变；feature 开启时只是**多一道候选检查**（只可能拒绝，不会放权），且仅三个
  snapshot-view label 生效。
- 它不是 F13 真门：gate 由 `lookup_current` 在旧检查后用表当前状态新建，紧接着
  validate/admit，没有和真实不可逆动作原子化；watermark 仍是候选单所有者、内存态；
  仍无生产 kernel/syscall 调用者。不能称 F13 完成或 default 接线完成。

## 改动

| 位置 | 内容 |
|---|---|
| `crates/kernel-core/src/security/cap_record_v3.rs:601-660` | `lookup_current` 非 `unified-cpu-pool` 分支：先执行原 `self.lookup(...)` 及其全部旧检查，取得 `record`；随后在 `#[cfg(feature = "v040-cap-validate-bridge-trial")]` 下，仅对 `Label::{OperationsView,SecurityView,ControllerView}` 调 `static_root_gate_current(handle)`、`validate_static_root_current(&gate, holder, handle, target, SNAPSHOT_READ)`、`admit_static_root_current(&gate, &permit, handle)`，错误经 `BridgeDenial::as_error()` 映射后返回。默认构建无这些代码。 |
| `crates/kernel-core/tests/media_staging.rs:1667-1746` | 新增的 feature-gated“真实表路径验证”：在既有 durable-boot fixture 的 `ConfirmedBootPolicy` 上 `StaticControlCaps::<2>::new(policy)` → `issue_root(..., Label::OperationsView, ...)` → 既有 `lookup_current` 成功；`current_static_root_watermark == 1`；`revoke_static_root_current` 返回 `2`；同一 `lookup_current` 变成 `Err(Error::Stale)`。此时行仍 live、代际/持有者/目标均未变，只有候选 gate 能造成这个失败。该段还加了 `not(feature = "unified-cpu-pool")`（该分支的 `lookup_current` 本就 fail-closed）。 |
| `crates/kernel-core/src/security/cap_validate_bridge_v040.rs:1-42,155-162` | 同步模块文档：默认构建没有调用者；feature 下 `lookup_current` 的 snapshot-view 分支是候选 recheck；候选不是 F13 完成。 |
| `crates/kernel-core/src/security/cap_family_v1.rs:1-12`；`crates/kernel-core/src/security/mod.rs:66-76` | 同上：去掉“unlinked / no lookup path”的旧表述，明确只有默认关闭 feature 的候选 `lookup_current` recheck。 |
| `crates/kernel-core/tests/cap_validate_bridge_v040.rs:1` | 测试头注释去掉 “unlinked”。 |

没有改 `CapRecordV3` 字段、`Label`/权限值、`check_snapshot_view`、`lookup_record`、
`lookup_current_authorized`、native 路径或 `docs/design`。

## 调用点审计（file:line）

| 查找项 | 位置 / 结果 |
|---|---|
| `StaticControlCaps` 在 `kernel/src` | 0 行（`grep -rn --include='*.rs' StaticControlCaps kernel/src \| wc -l` = 0） |
| `StaticControlCaps` 定义 | `crates/kernel-core/src/security/cap_record_v3.rs:430` |
| `StaticControlCaps::new` | 定义 `cap_record_v3.rs:443`；调用只有 `crates/kernel-core/tests/media_staging.rs:1510`（既有）与 `:1699`（本轮） |
| `issue_checked` / `issue_root` | 定义 `cap_record_v3.rs:459` / `:518`；调用只在 `cap_record_v3.rs` 单测与 `media_staging.rs` 测试 |
| `lookup_current` | 定义 `cap_record_v3.rs:601`；源码消费者只有 `crates/kernel-core/src/security/ipc_receive_v3.rs:590`；测试消费者 `media_staging.rs:1620-1653,1716-1739` |
| `lookup_current_authorized` / `lookup_current_unified` | 仅 `#[cfg(feature = "unified-cpu-pool")]`；宿主测试在 `media_staging.rs:1742+` 等；本轮未 wrap |
| `CapabilityValidate` | 只在 `cap_validate_bridge_v040.rs` / `cap_family_v1.rs` / 单测与文档注释，无 kernel 生产调用 |
| native snapshot 检查 | `native.rs:145`（views）、`:231-290`（bind_view，`record_generation: boot_epoch` 在 `:271`）、`:853-883`（read_snapshot，`check_snapshot_view` 在 `:870`）；`signed_control.rs:369` 分发 `Syscall::ReadSnapshot` |
| native 退役 | `native.rs:419-437`：`snapshots.revoke_view(...)`（`:431`）后 `state.views[index] = None`（`:433`）；没有候选 watermark bump |
| `CapRecordV3::check_snapshot_view` | `cap_record_v3.rs:142`（只做该 snapshot root 的 holder/target/generation/role 检查） |

## 测试 / 命令 / 结果（cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`，均经 `git cyx-run`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo check -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --tests --locked --offline` | 0 | Finished；无本轮引入的编译错误 |
| `git cyx-run cargo check -p cyxia-kernel-core --features v040-cap-validate-bridge-trial,unified-cpu-pool --tests --locked --offline` | 0 | Finished；两个 feature 组合可编译（wrap 分支按预期被 cfg 排除） |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test media_staging --locked --offline` | 0 | 15 passed（含新真实表路径块所在的 `signed_startup_requires_authority_before_io_and_binds_exact_committed_state`） |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test cap_validate_bridge_v040 --locked --offline` | 0 | 4 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib security::cap_record_v3::tests --locked --offline` | 0 | 8 passed（5 个既有 feature 单测 + 3 个既有非 feature 单测） |
| `git cyx-run cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --lib --locked --offline` | 0 | 1031 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --test media_staging --locked --offline` | 0 | 15 passed（默认关闭，行为不变） |
| `git cyx-run cargo test -p cyxia-kernel-core --test cap_validate_bridge_v040 --locked --offline` | 0 | 4 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --lib security::cap_record_v3::tests --locked --offline` | 0 | 3 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1026 passed |
| `git cyx-run rustfmt --edition 2024 --check crates/kernel-core/src/security/cap_record_v3.rs crates/kernel-core/src/security/cap_validate_bridge_v040.rs crates/kernel-core/src/security/cap_family_v1.rs crates/kernel-core/src/security/mod.rs crates/kernel-core/tests/media_staging.rs crates/kernel-core/tests/cap_validate_bridge_v040.rs` | 0 | 格式通过 |

未运行：QEMU / 真实 EL0 / aarch64 native 构建、正式 MODEL_CHECK、workspace 全量测试。
设计门状态仍为 Proposed / `NOT_RUN`；现有证据仅为 host 模型测试。

## 阻断 / 需要 owner 决定的 API

1. **真实内核路径没有 `StaticControlCaps` 表，也没有 F13 所需的 handle/watermark。**
   `NativeControl.views: [Option<CapRecordV3>; ROLE_COUNT]`（`native.rs:145`）以角色下标
   直接索引，值里 `record_generation == boot_epoch`（`:271`）；`StaticControlCaps` 的
   handle 形状为 `(1u64 << 32) | row_index`，且 `issue_checked` 要求
   `record_generation == 1`（`cap_record_v3.rs:477`）。它没有 `root_revocations`
   （`cap_record_v3.rs:436-440` 只在 feature 的 `StaticControlCaps` 里）。要接
   `validate_static_root_current` / `admit_static_root_current`，需要 owner 先决定：
   让 `NativeControl` 以受保护的 gate 表拥有 snapshot-view roots，还是保留
   `views` 模型并新增一个从真实 `CapRecordV3`+`RootRevocation` 到
   `StaticRootObservation`/gate 的适配层，以及两者 handle 语义是否统一。
2. **缺少受保护的 root watermark owner 与原子 admission API。**
   现在唯一的“撤销”是 `native.rs:431` 的 `snapshots.revoke_view` 与在 `:433` 清掉
   `views[index]`；没有按 root 的 watermark 字段、`current_static_root_watermark`、
   `revoke_static_root_current` 的真实 owner，也没有把
   `admit_static_root_current` 与 `read_snapshot` 后续真正发出快照的
   `read_protected_into(...)`（`native.rs:888`）放在同一临界区的接口。需要 owner 决定
   水位来源（独立 generation 还是别的受保护计数）、初始值、撤销/重发路径，以及
   validate→admit→不可逆动作的原子边界；否则只会在 native 侧造出一个“每次新建 gate
   再立刻 admit”的假门。
3. **native 侧没有可作为候选方法入参的 `ValidatedRoleManifest` / 当前 boot policy
   上下文。** `lookup_current` 的 `check_policy`、`policy.service_generation`、
   `manifest.can_act`、`verify_live` 只在 `lookup_current`（`cap_record_v3.rs:601-660`）
   里做；`read_snapshot` 只有 `caller.member`、`setup.boot_epoch` 与 `cap`。若要在真实
   `ReadSnapshot` 门直接调用候选方法，需要 owner 决定新增的 protected 输入 API（或把
   native snapshot 视图纳入 `StaticControlCaps` 后复用 `lookup_current`），并决定
   source_role/role authority/CPU0 placement/manifest 校验由谁负责。目前没有这样的 API，
   不能假装 `validate_static_root_current` 已经覆盖它们。
4. **候选 wrap 的适用面有限。** 只在 `not(feature = "unified-cpu-pool")` 的
   `lookup_current` 分支；`unified-cpu-pool` 下该入口本来就返回 `Error::Unknown`
   （`cap_record_v3.rs:612-624`），`lookup_current_authorized`/`lookup_current_unified`
   没有被 wrap。`lookup_current` 的唯一源码消费者是 host 测试可达的
   `ipc_receive_v3::svc::authorize`；它和 `StaticControlCaps` 一样不是 booted kernel 的
   syscall 路径。owner 若要把 gate 用作统一授权入口，需要决定这两条 unified 路径是否
   也接，以及 feature 组合下的语义。
5. **F13 仍缺的语义**（与 `v040-f13-gate-wiring-20261225.md` 一致）：持久/跨 CPU
   线性化、record reissue、descendant delegation、审计、真实 E1 gate 的原子 admission，
   以及 native/G1 证据；当前没有 `CapabilityValidate` wire/ABI，设计仍是
   Proposed / NOT_RUN。

## 建议的下一最小步骤（需 owner 先选）

- 选 A：把 `NativeControl.views` 的 snapshot-view root 纳入同一个受保护 gate 表
  （统一到 `StaticControlCaps`），并让 `ReadSnapshot` 用
  `lookup_current` 的 F13 候选分支，再接原子 admit。
- 选 B：保持 `views`，在 `NativeControl` 里新增按 view 的受保护 watermark 与
  `validate/admit/revoke` API，并把 `read_snapshot` 的真实检查换成该 API（需补
  policy/manifest/can_act 输入）。
- 在任何选择落地前，本轮的默认关闭 `lookup_current` wrap 只是 host 候选接线，
  不能作为 F13 门完成或 default 行为改变的证据。
