# V0.4.0 / R-12 控制 CPU 成员资格默认入口 — 第 16 轮（2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 `Proposed` / `NOT_RUN` / `formal_verdict=false`；未改 `docs/design/**`，未新增
syscall 号 / ABI / 权限位，未改 F13 binding ledger/guard，未提交 commit。
输入：`v040-owner-decisions-20261226.md` 的 **D5**——成员资格来源取确认的
`manifest.online_mask`；只有默认 boot/role_loader 回归通过才允许改默认入口。

## 结论

**D5 已落实到默认入口的成员资格来源**：无参 `validate` / `validated` /
`validated_lifecycle` 不再乘 `LEGACY_CPU0`，改为用 manifest 自己的 `online_mask` 派生
`ControlCpuMembership`；`LifecycleBinding::new` / `linux_candidate`（没有 membership
参数）同步用 `REQUIRED_ONLINE_MASK`——validator 唯一接受的 online mask，等于已确认的
`manifest.online_mask`。默认入口因此接受 CPU0 / CPU1 / 多 bit 成员 mask（必须是 online
的非空子集），并拒绝零 mask、离线位、未确认的 online mask。

**默认多核控制仍不可用**：`role_loader` / `signed_control` / `signed_resident` 等仍
硬编码 CPU0（`cpu::slot() == 0`、`member.cpu_mask != CONTROL_MASK`、单写者页表/静态
RPC 表假设）。boot manifest 仍 `cpu_mask: profile::CONTROL_MASK`，控制仍只在 CPU0
调度。R-12 仍为 **PARTIAL_OWNER_BLOCKED**，不是 CLOSED。

## 改动（file:line）

| 文件 | 改动 |
|---|---|
| `crates/kernel-core/src/control_plane/role_manifest_v0199.rs:104-110` | 新 `ControlCpuMembership::from_online_mask(online_mask)`：`from_mask(online, online)`，即成员资格 = 全部在线 CPU（online 为空仍拒绝）。 |
| 同文件 `:646-651` | `validate_inventory`（`validate`/`validated`/`validated_lifecycle` 共用）从 `LEGACY_CPU0` 改为 `from_online_mask(self.online_mask)`；`self.online_mask == REQUIRED_ONLINE_MASK` 的既有守卫不变。 |
| 同文件 `:318-328` | `LifecycleBinding::new(member, asid, abi)` 改用 `from_online_mask(REQUIRED_ONLINE_MASK)`（没有 manifest 参数；validator 只接受该 online mask，故等价于已确认的 `manifest.online_mask`）。 |
| 同文件 `:385-403` | `linux_candidate` 同理由 `LEGACY_CPU0` 改为 online membership；`*_with_control_cpu` / `*_with_control_membership` / `LEGACY_CPU0` 仍保留，可用于显式更窄的 placement。 |
| 同文件 `:1146-1286` | 新/改测试：`default_entry_validates_every_online_cpu_without_explicit_membership`；新 `default_entry_uses_the_online_mask_and_rejects_offline_members`（CPU0 原 manifest 照常通过；CPU1、逐角色多 bit、all-online 通过；零成员 mask、位 4、`online_mask` 收窄 0b0111 / 放宽 0b11111 / 空 online 全部 `Denied`；`LifecycleBinding::new` 的 CPU1+multi-bit 与离线/零负例）。round13 的 `explicit_*` / `membership_*` 断言更新为 D5 默认语义（默认接受 CPU1/multi-bit；显式更窄 membership 仍拒绝）。 |
| `crates/kernel-core/tests/r12_control_cpu_membership.rs:54,90` | 源码守卫改钉 D5：默认 `validate_inventory` 用 `from_online_mask(self.online_mask)`；boot/loader/signed_control 仍 CPU0（`cpu_mask: profile::CONTROL_MASK`、`LifecycleBinding::new`、`member.cpu_mask != CONTROL_MASK`、`validated_lifecycle()`）；默认入口接受 CPU1-3、显式更窄 membership 仍拒绝。 |
| `crates/kernel-core/tests/role_authority_candidate.rs:337` | `default_inventory_uses_online_membership_while_cpu0_masks_still_work`：0b10 默认合法；0 与位 4 仍拒绝。 |

未改 `role_loader.rs` / `signed_control.rs` / `signed_resident.rs`：它们仍不在本轮可安全
接线的范围（见下）。

## 语义 / 安全边界

- membership 只是 placement，不授角色 / capability / 对象权；`can_act`、`check_aux`、
  `check_snapshot_view` 的 actor / cap / endpoint 检查与其它 manifest 校验原样。
- 默认 `validate()` 现在接受任意非空 `cpu_mask ⊆ online_mask`，即 D5 的“不再预设永久
  CPU0”。`membership.mask() & !online_mask == 0`、`admits(entry.cpu_mask)`、
  `online_mask == REQUIRED_ONLINE_MASK` 等 fail-closed 条件原样。
- 默认 boot manifest（`production.rs:1388` 的 advice manifest 及 `role_loader.rs:531` 的
  PIE 成员）仍 `cpu_mask: profile::CONTROL_MASK`（0b1）；`role_loader.rs:537` 仍调
  `LifecycleBinding::new`。CPU0 单核 boot 的构建与 placement 不变。
- 默认多核控制不会因本改动“意外启用”：`signed_control.rs:87` 仍要求
  `member.cpu_mask == CONTROL_MASK`，4 处 `cpu::slot() != 0` 仍只允许 CPU0。CPU1-3 /
  multi-bit manifest 现在是 default-validated 但到控制分派处仍 `Denied`（fail-closed）。

## 仍阻断（已审计，未改）

- `role_loader.rs:387,613,656,704` 四处 `registered_slot() != Some(CONTROL_CPU)`；
  `:531` `cpu_mask: profile::CONTROL_MASK`；`:537` `LifecycleBinding::new`。页表 / 登记表 /
  PIE 上下文的 SAFETY 注释仍是“CPU0 唯一写者”，没有按 CPU 的锁或 owner。
- `signed_control.rs:87` `member.cpu_mask != CONTROL_MASK`；`:163,183,210,239` 四处
  `cpu::slot() != 0`；`CONTROL_RPC` / `AUDIT_TRANSPORT` 静态表单核所有（`:152-169` 等）。
- `signed_resident.rs` 的 role turn loop / 预算记账仍按 `cpu::slot()`（`assert_eq!(
  cpu::slot(), 0)` 在 `:1044`、`:4918`；`:4612` 的 `cpu::slot() != 0` gate；
  `:2784,3851,5183,5249` 的 `validated_lifecycle()`）。`role_budget_v0199.rs` 11 处
  `CONTROL_CPU/MASK`；`security/syscall.rs:171-172,188-189`、`cap_record_v3.rs:582`、
  `cpu0_v0199.rs:31,93-94,118`、`fixed.rs:23`、`cores.rs:212-241` 仍 CPU0。
- 量化残留：production 目录 `cpu::slot() *[!=]= *0` **37 处**、`CONTROL_CPU|CONTROL_MASK`
  引用 **8 处**（本轮 grep；round13 记 36/8，树经并行 lane 变动）。
- 无任何非 CPU0 控制角色的 QEMU/native 调度或证据。

## 最小下一步

1. 先定**单一目标控制 CPU**（例如 CPU1-only），不要同时放开多个控制 CPU：`CONTROL_RPC`
   / `AUDIT_TRANSPORT` 和 role 页表/登记表是单写者设计，多 CPU 会同时破坏单写者与
   预算单一账本。
2. 按目标 CPU 重做唯一写者：`role_loader` 的 `registered_slot()` 门与 registration /
   page-table owner；`signed_control` 的静态表归属（按目标 CPU 还是集中到 CPU0 调度）；
   `signed_resident` 的 turn loop / 记账；以及 `role_budget_v0199` / `cpu0_v0199` /
   `security/syscall.rs` 的 CPU0 常量。需要 owner 评审与逐点 SAFETY 论证。
3. 这些通过后，再把 `production.rs:1388` / `role_loader.rs:531` 的 `cpu_mask` 改成目标
   membership（`validate()` 现在会按 online membership 接受），并补 QEMU：默认 4-vCPU
   boot 仍 PASS + 非 CPU0 控制角色实际调度。只改 manifest mask 会被
   `signed_control.rs:87` fail-closed，不会“半启用”。

## 验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0，命令均 `git cyx-run ... --locked --offline`）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `cargo test -p cyxia-kernel-core --lib role_manifest_v0199` | 0 | **18 passed**, 0 failed（原 17 + 新 1；1015 filtered） |
| `cargo test -p cyxia-kernel-core --lib` | 0 | **1033 passed**, 0 failed |
| `cargo test -p cyxia-kernel-core --test r12_control_cpu_membership` | 0 | **2 passed**, 0 failed |
| `cargo test -p cyxia-kernel-core --features unified-cpu-pool --test role_authority_candidate` | 0 | **9 passed**, 0 failed |
| `cargo test -p cyxia-kernel-core --features unified-cpu-pool --lib` | 0 | **1072 passed**, 0 failed |
| `cargo test -p cyxia-kernel-core --features v0302-candidate --lib role_manifest_v0199` | 0 | **22 passed**, 0 failed |
| `cargo test -p cyxia-kernel-core --features v0302-candidate --lib` | 0 | **1090 passed**, 0 failed |
| `cargo test -p cyxia-kernel-core --features unified-cpu-pool --test domain_budget_wiring` / `--test role_authority_wiring` | 0 | 8 passed / 6 passed |
| `cargo test -p cyxia-kernel-core --test snapshot_g1_parameters` / `media_staging` / `v0301_ai_observation` | 0 | 4 / 15 / 6 passed |
| `cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat` | 0 | Finished；46 warnings（既有） |
| `CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/artifacts/F02-DIAG-6-20261220/native/cpu0-rt/fixture/catalog cargo check ... --target aarch64-unknown-none-softfloat` | 0 | Finished；23 warnings；`.d` 含 `production/role_loader.rs`、`signed_control.rs`、`signed_resident.rs`（已实际 typecheck） |
| `python3 -B tools/verify_v020_production.py --output /Volumes/MacData/CyxiaOS/v0.30.3/tmp/v040-r16-membership-qemu/run-default-final --timeout 120`（内部 `cargo build --features smp-selftest,v020-production-diagnostic`） | 0 | **PASS**；4 vCPU；`elf_sha256=a1962beb…865017`；`native_v020_production_skeleton_verified=true`，`in_vector_dispatch=true`，`qemu_exit=0`；没改 formal 门 |
| `rustfmt --edition 2024` 3 个改动 rs 文件 + `git diff --check` | 0 | 通过 |

QEMU 证据：`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/v040-r16-membership-qemu/run-default-final/`
（`summary.json`、`serial.txt`、`qmp.jsonl` 等；最终树复跑，与首跑 `run-default/` ELF sha 相同）。这是 V0.20 production skeleton +
`--features smp-selftest,v020-production-diagnostic` 的默认 4-vCPU boot/role_loader 回归，
不是 formal 验收，也不证明非 CPU0 控制调度。

## 未运行 / 仍缺

- 未跑全 workspace 测试；未跑 x86、真实硬件、native 控制角色调度。
- 未改 `docs/design/**`，未提升任何 formal 门（设计仍 `Proposed`、运行 `NOT_RUN`）。
