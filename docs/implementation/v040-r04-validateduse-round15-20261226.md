# V0.4.0 第15轮小缺口修复 — R-04 ValidatedUse 绑定验证时全记录

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。沿用已有未提交改动，未 revert、未
commit。设计 `docs/design/v0.4/r7.10/manifest.json` 仍 Proposed，`runtime_status=NOT_RUN`、
`formal_verdict=false`；F13 仍不是实现也不是正式门。

## 问题

第14轮审计 `docs/implementation/v040-closure-audit-04-16-20261226.md:39-49` R-04 残余
观察：`ValidatedUse` 只保存 7 个字段，`admit_use` 只比这 7 个字段，缺 `object_kind` /
`depth` / `parent_cap_id` / `parent_record_generation`。因此把 child permit 配上
「depth=2、parent 换成另一合法值」或改 `object_kind` 的另一个 well-formed record，
`admit_use` 仍 `Ok(())`。bridge 的 `current_root` 用整份 `FamilyRecord` 相等比较能
挡住该路径（`cap_validate_bridge_v040.rs:453-462`、`:363-377`），但直接消费候选模型
的调用方仍依赖弱检查，候选模型自身不闭合。

## 修复（仅候选模型）

- `crates/kernel-core/src/security/cap_family_v1.rs:304-315`：`ValidatedUse` 改为携带
  `validate_use` 当时看到的整份私有 `FamilyRecord`，不是只挑字段，也不做有损摘要；
  holder/target/各 generation 即原 record 值。
- `crates/kernel-core/src/security/cap_family_v1.rs:326-344`：新增 `object_kind()` /
  `depth()` / `parent_cap_id()` / `parent_record_generation()` 访问器；原 `cap_id()` /
  `record_generation()` / `rights()` / `root_revocation_generation()` 保持，改由快照取值。
- `crates/kernel-core/src/security/cap_family_v1.rs:373`：`validate_use` 成功后保存整份快照。
- `crates/kernel-core/src/security/cap_family_v1.rs:390-400`：`admit_use` 先
  `record.is_well_formed()`，再要求 `permit.record == *record`，不等即
  `FamilyDenial::InvalidRequest`；随后沿用 `check_root` 的当前 watermark 复核。
  因此 reparent（parent id/generation）、depth、object_kind、target、holder、rights、
  record_generation、cap_id、root_cap_id、root_revocation_generation 任一漂移，即使
  新 record 形状仍合法也被拒；同字段仍成功，旧 watermark 仍 `StaleGeneration`。
- 未改 `validate_use` / `admit_use` / `delegate` / `revoke` 签名、
  `CAP_FAMILY_MAX_DEPTH`、衰减/父链/父撤销语义；未改 bridge
  （`cap_validate_bridge_v040.rs` 无 diff）。
- 整份快照比较自动覆盖今后新增的 `FamilyRecord` 字段；没有单独的 64-bit 摘要，
  因此不需要额外的「original generation/identity 摘要」字段。

## 测试（`crates/kernel-core/tests/cap_family_v1.rs`，10 → 12）

- `:328` `validated_use_retains_and_admits_the_same_validated_record`：8 个访问器与
  child 一致，两次 validate 的快照相等，同 record `admit_use` → `Ok(())`（正例）。
- `:357` `admit_rejects_well_formed_reparent_depth_kind_target_and_holder_changes`：
  11 个单字段变体均先断言 `is_well_formed()`，再断言 `admit_use` →
  `Err(InvalidRequest)`；覆盖 reparent 的 parent cap id 与 parent record generation、
  depth、object_kind、target、holder、rights、record_generation、cap_id、
  root_cap_id、root watermark。最后再次断言原 record 仍 `Ok(())`。
- 原有 10 个测试未改并全过：衰减、depth 上界、父链不可重挂、root 撤销→全部后代、
  validate→revoke→admit TOCTOU、溢出关闭、holder/target/rights 校验等。

## 验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0，全部 `git cyx-run`，--locked --offline）

| 命令 | exit | 结果 |
|---|---:|---|
| `cargo test -p cyxia-kernel-core --test cap_family_v1` | 0 | 12 passed / 0 failed |
| `cargo test -p cyxia-kernel-core --test cap_validate_bridge_v040` | 0 | 4 passed / 0 failed（默认 feature） |
| `cargo test -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test cap_validate_bridge_v040 --test cap_creation_audit_v1 --test media_staging` | 0 | 7 + 11 + 15 passed / 0 failed |
| `cargo test -p cyxia-kernel-core --lib` | 0 | 1032 passed / 0 failed |
| `rustfmt --edition 2024 --check crates/kernel-core/src/security/cap_family_v1.rs crates/kernel-core/tests/cap_family_v1.rs` | 0 | 通过 |
| `git diff --check` | 0 | 通过；两目标文件是未跟踪文件，另用 `git diff --no-index --check /dev/null <file>` 无空白告警 |

未运行：QEMU / aarch64 native build / workspace 全量 / 正式 MODEL_CHECK。

## 残余

- 仍是候选模型与 host 测试；无默认 F13 gate / syscall caller / 持久化 / 跨 CPU
  线性化 / record reissue。F13 五个接口仍 UNBOUND / NOT_RUN，设计仍 Proposed。
- 本次闭合的是「validate 后、admit 前 record 被换成另一份形状合法的 record」这一
  候选模型缺口；不证明调用方做了最终 admit 与不可逆动作的原子性，也不替代
  `docs/implementation/v040-closure-audit-04-16-20261226.md:100-115` 的 owner 阻断。
- bridge 未改；bridge 的 `current_root` 全字段比较与 feature 门槛行为保持不变。
