# V0.4.0 F13.CapabilityValidate — native snapshot-view gate 窄 scope BOUND（第16轮，2026-12-26）

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371`。
- 设计仍 **Proposed / runtime NOT_RUN / formal_verdict=false**；本行 `verification_status=NOT_RUN`。
- 本轮执行 owner 决策 D4（`docs/implementation/v040-owner-decisions-20261226.md`）：把已默认启用的
  native snapshot-view gate 作为 `F13.CapabilityValidate`（R2-ICD-053）的**窄 scope** BOUND 候选。
  未改 Rust、ABI、syscall、权限位、`freeze_status`、mandatory case 集或任何 verification 行；
  沿用工作树既有未提交改动，未 revert、未 commit。

## 结论

- **已落 BOUND（仅窄 scope）**：`interface_catalog.csv` R2-ICD-053 `status=Proposed / BOUND`、
  `implementation_symbol=NativeViewCandidateGate`、`r710_selection_contract.actual_symbol=
  NativeViewCandidateGate` / `binding=BOUND`。
- **bound 前/后**：`bound=2 / unbound=87 / dependency_entries=12` →
  `bound=3 / unbound=86 / dependency_entries=21`；`catalog_implementation_symbol` 2 → 3。
  `verification_matrix` 仍 527 行 `NOT_RUN`，`ledger` 89 行 `verification_status` 仍全部 `NOT_RUN`。
- **symbol/path**：`NativeViewCandidateGate`（bridge 源文件字面存在）；
  `crates/kernel-core/src/security/cap_validate_bridge_v040.rs`；
  sha256 `511a7031d40ee3a9bd5ceec69592061ae234ad35d1f03e9f3b432485377d200f`。
- 实际门方法 `validate` / `admit`（`cap_validate_bridge_v040.rs:379,393`）、`revoke`（`:358`）；
  native 调用点是 `kernel/src/arch/aarch64/production/signed_control/native.rs:905` 的
  `read_snapshot`：`:939` `.validate(...)`、`:967` `gate.admit(...)`，`retire_role` `:483`
  `gate.revoke()`。本行 `verification_status=NOT_RUN`，不是 F13 完成、不是运行 PASS。

## 严格审计：为什么可以落（仅静态窄绑定）

- symbol 是真实字面：`pub struct NativeViewCandidateGate` 在 bridge 文件；`impl` 内
  `pub fn validate(` / `pub fn admit(` / `pub fn revoke(` 均为实码；`validate` 重新 bridge 当前
  `CapRecordV3`+label 并与绑定时记录比较，`admit` 在 `read_protected_into` 前再次复核。
- 未被“默认关闭”削弱：`kernel/Cargo.toml:19` 的 default 含
  `v040-cap-validate-native-gate-trial`（`:349` 转发 `cyxia-kernel-core/v040-cap-validate-bridge-trial`；
  `crates/kernel-core/Cargo.toml:16` 定义）。第15轮用含 `business-package.elf/.sig` 的 catalog
  重跑 default catalog check，cfgs 含 `cyxia_business_package`、`.d` 含 `native.rs`，exit 0；
  本轮确认该 default 与 feature 定义仍在，未重跑 cargo。
- 依赖可钉：`r710_binding_dependencies.json` 为 R2-ICD-053 增加 9 条直接依赖（见下），
  并把因并发改动变化的 `kernel/Cargo.toml`、`crates/kernel-core/src/security/mod.rs` sha
  对三条 BOUND 行一起刷新；本文件只钉现状，不声称语义。guard 的
  source/sha/literal/dependency/evidence 校验全过。
- 默认路径只有加检查不放权：`bind_view` 建 gate（watermark 初始 1，重绑继承旧值、closed 拒绝），
  `read_snapshot` 在旧 `check_snapshot_view` 等全部通过后 `validate`，在 `read_protected_into`
  前 `admit`；`retire_role` 在 `revoke_view` 后 bump。旧 `authorized`、`ViewGrant`、`VerifiedSpan`、
  sample scope 检查均未删改，新 gate 只可能追加拒绝。
- 79 条 case 级镜像已按 guard 的 interface→case 双射要求同步（`actual_symbol`/`binding`），
  guard 双向一致；`required_when_case_selected` 仍全 true，`r79_selection_contract` 仍 UNBOUND。

## 窄 scope 只覆盖

`NativeControl` 三个 snapshot view 角色（`OperationsView` / `SecurityView` / `ControllerView`）的
只读 snapshot-view capability 校验：`NativeViewCandidateGate` 按 view 持有**内存态**候选
watermark（`RootRevocation`）与 record；`bind_view` / `read_snapshot` / `retire_role` 的
`NativeViewCandidateGate::new` / `validate` / `admit` / `revoke` 子段。默认 feature
`v040-cap-validate-native-gate-trial` 只在 `cyxia_startup_catalog` signed 构建实际编译。

## 明确不覆盖（不得据此声称完整）

- 通用对象 cap、非 snapshot 的 label/object_kind/rights、`StaticControlCaps` 的其它 root 形状；
- 持久化/durable watermark、跨 CPU 线性化、record reissue、descendant delegation、creation 授权、
  `check_policy` / `ValidatedRoleManifest::can_act` / placement / `verify_live` / 对象生命周期；
- 审计 `AuditProjection`、原子不可逆 admission、真实设备/网络/媒体/文件对象门；
- **无 QEMU / 真实 EL0 / aarch64 运行镜像 / 正式 MODEL_CHECK 证据**；`verification_status=NOT_RUN`，
  formal_verdict=false；**F13 其余四个接口仍 UNBOUND**，本行不是 F13 完成。

## 重要残余：79 条 case 镜像不是 79 个 case 的语义覆盖

guard 要求 BOUND interface 的**每个** `selected_required_semantics` 条目都镜像 symbol/binding；
F13 的 79 个 mandatory case 因此全部得到 `actual_symbol=NativeViewCandidateGate` / `binding=BOUND`。
这些 case 含通用对象 cap、TOCTOU、审计、网络/设备、媒体与 KOP 场景，**多数并非 snapshot-view
能力校验**；本 gate 不能实现它们，79 条镜像只是接口级机械一致性，**不得读作这些 case 已实现、
已绑定语义或 PASS**。这是 BOUND 枚举无 scope 字段的结构性过度声明风险（同
`v040-binding-audit-20261226.md` R1）；owner D4 已明确授权窄 scope 并列出排除项，本报告再作
边界声明。本行 `freeze_status=UNBOUND`、所有 case/verification 仍 `NOT_RUN`。若 lead/owner 认为
该风险不可接受，只需回退本轮 R2-ICD-053 的 catalog/ledger 字段、79 条 case 镜像、依赖条目及
对应计数，候选实现仍在（未改 Rust）。

## 改动文件（仅授权范围）

| 文件 | 改动 |
|---|---|
| `docs/design/v0.4/r7.10/interface_catalog.csv` | R2-ICD-053：`implementation_symbol`、`status=Proposed / BOUND`、`r710_selection_contract.actual_symbol/binding`（+ 其余列未动） |
| `docs/design/v0.4/r7.10/cross_module_cases.csv` | 79 个 case 的 F13 `selected_required_semantics` 条目 `actual_symbol`/`binding` 镜像；未改 mandatory 集/其它语义 |
| `docs/design/v0.4/r7.10/manifest.json` | 仅 `files` 中 `interface_catalog.csv`、`cross_module_cases.csv` 的 sha256/bytes 刷新 |
| `docs/implementation/r710_implementation_binding.csv` | 第 54 行 R2-ICD-053：`BOUND`、symbol/path/sha、evidence/notes（窄 scope）；`verification_status=NOT_RUN` |
| `docs/implementation/r710_binding_dependencies.json` | 新增 R2-ICD-053 的 9 条依赖；刷新 `kernel/Cargo.toml`、`crates/kernel-core/src/security/mod.rs` 当前 sha（三条 BOUND 共用） |
| `tests/host/test_r710_implementation_binding.py` | 3 个 BOUND 常量/依赖闭包/计数（bound 3、unbound 86、dependency_entries 21、catalog positive 3）；新增 F13 窄 scope 断言；32 → 33 tests |
| `docs/implementation/v040-f13-capability-binding-round16-20261226.md` | 本报告 |
| `tools/verify_r710_implementation_binding.py` | 未改：既有 case 双射 + dependency 校验即可通过 |

R2-ICD-053 依赖（`r710_binding_dependencies.json`，均 pin 当前 sha）：
`crates/kernel-core/src/security/cap_validate_bridge_v040.rs`（gate）、
`crates/kernel-core/src/security/cap_family_v1.rs`（family）、
`crates/kernel-core/src/security/cap_record_v3.rs`（record/label/权限常量）、
`crates/kernel-core/src/security/mod.rs`（模块接线）、
`kernel/src/arch/aarch64/production/signed_control/native.rs`（native 调用点/水印 owner）、
`kernel/src/arch/aarch64/production/signed_control.rs`（ReadSnapshot dispatcher）、
`crates/kernel-core/src/control_plane/snapshot_store_v3.rs`（被保护的 view store）、
`kernel/Cargo.toml`（default feature）、`crates/kernel-core/Cargo.toml`（bridge feature）。

## 命令 / 退出码（cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | exit | 结果 |
|---|---:|---|
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | `STATIC_DESIGN_SELF_CHECK_PASS`；`HISTORICAL_UNAVAILABLE`；runtime NOT_RUN / formal false |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；bound=3 / unbound=86 / dependency_entries=21 |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding` | 0 | Ran 33 tests，OK |
| 5 个 r710 host tests（implementation_binding 33 + coverage / f04 waitenroll / historical guard / readme counts 33） | 0 | Ran 66 tests，OK |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | `COVERAGE_ONLY_PASS`；covered 89/89；implementation_binding=NOT_CLAIMED |
| manifest `files` sha/bytes 自检（34 files）与 `git diff --check` | 0 | 0 失配；无空白错误 |

本轮未重跑 cargo / QEMU / EL0 / 全量 workspace；默认启用编译证据沿用第13/15轮文档，不重复冒充新运行。
`docs/design/v0.4/r7.10/verify_r710.py` 的 `STATIC_DESIGN_SELF_CHECK_PASS` 只是设计索引自检，
不是实现正确性/运行 PASS。

## 残余

1. 纯静态 + host 模型门（第13轮 3 个 `NativeViewCandidateGate` 测试与既有 4 个 bridge 测试）；
   没有真实 native 路径证据，verification 仍 NOT_RUN；不能提升任何正式门。
2. 79 条 case 镜像的 scope 无字段可表达（见上）；下游必须结合 evidence/notes 与本文读窄 scope。
3. watermark 仍是 CPU0 单主、内存态、非持久、不跨 CPU 线性化；无 reissue/delegation/audit。
4. Rust 源码注释仍留有 “Default-off F13 candidate” 旧措辞（不在本轮写范围，未改）；以
   `kernel/Cargo.toml:19` 与第15轮文档为准。
5. 并发工作树中 `kernel/Cargo.toml` 等依赖在本轮开始时已被其它 lane 改动，本轮按当前字节重新 pin；
   后续任何依赖改变会让 guard 失败（预期保护）。
