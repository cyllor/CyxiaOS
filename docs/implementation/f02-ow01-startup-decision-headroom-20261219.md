# F02 OW01：启动期 Decision headroom 1.5 ms（稳态 500 µs 不变）

状态：实现 + 宿主/编译验证，**未改设计册、manifest、verifier 或 Chromium 来源绑定；未做 native QEMU 复跑**。
设计包仍为 `version=V0.30.3`、`revision=consolidated-r1`、`status=Proposed`，
`formal_gates={G0: REVIEW_PENDING, G1: NOT_READY, ...}`、`formal_MODEL_CHECK=NOT_RUN`。

## Owner 批准的范围

- 只在 staged cold-start / `await_deterministic_control` 的启动期，把 Decision 域上限设为
  **1_500_000 ns / 100 ms 窗口**；稳态保持 `DECISION_DOMAIN_LIMIT_NS = 500_000`。
- 不全局放宽；不改其他 class、role 或窗口；不放宽结算或超支拒绝。
- a4 的 `685,344 / 510,963 / 546,721 ns` 三笔旧观测仍是 500 µs 稳态上限下的真实超支；
  本改动不把旧失败改判为通过。

## 实现

### `crates/kernel-core/src/control_plane/role_budget_v0199.rs`

- 新增常量 `STARTUP_DECISION_DOMAIN_LIMIT_NS = 1_500_000`（`DECISION_DOMAIN_LIMIT_NS` 保持 500_000）。
- `Cpu0BudgetLedger` 增加默认关闭的 `startup_decision_headroom` 状态和
  `decision_limit_ns()` / `startup_decision_headroom()` / `set_startup_decision_headroom()`。
- `decision_credit`、`reserve` 的 Decision 检查（经 `decision_credit`）、`settle_measured` 的
  per-domain overrun 检查、`settle` 的 per-window overrun 检查都使用当前生效 limit；
  稳态、`LIMIT_NS`、`CLASS_LIMITS` 与所有保留/拒绝检查不变。
- 退出启动期但同一窗口已花超过 500 µs 时，credit 饱和为 0，窗口余量不会被重复消费；
  下一窗口恢复 500 µs。

### `kernel/src/arch/aarch64/production/signed_resident.rs`

- 新增 RAII `StartupDecisionHeadroom<'a>`：只在 `await_deterministic_control` 入口按
  `signed_business::is_staged_epoch(policy.boot_epoch())` 启用，`Drop` 在所有返回/错误路径恢复
  previous 状态，避免早期 `?`/`return` 泄漏成全局放宽。
- `minimum_decision_grant` 接收当前 `decision_limit_ns`，所有原来读取 500 µs 常量的启动
  最低额度分支改为读取该参数；`turn` 的 `fresh_domain` 以当前生效 limit 判定是否满额。
- `turn` 的 grant、`minimum_decision_grant`、`fresh_domain` 和结算都看同一个生效上限。

## 测试与命令

工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-ow01-startup-headroom`；
分支 `work/v0303-f02-ow01-startup-headroom`；起点 `cc8e3ceb6bbb0ace95566d9b0694400343fea114`。

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `git cyx-run cargo test -p cyxia-kernel-core --lib role_budget_v0199::tests -- --nocapture` | 0 | 23 passed（含 3 个新 headroom 单测） |
| `git cyx-run cargo test -p cyxia-kernel-core` | 0 | 58 suites / 1294 passed（lib 988 + 全部集成/文档测试） |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --features v0303-realtime-trial --test realtime --test realtime_strict` | 0 | 36 passed（17 + 19） |
| `git cyx-run cargo check --locked --offline --target aarch64-unknown-none-softfloat -p cyxia-kernel`（control on，fixture `df04-fixture-on`） | 0 | `cyxia_business_package`/`cyxia_startup_catalog`/`cyxia_signed_resident` 实际启用 |
| 同上，`CYXIA_CONTROL_PLANE=off` | 0 | control off 配置同样通过 |
| `git cyx-run env RUSTC=... PYTHONPATH=tools:tests/host:. python3 -B -m unittest tests.host.test_f02_startup_decision_budget -v` | 0 | 6 tests OK；内置 Rust ledger harness 8 passed（新增 4 个 headroom 回放） |
| `... tests.host.test_signed_recovery_admission tests.host.test_signed_control_snapshot tools.test_v19_native_security_source` | 0 | 62 tests OK |
| rt-default host 批次（16 个模块，与 workflow 列表一致） | 0 | 98 tests OK |
| 额外 signed/console host 批次（12 个模块） | 0* | 除 `test_signed_console_turn` 共享 target 硬链环境问题外通过；修复 target 缓存硬链后该模块 2 tests OK |

新测试覆盖：稳态 500 µs 拒绝 `500_001`；启动期允许 `600_000` 与精确 `1_500_000`、拒绝
`1_500_001`；同窗口退出恢复 500 µs 剩余 credit、下一窗口恢复满额；`settle` /
`settle_measured` 用生效 limit 判断 overrun；旧 a4 三笔超支在稳态下仍为 overrun；
常量与 `minimum_decision_grant` / `turn` / RAII guard 源码 pin。

## 后续同步：验证器已由 OW01b 更新；设计与绑定仍未改

- **设计 F02** `docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md:154`：当前只写
  “等原有 Decision 额度完整可用”，应补充“启动期 staged cold-start 1.5 ms/100 ms、稳态 500 µs、
  退出恢复、仅 `await_deterministic_control` 范围”；`:150` 的“任何测得超支完整保留”保持有效。
- **设计 F13** `docs/design/v0.30.3/分册/F13_统一安全底座与审计.md:557`：
  `resource.decision_slot_us` 的 REF 500 µs 与启动 1.5 ms 的关系需 owner 正式登记
  （保留 500 µs 为稳态参考并新增 startup-only 值，或明确修订 reference）。
- **设计 F11** `docs/design/v0.30.3/分册/F11_AI控制平面与策略闭环.md:154`：
  “裁决/登记/核验/发布 ≤0.5 ms”需注明启动期例外或由 owner 修订。
- **设计 02 / 03**：`02_架构决策与接口契约.md:510-516`（RT-ADR08 证据类别）与
  `03_需求与验收追溯矩阵.md:1646-1650`（RT-T36/T37/T40，尤其不删失败/不改阈值/不把安全降级当成功）
  保持原证据分类；新额度需新的 QEMU 身份证据，不能继承旧 a4 结论或宣称硬件 WCET。
- **旧决策记录** `docs/implementation/f02-startup-decision-budget-20261219.md:186-200`：
  该文档仍把启动 headroom 列为待 owner 决策选项，应补充 owner 已批准 1.5 ms 的记录/指向本文。
- **验证器（OW01b 已更新）**：`tools/v0199_budget_trace.py` 新增
  `STARTUP_DECISION_DOMAIN_QUOTA = 1_500_000`，并在 `native_d01` + `ordinary_start`
  可用时区分 pre-boundary 启动行（≤1.5 ms、共享启动域额度）与 post-start 稳态行
  （保持原 500 µs/400 µs 检查）；无 boundary 的旧 trace 保留原 500 µs 默认/精确公式。
  `tools/verify_v0301_d01_startup.py` 的 `budget_prefix` 与 `read_publisher_phases`
  同样区分 startup/steady；旧 a4 fixture 仍按 500 µs 回放旧失败（旧失败保留）。
  新增测试覆盖 startup 600 µs/1.5 ms 接受、1.5 ms+1 拒绝、稳态 >500 µs 拒绝、
  同窗口冷启动额度计入稳态与 legacy 无 boundary 行为。
- **SG-1 Chromium 来源绑定**：`kernel/src/arch/aarch64/production/signed_resident.rs` 的
  sha256 由 `e6b97518…` 变为 `409c4564…`，仅此 1 个 `REFERENCE_SOURCES` 漂移；
  需在集成树按 SG-1 流程重绑 `ports/chromium/sandbox_profiles.json` 的
  `reference_backend.source_evidence` + 派生 `upstream.lock.json` /
  `profile_binding_candidates.json` / 镜像 / manifest+SHA256SUMS（`verify_v0303_consolidated.py --refresh`）。
  当前 `tests.host.test_chromium_binding_freshness` 因此预期 FAIL，直到该 rebind 完成。

## 残余 / 未运行

- 未运行 native QEMU rt-default（需新构建身份）；不能宣称 native 通过或可用性已确认。
- 未更新设计册/manifest/verifier/Chromium 绑定（按本 lane 写范围）。
- 宿主测试不是时序 oracle；1.5 ms 的选择来自 owner 对 685,344 ns 最大观测的 2.19× 余量批准，
  不构成硬件 WCET 或正式门禁通过。
