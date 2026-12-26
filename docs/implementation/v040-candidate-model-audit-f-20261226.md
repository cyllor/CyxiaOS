# V0.4.0 / R7.10 候选模型独立审计 F（R-16 FlushProof host witness 边界，2026-12-26）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；
  HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。
- 设计：`docs/design/v0.4/r7.10` 仍 Proposed / `runtime_status=NOT_RUN` /
  `formal_verdict=false`。本审计未改 `docs/design/**`，未提升门、未新增 syscall/ABI、
  未提交 commit、未 revert。
- 接续：`v040-candidate-model-audit-e-20261225.md:67-69` 的未确认观察
  （`device.rs:350` 的 `FlushProof::from_driver` 仍未 `#[cfg(test)]`）。本轮只处理
  这一 host witness 切片与 implementation binding 的当前状态索引。

## 结论

- **F-01 已修**：`FlushProof::from_driver` 全仓只被 `device.rs` 内
  `#[cfg(test)] mod tests` 的 3 个 `v0199_sec_d08_*` 测试调用（7 处）；它是
  host-contract 模型的构造缝，不是原生 driver FLUSH 证据。现在与
  `CompletionProof::from_driver`、`ReliableReset::from_driver`、
  `VerifiedTls::from_native_tls` 同等：构造器 `#[cfg(test)]`，rustdoc 明示
  host-test-only、无 native driver caller。
- **没有生产引用 / 没有假 bridge**：driver-virtio 块路径有自己的 `Operation::Flush`
  completion 证据（`cyxia_driver_virtio::Queue` 的 `Completion` token），本模块不把
  它转成 `FlushProof`。默认（非 test）编译中该构造器不存在。
- 设计与正式门未变：`verification_status` 仍 NOT_RUN。当前 ledger 为
  `bound=1 / unbound=88`（F04.WaitEnroll），runtime NOT_RUN、formal false。

## 改动

- `crates/kernel-core/src/security/device.rs`
  - module 头 R-16 host-contract 边界列表加入 `FlushProof`。
  - `FlushProof` rustdoc 从“native driver 构造的 real device FLUSH completion
    evidence”改为 host-contract FLUSH completion witness（test-only，不覆盖原生证据）。
  - `FlushProof::from_driver` 加 `#[cfg(test)]` 与 host-test-only 构造缝 doc；
    去掉 `#[allow(dead_code)]` 和“native authority adapter once integrated”表述。
  - `FlushGate::flush` doc 标为 host-model FLUSH completion。
  - 类型仍 `pub`（`FlushGate::flush` 的签名引用它），字段私有；非 test 代码无法
    构造 proof —— 与 `CompletionProof` / `ReliableReset` 同一模式。
- `crates/kernel-core/tests/v040_witness_boundary.rs`
  - `host_witness_constructors_are_cfg_test_only` 增钉
    `FlushProof::from_driver` 的 `#[cfg(test)]` 文本；生产路径 forbidden 列表新增
    `FlushProof`。
  - 新 `flush_proof_witness_is_confined_to_the_unit_test_module`：所有
    `FlushProof::from_driver` 引用必须在 `#[cfg(test)] mod tests` 之后，且仍有测试
    构造、host-only rustdoc 保留。守卫测试 2 → 3。
- `docs/implementation` 当前状态索引（只加后补指针，不改历史轮次快照）：
  - `r710-binding-readiness-20261225.md`：后补 ledger 现 `bound=1 / unbound=88`；
    本文 `bound=0 / unbound=89` 只代表 23:49 快照。
  - `r710-candidate-coverage-20261225.md`：后补同一指针。
  - `r710-implementation-binding-guard-20261225.md`：后补同一指针。
  - `r710-owner-decision-packet-20261225.md` 已有 00:18 后补（bound=1），未再改。
  - 未改历史快照：`v040-candidate-model-audit-{c,d,e}`、
    `v040-r710-gap-closure-round{6,7}`。

## 验证（cwd=`/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | exit | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --lib --test v040_witness_boundary --locked --offline` | 0 | lib 1026 passed；witness 3 passed |
| `git cyx-run cargo check -p cyxia-kernel-core --lib --locked --offline` | 0 | Finished（非 test cfg 编译通过） |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过 |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；bound=1 / unbound=88 |
| 全仓 `.rs` grep `FlushProof`（除 device.rs 与 tests/ 外） | — | 0 处生产引用；测试外只有 device.rs |

分开运行等价：`cargo test -p cyxia-kernel-core --lib` exit 0 / 1026 passed；
`cargo test -p cyxia-kernel-core --test v040_witness_boundary` exit 0 / 3 passed。

未运行：QEMU / 真实 EL0 / AArch64 native / 全量 workspace。上述是 host 编译与
结构守卫证据，不是运行 PASS。

## 风险 / 未决

- 守卫仍是 `include_str!` 子串结构检查，不是 Rust 语义证明。`FlushProof` 类型本身
  仍 `pub`（`FlushGate::flush` 签名需要），仅构造器受 `#[cfg(test)]` 约束；未来
  若接生产适配器，必须另立 native evidence 类型，不得把该构造器改回 `pub`。
- `FlushGate` 本身没有生产 caller；本轮未改其状态机逻辑。
- 当前状态：ledger 1 BOUND / 88 UNBOUND，`verification_status` 527/527 NOT_RUN，
  runtime NOT_RUN，formal false。
