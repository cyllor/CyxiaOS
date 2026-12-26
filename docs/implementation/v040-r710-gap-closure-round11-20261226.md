# V0.4.0 / R7.10 缺口补齐 — 第十一轮（2026-12-26，第 10 goal round）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / NOT_RUN；无正式 PASS。上一轮 F04.WaitEnroll BOUND 后，本轮做了 4 路。

## 本轮 4 路

| 路 | 结果 | 验证 |
|---|---|---|
| F04 trial 默认启用 | `kernel/Cargo.toml:19` default features 加 `v040-ipc-wait-bridge-trial`。**仅 `cyxia_startup_catalog` signed 构建**编译 signed_syscalls，普通 default 走 resident.rs 不变。blocking-empty 现在真正走 enroll→copyout/finish_copy→complete/timeout/ACK retire。内存 ≤8×208B，计入既有 IpcAndCompletion charge。**这与 owner packet Q1 原文“默认关闭”相反**（本轮按任务指令推进，docs 标注 owner 可 revert） | wait 19/12/4/5=40；catalog default cargo check 0；普通 default check 0；workspace 4137 passed；6 Python host 45 tests；realtime default 79 |
| binding 审计 | 静态自洽：catalog/ledger/selection contract symbol 一致；sha `cf042de0…` 匹配；manifest 34 files 0 失配；verification 仍 NOT_RUN / formal false。修正文档 wait 测试数 5→4、WaitModel::enroll 353→357；新增 1 条 binding 断言；记录主要残留风险：无 QEMU/真实路径证据、sha 只钉 signed_syscalls.rs，未钉 bridge/model/Cargo；owner Q1–Q4 前置未满足 | 19 tests；binding guard bound=1/unbound=88；verify_r710 0 |
| 下一 BOUND 候选 | 新 `r710-next-bound-candidate-20261226.md`：`F04.ResultAck` 可作下一“窄 scope”候选（0x31 flags=2 非 stream 单槽 recv ACK → WaitModel::acknowledge/retire）；**完整 ResultAck 不可 BOUND**：stream_binding/stream_generation/acked_seq/retained_refs 均无。未改 contract/ledger | 35 tests (wait/bridge/wiring) |
| witness 边界 + 文档收口 | `FlushProof::from_driver` 也改 `#[cfg(test)]` + host-only doc；`v040_witness_boundary` 3 tests；文档“当前状态”补 bound=1 后补指针，不改历史快照 | kernel-core lib 1026；witness 3 |

## 关于默认启用的治理注记

owner 决策包 Q1 的推荐文本是“接受默认关闭的 trial 作为 BOUND 入口”。本轮按“补齐缺口”
的指令将 feature 加入 kernel default，**等于选了包中的进一步方案**：默认 catalog signed
构建会实际运行 WaitModel 路径。若 owner 不接受，只需从 `kernel/Cargo.toml:19` 去掉
`v040-ipc-wait-bridge-trial` 并回退该切片文档/测试即可回到默认关闭；`Objects::receive`
binding 本身不变（feature off 时仍是旧 BLOCKED→PC 重试路径）。未借此提升任何正式门。

## 合并验证（工作树，无并行 agent 后）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_ipc_wait --test v040_ipc_wait_bridge --test v040_ipc_wait_wiring --test v040_ipc_blocking --locked --offline` | 0 | 19+12+4+5 passed |
| `git cyx-run cargo test --workspace --locked --offline` | 0 | 4137 passed, 1 ignored |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过 |
| `git diff --check` | 0 | 通过 |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | bound=1/unbound=88; runtime NOT_RUN |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding` | 0 | 19 passed |

仍缺：无 QEMU/EL0 运行；F04 WaitEnroll 只窄绑定，ResultAck 未绑定；F12/F13 等仍是
feature-gated / candidate only；89 interface 中 88 仍 UNBOUND。

## 追加：F15 evidence history（late）

par3-f15eval 回报的 F15 模型补强（本轮结束前并入）：
- `f15_candidate_v040.rs`：per-slot 有界 evidence history（4）；`EvidenceResult` 新增
  `ContradictsIdentity`/`CheckerCrash`/`RunnerLost`；no-decision 结果（Unknown/Unsupported/
  Undecided/CheckerCrash/RunnerLost/ToolSummary）不再覆盖已有可靠 PASS；可靠 FAIL 仍封存；
  verifier 从历史找可靠 PASS，aggregate 保持 any FAIL→FAIL/缺证→NOT_RUN/全 PASS→PASS。
- `f15_evidence_v040.rs` 23→27 tests；新 `v040-f15-evidence-history-20261226.md`。
- 验证：f15_evidence 27 passed，kernel-core lib 1026 passed，fmt/diff/guards 0；
  F15 仍 UNBOUND、无 production caller、无正式 TestRegistry/Judge。
