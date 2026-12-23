# A09 F10 REV-24 修复与 post-fix blocker 自检载体（PREPARATION_ONLY）

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-10-acceptance-harness-20261219`
- 分支：`work/a09-impl-10-acceptance-harness-20261219`
- 起点：`fb6e0482db6916b4b799490afd7df9b0ede4b096`
- 性质：**PREPARATION_ONLY 测试/自检载体**。只修 REV-24 的测试缺口并新增
  post-fix blocker 自检载体；默认构建路径与 `unified-cpu-pool` 默认关闭不变，
  不改 `docs/design`、`contracts/g1` 或任何正式门，不 commit。
- 状态（未改）：设计 `Proposed`、G1 `NOT_READY`、G1-IF-01 的 8 个 gap 全部
  `OPEN`/`evidence=null`。本文件的 host 结果不是运行验收 PASS，QEMU/实体仍
  `NOT_RUN`。

## 1. 依赖：F01 修复不在本工作树（合并前预期 RED）

REVIEW 的五个 blocker/should-fix 负向用例（epoch max = REV-01、source gen
stale = REV-02、target busy = REV-03、NotEntered 矛盾 = REV-05、owner identity
collision = REV-04）的生产修复由 **F01** 在另一个工作树完成，本工作树仍是
pre-fix 源码。当前 F01 修复快照（只读参照，未修改该树）：

- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-01-eligibility-adapter-20261219`
- 起点同为 `fb6e0482db6916b4b799490afd7df9b0ede4b096`；以下文件在该树中是
  未提交新增/修改（快照 sha256，2026-12-19 读取）：

| 文件 | sha256 |
| --- | --- |
| `crates/prototype/src/domains/tasks/scheduler/owner_stop.rs` | `ddea9350af266f25475656872bf6543c646260a8c90233c10fb8acc5537ee2f6` |
| `crates/prototype/src/domains/tasks/scheduler.rs` | `2d1ac5acc45a0f7f341b38d08f2705d1064f47c3271fd63b7a288bbd512dd5c3` |
| `crates/kernel-core/src/unified_cpu_pool.rs` | `071df13111bbba62cf18a3372debf16cea5f780cb59d37d50f69a3c413b09776` |
| `crates/prototype/tests/unified_cpu_owner_scheduler.rs` | `94ce5f0a6a300b7e614eb24679cce645c6bf8453d780ea4d9f773df79b331b18` |

因此 carrier 是**红到绿**的：在本工作树（pre-fix）`--run default` 的源码 pin 与
负向测试存在性检查会失败（exit 1），并逐条列出缺失的 F01 修复；合并 F01 后应
全绿。`--run feature` 先做同一源码 preflight，缺失时直接 exit 1，**不会**因
`cargo test` 过滤不到测试名而“0 passed”假绿。

可只读地对另一工作树验证源码 pin（不修改该树、不运行其 cargo）：

```sh
CYXIA_POST_FIX_SOURCE_ROOT=/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-impl-01-eligibility-adapter-20261219 \
  git cyx-run python3 -B -m unittest tests.host.test_a09_post_fix_blocker_gates -v
```

## 2. REV-24：slot0 防溢出与 claim-key mismatch 的行为测试（只改 host 测试）

REV-24 原状：`settlement_finish.rs` 的 `slot.checked_sub(1)` 与 `settlement.rs`
的 claim-key mismatch 分支只有源码文本 pin，改回 `slot - 1` 或删掉检查时测试
不会失败。本次**不改任何生产文件**（避免改默认/候选行为，也避免使已绑定的
Chromium 源摘要失效）：`settlement.rs` / `settlement_finish.rs` 的 sha256 与
起点相同（`9e98d99d…` / `580008c3…`）。只在 host 测试里编译/执行**从生产源
逐字抽取或派生**的代码，用实际行为取代纯文本 pin。

### 2.1 slot0 防溢出

- `tests/host/test_signed_scheduler_settlement.py` 新增
  `test_settlement_finish_slot_guard_fails_closed_for_slot_zero`：从
  `settlement_finish.rs` 逐字抽取 feature/default 两段 `let ... index` 语句，
  包进 `fn slot_index(slot: usize) -> usize`；用 `rustc --test
  -C overflow-checks=off --cfg 'feature="unified-cpu-pool"'` 编译执行：
  - `1→0, 2→1, 3→2`；
  - `slot 0` 通过 `checked_sub(1)` 的 `let Some(...) else { fatal(...) }`
    **panic（fail-closed）**。
  关闭溢出检查是为了让“改回 `slot - 1`”会**回绕成 `usize::MAX` 并返回**，从而
  使该行为用例失败——原纯文本 pin 抓不到这种回退。
- 原文本 pin（`let Some(index) = slot.checked_sub(1)` 与默认 `let index =
  slot - 1;`）保留，作为位置/默认分支的补充；tripwire/W05 的既有 pin 不变。

### 2.2 claim-key mismatch

- 共享模板 `native_scheduler_settlement_harness.rs.in` **保持不变**。新增
  `test_unified_cpu_pool_candidate_claim_key_mismatch_is_rejected` 在临时目录
  生成派生 harness：取 `source_program()`，在 `mod native` 末尾注入 3 个
  feature 负向用例，并额外生成 `settlement.rs` 的**临时副本**（只把 mailbox
  `#[path]` 改为绝对路径并追加 `cfg(feature)` 的 `test_publish_with_key` 测试
  失配注入函数）。生产 `settlement.rs`/普通构建不含该函数；`submit` 仍只从
  dispatch 推导 key。
- 3 个派生 Rust 负向用例（每条在独立进程运行，均调用实际 `recover_admitted`
  → `recover_current`）：
  - `unified_candidate_rejects_substituted_claim_key_without_accounting`
    （sequence 被换）：`Err(SvcError::Unauthorized)`；
  - `unified_candidate_rejects_substituted_generation_without_accounting`
    （generation 被换）；
  - `unified_candidate_rejects_a_record_misrouted_to_another_mailbox`
    （`request.dispatch.cpu` 与 mailbox slot 不符）。
  每条都断言：mailbox `occupied()` 且 `!pending()`（保留 CLAIMED custody、不可
  重放/交付）、scheduler 的 `active`/`cpu_spent_ns` 未变、scheduler gate 已
  释放（可再次 `try_claim_settlement_scheduler()`）。
- `test_unified_cpu_pool_candidate_claim_key_mismatch_is_rejected` 要求派生程序
  至少 31 个用例（原 28 + 新 3），删除分支检查会使 `Unauthorized` 断言失败。

## 3. post-fix blocker 自检载体（区分 default / feature）

新增两个文件：

| 文件 | 作用 |
| --- | --- |
| `tools/a09_post_fix_blocker_selfcheck.py` | 可直接运行的 post-fix 自检脚本；打印/执行分离的 DEFAULT（无 feature，只读源码 pin + REV-24 carrier 检查）与 FEATURE（显式 `--features unified-cpu-pool` 的 prototype 负向行为测试）。`--list-cases` 列出五个 REVIEW 用例。 |
| `tests/host/test_a09_post_fix_blocker_gates.py` | 默认组 host 断言：F01 修复源码 pin、负向测试存在性、五用例清单、default/feature 命令分离、REV-24 行为测试存在、主 selfcheck 已列入 post-fix 组与 prototype 目标、文档/默认 feature 关闭。 |

`tools/a09_r2_post_integration_selfcheck.py` 的扩展：

- 新增 `PROTOTYPE_CANDIDATE_TEST_TARGETS = ("unified_cpu_owner_scheduler",
  "unified_completion_supply")`，FEATURE 组新增
  `cargo test -p cyxia-prototype --features unified-cpu-pool --test ...`
  （对应 REV-22：prototype 两个 feature 测试不再漏跑）。
- 新增 `POST_FIX_COMMANDS` 与 `--run post-fix`，把 REVIEW 的五个 blocker 负向
  用例列入自检名单（委托 `a09_post_fix_blocker_selfcheck.py --run all`）；
  `--run default` / `--run feature` / `--run all` 的原有绿色组语义保持不变，
  post-fix 组在 F01 合并前预期为 RED。
- `tests/host/test_a09_r2_post_integration_candidate.py` 同步断言 prototype
  feature 目标、两个 feature 命令与 post-fix 名单。

五个用例与 F01 负向测试名：

| case id | REVIEW | 负向行为测试（`crates/prototype/tests/unified_cpu_owner_scheduler.rs`，全文件首行 `#![cfg(feature = "unified-cpu-pool")]`） |
| --- | --- | --- |
| `epoch_max` | REV-01 | `settle_and_relocate_owned_epoch_exhaustion_is_a_noop_and_preserves_token` |
| `source_gen_stale` | REV-02 | `settle_and_relocate_owned_rejects_stale_source_generation_before_mutation` |
| `target_busy` | REV-03 | `settle_and_relocate_owned_target_credit_busy_preserves_source_and_is_retryable` |
| `not_entered_contradiction` | REV-05 | `not_entered_proof_rejects_actual_consumption_and_retry_succeeds`、`not_entered_migration_rejects_ran_workload_before_mutating_placement` |
| `owner_identity_collision` | REV-04 | `owner_custody_sequence_and_epoch_are_continuous_across_dispatches_and_migration` |

源码 pin 覆盖（`source_contract_failures`）：
`settle_and_relocate_owned` 必须 `&mut StoppedDispatch`、`source_now: CpuRef`、
`checked_next()` 在 `accounting_snapshot`/真实 `settle_dispatch` 之前、
`validate_current_cpu(source, source_now)?` 与 source/layout generation 一致、
`preflight.relocate` 在真实 settle 之前、`validate_receipt` 拒绝
`NotEntered && (actual_ns != 0 || ran_workload)`、Scheduler 按 thread slot 保留
`owners`/`accounting_snapshot`、owner identity 的 process-unique `instance` 与
epoch 回退拒绝。

### 命令（工作树根目录，经 `git cyx-run`）

```sh
# post-fix 载体：默认/feature 分离打印；--run 才执行
git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py
git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --run default
git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --run feature
git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --run all

# 合并 F01 后，也可由主自检列出/执行 post-fix 组
git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run post-fix
```

## 4. 实测记录（本工作树，经 `git cyx-run`）

| 命令 | 退出码 | 结果摘要 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_signed_scheduler_settlement -v` | 0 | Ran 7 tests OK：含 slot0 行为用例（overflow-checks off）与 claim-key mismatch 派生 harness 3 个负向用例（31 例） |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_impl_10_default_boundary_tripwire tests.host.test_a09_w05_cpu_slot_candidate tests.host.test_a09_r2_post_integration_candidate -v` | 0 | 14 tests OK（tripwire 10 + w05 4）；R2 self-check 5 tests OK；设计与 Chromium 绑定摘要一致（生产源未改） |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_post_fix_blocker_gates -v` | 1（预期 RED） | Ran 8 tests，2 failures：`source_contract_failures` + `required_test_failures` 逐条列出缺失的 F01 修复；其余 6 项 carrier/REV-24 断言通过 |
| `CYXIA_POST_FIX_SOURCE_ROOT=<F01 工作树> git cyx-run python3 -B -m unittest tests.host.test_a09_post_fix_blocker_gates -v` | 0（GREEN 对照） | Ran 8 tests OK：对 F01 源码快照的 5 类源码 pin 与 6 个负向测试名存在性通过（只读，未跑该树 cargo） |
| `git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --list-cases` | 0 | 列出五个 case（REV-01..05）及 6 个 Rust 负向测试名 |
| `git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --run default` | 1（预期 RED） | host 源码 pin 组失败，逐条输出 F01 缺失项 |
| `git cyx-run python3 -B tools/a09_post_fix_blocker_selfcheck.py --run feature` | 1（预期 RED） | preflight 拒绝运行 cargo，不产生“0 tests passed”假绿 |
| `git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run default` | 0 | 默认组全绿（Python 4 模块 + contracts cpu_slots 4 + kernel-core CPU0 单测 1） |
| `git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run feature` | 0 | 11 个 kernel-core 目标 94 passed + prototype `unified_completion_supply` 6 + `unified_cpu_owner_scheduler` 9 = 109 passed，0 failed |
| `git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run all` | 0 | default + feature 两组全绿（纯 host） |
| `git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run post-fix` | 1（预期 RED） | 委托 post-fix carrier；F01 未合并前按设计失败 |
| 临时把 `settlement_finish.rs` feature 分支改回 `let index = slot - 1;` 后只跑 slot0 行为用例 | 1（RED 对照） | 抽取 marker 失败（errors=1），证明行为用例会在无 checked guard 时失败；之后恢复原字节（sha256 校验一致） |
| 临时把 `settlement.rs` mismatch 条件改为 `if false` 后只跑 mismatch 用例 | 1（RED 对照） | 派生 harness 3 个负向均失败（failures=3）；之后恢复原字节（sha256 校验一致） |

环境注意：共享 target（`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/archopt-target`）
曾被并行 F01 工作树用**更晚 mtime 的 kernel-core 源码**构建，导致本工作树的
prototype feature 测试首次复用带 `instance` 字段的旧 artifact 而失败（2 failed）。
只 `touch` 本工作树 `crates/kernel-core/src/unified_cpu_pool.rs` 等 3 个源文件
触发本树重编译后，`--run feature` 109 passed / 0 failed。未改任何源字节，
未 clean 共享 target。

## 5. 未运行 / 仍为 NOT_RUN

- 未在 F01 工作树运行 cargo/feature 测试（该树由 F01 负责，避免与其并行构建
  冲突）；本 carrier 只读校验了它的源码 pin（上表 GREEN 对照）。
- 未在本工作树运行合并 F01 后的 feature 负向组（依赖尚未合并），因此
  `--run feature` 的 GREEN 尚无实测；已实测 preflight RED 与 F01 源码 pin GREEN。
- 未运行 QEMU、实体 A53、native 运行、全 workspace 构建、Chromium、clippy；
  host 结果不是正式验收，不提升 G1/G2/G3/G4-QEMU/G5-ARCH。
