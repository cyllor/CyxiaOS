# A09 R2 W10 集成后验收修正与候选自检（PREPARATION_ONLY）

- 日期：2026-12-19
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-a09-r2-w10-acceptance-20261219`
- 分支：`work/a09-r2-w10-acceptance-20261219`
- 起点：`fb6e0482db6916b4b799490afd7df9b0ede4b096`
- 性质：只修正 host 验收 harness/tripwire，新增集成后自检测试与命令脚本及本说明。
  **不改生产代码，不改 `docs/design`/`contracts/g1`，不 commit，不改主检出或其他 worktree。**
- 走查状态：设计包 `Proposed`，`G1` 仍 `NOT_READY`，G1-IF-01 的 8 个 gap 仍全部
  `OPEN`/`evidence=null`，profile_candidate 的 14 个参数仍全部 `UNBOUND`。
  本文件的 host 结果不是正式验收 PASS；QEMU/实体运行和正式门仍为 `NOT_RUN`。

## 1. 本轮目标：默认拒绝不是失败

上一轮 I10 的 Python harness 只建模统一的
`Eligible(t) = A ∩ affinity ∩ feature_compatible ∩ partition_allowed`，
tripwire 只固定旧的 CPU0 拒绝点。集成后新增的是**默认关闭**的
`unified-cpu-pool` feature：候选模型允许合格 CPU0 成为普通业务 CPU，
但默认构建仍走固定 CPU0 控制核路径并拒绝 CPU0 business。两者必须同时成立：

- 默认路径的 CPU0 `Unauthorized` 是预期契约，**不能被测试当成失败**，也不能被放宽；
- 只有显式启用 `unified-cpu-pool` 的候选测试，才验证 CPU0 可通过统一资格；
- 候选值不是派发权限，不是生产准入，不提升任何正式门。

## 2. 改动

| 文件 | 改动 |
| --- | --- |
| `tests/host/test_a09_impl_10_unified_acceptance_harness.py` | 新增 `default_authorize_business_core` 默认固定路径模型；新增 `test_feature_contrast_*` 两项对照测试（统一候选允许 CPU0，默认固定路径拒绝 CPU0；CPU1-3 与失败关闭保持）；在 meta facet 中加入对照覆盖。 |
| `tests/host/test_a09_impl_10_default_boundary_tripwire.py` | 新增 feature 声明默认关闭断言（两个 crate）、`cfg(feature = "unified-cpu-pool")` 模块/测试门控清单、候选入口与旧门并存断言、Rust `v0303_unified_cpu_legacy_contrast` 对照内容断言。原有默认边界/门状态断言全部保留。 |
| `tests/host/test_a09_r2_post_integration_candidate.py` | 新增集成后结构化自检：设计 `SHA256SUMS.txt` 逐文件摘要、G1/8 gap/14 UNBOUND 契约、候选测试是否仅在显式 feature 下存在、默认/feature 命令是否分开、Chromium 已绑定源码摘要与 `upstream.lock` 链接是否仍匹配。 |
| `tools/a09_r2_post_integration_selfcheck.py` | 新增自检脚本：默认只打印两组分离命令；`--run default` / `--run feature` / `--run all` 才经 `git cyx-run` 执行相应 host 命令。 |
| `docs/implementation/a09-r2-w10-acceptance-harness-20261219.md` | 本说明与测试记录。 |

## 3. 测试命令：默认与 feature 必须区分

### 3.1 默认组（任何命令都不带 `unified-cpu-pool`）

```sh
git cyx-run python3 -B -m unittest \
  tests.host.test_a09_impl_10_unified_acceptance_harness \
  tests.host.test_a09_impl_10_default_boundary_tripwire \
  tests.host.test_a09_r2_post_integration_candidate \
  tests.host.test_chromium_binding_freshness -v
git cyx-run cargo test --locked --offline -p cyxia-contracts --test cpu_slots
git cyx-run cargo test --locked --offline -p cyxia-kernel-core --lib \
  security::process::tests::v020_sec_p06_protected_cpu0_misclassification_fails_closed
```

第一条只跑 Python host 模型/静态检查；第二条是始终编译的 contracts 槽位契约；
第三条是既有默认路径的 CPU0 拒绝与 CPU1-3 业务边界单元测试。默认组**不运行**
feature-gated 候选二进制，也不把其不存在当作失败。

### 3.2 feature 候选组（显式启用，仅候选用）

```sh
git cyx-run cargo test --locked --offline -p cyxia-kernel-core \
  --features unified-cpu-pool \
  --test a09_domain_budget \
  --test role_authority_candidate \
  --test unified_cpu_pool \
  --test v0303_unified_cpu_cap_publish \
  --test v0303_unified_cpu_eligibility \
  --test v0303_unified_cpu_legacy_contrast \
  --test v0303_unified_cpu_observation \
  --test v0303_unified_cpu_wake_route
```

八个测试文件首行均为 `#![cfg(feature = "unified-cpu-pool")]`；默认测试命令下它们
编译为空，不提升默认行为。脚本也可直接打印/执行这两组：

```sh
git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py
git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run default
git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run feature
```

## 4. 实测结果（本工作树，经 `git cyx-run`）

| 命令 | 退出码 | 结果摘要 |
| --- | --- | --- |
| 默认组 Python（上述 4 个模块） | 0 | 44 tests OK：harness 20、tripwire 10、R2 self-check 5、binding freshness 9 |
| 默认组 `cargo test ... -p cyxia-contracts --test cpu_slots` | 0 | 4 passed |
| 默认组 kernel-core 固定 CPU0 单测 | 0 | 1 passed（984 filtered out） |
| feature 组 8 个目标 | 0 | 80 passed（9+8+9+3+26+3+13+9），0 failed |
| 设计 `SHA256SUMS.txt` 校验 | 0 | 46/46 文件摘要一致（由 R2 self-check 断言） |
| Chromium 已绑定源码摘要 | 0 | 159/159 当前字节一致；`upstream.lock` sandbox_profiles 链接一致（由 R2 self-check 断言） |

本轮**未发现文件摘要/哈希契约漂移**。`docs/design/v0.30.3/SHA256SUMS.txt` 46 项全部匹配；
集成候选改动的 Chromium 绑定摘要（159 条 `source_evidence`）与 `upstream.lock` 链接仍匹配；
`tests.host.test_chromium_binding_freshness` 9 项通过。Host 结果仅证明当前字节与模型契约，
不证明运行验收。

## 4.1 合并第二轮的追加说明（work-a09-int-20261219）

- 合并 W03/W07/W08 后，`crates/kernel-core/tests` 下 feature-gated 目标由 8 个增至
  11 个（新增 `role_authority_wiring`、`domain_budget_wiring`、
  `v0303_unified_cpu_wake_route_adapter`）；`tools/a09_r2_post_integration_selfcheck.py`
  的 `CANDIDATE_TEST_TARGETS` 已同步，默认组/feature 组仍严格分离。
- W08/W09 把 `kernel/Cargo.toml` 的 `unified-cpu-pool` 改为
  `["cyxia-kernel-core/unified-cpu-pool"]`（仍不在 `default`）。因此 W05 的
  feature 字面断言与本节下面的旧文字记录已按集成后的源码重新绑定；默认
  `BUSINESS_MASK`、CPU0 拒绝、`Cpu0BudgetLedger` 未变，QEMU/正式门仍未运行。
- `ports/chromium/sandbox_profiles.json` 的 bound source 摘要按合并后的 6 个
  改动源重新计算，并同步 `upstream.lock.json` 与
  `profile_binding_candidates.json` 的链接摘要；`docs/design` 未改。

## 5. 发现的精确契约文字不一致（不由 W10 改生产/正式文档）

- `crates/kernel-core/Cargo.toml:10` 实际为
  `unified-cpu-pool = ["v0303-realtime"]`；
  `docs/implementation/a09-impl-03-role-authority-candidate-20261219.md:33,69`、
  `docs/implementation/a09-impl-04-capability-publish-20261219.md:15,25`、
  `docs/implementation/a09-impl-08-wake-route-candidate-20261219.md:48,95`
  仍写 `unified-cpu-pool = []` / “不依赖默认 `v0303-realtime`”。
- 依据：`crates/kernel-core/src/security/unified_cpu_observation.rs:42,276` 与
  `crates/kernel-core/tests/v0303_unified_cpu_observation.rs:314` 的 V0302 桥使用
  `v0303-realtime` 门控；`tests/host/test_a09_impl_08_wake_route.py:67` 明确断言
  `unified-cpu-pool = ["v0303-realtime"]`，`tests/host/test_a09_impl_02_cpu_ref_owner.py:45`
  也要求非空 feature 列表。故代码/host 测试一致，**是旧实施说明未随集成重绑**。
  本次不改这些历史说明以免扩大写面；请对应 owner 在合并说明中修正。
- 默认构建语义本身没有发现不一致：kernel 与 kernel-core 的 `default` 均不含
  `unified-cpu-pool`；固定 CPU0 拒绝、BUSINESS_MASK、CPU0 `Cpu0BudgetLedger`、
  `Cpu0BudgetLedger::new()` 等默认边界片段均仍在。

## 6. 未运行 / 仍为 NOT_RUN

QEMU、实体 A53、native signed resident/signed business、1/2/4 CPU 真 SMP、CPU0 真实业务路径、
PMU/TLB/DMA/IRQ 实测、正式独立 oracle、任何 G1/G2/G3/G4-QEMU/G5-ARCH 门、全 workspace 构建、
Chromium。`unified-cpu-pool` feature 下 80 个 Rust 结果是 host 模型测试，属于
`PREPARATION_ONLY`/`CANDIDATE` 证据，**不是**正式验收 PASS，不提升 G1。
