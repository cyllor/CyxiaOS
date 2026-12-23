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
| `tests/host/test_a09_r2_post_integration_candidate.py` | 新增集成后结构化自检：设计 `SHA256SUMS.txt` 逐文件摘要、G1/8 gap/14 UNBOUND 契约、候选测试是否仅在显式 feature 下存在、默认/feature 命令是否分开、Chromium 已绑定源码摘要与 `upstream.lock` 链接是否仍匹配；F08 又补 feature 目标 preflight、Cargo/文档一致性、design `evidence_refs` 摘要检测正负例。 |
| `tools/a09_r2_post_integration_selfcheck.py` | 新增自检脚本：默认只打印分组命令；`--run default` / `--run feature` / `--run evidence` / `--run all` 才经 `git cyx-run` 执行相应 host 命令。F08 增加 prototype 两个 feature 目标与目标缺失 preflight。 |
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

当前权威目标由脚本按两个测试目录首行 feature 门控发现。声明目标缺失、首行门控不符、
或出现未声明的新 feature 测试文件时，preflight 以 exit 2 拒绝打印/执行陈旧列表：

```sh
git cyx-run cargo test --locked --offline -p cyxia-kernel-core \
  --features unified-cpu-pool \
  --test a09_domain_budget \
  --test domain_budget_wiring \
  --test role_authority_candidate \
  --test role_authority_wiring \
  --test unified_cpu_pool \
  --test v0303_unified_cpu_cap_publish \
  --test v0303_unified_cpu_eligibility \
  --test v0303_unified_cpu_legacy_contrast \
  --test v0303_unified_cpu_observation \
  --test v0303_unified_cpu_wake_route \
  --test v0303_unified_cpu_wake_route_adapter
git cyx-run cargo test --locked --offline -p cyxia-prototype \
  --features unified-cpu-pool \
  --test unified_completion_supply \
  --test unified_cpu_owner_scheduler
```

13 个测试文件首行均为 `#![cfg(feature = "unified-cpu-pool")]`；默认测试命令下它们
编译为空，不提升默认行为。脚本也可直接打印/执行各组：

```sh
git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py
git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run default
git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run feature
git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run evidence
```

`--run evidence` 检查正式设计快照内部 `evidence_refs`；在 design owner 按授权流程
rebind 前为 exit 1，`--run all` 也会在最后一组返回非 0（见 §4.2）。

## 4. 实测结果（本工作树，经 `git cyx-run`）

| 命令 | 退出码 | 结果摘要 |
| --- | --- | --- |
| 默认组 Python（上述 4 个模块） | 0 | 47 tests OK：harness 20、tripwire 10、R2 self-check 8、binding freshness 9 |
| 默认组 `cargo test ... -p cyxia-contracts --test cpu_slots` | 0 | 4 passed |
| 默认组 kernel-core 固定 CPU0 单测 | 0 | 1 passed（984 filtered out） |
| feature 组 11 个 kernel-core 目标 | 0 | 96 passed（10+5+8+3+9+3+26+3+13+9+7），0 failed |
| feature 组 2 个 prototype 目标 | 0 | 15 passed（6+9），0 failed |
| 设计 `SHA256SUMS.txt` 校验 | 0 | 46/46 文件摘要一致（由 R2 self-check 断言） |
| Chromium 已绑定源码摘要 | 0 | 159/159 当前字节一致；`upstream.lock` sandbox_profiles 链接一致（由 R2 self-check 断言） |
| design 内部 `evidence_refs` 检查（EVIDENCE） | 1 | **owner rebind 阻塞**：26 条旧摘要 = 16 ports + 10 archive |

`docs/design/v0.30.3/SHA256SUMS.txt` 46 项全部匹配，集成候选改动的 Chromium 绑定摘要
（159 条 `source_evidence`）与 `upstream.lock` 链接也匹配，但这**不能**推出 design
digest-clean：正式设计快照 `verification/browser/profile_binding_candidates.json` 内部
`evidence_refs` 有 16 条指向 ports 的旧摘要（17 条 ports 引用中 1 条
`source_inventory.json` 仍新鲜；16 条旧引用为 8 条 `upstream.lock.json` + 8 条
`sandbox_profiles.json`），另 10 条 `docs/archive/design/pre-consolidation-v0.30.3.zip`
引用在起点 `fb6e0482` 的 HEAD 字节已失配（非本集成引入）。design owner 按授权流程
rebind 前，该自检保持失败并显式列为未闭合 owner-rebind 阻塞，不能宣称已完全重绑。
Host 结果仅证明当前字节与模型契约，不证明运行验收。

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
  改动源重新计算，并同步 `ports/chromium/upstream.lock.json` 与
  `ports/chromium/profile_binding_candidates.json` 的链接摘要；ports 侧当前匹配。
  `docs/design` 未改，其冻结快照 `verification/browser/profile_binding_candidates.json`
  的 `evidence_refs` 未同步（见 §4.2）。

## 4.2 F08 修复 REV-20/21/22（work-a09-impl-08-wake-route-20261219）

本节记录在 `work-a09-impl-08-wake-route-20261219`（起点
`fb6e0482db6916b4b799490afd7df9b0ede4b096`，未提交）完成的证据/说明/自检修复；
构建使用外置隔离 target `tmp/a09-impl-08-target`，避免与其他并行工作树共享
`archopt-target` 的产物。上一节 W10 的原始结果保留为历史记录。

- **REV-22**：`FEATURE_COMMANDS` 新增 prototype 组
  `--features unified-cpu-pool --test unified_completion_supply
  --test unified_cpu_owner_scheduler`；默认组仍不带 feature。脚本 preflight 从两个
  `tests` 目录首行 `#![cfg(feature = "unified-cpu-pool")]` 发现目标，声明目标缺失、
  首行门控不符或新增未声明目标即 exit 2。Python 自检同时断言目标集合与命令一致，
  并用临时树验证“目标齐全通过、删掉一个即失败”的负例。
- **REV-21**：把 `a09-impl-03/04/06/08` 中旧的空 feature 写法改为 Cargo 实际值，
  删除“候选 feature 不依赖默认 `v0303-realtime`”的相反结论；新 host 测试
  `test_implementation_docs_record_the_actual_candidate_feature` 固定 Cargo 与文档
  一致（详见 §5）。
- **REV-20**：新增 `tests/host/test_a09_r2_design_evidence_refs.py`，递归遍历
  `docs/design/v0.30.3/**/*.json` 的 `evidence_refs`，逐条比较 path 当前字节 sha256。
  合成正例（新鲜 sha 通过）与负例（错误 sha、缺失文件被报告）在
  `test_design_evidence_ref_digest_check_detects_stale_and_accepts_fresh_refs`；
  ports 侧 live 摘要链作为正对照通过。**本轮不改 `docs/design`，正式设计快照仍有
  16 条旧 ports 摘要与 10 条既有 archive 摘要，必须由 design owner 按授权流程
  rebind；该检查保持失败，不得声称 digest-clean。**

实际命令与退出码（均在本工作树执行）：

| 命令 | 退出码 | 结果摘要 |
| --- | --- | --- |
| `git cyx-run python3 -B -m unittest tests.host.test_a09_r2_post_integration_candidate -v` | 0 | 8 tests OK |
| `git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run default` | 0 | Python 47 OK + contracts 4 + 固定 CPU0 1 |
| `git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run feature` | 0 | kernel-core 96 + prototype 15 passed，0 failed |
| `git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run evidence` | 1 | 3 tests，1 failed：26 stale（16 ports + 10 archive），**DESIGN OWNER REBIND BLOCKED** |
| `git cyx-run python3 -B tools/a09_r2_post_integration_selfcheck.py --run all` | 1 | default/feature 均 0；EVIDENCE 组仍为 1（owner rebind 阻塞） |

## 5. feature 声明已与 Cargo 实际一致（F08 修复 REV-21）

- 实际值：`crates/kernel-core/Cargo.toml:10` 为
  `unified-cpu-pool = ["v0303-realtime"]`；`kernel/Cargo.toml:145` 为
  `unified-cpu-pool = ["cyxia-kernel-core/unified-cpu-pool"]`；
  `crates/prototype/Cargo.toml:18` 为
  `unified-cpu-pool = ["dep:cyxia-kernel-core", "cyxia-kernel-core/unified-cpu-pool"]`。
  三者都不在 default 中；`kernel-core` 的候选 feature 显式开启时会传递启用
  `v0303-realtime`。
- 已修正 `a09-impl-03-role-authority-candidate-20261219.md:33,69`、
  `a09-impl-04-capability-publish-20261219.md:15,25`、
  `a09-impl-06-settlement-generalize-20261219.md:43`、
  `a09-impl-08-wake-route-candidate-20261219.md:48,95` 的空 feature 写法及
  “不依赖默认 `v0303-realtime`” 的相反结论；`a09-r2-w08-wake-route-wiring-20261219.md:145`
  也改成当前实际字面值。依据：`security/unified_cpu_observation.rs` 的 V0302 桥使用
  `v0303-realtime` 门控，`tests/host/test_a09_impl_08_wake_route.py:67` 明确断言
  `unified-cpu-pool = ["v0303-realtime"]`。
- 新增 `test_implementation_docs_record_the_actual_candidate_feature` 固定 Cargo 与
  上述文档实际值，旧空 feature 写法出现即失败；`--no-default-features` 只关闭
  `default`，候选 feature 传递的 `v0303-realtime` 仍在。
- 默认构建语义本身没有发现不一致：kernel 与 kernel-core 的 `default` 均不含
  `unified-cpu-pool`；固定 CPU0 拒绝、BUSINESS_MASK、CPU0 `Cpu0BudgetLedger`、
  `Cpu0BudgetLedger::new()` 等默认边界片段均仍在。

## 6. 未运行 / 仍为 NOT_RUN

QEMU、实体 A53、native signed resident/signed business、1/2/4 CPU 真 SMP、CPU0 真实业务路径、
PMU/TLB/DMA/IRQ 实测、正式独立 oracle、任何 G1/G2/G3/G4-QEMU/G5-ARCH 门、全 workspace 构建、
Chromium。`unified-cpu-pool` feature 下 111 个 Rust 结果（kernel-core 96 + prototype 15）
是 host 模型测试，属于
`PREPARATION_ONLY`/`CANDIDATE` 证据，**不是**正式验收 PASS，不提升 G1。
