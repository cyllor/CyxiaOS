# V0.4.0 R7.10 第15轮：case 级 selected_required_semantics 与接口 binding 同步（2026-12-26）

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`；分支 `work/v0.4.0-20261225`；HEAD `695dc371`。
- 设计仍 `Proposed` / `runtime_status=NOT_RUN` / `formal_verdict=false`，未提升任何门。
- 依据：round14 审计 `v040-closure-audit-01-14-20261226.md` R-01 的「case 级绑定未同步」新发现。
- 写范围：`cross_module_cases.csv`、`manifest.json`（只一条 sha/bytes）、binding guard 与
  `tests/host/test_r710_implementation_binding.py`、本文件。未改 `interface_cases.csv`、其它
  design 文件、ledger、源码、Rust、正式门；未 commit / revert。

## 判定：是同一当前合同的反向投影，不是独立 per-case 合同

结论：**矛盾成立，必须同步**；不是「per-case selection 独立合同」可保留的值。

- 89 个接口的 `r710_selection_contract.mandatory_on_selected_case_semantics` 共 1475 条，
  与 498 个 case 的 `r710_selection.selected_required_semantics` 共 1475 条构成**精确双射**：
  逐条同名（case_id, logical_interface_ref），0 missing、0 extra，且 1475 条
  `required_when_case_selected` 全为 true；`actual_owner` 全等于接口 owner。
  R2-ICD-015 恰 19 条（F04.WaitEnroll）、R2-ICD-018 恰 21 条（F04.ResultAck），两者无交叉。
- 设计文本只把 `interface_catalog.csv r710_selection_contract` 定义为所选 case 必需语义的
  合同（`18_ICD.md:169` 的「所选场景中原 required 真实语义必须证实」、`:172`；
  `16_Integration.md:928` §17.1 的选择语义）；case 侧这 5 个字段是接口合同字段的**反查
  副本**。设计没有任何 per-case 独立 binding 值、证据或 Judge 的定义；`r78_*`/`r79_*` 才是
  历史追溯列。因而同一逻辑接口 ref 只能有一个 actual_symbol / binding 值：接口合同已是
  `actual_symbol=Objects::receive`、`binding=BOUND`（`interface_catalog.csv:16,19`），case 侧
  仍 `null` / `UNBOUND` 是陈旧副本，不是独立事实。
- 本次只把**已存在的**接口 BOUND 状态镜像到 40 条关联字段；不新增 BOUND 接口、不改窄 scope、
  不改输入/输出/场景/断言/判定器。全部 case 仍 `runtime=NOT_RUN`、`readiness=UNBOUND`、
  `actual_judge=null`，527 行 verification 仍全 `NOT_RUN`；BOUND 不是 PASS。

### 审计文字的事实校正

`interface_cases.csv` 只有 10 列（`case_id,interface,owner,scenario,assertion,evidence,producer,
consumer,status,semantic_revision`），**没有** `r710_selection` / `actual_symbol` / `binding`
列；R2-ICD-015/018 的 6 个 N/E/C 接口 case 只有 `status=NOT_RUN`，本轮未改它们。审计所说的
40 条 `selected_required_semantics` 全部在 `cross_module_cases.csv`。

## 实际改动

| 文件 | 改动 |
|---|---|
| `docs/design/v0.4/r7.10/cross_module_cases.csv` | 40 行（19 F04.WaitEnroll + 21 F04.ResultAck）的 `r710_selection.selected_required_semantics` 条目：`actual_symbol` `null` → `Objects::receive`；`binding` `UNBOUND; existing equivalent operation acceptable only with original assertion coverage` → `BOUND`（与接口合同原值一致）。只改这两个关联字段；`r79_selection` 全行未动，其它 1435 条 selected 条目仍 null/UNBOUND，`conditional_semantics` 无这两接口。 |
| `docs/design/v0.4/r7.10/manifest.json` | 只改 `cross_module_cases.csv` 条目：sha256 `732f4189…13b8` → `33510347569efd2f6c447c9315d1b0fc703779c9fafdd81f63bafafdbb20ec6e`，bytes `3157953` → `3155313`；其余 33 个 file 条目未动。 |
| `tools/verify_r710_implementation_binding.py` | guard 第 4 个设计索引读 `cross_module_cases.csv`（`:253,276`）；`:346` 起校验每个 `selected_required_semantics` 条目：ref 必须已知、`required_when_case_selected=true`、BOUND 接口必须 `actual_symbol==ledger symbol` 且 `binding=="BOUND"`，UNBOUND 接口必须 `actual_symbol=null` 且 binding 以 `UNBOUND` 开头。此前 guard 完全不读该 CSV。 |
| `tests/host/test_r710_implementation_binding.py` | 新增 2 tests（30→32）：真树镜像/双射断言 `:370`（19/21、1475 对 1475、r79 仍 UNBOUND）；合成 guard 测试 `:655`（陈旧 case 值报错 → 同步值通过 → 回退再报错）。fixture 新增最小 `cross_module_cases.csv` writer。 |

不改 `interface_catalog.csv`、`r710_implementation_binding.csv`、`r710_binding_dependencies.json`、
`verification_matrix.csv` 或任何源码。

## 验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | `STATIC_DESIGN_SELF_CHECK_PASS`；runtime NOT_RUN、formal false；historical_preservation NOT_CHECKED（无 R7.9 输入） |
| manifest 自检（逐文件 sha256/bytes） | 0 | 34 files，mismatch 0 |
| `git diff --check` | 0 | 无空白错误 |
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage` | 0 | 18 tests OK |
| `python3 -B -m unittest tests.host.test_r710_readme_counts` | 0 | 3 tests OK |
| `python3 -B -m unittest ...test_r710_implementation_binding` | 1 | 32 tests，29 pass / 3 fail；3 fail 都只是下述并发 dependency sha 断言（`test_current_repository_ledger_is_complete_with_two_narrow_bound_rows`、`test_dependency_manifest_pins_bound_rows_and_evidence_paths_exist`、`test_cli_exit_codes_and_json`），**不是 case selection 断言** |
| `python3 -B -m unittest tests.host.test_r710_f04_waitenroll_binding` | 1 | 6 tests，5 pass / 1 fail：并发 f13 default lane 把 `v040-cap-validate-native-gate-trial` 加入 default，旧测试仍断言其余 trial default-off（与本次改动无关） |
| 新 2 tests 单跑（真树镜像、合成镜像） | 0 | 各 1 test OK |

### 当前并发失败（非本 lane 造成，不能归因本次修改）

`tools/verify_r710_implementation_binding.py` 末次运行（本报告交付前）exit 1，只剩 2 条
dependency sha mismatch：`kernel/Cargo.toml` 现算 `5298370f…` vs 清单 `772fa3a2…`
（R2-ICD-015/018 各一条；mtime 05:15，晚于本任务 05:11 开始）。此前 05:14–05:16 间
`crates/kernel-core/src/security/ipc_wait_v040.rs` 也曾现算 `a77b98d9…` vs 清单 `a33af80c…`，
随后被并发 lane 恢复，末次运行已不报。lead 已确认这些是 f04owner / f13default lane 的合法
并发改动，**由 lead 在它们完成后统一刷新 `docs/implementation/r710_binding_dependencies.json`
并复跑 guard**（我未改该清单）。报错里没有任何 `cross_module_cases` 条目，说明新加的 case 级
镜像检查通过。用现算 sha 写 `/tmp` 临时依赖清单调用同一 `check`（未落盘）→ `ok=True`、
errors=0、bound=2/unbound=87，证实现有 guard 逻辑通过、仅欠依赖清单刷新。
另：用 HEAD 版 `cross_module_cases.csv`（同步前）配当前 BOUND 合同复演新 guard →
80 条 selection 报错（40 条 × actual_symbol/binding 两个字段），同步后 0 条；检测有效。

## 残余

- 等待 lead 刷新 `r710_binding_dependencies.json`（两个并发改动文件）后复跑 guard；本轮不能
  在未改该清单的前提下让 guard 全绿，未用临时清单冒充通过。
- 接口级 BOUND 的既往问题仍在：owner Q1–Q4 签字/真实 `Objects::receive` 路径证据缺失；本轮
  未改变它，只同步既有窄静态绑定到 case 侧副本。527 行 verification 全 NOT_RUN、无 Judge、
  formal false。若 owner 否决该 BOUND，需把 40 条 case 字段、guard 检查和测试随接口一并回退。
- 未发现需要修改输入/输出、断言、`r79_*` 或 `interface_cases.csv` 的理由。
