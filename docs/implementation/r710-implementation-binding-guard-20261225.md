# R7.10 F14/F15 实现绑定守卫（2026-12-25）

范围：只新增离线工具、测试与机器可读绑定台账；**未实现 F14/F15 任何接口**，
未改 `docs/design/v0.4/r7.10/**` 的 UNBOUND，也未提升任何设计/运行门。
设计仍为 Proposed / runtime NOT_RUN。

**后补（2026-12-26）：** 下文的 `bound=0 / unbound=89` 是 22:06 工具接入快照；
F04.WaitEnroll 窄绑定后 ledger 为 `bound=1 / unbound=88`，见
`v040-f04-waitenroll-binding-20261225.md` 与 `v040-r710-gap-closure-round10-20261225.md`。
guard 的 UNBOUND/BOUND 校验语义未变，其余 88 个接口仍 UNBOUND、verification 仍 NOT_RUN。
同日 `v040-binding-audit-20261226.md` 在测试文件新增 1 条选择合同/feature-gate 断言
（原 18 → 现 19 tests），不改变 guard 本体。

**后补（2026-12-26，F04.ResultAck 窄绑定后）：** ledger 现为 `bound=2 / unbound=87`
（R2-ICD-015 F04.WaitEnroll 与 R2-ICD-018 F04.ResultAck 两个窄 BOUND，symbol 同为
`Objects::receive`，sha `cf042de0…`），`catalog_implementation_symbol=2`，其余 87 个
接口仍 UNBOUND、verification 仍 NOT_RUN；测试 20 条。见
`v040-f04-resultack-binding-20261226.md`。上文 `bound=1 / unbound=88` 与 19 tests
保留为 WaitEnroll 落账时点快照。

**后补（2026-12-26，第14轮收口审计后）：** 最新状态见
`v040-current-state-index-20261226.md`，第14轮汇总与合并验证见
`v040-r710-gap-closure-round14-20261226.md`；第14轮未改 ledger、guard 语义或 BOUND 数，
ledger 仍 `bound=2 / unbound=87`，tests 30 与上文旧时点快照均保留。

## 新增文件

| 文件 | 作用 |
|---|---|
| `tools/verify_r710_implementation_binding.py` | 只读绑定守卫；读 `interface_catalog.csv`、`implementation_map.csv`、`verification_matrix.csv` 与绑定台账，退出码 0=静态绑定一致，1=有违规 |
| `docs/implementation/r710_implementation_binding.csv` | 89 行机器可读实现绑定台账，初始全部 `binding_status=UNBOUND`、`implementation_symbol=UNBOUND`、`verification_status=NOT_RUN` |
| `tests/host/test_r710_implementation_binding.py` | 18 个 unittest：真实台账完整性 + 负向反例（伪造 symbol/证据/PASS/覆盖缺失） |

## 台账字段

```
interface_id, owner, candidate_interface, binding_status, implementation_symbol,
source_path, source_sha256, evidence, verification_status, notes
```

- 行集合必须与 `interface_catalog.csv` 的 89 个 `interface_id` 完全一致；owner 与
  candidate_interface 必须与 catalog 一致（不得重复、缺失或多出）。
- `binding_status` 只允许 `UNBOUND` / `BOUND`；`verification_status` 只允许
  `NOT_RUN`（台账不承载运行判决）。
- `UNBOUND` 行：`implementation_symbol` 必须为 `UNBOUND`，`source_path` /
  `source_sha256` / `evidence` 必须为空；对应 catalog 的 `implementation_symbol`
  也必须仍是 `UNBOUND`。
- `BOUND` 行（后续填实际 symbol 时）：必须同时给 `implementation_symbol` +
  `source_path`（repo 内相对路径）+ `source_sha256`（文件 64-hex sha256）+
  `evidence`（非占位）；guard 会重新读该文件、校验 sha256、并要求 symbol 字面
  出现在文件文本中。catalog 的 `implementation_symbol` 必须与台账一致。
- 源码文件内容变化会使 sha256 失效，必须重新核对后再改台账；这不是运行 PASS。

## 守卫规则（“UNBOUND ↔ 不得声称已实现/PASS”）

只扫描**结构化状态列**，不扫描自由文本（正文里有合法的“不得 PASS”措辞）：

- `interface_catalog.csv`：`implementation_symbol` 非 UNBOUND，或 `status` 出现
  implemented/PASS 类正向词（同时没有 UNBOUND/NOT_RUN 否定词）时，台账必须 BOUND。
- `implementation_map.csv`：`design_status` / `runtime` 正向声明时，该行
  `interfaces` 列出的每个 candidate_interface 都必须台账 BOUND；列不出接口则拒绝。
- `verification_matrix.csv`：`execution_status` / `r78_verification_status` /
  `r77_original_status` 正向声明时，`r75/r76/r77_interface_refs` 至少引用一个接口，
  且引用的每个接口都必须台账 BOUND；无接口引用（无法归因）直接拒绝。
- 建账时（89/89 UNBOUND）所有正向声明计数为 0；两次 F04 窄绑定（WaitEnroll、
  ResultAck）后 `catalog_implementation_symbol=2`（均有同接口 BOUND 台账支持）。
  implementation_map 与 verification_matrix 不允许正向声明：60/60
  Proposed / UNBOUND + NOT_RUN、527/527 matrix NOT_RUN。

## 运行证据（本工作树，HEAD 695dc371）

| 命令 | 退出码 | 输出摘要 |
|---|---:|---|
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；interfaces=89 ledger=89 bound=0 unbound=89 work_packages=60 verification_rows=527；runtime=NOT_RUN formal_verdict=false |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding -v` | 0 | Ran 18 tests；OK |
| `python3 -B tools/verify_r710_implementation_binding.py --json` | 0 | `ok=true`，`status=STATIC_BINDING_GUARD_PASS`，`runtime=NOT_RUN`，`formal_verdict=false`，`errors=[]` |

## 接入状态 / 未做

- 未改 `docs/design/v0.4/r7.10/verify_r710.py`（文件边界不允许，且它只声明离线
  设计索引自查）；未改 `.github/workflows/v0303-preparation.yml`。CI 接入留一行：
  在既有 r710 step 内追加
  `python3 -B tools/verify_r710_implementation_binding.py --json > "$ARTIFACT_ROOT/r710-implementation-binding-check.json"`。
  本轮运行证据来自手工执行；下一次 CI 运行才会携带该 artifact。现有
  `.github/workflows/validate-current.yml` 会 `discover` 所有 `tests/host/test_*.py`
  （会覆盖本测试），但该 workflow 只由旧分支 push 或手动触发，**不是本分支当前 CI**；
  不能作为已接入证据。
- 未实现 F14/F15 接口：`EventPublish` / `TraceQuery` / `RecoveryCoordinate` /
  `ObligationQuery` / `EdgeExperienceView` 与 `CandidateRegister` /
  `BenchmarkManifest` / `EvidenceEvaluate` 仍无代码 symbol，仍全部 UNBOUND /
  NOT_RUN。台账不会凭空补出消费者、语义或运行证据。
- 该守卫只证明“静态绑定声明自洽”，不证明 symbol 语义、消费者闭环或测试通过；
  也不替代 `docs/design/v0.4/r7.10/verify_r710.py` 的设计一致性检查。

**后补（2026-12-26，第13轮 R-01 守卫加固）：** 新增 machine-readable 依赖清单
`docs/implementation/r710_binding_dependencies.json`。guard 现在对每个 BOUND 行强制该清单
条目（R2-ICD-015 / R2-ICD-018 各 6 个依赖：signed_syscalls.rs、ipc_wait_bridge_v040.rs、
ipc_wait_v040.rs、ipc_receive_v3.rs、security/mod.rs、kernel/Cargo.toml；共 12 条），
依赖文件必须存在且 sha256 匹配，ledger source_path 必须在列；evidence 按分号分段后，其中
repo 相对文件路径 token 必须存在（scope 散文不解析，URL/绝对路径不解析）。CLI 新增可选
`--dependencies`，`counts.dependency_entries=12`。tests 20 → **30**；`bound=2 / unbound=87`
不变。详见 `v040-binding-guard-round13-20261226.md`；上文 18/19/20 tests 与旧输出保留为
历史快照。
