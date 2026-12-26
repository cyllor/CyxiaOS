# V0.4.0 / R7.10 绑定守卫加固 — 第十三轮（R-01 R3+R4，2026-12-26）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`
（未提交工作树）。本轮是静态/工具切片：**未改 `docs/design/**`，未新增/删除 BOUND 行，未改
Rust/F04/F03/F05/F06/F07/F08/F09/F10/F12/F13/role_manifest 源码，未 commit**。
设计仍 Proposed / `verification_status=NOT_RUN` / `formal_verdict=false`；本文只是静态追溯
加固，不是运行证据。审计 R1（owner Q1–Q4 签字、真实 `Objects::receive` 路径证据）与 R2
（默认启用越过 Q1）不在本轮，未改。

## 结论

- **R3（依赖 sha 缺口）已收口**：新增 `docs/implementation/r710_binding_dependencies.json`，
  对 R2-ICD-015 / R2-ICD-018 两个 BOUND 入口各列出 6 个直接依赖文件及当前 SHA-256。
  guard 要求 BOUND 行必须有清单条目、每个依赖存在且 sha 匹配、ledger `source_path` 在清单
  内，清单接口集合必须与 BOUND 集合完全一致。依赖内容任一字节变化（sha 失配）→ exit 1。
- **R4（evidence 路径无存在性校验）已收口**：guard 把 evidence 按 `;` 分段，只把“整段是
  repo 相对文件路径 token”的片段当路径（scope 文本、URL、绝对路径不解析）；这些 token 必须
  存在且不得逃出 repo 根。BOUND 行至少需 1 个这样的 token。
- 真实树：`STATIC_BINDING_GUARD_PASS`，`bound=2 / unbound=87 / dependency_entries=12`；
  `python3 -B -m unittest tests.host.test_r710_implementation_binding` **Ran 30 tests, OK**
  （原 20 条 + 本轮 10 条）。verification 仍 NOT_RUN，formal false。

## R3：BOUND 依赖清单

文件：`docs/implementation/r710_binding_dependencies.json`
（`schema = r710_binding_dependencies_v1`，`interfaces.<interface_id>.dependencies[]` 每项
`{"path": repo 相对路径, "sha256": 64-hex}`）。R2-ICD-015 与 R2-ICD-018 目前各列同一组
6 个文件（共 12 条）：

| 依赖文件 | 在窄绑定中的位置 | 当前 sha256 |
|---|---|---|
| `kernel/src/arch/aarch64/production/signed_syscalls.rs` | ledger `source_path`；`Objects::receive` 的 enroll / ACK 调用点 | `cf042de0b9f466cc85e94128ef47a8f01eb7a1d34785496d211f1c0bf959685f` |
| `crates/kernel-core/src/security/ipc_wait_bridge_v040.rs` | `RecvWaitBridge`（enroll / acknowledge_and_retire） | `0d4f6444eab0152ab9f481c4e4b1f19923dc5f69aaa07270567c69eb5f9cfde2` |
| `crates/kernel-core/src/security/ipc_wait_v040.rs` | `WaitModel`（enroll / acknowledge / retire） | `a33af80c931c8bb0c24f8120d2d70284a0d1b2086a8e7d859d7112f52c04661f` |
| `crates/kernel-core/src/security/ipc_receive_v3.rs` | `DirectionalEndpoint` 接收槽 / ACK | `adc78ea5ba701c82ee07d573b55f53c94fa477438e0de6fd864195214c89b889` |
| `crates/kernel-core/src/security/mod.rs` | `pub mod ipc_wait_bridge_v040 / ipc_wait_v040 / ipc_receive_v3` 模块接线 | `2c4a482811705305098636ff0e71e33f2edf7f879131c988e430ab55815e5578` |
| `kernel/Cargo.toml` | `v040-ipc-wait-bridge-trial` 声明及 default 集合 | `772fa3a2d2cface93400b2ca67a4d3aedb65851ce6f2bf09e814a6fccc66fbe7` |

注：`v040-binding-audit-20261226.md` R3 写的桥文件摘要 `c87c4432…` 是审计时点；
该文件 mtime 为 00:28:33（审计之后）且当前重算为 `0d4f6444…`。清单按当前文件入账，
不改审计历史文本。`kernel/Cargo.toml` 在 04:31:41 被另一路并发修改（原入账 sha
`e5e67f67…`），当前 `v040-ipc-wait-bridge-trial` 的 default 项（:19）和空 feature 声明
（:335）仍在、窄绑定语义未变；本轮按当前文件重新钉为 `772fa3a2…`（guard 对旧 sha 先报
sha 失配，证实漂移会被拦下）。

guard 校验（`tools/verify_r710_implementation_binding.py:465` 起的 BOUND dependency 段；常量
`:48-49`，加载 `:170-178`）：

- 有 BOUND 行就必须有清单文件；清单 `schema` 必须精确为 `r710_binding_dependencies_v1`，
  `interfaces` 必须是 object。接口键集合必须与 ledger 的 BOUND 集合**完全相等**：BOUND 行缺
  清单 → `BOUND row has no dependency list`；清单多出非 BOUND 接口 → `is not BOUND in the ledger`；
  `dependencies` 必须是非空 list。
- 每条依赖必须有 `path` + 64-hex `sha256`；同一接口内重复 path 拒绝；path 必须 repo 相对、
  经 `resolve()` 后不得逃出 repo 根，文件必须存在，实际 sha256 必须等于清单值。
- ledger 的 `source_path` 必须在依赖清单中，且清单给出的 sha 必须等于 `source_sha256`
  （与 ledger 主源 sha 互相钉住，防止只改一边）。
- 计数 `dependency_entries` 仅计结构上合法的条目（当前 12）。CLI 新增可选
  `--dependencies <json>`（默认 `repo_root/docs/implementation/r710_binding_dependencies.json`）。

## R4：evidence 路径存在性校验

- `evidence_path_tokens()`（guard `:153`）按 `;` 切分后只接受整段匹配
  `^[A-Za-z0-9_.+@-]+(/[A-Za-z0-9_.+@-]+)+\.[A-Za-z0-9]+$` 的 token：含 `/` 且末段有
  扩展名。scope 描述（含空格）、`https://…`、`/etc/passwd`、`C:\…` 这样的外部/绝对路径
  不会被当作 evidence 路径解析；含 `..` 的相对 token 会被返回并由调用方以 repo 根 containment
  拒绝（`evidence path escapes the repo root`）。
- 每个 token 用 `(repo_root / token).resolve()` 检查仍在 repo 内且 `is_file()`；否则
  `evidence path does not exist: <token>`。BOUND 行的 evidence 还必须至少含 1 个这样的 token
  （纯 scope 散文证据 → `BOUND evidence names no repo-relative file path token`）。
- 当前两个 BOUND 行的 evidence 路径 token 共 8 个（去重 6 个：三份 kernel-core 测试和三份
  implementation 文档），全部存在；审计时（00:23）悬空的
  `docs/implementation/v040-f04-wait-default-enable-20261226.md` 已存在（mtime 00:28:56），
  guard 现在会对它缺失报错。UNBOUND 行 evidence 仍必须为空。

## 改动

- `tools/verify_r710_implementation_binding.py`：新增依赖清单加载/校验、evidence token 解析
  与存在性校验、`dependency_entries` 计数、`--dependencies` 参数（`check()` 末尾新增可选参数，
  旧调用兼容）。
- `docs/implementation/r710_binding_dependencies.json`：新 machine-readable 依赖清单（12 条）。
- `tests/host/test_r710_implementation_binding.py`：真实台账新增依赖清单/evidence 路径断言
  1 条；负向新增 9 条（BOUND 行缺清单 / 清单文件缺失、依赖 sha 篡改、依赖文件删除、
  source_path 不在清单、清单多出非 BOUND 接口、evidence 文件删除后缺失、evidence 无路径 token、
  evidence `..` 逃逸、外部/散文路径不解析）。20 → **30 tests**。
- 文档：本文；`r710-implementation-binding-guard-20261225.md` 与
  `v040-binding-audit-20261226.md` 各追加本轮后补。ledger CSV 未改（BOUND 行与计数不动）。
- 未改 `docs/design/**`、未改 `verify_r710.py`、未改 CI。

## 验证（cwd = /Volumes/MacData/CyxiaOS/v0.4.0）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；interfaces=89 ledger=89 **bound=2 unbound=87** dependency_entries=12 work_packages=60 verification_rows=527 |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding` | 0 | **Ran 30 tests，OK** |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | `STATIC_DESIGN_SELF_CHECK_PASS`，runtime NOT_RUN，formal_verdict=false |
| `git diff --check` | 0 | 无空白错误 |

以上只证明静态绑定声明/依赖摘要/证据路径一致，不是语义正确性、native 运行或 formal PASS；
QEMU、cargo 未在本轮运行。

## 残余风险

- 依赖集是 R3 点名的“直接闭包 + security/mod.rs”，不是完整传递闭包：
  `kernel/src/arch/aarch64/production/signed_resident.rs`（SignedCaller）、
  `crates/kernel-core/src/security/syscall_v3.rs`（IpcRecv flags=2 preflight）、
  `crates/kernel-core/src/control_plane/control_rpc_v1.rs`（Error）、
  `crates/kernel-core/Cargo.toml` 等未钉；它们变更仍不会触发本守卫。
- evidence 校验只证明路径存在、不是内容/时点真实性；文档可过期，仍靠人工审阅。
- sha 清单是本树快照；有意改动依赖必须重新审阅并同步清单/ledger（guard 会先失败，防止静默
  漂移）。能同时改源码和清单的人可重新计算 sha；这不是签名/外部 attestation 或 git tree 绑定。
- R1/R2 治理缺口（owner 签字、Q1 默认关闭条件）未解；`BOUND` 枚举仍无 scope 字段，窄 scope
  仍靠自由文本。任何并发修改 6 个依赖文件之一都会让 guard exit 1（设计如此）。
