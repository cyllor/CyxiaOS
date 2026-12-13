# R1 续补交付文档独立复核

日期：2026-12-13（Asia/Shanghai）。范围为三份交付草稿、既有 `reader_contract`，以及支撑本轮来源、测试分母和未到达结论的现成记录。没有运行 Guest、编译或测试；没有改仓库、三份草稿或已固定的 `fork-supply-fix` 文件。本文件是新增的只读复核结果，不能作为新增执行证据。

## 结论

**没有发现会把既有失败改判为成功的实质矛盾，也没有发现需要生产实现返工的文档证据。** `835/e356` 完整 tree 等价、750 项首次失败与 177 项定向通过分别记账、原生启动失败及业务 `NOT_REACHED`、9 CANDIDATE / 29 UNBOUND、11 WP / 18 RF 未总关闭，均与所读原始记录一致。

交付前仍需完成下列来源和索引收口。root 已说明正在补档案与并发集成，因此这里区分待完成事项和已经证实的事实；不能把当前草稿当作这些收口已经完成。

## 需要收口的事项

### P1：追加并发集成来源，保留 835 的原执行身份

正文第 5 节目前把 `835f607f` 称为“最终本地代码”；JSON 的 `implementation_source` 也只列到 `835/e356`。收到并独立核对的新事实为：

| 角色 | 完整提交 | 完整 tree |
| --- | --- | --- |
| 本地实际 HOST / Guest 执行源 | `835f607f095ee310e4e6429176bea29e46b4f3f9` | `dd78cab37153580ccf447ccd4181436496215085` |
| 上述代码的远端预备等价对象 | `e356781c33d023c2848c6cb1dcd79284b3de19c9` | `dd78cab37153580ccf447ccd4181436496215085` |
| 保留并发变更后的本地集成源 | `8c49a0613b09cb9ed1642c7c567e1b5f0a16e03e` | `7ff42a185659a903fdd83d76b7b465fc82671865` |
| 后者的远端预备等价 merge 对象 | `577f74707498bf22c452e6cce6fbc9c0e705fb4f` | `7ff42a185659a903fdd83d76b7b465fc82671865` |

四个 tree 均由 Git 对象直接读取，两个配对分别完全一致。`835 → 8c49` 仅增加 `tools/native_application_observation.py` 的 3 行及 `tests/host/test_application_observation.py` 的 33 行，与接收的并发变更记录一致。新 HOST 日志是 2 项 Python / 内含 5 项 Rust 通过，来源为 `8c49`；不能把它写成再次通过全部 177 或 750 项，也不能用它替换 `835` 的 Guest 源。

建议将现有“最终本地代码”改为“本次原生执行固定代码”，再追加最终集成来源。`code-equivalence-8c49a061.json` 明确其仅为预备对象、分支尚待交付更新；文档不能提前宣称该对象已经发布或已有 CI。后续仅文档提交及其实际 CI 身份继续独立登记。

### P1：最终证据目录需覆盖新增实现，不应只有 a68 历史归档

当前 README 只列三个早期归档与 `source-a68af0b5.bundle`，JSON 顶层 `evidence_archives` / `source_bundle` 也停在这一层；但正文和 JSON 已描述后续 fork 生产改动、750/177、835 原生失败和新诊断。JSON 内层已引用 `source-835f607f.bundle`，其本地文件确实存在；`source-8c49a061.bundle` 及说明也已存在。

最终打包时须把这些后续证据、源码 bundle、来源收据和成员索引加入可达的归档/目录索引，并明确顶层旧 `source_bundle` 属于历史 a68 范围。否则读者只按 README 或顶层字段恢复，会遗漏最新实现与原始失败。这是当前草稿的索引遗漏，不是对正在进行的打包结果作失败判定。新归档完成后应继续保留原三档及成员哈希，不改写历史记录。

### P1：最终机器入口必须真正指到本轮固定记录

现有仓库 `reader_contract.current_fixed_validation_pointer` 为 `r1_gap_closure_20261213.validation`，源码指针为 `r1_gap_closure_20261213.implementation_source`，仍是旧记录。正文已正确声明将新增固定入口，但最终 map 接线尚未落盘。

新增入口应指向本轮实际写入的新节，旧 `r1_gap_closure_20261213`、其原 execution/source 边界及既有历史字段保持原值。旧 reader contract 的 `historical_snapshot_attribution.snapshot_read_from_commit=e4606cf9…` 仅说明读取快照的位置，不能变成历史运行源。当前源码指针可指新集成来源，具体 HOST / Guest 记录仍指各自实际执行提交；不要将“当前”递归套用到旧运行。固定记录仍不是实时 CI / merge 证明。

### P2：README 主说明的相对位置

README 当前写“主说明位于上级”。按正文指定的最终目录 `docs/implementation/evidence/v0303-refactoring-r1-signal-followup-20261213/`，主说明位于 `docs/implementation/`，应使用 `../../v0303-refactoring-r1-signal-followup-20261213.md` 的可点击链接；若最终布局不同，以实际布局为准。此项不改变验证结论。

## 已核对一致的事实

| 项目 | 独立核对依据 | 结论边界 |
| --- | --- | --- |
| 750 首次整合回归 | `final-host/result.json` 为 `ea35dd22`、97 模块、returncode 1；原日志含 `Ran 750 tests` 及 `FAILED (failures=4, errors=1)` | 失败限定两个旧测试入口，不能改称 750 全过 |
| 177 定向回归 | `integration-harness-fix/combined/result.json` 为 `835`；原日志 `Ran 177 tests` / `OK` | 草稿明确没有声称完整再跑 750，正确 |
| 835 原生执行 | `native-fork-supply-review/review.json` 与 QMP 顺序记录：原 60 秒、实际 FAIL、37 个有效 UART 帧、业务保护报告全零、CPU1/2/3 初始 park | 新清理链没有到达，不能从 HOST 或静态 ELF 推断 Guest 清理成功 |
| source manifest | `native-source-verification-835f607f.json` 登记 3506 项输入与实际 Git blob 精确匹配 | 本轮读取并核对该现成复核收据，没有重新制造或运行 Guest |
| 启动拒绝数值 | 连续 trace 的旧 debit 1,945,410 加跨窗口末段 1,588,344，得到保守上界 3,533,754 ns，原限额 2,000,000 ns | 草稿明确不是旧窗口精确 PMU 分配、未封口 trace 不作正式验收，正确 |
| 原生范围 | 旧 cebb epoll 24/24/1 PASS 与 835 startup NOT_REACHED 分开；旧 cebb fork timeout 原因未唯一确定 | 代码可证生命周期漏洞不等于旧超时唯一根因，草稿保持此界限 |
| 正式浏览器绑定 | 直接按 `profile_binding_candidates.json.bindings[].classification` 计数为 9 `CANDIDATE` / 29 `STILL_UNBOUND`；835 与 8c49 的整个候选 JSON 完全相同 | 不是 21 条 B1 case 的另一套分类，也不是 gate PASS |
| R1 分母 | map 有 11 个 WP，全部 `whole_work_package_complete=false`；方案中 RF-T01 至 RF-T18 共 18 组 | 正文及机器 JSON 均不宣称总关闭 |
| 方案不可变 | 实际方案 SHA256 为 `0cdf8d00dba4a591f91b5cd0ee9a4934e8a724948fe0de6f3bb52c69c8d35b45` | 与 JSON 的 design hash 一致 |

已检查日志 SHA256 与相应 result 收据一致：750 原日志为 `96398275bb721245c921e808f7230e00055cc308a6cee240b2fc8e9ffc2f638e`；177 日志为 `3a84ff64f540953b8441a8b9948db4ad49e07b7b0c069e541a061c813dce2e07`；并发集成日志为 `5749ecc81912b698168c15b7e64af4f7fb8fdb56312070ac0990d4180e537ca1`。

## 本次审阅版本

以下哈希标识已读取的草稿版本，后续收口需由交付者验证新版本；本报告不预先认证尚未写入的修改。

| 文件 | SHA256 |
| --- | --- |
| `validation/final-signal-followup-draft.md` | `e74fcb3d2f0c43c98d24442202b3cee7b427dc52c0dfb5955b32759733ee13bd` |
| `validation/validation-report-draft.json` | `83ab965ff8e656865dbd435f132e27685cd8dc4d4c06adcc1de711002d013f30` |
| `validation/delivery-readme-draft.md` | `fc69fe61e2253440c915cbad9a9361020a90b4c8976aacf18c185c7bab1dbba1` |
| `CyxiaOS/docs/implementation/refactoring-r1-map.json` | `06365b6cfc622a9da078c3c5b8b9c0bd18ad8017c120a9015c3c483f607ced64` |
