# V0.30.3 G1 冻结清单与验证记录契约

日期：2026-12-06。状态：Proposed。本文及 JSON 为可复核的准备资料，不是已冻结的 TestRegistry、Verdict 编码或系统接口。统一 CPU 调度、控制面可选接入延续 ADR-303-001 的 Accepted 方向；正式 G0 为 REVIEW_PENDING，G1 为 NOT_READY，原生运行证据仍为 NOT_RUN。

## 1. 范围、来源与所有权

冻结清单按既有 ICD 的九个接口族组织，每族登记所有者、消费方、具体来源章节、关联需求和测试、契约依赖、禁用条件与退出要求。专业分册继续拥有唯一规范；本清单不能建立另一套有效权限、容量或状态。`G1-IF-01` 至 `G1-IF-09` 是准备文档索引，不是新增测试 ID、syscall 号、cap 位或 wire 枚举。

依据为 V0.30.3 的 SAD-00、F01–F15、ICD、AVP 和 ACM，记录 19 份来源文档的 SHA-256。实现对照基于固定仓库提交 `b06c713e544daf81187bd61d62436b00780cc599`。源 `tools/verify_v0302_test_registry_candidate.py` 只投影其原有目录并明确 G1 NOT_READY；源码 `crates/kernel-core/src/security/verdict_v4.rs` 是既有编码接线，不能据文件存在推定本轮新增候选已经支持或运行通过。

| 准备索引 | 接口族 | 责任边界 |
| --- | --- | --- |
| G1-IF-01 | 平台能力与 CPU 资格 | 实际资格、拓扑、供给与可靠停止 |
| G1-IF-02 | 本地资源准入 | 唯一受理、稳定输入、双维预算与完成责任 |
| G1-IF-03 | 可选控制面接入 | 真实来源门、会话、持久意图与本地独立运行 |
| G1-IF-04 | AI Advice / Finding | 双脑代际、有限流、退休水位与仅建议权限 |
| G1-IF-05 | 决定登记与策略发布 | 独立裁决、单一权威、提交和实际应用 |
| G1-IF-06 | CDI 提交与完成 | 影子关联、DMA／IRQ、后端权限与停止证明 |
| G1-IF-07 | 持久事务和快照 | ADMIT／BOUND、持久提交、原键与历史连续性 |
| G1-IF-08 | 定时器与异步 work | 关闭生产者、回调排空、时钟与退休 |
| G1-IF-09 | 审计与恢复 | 原 CPU 段、确认水位、恢复意图及独立供给 |

每族核对语义字段、权限、生命周期与线性化、编码兼容、有限容量、正反向量、独立判定器、迁移退休八个维度，共 **72 个待闭合核对项**。这些是九族的冻结交付要求，不是 72 个已证实运行缺陷。部署数值保留 UNFROZEN；小状态模型中的 1、2 等有限边界仅用于探索，不写成 DeploymentProfile。

## 2. 冻结与依赖的可判定要求

关闭每个核对项需要一组可复核产物：精确版本规范和散列、实际后端／能力范围、合法与非法输入、独立判定结果及批准记录。状态机须写清受理线性化点、哪些状态持有义务、何种证据足以终结义务。容量须给出有限上界、派生关系、耗尽处理及必要完成／恢复保留；不能以空值表示无上限。

契约引用可能互相依赖，因此可在同一闭合组完成冻结。该依赖图不代表运行等待图；局部准入、审计和恢复不得形成等待普通消费者或普通额度的循环。实施先后依据 F15 §12 的冷 DETACHED 纵向切片及直接接口依赖，D01–D15 的 AI 接入架构地位保持相同。

G1-IF-03 特别登记新旧 OFF 判定范围：旧 `verify_v0302_control_attachment.py` 的 `check_serial()` 只允许签名 lifecycle role progress 位图中的 Supervisor，同时另要求 business CPU 持续进度；`capture_off()` 无条件检查 role2／role8 保护探针为零，ordinary Decision totals 则仅在找到相应符号时检查全零。这些条件属于其历史签名夹具。新版 V303-ARCH-104／CP01 需要逐请求真实来源、受理边界、旧义务以及 role2／8／11 的本地合法新业务证据。新 oracle 必须覆盖这些轨迹，旧夹具保留原范围。本轮静态接线差异不等于发现运行漏洞。

## 3. 207 项身份和旧 Verdict 边界

`inherited_199.json` 与 `candidates_8.json` 是上轮两个源 JSON 的原字节副本：171 项继承对象、28 项 R3 候选、8 项 V303 候选，合计 207 个不重复设计身份。工具同时检查原文件散列、索引与对象 ID、一致分组、全部候选集合、原 127 项旧编码范围及 SEC-M14 的 ARCH_A53 要求。原字段缺失或 null 保留；A12–A14、E09–E12、无前缀 T01–T20 保留不用。

旧 320B Verdict v4 仅沿用其原 127 项身份；新增 V302、CDCF、V303 文本 ID 不能填入旧字段或 reserved。正式证明类别仅保留 `STATIC_EL1`、`MODEL_CHECK`、`RUNTIME_QEMU`、`ARCH_A53` 四种，条件适用性单独登记。宿主模型不是新增 proof_class；模型有限状态遍历完成不自动生成正式 MODEL_CHECK PASS。

## 4. 辅助验证记录

记录容器使用 `artifact_kind=preparation_evidence_records_not_verdict`，格式版本为 1。`records.json` 初始保存八项候选的 NOT_RUN 计划记录；真实辅助结果另行追加新 record_id/run_id，不覆盖历史内容。

| 字段 | 约束 |
| --- | --- |
| record_id、run_id、test_ids | 非空、记录身份唯一；测试关联只能引用上述 207 项，单条不得重复 ID |
| evidence_kind | PLANNED_CHECK、HOST_ABSTRACT_MODEL 或 DOCUMENT_CHECK，仅描述准备材料来源 |
| result | 辅助观察 PASS／FAIL／NOT_RUN；PLANNED_CHECK 只能 NOT_RUN |
| formal_verdict、proof_class | 必须为 NOT_RUN 与 null，正式证明与运行结果不被本工具修改 |
| contract_frozen | 必须 false；工具无权批准接口冻结 |
| source_commit、design_ref | 固定源码提交与已登记来源设计的路径、SHA-256 |
| checker_path／sha256 | 实际检查脚本字节；路径限定在证据根内 |
| input_path／sha256 | 检查真正读取的输入；模型输入域编码在脚本时允许明确绑定脚本本身 |
| profile | 有名称和散列的抽象边界或文档输入集合；不能冒称部署配置 |
| artifacts | 至少一个原始输出文件及其实际 SHA-256；逐文件核对，拒绝路径逃逸及重复充数 |
| reason、claim_scope | 说明结果、抽象假设、有限界限与未覆盖性质 |

profile 的散列对去除 `sha256` 字段后的 JSON 计算，规范化方式为 UTF-8、`ensure_ascii=False`、`sort_keys=True`、`separators=(',', ':')`。抽象模型的 `bounds` 必须是非空对象，每个边界声明必须有实际内容；缺失或空边界对象不能通过。`design_ref` 必须给出登记路径及非空有效散列，空对象或未知路径加 null 不满足来源绑定。模型转移与不变量若在同一文件中，记录如实绑定该文件，并注明同文件辅助判定；不能据此宣称拥有正式独立 Judge。

本工具验证声明一致性、来源绑定及本地字节身份，不重跑模型、不鉴定原始轨迹真实性、不检查硬件行为。文件散列证明内容身份，不能单独证明来源可信或结论正确。正式证据仍须按冻结判定器、适用性及原始运行环境独立确认。

## 5. 已运行检查与复现

`validate_preparation.py` 已实际校验 9 族、13 项 ACM 需求与 207 项设计身份；当前准备材料结构一致，报告仍列出 72 个 OPEN 核对项，gate 保持 NOT_READY。正常未就绪资料返回退出码 0，表示准备资料有效；退出码 2 表示输入无效或不当证据声明，退出码 3 表示校验器自身正反例不符合预期。

28 个合成正反例已运行并全部观察到预期行为，覆盖合法 NOT_RUN、合法辅助元数据，以及假冒正式 PASS、冒用 MODEL_CHECK、缺少源码／profile／checker／输入、未知或重复 ID、新 ID 强填旧格式、假冻结、证据缺失、散列不符、路径逃逸、空或未知来源引用、缺失或空模型边界。合成例只测试校验规则，其“合法辅助元数据”不作为 CyxiaOS 验证记录。独立复核发现的空来源引用比较旁路已修正，并加入上述两条来源负例。

另执行 3 个真实子进程 CLI 负例：伪造正式 PASS、重复 record_id、删去继承 ID，均实际返回退出码 2。报告分别为 `validation_results.json` 和 `cli_negative_results.json`。这两项结果属于工具自身检查，不推进 G0/G1，不修改任何正式测试结果。

在准备包根目录运行（工具和资料按交付目录放置）：

```bash
python3 tools/validate_preparation.py \
  --register contracts/freeze_register.json \
  --inventory contracts/inherited_199.json \
  --candidates contracts/candidates_8.json \
  --records contracts/records.json \
  --evidence-root . \
  --self-test contracts/fixtures.json \
  --output results/validation_results.json

python3 tools/check_cli_fail_closed.py \
  --inputs-dir contracts \
  --validator tools/validate_preparation.py \
  --output results/cli_negative_results.json
```

实际模型结果由总入口按原始文件与声明边界生成辅助记录后，可用同一工具复核。执行日志、输入和脚本散列随交付保留；后续接口变更只重验实际受影响的依赖和反例，不删除强制证明以绕过缺口。
