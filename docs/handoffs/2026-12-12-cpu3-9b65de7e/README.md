# CPU3 诊断交接资料 — 2026-12-12

此目录保存用户要求冻结并交给其他 agent 的接手资料。三个原始文件与已保存版本逐字节相同；本次新增提交仅发布接手文件、入口和摘要清单。

## 读取顺序

1. [接手说明](CyxiaOS_CPU3_Diagnosis_Handoff_20261212_9b65de7e.md)：任务背景、已确认故障、约束及继续操作顺序。
2. [机器状态](CyxiaOS_CPU3_Diagnosis_State_20261212_9b65de7e.json)：准确的提交、CI、artifact、工作树与未完成项。
3. [证据包](CyxiaOS_CPU3_Diagnosis_Evidence_20261212_9b65de7e.zip)：148 项 payload 和 `MANIFEST.json`，包含 CI 日志、选取的原始记录及各子 agent 断点。

原始文件的 SHA-256 列在 [SHA256SUMS](SHA256SUMS)。ZIP 内的 manifest 绑定每个条目的原始字节、大小与摘要。

## 快照身份

- 诊断代码基线：[9b65de7e5a5a648b5df78ef5943c378879388f6d](https://github.com/cyllor/CyxiaOS/commit/9b65de7e5a5a648b5df78ef5943c378879388f6d)。
- 基线 tree：`28fe0d3d09aa16502fccce726bab5e42bba1cb44`。
- 本地等值提交：`71c92f4650cdc29d9db9478740d02f215f0f15b3`；提交 metadata 不同，完整 Git tree 相同。
- [PR #316](https://github.com/cyllor/CyxiaOS/pull/316) 在保存时为草稿、未合并。

MD/JSON 中的“当前 head”及绝对工作路径描述的是保存时的快照。发布此目录会产生一个后续文档提交；它不改变该诊断代码基线，也不把历史运行结果归到新的文档提交上。工作路径若已不存在，可从上述 GitHub 基线恢复已发布代码，再按 artifact 身份恢复证据。

状态中的 `user_latest_instruction` 记录保存时的请求，不自动恢复诊断，也不取代接手后的新指令。

## 接手后的第一项

先读取 [R11 主动态运行 48958835397](https://github.com/cyllor/CyxiaOS/actions/runs/48958835397) 的原始产物：

- Artifact ID：`16610821692`。
- 大小：`47,964,723` bytes。
- GitHub SHA-256：`a36f1aeee5b21fcc0e277e71015eae23b58e93ca4923ad305e90787af0be242b`。
- API 记录的到期日：2026-12-26。

保存时该 artifact 尚未在本地落地，原始 v2 结果尚未解析。工作流为 FAIL，extended 诊断步骤的 success 只表示诊断流程完成。分别读取标准和独立 extended 的 `run.json`、CPU3 记录及输入身份后，再判断首次故障和分段成本。

保持基础/CPU2 2 ms、Recovery 8 ms、标准 120 秒及独立诊断资格条件、owner case 60 秒，以及真实 stdout、exit 0 和完整退休要求。两个历史工作树的吸收审计仍为 `NOT_STARTED`，详见接手说明；条件 exit-boundary 候选也未纳入该基线。

本目录是保存时的证据与进度快照，不构成原生通过、问题已修复或完整 Chromium 可运行的声明。
