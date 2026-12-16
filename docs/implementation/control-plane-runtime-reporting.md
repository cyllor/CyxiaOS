# 控制面运行结果与正式验收状态

2026-12-13。工作主线：`work/v0303-unified-integration`。

## 报告目的

开发 CI 已经运行设备、恢复和实时计算的控制面 OFF 子场景。原有测试登记检查输出的 `runtime_status=NOT_RUN` 描述设计候选的正式验收状态，没有读取这些运行结果。直接将该字段作为 OFF 测试进度，会丢失实际执行的信息。

现在由 `tools/summarize_control_plane_runtime.py` 读取各工作流产生的原始报告，输出机器可读 JSON 和 GitHub Actions 摘要。它汇总已执行判定器的结果，不启动 QEMU、不修改原始证据，也不产生正式验收 Verdict。

## 三种独立结论

| 字段 | 含义 | 依据 |
| --- | --- | --- |
| `execution` | 本次汇总范围内各子项的实际结果、计数及缺失原因 | 运行报告、退出记录、源码与构建身份及原始证据摘要 |
| `formal_acceptance` | 设计测试登记快照的正式状态 | 同一 checkout 中的候选登记文件，保留其来源与摘要 |
| `full_on_off_comparison` | 完整控制面接入开关性能对照是否由本报告评估 | 本工具不评估完整配对，记 `NOT_ASSESSED` 并说明范围 |

设备兼容实现之间的 benchmark 可以分别在 ON 和 OFF 配置下通过；这不构成已经证明真实 `ATTACHED`/`DETACHED` 的全系统配对。完整对照继续遵守[既有性能协议](../archive/design/README.md#member-b38419df971c)。

正式登记中的历史断言、测试 ID、证明类别和 G0/G1 状态保持原意。`verify_v0302_test_registry_candidate --check` 的终端输出改为：

```json
{
  "scope": "design_registry_consistency",
  "status": "PASS",
  "cases": 199,
  "formal_acceptance": {
    "G0": "REVIEW_PENDING",
    "G1": "NOT_READY",
    "runtime_status": "NOT_RUN"
  },
  "runtime_execution": "NOT_ASSESSED"
}
```

这里的 `PASS` 只表示登记一致性检查通过。消费者应读取明确的字段作用域；旧的顶层 `G1`、`runtime_status` 终端摘要字段移入 `formal_acceptance`。仓库中的候选登记 JSON 本身不改版。

## 已接入的工作流

### 常规开发检查

`.github/workflows/v0302-development.yml` 新增 `control-plane-results` job。它在 `native-builds` 和 `reference-registers` 结束后运行，读取同一 Actions run 的构建和运行 artifacts，并在上游失败或跳过时继续生成可解释的摘要。

固定汇总范围为 15 个子项：6 个 native/linux/port 的 ON/OFF 设备场景、1 个缺失 event-idx 场景、2 个 OFF 中断场景、4 个按模式划分的驱动实现 benchmark，以及 2 个 x86 OFF 恢复场景。每项单独保留模式、结果、原因与证据位置，不将目录下所有 JSON 递归计数。

输出：

- Actions 的 **Control plane runtime results** job 摘要。
- `control-plane-runtime-results-<SHA>-<attempt>` artifact，包含 `control-plane-runtime-summary.json` 和 `.md`。
- 原始数据继续位于同一 run 的 `v0302-native-builds-<SHA>` 与 `v0302-reference-registers-<SHA>` artifacts。

### 实时冷 OFF 自测

`.github/workflows/v0303-realtime-trial.yml` 在五次冷启动后，以 `always()` 生成独立摘要。读取同次运行的五轮退出记录及原始输入、轨迹和结果，不从另一个 workflow 或旧提交继承 PASS。

摘要保存在原有 `v0303-rt-soft-<SHA>-<attempt>` artifact 内，也显示在该 job 的 Actions 摘要中。少一轮不能把五轮整体标为 PASS。

## 结果解释与证据使用

- `PASS`：对应生产者成功报告与所需来源、模式和证据绑定一致。适用范围限于该子项。
- `FAIL`：生产者记录了失败，或实际调用返回非零。缺少其他文件不能将这次失败覆盖为未运行。
- `NOT_RUN`：没有该子项的运行证据；保留上游 job 结果和具体原因。
- `INCOMPLETE`：只取得部分执行记录或部分预定子项，尚不能形成完整结果。
- `INVALID_EVIDENCE`：存在报告，但来源、模式、摘要或结构不满足汇总所需的绑定条件。

报告中的源码 SHA、run URL、attempt 和原始证据路径必须一起使用。不同 SHA 的成功结果分别保存；重新生成摘要不是重新执行实验。原始失败和历史来源不能被后续汇总覆盖。

Actions 上游 job 的状态与本工具的子项状态分别保留。例如，后续 A06 检查失败，不抹去此前设备子项已经产生的有效结果；同时，子项 PASS 不能将整个失败工作流描述为通过。

工具正常写出报告后返回 0，表示汇总完成。实际实验失败仍由原工作流步骤决定，不通过汇总退出码申请正式验收。调用参数或无法处理的输入错误会使汇总命令失败。

## 本地复核入口

将同一原始 run 的两个 artifacts 解压后，指定其真实源码 SHA 和 run 身份：

```sh
python3 -B tools/summarize_control_plane_runtime.py \
  --suite cdcf --evidence-root artifacts/v0302-registers \
  --build-root artifacts/v0302-native --source-sha "$SOURCE_SHA" \
  --run-url "$SOURCE_RUN_URL" --run-attempt "$SOURCE_RUN_ATTEMPT" \
  --job-result success \
  --json artifacts/control-plane-runtime-summary.json \
  --markdown artifacts/control-plane-runtime-summary.md
```

实时自测使用 `--suite realtime --evidence-root artifacts/realtime-trial`，不传 `--build-root`。原始 run 已经失败、取消或跳过时，`--job-result` 应分别传入其真实状态；不能为了生成绿色摘要填 `success`。

行为回归：

```sh
python3 -B -m unittest tools.test_summarize_control_plane_runtime \
  tools.test_verify_v0302_test_registry_candidate
```

F14 进度报告应分别引用实际执行结果、正式验收状态和完整配对状态。已核验的 OFF 子项按原始身份如实列出；完整配对缺证据时写明缺哪一侧、哪项状态观察或哪组指标。
