# V0.30.3 远端开发与 Actions 验证模式

状态：工程协作约定，Proposed。本文只规定如何提交改动和取得远端证据，不改变设计门、测试断言、运行结论或合入授权。

## 1. 基线与边界

- 唯一 L1 开发与持续集成主线是 `ci/resume-content-shell-3d694279-j10`。每轮从远端 L1 的实时 HEAD 开始，不以历史提交、旧工作树或本文记录代替。
- 不在 L1 上直接开发或直推。每个开发任务从 L1 实时 HEAD 建立独立候选分支，通过标准 PR 指向 L1；失败、重试和修正都留在候选分支。
- `work/v0303-unified-integration` 仅作历史追溯和有效增量迁移，不作为本模式的新增起点。
- 文档工作流通过不等于正式 G0–G5、`MODEL_CHECK`、`RUNTIME_QEMU` 或 `ARCH_A53` 通过。GitHub Actions 结果绑定准确的源码提交、合并测试树、运行编号和 attempt；旧提交上的成功不能继承给新提交。

## 2. 开发循环

1. **同步真实远端基线。** 先获取 L1 最新提交，并确认候选分支的起点就是该提交；工作树有未提交改动时先归属到明确的候选分支，不带入新任务。
2. **建立候选分支。** 名称应表达主题和日期，例如 `work/v0303-<topic>-<yyyymmdd>` 或 `fix/v0303-<topic>`。候选分支只包含该任务的提交。
3. **本地做快速反馈。** 运行与改动直接相关的轻量检查，固定明确失败原因；本地宿主结果只证明该宿主范围，不替代远端原生构建、QEMU 或实体证据。
4. **推送并建立 PR。** 首次推送候选分支，创建指向 L1 的 PR。草稿阶段即可用于验证；PR 的 base 必须是当前 L1，head 必须是本轮准确提交。
5. **读取远端门禁。** 按 PR 的 head SHA 查看 GitHub Actions，不把其他分支或其他 PR 的运行算作本轮证据。修正提交后重新绑定新的 head SHA。
6. **按断言处理结果。** 产品功能错误、安全错误、崩溃和 CI/运行器/框架故障分别记录；超时按门禁规则单独处理，不改记为 PASS。只有适用必要证据通过且获得合入授权后才合入。

## 3. 工作流选择

当前分支上的主要入口：

| 范围 | 工作流 | 适用方式 |
| --- | --- | --- |
| 必需开发门 | `.github/workflows/v0302-development.yml`（显示名 `V0.30.3 development checks`） | 指向 L1 的 PR 始终触发；包含 `host`、五组原生构建、`native-builds`、`reference-registers`、结果汇总和可选 app-net |
| 实时专项 | `.github/workflows/v0303-realtime-trial.yml` | 相关路径变化或需要验证默认 RT、soft/strict 与预算停止时运行 |
| LAC 安全、F12/Futex、设计同步 | `v0303-lac-security-host.yml`、`v0303-f12-root-headroom.yml`、`v0303-futex-candidate.yml`、`v0303-preparation.yml` | 由路径、事件类型和 PR base 过滤；未触发不表示通过 |
| 原生 owner、动态 SDK、Linux 进程 | `native-owner-executors.yml`、`native-dynamic-sdk.yml`、`linux-process-native.yml` | 涉及对应原生能力时检查；必须以本轮 head/merge tree 的结果为准 |
| Chromium/COSMIC | `chromium-port-foundation.yml`、`chromium-runtime-sdk.yml`、`chromium-cosmic-*.yml` | 按改动范围和路径过滤运行；全量编译另需仓库所有者同意 |

`.github/workflows/` 中还有大量历史版本、旧主线或纯 `workflow_dispatch` 工作流。它们的存在不表示当前 PR 会执行，也不能用其历史结果补充当前门禁。

## 4. 取证命令

以下命令只读取远端状态。`<branch>`、`<sha>`、`<run-id>` 替换为本轮实际身份。

```sh
# 候选分支的运行；以 run 的 headSha 核对源码身份
gh run list --repo cyllor/CyxiaOS --branch "<branch>" --limit 30

# 只观察当前 PR 的检查
gh pr checks "<pr-number>" --repo cyllor/CyxiaOS --watch

# 查看失败作业及步骤
gh run view "<run-id>" --repo cyllor/CyxiaOS --log-failed

# 下载该次运行、该 attempt 的受保护工件
gh run download "<run-id>" --repo cyllor/CyxiaOS --name "<artifact-name>" --dir "<empty-dir>"
```

证据记录至少包含：候选分支、base L1 SHA、head SHA、PR 的合并测试提交（若由 `pull_request` 事件执行）、workflow/run id、run attempt、作业结论、相关工件摘要和原始日志位置。宿主检查、远端原生运行、QEMU、实体和正式验收分开登记。

## 5. 合入与重试纪律

- 不改写已共享的 L1 历史，不强推或删除用于追溯的远端分支；候选分支需要重写时只操作自己的未共享提交。
- 同一 PR 新提交可能取消旧的进行中运行；旧运行的失败或被取消不自动被新结果覆盖，保留记录并说明对应的源码身份。
- 只重跑失败作业时沿用同一 run、同一源码下仍有效的成功生产者工件；生产者 attempt 和消费者实际使用的工件必须一致。不能混用其他 run、其他源码或未来 attempt 的产物。
- 工件过期或身份不能闭合时重跑整个工作流。跳过、取消、缺失和排队都不算通过。
- 不通过减少路径过滤、放宽超时或改记结论来取得绿色；验证范围变化必须单独记录并重新运行适用检查。

本约定把远端 Actions 作为主要原生验证面，把本地工作树作为编辑和快速反馈面；两者证据不互相替代。
