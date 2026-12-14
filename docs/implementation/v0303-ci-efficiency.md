# V0.30.3 CI 执行策略

## 执行范围

- `host`、五组原生构建、`native-builds` 汇总、`reference-registers` 对集成 PR 始终保留。可选的 app-net 任务对确认无关的文档及部分 Chromium 变更省去构建和运行步骤。无法确认基线时照常运行。
- 同一 PR 的新提交取消旧的进行中任务。不同 PR、人工触发及主线推送使用独立分组。
- 既有十五项协作任务继续使用原调度。本次调整 GitHub Actions 的作业依赖，不增加定时任务，也不改变内核实时任务的并行语义。

## 并行验证布局（2026-12-14）

以 PR #350 的 `2f4f0c0f0e0ff85b89f5d3185ad0fafab447ac42` 为本次修改前基线。三处串行链改为独立作业，保留原检查名称作为必需汇总：

| 工作流 | 修改前作业数 | 修改后作业数 | 同一工作流可并行的作业数 | 原检查名称 |
| --- | ---: | ---: | ---: | --- |
| Native dynamic SDK | 1 | 6 | 3 | `dynamic-sdk` |
| RT 默认集成与独立试验 | 1 | 5 | 3 | `rt-soft-reference` |
| Development checks | 5 | 10 | 7 | `native-builds` |

动态 SDK 的宿主检查、锁定 SDK/runtime 归档准备、QEMU 准备相互独立；两个原生场景仅等待输入，采用 `fail-fast: false`。标准动态程序仍按 120 秒判定，符合原条件的超时可以额外执行 360 秒诊断；诊断不能覆盖标准失败。

实时验证由一个输入作业先准备 PMU-only QEMU，再增量构建 PMU+CNTPCT 变体。soft、strict、default 三条验证链分别消费指定变体；soft 和 strict 各保留五次冷启动，default 保留控制面 ON/OFF 与预算停止验证。

原生构建拆为 ARM、x86、native CDCF/IRQ、compat CDCF、依赖图/A06/Echo 五组。完整保留八种 CDCF 配置，`reference-registers` 的运行命令与同机成对性能测量不拆散。五组完成后，汇总作业验证完整文件和用例集合，再恢复原消费目录。

这批九个既有 PR 工作流展开矩阵后，共由 27 个作业增加至 41 个，包含准备与汇总作业。按当前依赖图计算，各工作流最大并行宽度之和为 32；这是单批任务的结构性上限，不是账号级硬限流。GitHub Pro 的标准托管 runner 总并发上限为 40，同一账号的其他仓库、PR 和手动任务共用额度。普通批次因此规划约八个余量；发现其他批次已占满时，由现有主线协调任务避免重复触发，不新增全局锁服务。

依据：[GitHub Actions limits](https://docs.github.com/en/actions/reference/limits)；[账号共享并发说明](https://github.blog/changelog/2019-10-28-github-actions-update-to-job-concurrency-usage-limits/)。这里的 job 并发不代表单个编译器的 `-j`，也不代表已经测得端到端耗时下降。

## 构建和复核

原生 owner 执行器由 `native-inputs` 准备一次 QEMU 和 Clang。当前十一个用例下载本次运行的同一工件，复核清单、可执行文件、补丁、源码和固件，再分别构建和执行各自的镜像。本次保留这条已存在的输入复用链。

新增输入交接保持每条工作流原来的源码选择：dynamic SDK 使用 PR head，development 与 RT 使用 GitHub 的被测合并 commit。输入名称与清单记录实际生产者身份；消费者使用 `needs` 中的生产者输出选择工件，不用当前消费者 attempt 猜测工件名称。RT 对两种补丁变体分别核对摘要，dynamic SDK 消费端复核锁定归档后重新组装，原生构建汇总逐项核对源码/tree、run、生产者 attempt、用例及文件摘要。Git pack 仅传递恢复固定源码与固件所需的对象，不包含 `.git/config`。

仅重跑失败作业时沿用仍有效的成功生产者工件，允许同一 run、同一源码下各生产者来自其实际成功的 attempt；不能混用其他 run、源码或未来 attempt。原有三个检查名称只在全部必需前置作业成功时通过；失败、取消、跳过或缺失都会阻止汇总通过。如果输入工件已过期，重跑整个工作流。

Cargo 缓存只包含 crates.io 索引和压缩包。SDK 归档恢复后仍须核验锁定摘要和签名。原生工具和 SDK 缓存只由集成分支推送写入。缓存未命中时重新获取或构建，校验失败会停止作业。

[原始运行记录](https://github.com/cyllor/CyxiaOS/actions/runs/49054156447)中当时十个 QEMU 构建步骤合计 2,535 秒。比较后续运行时，分别记录排队时间、端到端耗时、执行器累计用时、缓存命中和各用例的结论。冷启动还包含共享工件的打包与分发时间，作业增加也会增加环境准备开销，不能用作业数换算加速倍数。

新增交接与汇总测试由 development 的宿主检查执行，覆盖完整交接、摘要或身份不匹配、缺失用例、失败作业、symlink 拒绝和失败作业重跑。远端 Actions 的实际构建、Guest 执行和性能结论继续以对应 source/run/attempt 的结果为准；本地编排测试不能替代这些证据。
