# 原生 epoll 重构切片：固定证据

日期：2026-12-13（Asia/Shanghai）。实现提交 `587db4d9171ca34bb512608bbecce4690143d2fa`，tree `bfa1099fd12165e76297d033f14815ba13f39b07`。本地等价提交 `4c228140…` 的 tree 相同，但各运行仍保留其实际源码、工具、配置和结果。

**epoll 的 CI 原生执行与固定原判定器重放均通过；整体 587 CI 未通过。**本地 epoll 首轮、CI provider/continuation、默认 RT ON 的启动失败全部保留。另一次独立诊断只增加测量，也失败，未采纳到主树。完整实现和结论见[交付记录](../../v0303-refactoring-r1-epoll-20261213.md)。

## 1. 阅读入口

| 文件 | 用途 |
| --- | --- |
| [implementation-source.json](implementation-source.json) | 18 个实现/测试/工作流改动的固定 Git blob、SHA256、字节数及父提交 |
| [ci-summary.json](ci-summary.json)、[workflow-snapshot.json](workflow-snapshot.json) | 587 的实际 CI：九条工作流 4 success、4 failure、1 skipped；native 9/11 success |
| [epoll-replay-binding.json](epoll-replay-binding.json) | 原 587 judge 对原 artifact 的只读重放，含 3478 项源码、12 项 fixture 闭包及实际 guest 报告核对 |
| [continuation-results.json](continuation-results.json) | 实际 `runtime_ipc_call` 的 RED/GREEN：3 个行为失败修正后 9/9 PASS |
| [linked-metadata.json](linked-metadata.json) | 实际 native IPC ELF 的 515643/524288 字节、2048 行；跨配置历史差异不能归因成单项收益 |
| [dynamic-build.json](dynamic-build.json) | signed dynamic-channel 的真实 FILE/manifest 构建与校验；CROSS_LINKED_NOT_RUN |
| [binding-validation.json](binding-validation.json)、[source-rebinding.json](source-rebinding.json) | 后续绑定修复的文件摘要、220/230 host suite、候选状态与历史保留，不改写 587 CI |
| [local-first-run-diagnosis.md](local-first-run-diagnosis.md) | 原本地 epoll 首轮业务前 Coordination 超额及原始证据定位 |
| [rt-firstcause.json](rt-firstcause.json) | RT 实际 merge checkout 与 ON 角色预算失败、OFF/budget-off 通过的独立结果 |
| [diagnostic-result.md](diagnostic-result.md)、[diagnostic-single-run.json](diagnostic-single-run.json) | 独立 00f9b8a9 变体的一次预登记诊断、热点变化及未修复结论 |
| [baseline-runtime-parallel-diagnosis.json](baseline-runtime-parallel-diagnosis.json) | 父 be4 的 dispatch 超额，避免将历史失败或粘性 syscall marker 错归新 epoll |

## 2. 原始记录归档

[manifest.json](manifest.json) 为所有归档及 **731 个成员**记录原字节 SHA256、尺寸和来源。归档中的路径保留原记录；出现旧工作目录或 runner 目录仅表示产证位置，不表示后来提交已经运行。日志中预期负控的非零退出和明确 discarded 实验不计最终产品失败或行为 RED。

| 归档 | 内容 |
| --- | --- |
| [host-and-build-records.tar.xz](host-and-build-records.tar.xz) | POSIX、实际 kernel harness、fixture/CI 检查、编译/链接记录及动态分支材料验证；含 RED、GREEN 和 discarded 原记录 |
| [local-epoll-first-run.tar.xz](local-epoll-first-run.tar.xz) | 本地 587 首轮完整构建、实际签名 ELF、失败磁盘、serial/QMP/raw reports 和诊断 |
| [ci-587-records.tar.xz](ci-587-records.tar.xz) | 原 CI epoll 成功、provider/continuation 失败、RT 三配置、源绑定失败日志、实际 ELF、小型原始报告及失败磁盘 |
| [diagnostic-prewfi.tar.xz](diagnostic-prewfi.tar.xz) | 独立 00f9b8a9 变体：四文件 patch、增量 Git bundle、预登记、唯一启动收据、6+1 host 检查、实际 ELF、失败磁盘及 v3 raw trace |

可重建的 QEMU 可执行文件未重复放入归档；其固定 upstream、两份 patch、构建记录和已验证 binary hash 保留。RT 的 seed 和通过配置磁盘没有重复收入，失败 ON 磁盘保留。具体排除列表在 manifest 中；每份原 GitHub artifact 的 ID、digest 和保留索引同时存于 CI 归档。测试目录使用公开 RFC8032 签名材料，不产生生产权限。

独立诊断变体未修改主树的 timer、budget trace 或 runtime。其实际 metadata 为 515739/524288，增加 96 字节并完整入账；它的失败不能提升或覆盖 587 的原结果。原热点在第二个有界观察中没有复现，也没有提出放宽 2 ms Coordination、500 μs 角色或 8 ms Recovery 预算的修复。

## 3. 结果消费与重放

归档完整性可以从本目录执行：

```bash
sha256sum -c SHA256SUMS
python3 verify_records.py
```

这只核对保存字节与成员清单，不运行 guest、不取得新的功能/性能通过。CI 归档中的 `replay_epoll_587.py` 记录本次固定 587 原 judge 的只读重放过程；`epoll-original-judge.json` 和 `epoll-replay-binding.json` 保存实际结果。重放时须使用相同源码并重定位原 artifact 路径，不能替换为未来版本的 judge。

两组 Chromium 修复检查有重叠，220 与 230 不相加；108 与 113 Python suite 同样不相加。35 个 assertion phase 和 81 个 SVC 是编译图合同，均不是逐事件动态计数；实际运行通过来自原 fixture 断言、最终报告、退出状态和引用/等待/页余额的共同判定。

该目录不修改原设计包、正式 TestRegistry、候选值或 gate。后续提交的 CI 由 PR Checks 和 PR 描述登记；此固定记录不冒充实时 CI，也不为记录一个新 head 的结果循环创建另一个待验 head。
