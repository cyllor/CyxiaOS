# R1 续补证据：信号、等待、执行器退休与失败观察

本目录为固定来源记录。运行结果按原实际源码、原时限、原判定器保存；完整 Git tree 等价只证明代码内容相同，不替换实际本地提交、远端 head 或 PR merge checkout 的身份。当前 PR / CI 状态另见 [PR #350](https://github.com/cyllor/CyxiaOS/pull/350)。

主说明为 [v0303-refactoring-r1-signal-followup-20261213.md](../../v0303-refactoring-r1-signal-followup-20261213.md)；机器入口为本目录 `validation-report.json`。本记录不宣称整个 R1、任何整个 WP、正式浏览器 gate、完整 Chromium 或硬件资格完成。

## 原始材料与复核入口

| 文件 | 范围 |
| --- | --- |
| `baseline-and-phase1-evidence.tar.xz` | 前期 nr139 / thread / epoll 宿主 RED→GREEN、原两次 60 秒本地启动失败、F64 历史 CI 所选证据；保留原始稀疏磁盘字节 |
| `fd159-cebb-ci-selected-evidence.tar.xz` | fd159 与 CEBB 的 thread、epoll、fork/VM、SDK、RT、host 所选原始 Actions artifact 文件；包含真实 kernel、签名目录、UART、QMP、报告及已有原磁盘压缩件 |
| `signal-capture-and-reviews.tar.xz` | a68 本地 epoll-signal 首次失败、签名夹具与原始磁盘、独立来源/原判定器复核、编译负控及历史 CI 快照 |
| `fork-supply-evidence.tar.xz` | fork 实际源码 HOST、首轮 750 失败、修正后 177 通过、原 835 Guest 启动失败与原磁盘、停止后捕获、独立复核、并发观察修复的单独运行 |
| `fork-metadata-original.ll.xz` | 实际格式化前 AArch64 LLVM IR 原字节，单独压缩并完整读回核验；不从最终源码反向重建 |
| `source-835f607f.bundle` / `source-8c49a061.bundle` | 原 fork 验证源码和最终并发集成源码的完整 Git 对象，均以前期 f64 为可达 prerequisite |
| `source-a68af0b5.bundle` | 从原 f64 基线到本地 a68 的提交与源码对象；原本地执行身份可独立恢复 |
| `reviews/` | 所选复核 Markdown/JSON，便于直接读取；完整相关材料同时包含在对应归档中 |
| `staged-evidence-index.json` | 上述固定历史文件的逐文件长度及 SHA256；新实施材料由当前机器报告单独索引 |

四个 tar.xz 归档分别附有成员 manifest，记录相对路径、原来源、长度和 SHA256。归档生成后逐成员重新读回核验，结果保存在 `archive-validation.json`、`signal-archive-validation.json` 与 `fork-supply-evidence-readback-verification.json`。此核验验证归档字节完整性，不增加 Guest 运行次数，也不提升失败样本为成功。

原始完整 Actions ZIP 的 SHA256 和 artifact ID 记录在各 review / manifest 中；本目录是明确选择成员后的可重读归档，不冒充原 ZIP 本身。QEMU 二进制未重复纳入 CI 归档，保留其摘要、源码/补丁身份和原工具日志。源码导出副本可从固定提交与 bundle 恢复，归档没有重复存储全部 vendor tree。

SDK 原有五份 `.raw.gz` 磁盘由流式解压逐字节计算长度和 SHA256，与原 prepare / failure-disks 记录匹配。原 artifact 未提供 seed/raw 的其他 case 不重造磁盘，不宣称已独立验证其缺失字节。历史报告中的工作区绝对路径是当时捕获位置；使用本目录 manifest 对应归档相对路径查阅实际保存的成员。

## 结果解释

- CEBB 原生 epoll 的 24 waits / 24 terminals / 1 EINTR 是实际 Guest 结果；同轮动态 SDK epoll 的 4 / 4 / 0 是不同夹具、不同范围。
- CEBB fork/VM 的 60 秒失败已进入业务，子进程尚未首次进入 EL0。执行器退休生命周期缺口可由实际源码 HOST 复现，但不据此给该旧超时指定唯一原因。
- 默认 RT 的 ON readiness 超时发生在 RT_ADMIT 前；OFF 成功不能替代 ON。新停止后读回只能诊断后续失败，不能恢复旧运行中未采集的角色状态。
- 本地启动阶段 Coordination 超限、标准 SDK 超时及扩展诊断 Supervisor 超限各按原来源保存。扩展诊断不替代标准 120 秒门；有串口丢失/损坏的样本仍保持相应证据限制。
- 宿主接缝、真实源码抽取测试、编译负控与目标执行分别标记。测试数量存在重叠，不相加为独立验收总数。

## 边界

正式绑定仍为 9 CANDIDATE / 29 UNBOUND。ppoll 目标信号恢复、等待停车后的异步信号竞争、目标 frame-copy 暂忙注入、等待中共享表并发关闭、运行中 V8/JIT 完整退休、多进程 content_shell、完整 Chromium 与实体平台证据仍需各自出口。本目录中任何有限用例通过都不替代这些要求。

## 本轮 fork 与并发集成

835 的唯一原 60 秒 fork/VM 本地运行在 startup Coordination 门 FAIL，业务 NOT_REACHED；37 帧 UART 完整，19 次 pmemsave 均在 stop ACK 后，CPU1/2/3 寄存器在 running=false 确认后读取。实际最终 ELF metadata 为 516,770 / 524,288 字节，但运行时 metadata gate 未到达。该结果不能替代旧 CEBB 已进入业务后的超时诊断。

`fork-supply-fix/` 的 31 个文件固定保存，早期日志复用范围和两个未另存的格式化前模块原文缺失见其 validation-history / independent-review。完整原 IR 为 102,816,181 字节，SHA256 `70b655bb7dd27b3c8074fc9207c2979bcf8b7c6715b71b0f6226e10240f7c679`；保留 IR 不等于补齐这两个缺失原文。

最终集成保留远端 2ccf 两文件观察校验修复；8c49 的受影响 HOST 2 Python / 5 Rust 通过单独记账。所有 archive 内路径相对于归档根；本目录 `reviews/` 为便于浏览的选件，不含全部原始日志。`delivery-evidence-index.json` 覆盖本次目录中除索引自身外的交付文件，旧 `staged-evidence-index.json` 仍只说明原 51 个历史文件。
