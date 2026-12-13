# 默认实时路径的本地验证证据

本目录的结论是 **`HOST_PASS_NATIVE_BLOCKED_PRE_RT`**。独立宿主判定器的 11 项测试通过；两轮各三个正常生产路径用例均在实时任务准入之前被既有启动、介质恢复或 Coordination 预算保护关闭。另两次有限诊断也没有到达 `RT_ADMIT`；追加的一次干净旧基线启动同样在普通业务执行前触发既有保护。这些结果不能证明新实时路径已经完成原生验收。

完整机器可读结论见 [validation.json](validation.json)。本目录保存 **9 次实际 guest 执行**，其中 6 次是预登记验收用例、3 次是明确不产生 PASS 的诊断；所有 guest 均已退出，没有自动重试或通过修改预算获得通过结果。

## 固定用例与条件

每轮包含 `periodic-on`、`periodic-off`、`budget-off` 各一次独立冷启动。正常默认内核不启用实时自测 feature；公开 RFC 8032 测试密钥签署普通业务包、生命周期清单和独立 RT sidecar。ON 用例还通过既有签名角色授权运行真实 Controller/Publisher 包，要求控制面实际 attached 和同一启动代际的 READY。

RT 合同固定为 selector 2、phase 0、周期 500 ms、相对截止时间 400 ms、CPU 预算 30 ms、优先级 10。成功条件至少三个真实周期完成；预算故障要求真实累计 CPU 落在 29.9–30 ms，并观察停止后普通任务继续推进。guest 时限固定为 90 秒。上述门槛在两轮及诊断间没有放宽。

## 证据布局

| 路径 | 内容与结论 |
| --- | --- |
| [attempts/01-isolated-rt-pmu-only/plan.json](attempts/01-isolated-rt-pmu-only/plan.json) | 首轮三用例；使用旧实时自测环境的单 PMU 补丁 QEMU，三个用例均 FAIL。 |
| [attempts/02-production-pmu-cntpct/plan.json](attempts/02-production-pmu-cntpct/plan.json) | 对齐仓库普通生产路径的双补丁 QEMU 后，三个用例仍在 RT 准入之前 FAIL。 |
| [comparison-01-02.json](comparison-01-02.json) | 逐用例对照：两轮内核 ELF、初始签名 catalog、控制角色包和完整 genesis 摘要均相同。 |
| [diagnostics/ext4/result.json](diagnostics/ext4/result.json) | 同第二轮 OFF 内核的一次有限停止后诊断，读取既有 CPU 预算与 WAIT 对象。 |
| [diagnostics/tmpfs/result.json](diagnostics/tmpfs/result.json) | 唯独将全新临时磁盘放到实际 tmpfs；初始磁盘字节、内核、QEMU、`cache=none` 等参数保持相同，仍在 RT 准入之前关闭。 |
| [diagnostics/baseline/README.md](diagnostics/baseline/README.md) | 干净旧基线 `3d2f35b4` 的唯一一次冷启动；移除 RT sidecar 并重签旧基线生命周期清单，11.263 秒内复现既有跨窗保护，29 个完整帧，无普通业务推进。 |
| [tools/qemu-production-receipt.json](tools/qemu-production-receipt.json) | 双补丁工具资格、源码摘要、CI artifact 来源和实际二进制摘要。 |
| [host-verifier-tests.log](host-verifier-tests.log) | 11 项判定器反例和重放测试，包括拒绝自测 profile、丢帧、错合同、错误 CPU 累计、过早停止及未停止 VM 的诊断读回。 |
| `host/*.log.gz` | 完整核心与 prototype Rust 回归、最终 Python/Rust harness、源码绑定检查，以及 ARM 默认 release、既有 x86 平台构建日志的无损压缩副本；原始摘要与实际统计在 `validation.json`。 |

每个验收用例保留原始 `serial.bin`、无损压缩的可读串口文本 `serial.txt.gz`、`run.json`、完整 QMP transcript 的无损 gzip、三个 EL0 探针原始读回，以及构建与输入清单。每轮还保留完整 `source.json.gz` 和驱动 `result.json.gz`。失败不是通过删去尾部或修改原始记录重新判定的。

三次诊断各保存 `V020_SIGNED_CPU_BUDGET_TRACE.bin.gz` 和 `V020_SIGNED_STARTUP_WAIT_TRACE.bin.gz`，以及原诊断脚本、计划和 QMP 记录。CPU 预算对象可能尚未封存；这些字节仅用于定位已经发生的失败，不参与成功判定。诊断共享一次 5 秒停止后读取额度，不续期、不恢复 guest。

## 工具来源及解释边界

两个 QEMU 都是同一仓库 Actions 的实际工具 artifact 导入，没有声称本地重新编译。首轮工具来自 [RT trial run 49037459548](https://github.com/cyllor/CyxiaOS/actions/runs/49037459548)，正常生产双补丁工具来自 [Linux process native run 49037459546](https://github.com/cyllor/CyxiaOS/actions/runs/49037459546)。后者 ZIP 摘要、实际二进制摘要、上游提交、两补丁摘要和源码差异均已核对；使用仓库已有 `linux_process_native_ci.qemu_identity` 资格流程，没有放宽旧单补丁判定器。

双补丁对齐和 tmpfs 对照均没有消除本地启动保护关闭，不能据此认定根因只是宿主磁盘或某个 QEMU 补丁。介质时延标记也可能包含 guest 自己的预算等待。干净旧基线的单次对照已复现前置保护关闭，说明这一症状并非新实时接线独有。它采用原业务包与 genesis，移除新 sidecar 并按旧基线生成和签署生命周期清单；相对第二轮的 30 项源码输入差异完整保留。该对照没有证明不同失败具有完全相同的根因，也没有替代独立生产 CI 的正常实时验收。

未归档可重建的大文件：`target`、内核 ELF、QEMU 二进制和 512 MiB 磁盘。它们的摘要与构建参数保留在报告中。tmpfs 对照不证明物理存储持久性；所有本地结果也不构成硬实时硬件资格。

[original-content.json](original-content.json) 保存复制前各原始文件的字节数与 SHA-256；[content-index.json](content-index.json) 校验本目录实际文件。9 份 `serial.txt.gz` 与 `tools/production-ci/qemu-applied.patch.gz` 均无损保存原始文本，包括末尾空行与补丁中的空白。gzip 使用固定时间戳且保留原始字节，解压不需要运行 guest。
