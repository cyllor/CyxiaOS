# b65 已结束 CI：实际失败阶段

**四个指定 workflow 均已 completed / failure；这批结果仍属于元数据修复前的 b65 源树。** 本次仅取原 jobs/logs 与小报告，不启动 Guest、不重跑 CI、不改源码。Foundation49377678050已有独立归档，本报告不重复核查。

- 请求 head：`b65c460219cdc3845d19cc5f3068c8fdc91b52fc`；tree：`f8bd0cf62bf73e7a6c7be593890d2c29466cee77`。
- Native owner 实际 checkout 为该 head；dynamic、RT、Linux 的实际 merge checkout 为 `c6df644378d20eeb1877020217d73ddce02d186b`，tree相同。
- 各 run/job/artifact ID、GitHub digest、实际 signed ELF hash、原始小报告 hash 在 [diagnosis.json](diagnosis.json) 与各 range manifest 中。

## 与原基线相比，什么发生了变化

| 工作流 / 样本 | b65 实际观察 | 与19f6、6d287的关系 |
|---|---|---|
| dynamic-epoll | 未到 BUSINESS_READY；FAULT5；原 signed ELF **564,765 / 524,288 B**，超40,477 B | 与19f6元数据门相同。6d287被取消，未保存运行阶段，不能当作已通过。 |
| dynamic-sdk 标准120s | 未到 BUSINESS_READY；已见 MEDIA_STEP1–4，随后capture超时，last_report全零 | 不可把generic“未退休”写成应用exit缺陷。原CI另有360s诊断，最终也在Ready前FAULT5；两个结果严格分开。 |
| native runtime-thread | 已到 BUSINESS_READY，随后Coordination fence | 19f6停在60s启动capture；6d287与b65均已到业务就绪后再失败。只报告阶段变化，不归功于某一修改。 |
| native jit | 已到 BUSINESS_READY，state4 / exit125；本次串口未见Coordination或SECURE_DEGRADED | 与19f6捕获到Coordination不同；仍不能区分assertion与conservative close。 |
| native jit-tombstone / fork-vm | 未到 BUSINESS_READY，FAULT5=Exhausted，报告全零 | 与19f6同一前置失败家族；本次未抽取两份ELF，未把旧charge冒充b65实测。 |
| RT periodic-on | 已到 BUSINESS_READY，再Coordination fence | 19f6是控制面NotReady、未到Ready；本次前置阶段已推进。 |
| RT periodic-off / budget-off | 均到Ready后Coordination fence | 与19f6同类。rt-strict与rt-soft仍成功。 |
| Linux | Ready后Coordination；state2/syscalls1 | 与19f6、6d287均属该失败家族；6d287的state4/exit125没有在本次最后报告重现。 |

## Native owner：11个实际Guest结果

11个 prepare、unsigned build、sign-lifecycle、signed build 均成功。8个模式在Ready后出现Coordination，2个模式在Ready前Exhausted，1个模式为Ready后terminal125且未见Coordination帧。

| 模式 | BUSINESS_READY | 实际失败 / UART | job ID |
|---|---|---|---:|
| runtime-thread | 已到 | COORD a=5131, c=0 | 151971449776 |
| jit-tombstone | 未到 | FAULT a=5 / Exhausted | 151971449664 |
| runtime-fork-vm | 未到 | FAULT a=5 / Exhausted | 151971449653 |
| jit | 已到 | terminal state4 / exit125；无Coordination帧 | 151971449758 |
| provider | 已到 | COORD a=39544, c=0 | 151971449778 |
| provider-dynamic | 已到 | COORD a=40552, c=0 | 151971449678 |
| runtime-continuation | 已到 | COORD a=48119, c=0 | 151971449746 |
| runtime-fork | 已到 | COORD a=41471, c=0 | 151971449936 |
| runtime-parallel | 已到 | COORD a=7425, c=0 | 151971449719 |
| runtime-arena | 已到 | COORD a=40004, c=0 | 151971449644 |
| runtime-epoll | 已到 | COORD a=38065, c=0 | 151971449661 |

## RT 与 Linux 的精确串口终点

| 原样本 | Coordination a（CPU ns） | b（wall ns） | c |
|---|---:|---:|---:|
| periodic-on | 34,731 | 13,558,516,416 | 0 |
| periodic-off | 19,071 | 13,266,876,000 | 0 |
| budget-off | 19,470 | 13,274,816,432 | 0 |
| Linux | 3,784 | 13,060,021,696 | 0 |

这里的a保留原UART含义，为触发错误的区间actual；本次没有重放b65累计账本，不用小a推断预算未超。RT三个default case都失败；strict/soft成功与default失败分别记录，aggregate只是依赖失败。

## Dynamic SDK标准与额外诊断

标准run原期限120s、状态FAIL，BUSINESS_READY未出现。其串口已到MEDIA_STEP4与文件receipt帧，但尚未输出MEDIA_BUDGET完成记录；最后block观察仍有进行中的I/O。不能从MEDIA_STEP4单独推断全部启动工作完成。

工作流原先配置的独立360s诊断也执行过，最终状态FAIL、未到Ready、FAULT5=Exhausted；它完成1324个media预算批次，实际累计Recovery CPU5,924,595,900ns。该诊断 `diagnostic_only=true`、`qualifies_for_standard_ci=false`，没有替换或改变标准120s失败。本轮没有触发这次诊断。

## 证据范围

只完整下载了已失败dynamic-epoll关键artifact（44,291,780B），其SHA-256已与GitHub digest核对。其他14个归档只通过HTTP206分段读取小型serial/run/summary/source成员，总网络读取 3,106,687 B；没有落地这些大ZIP。Range读取验证成员ZIP CRC并保存SHA-256，但未重新计算整份archive SHA，manifest明确区分。

小原件在 `raw/`。`native-owner-scan.json`、`rt-linux-scan.json` 保存jobs/logs分析层，后取得的原串口/run在本报告和`diagnosis.json`中进一步消除阶段未知。工作用完整epoll ZIP与工具日志位于`work/`，不需提交。后续metadata修复版本及r3唯一实际执行不属于此源树，另存独立证据。
