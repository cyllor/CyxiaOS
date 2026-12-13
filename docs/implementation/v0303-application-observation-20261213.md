# V0.30.3 R1：原生应用资源观察切片

日期：2026-12-13（Asia/Shanghai）。实现起点为 `e4606cf9758e390bee75c2a78a3f30e01fba813f`。对应 R1 WP06 / CYXR-G06 的只读原账切片；最终提交及目标运行结果由本轮总实施记录绑定。本文不宣布整个 WP06、RF-T04/06/11/12 或正式工程门通过。

## 实际入口与消费者

新增 `task_services/application_observation.rs`，从现有 `Group` 的原 `RuntimeOwner`、`OpenDescriptions` 和 `VmPool` 查询。`runtime_retire`、原生 arena 的 Closing/退休路径及 Group VM 收尾直接发布观察；它是既有退休诊断的内部消费者，不开放 syscall 或新的用户字段。

原 Scheduler 新增 `group_resource_observation`，仍使用原 group/thread/dispatch/RT 状态。原生 parallel dispatch 的观察回调在释放 Group metadata custody 后，才尝试读取 Scheduler；不嵌套两把锁，不等待，不重新调度或结算。它只在该 boot 已有退休观察时执行。默认 D01 wire、普通控制 Sample/PreparedSample 均不增加完整应用快照。

## 数据来源与含义

| 观察项 | 原所有者 | 明确边界 |
| --- | --- | --- |
| 进程、父进程、地址空间、actor 与各自代际 | arena `ProcessRecord` / `ContextRecord` | 原生 arena 才有完整的有限进程树；其他配置明确未知。槽号与代际分别保留，Closing/Zombie 不被改成 Vacant |
| FD 表项和 exec 准备表 | 原 `ProcessRuntime.descriptors` / `prepared_exec` | 扫描实际构建的 `OPEN_MAX`，同一进程共享线程不重复列一张 FD 表；错误不默认为空表 |
| OFD、FD/operation 参考、SCM staged/inflight、epoll/interest | 原 `OpenDescriptions.snapshot()` | 一次读取 Group 的原对象表，不按进程重复相加；原 `fd_references` 含非消息 operation 引用，报告称 `non_message_references` |
| 虚拟页、承诺页、页表、固定 VM 元数据 | 原 `VmPool::usage()` | 与原 VmBudget 准入使用同一查询；共享映射不重复加物理承诺。`committed_pages` 含预留承诺，不能解释为实际驻留页 |
| 等待与续执行 | 原 `ContextRuntime` | Wait、pipe operation、poll continuation、IPC 输入准备、待交付 wake 独立列出；Wait=0 不表示其他续执行为空 |
| CPU、活动 grant、RT 成员 | 原 Scheduler | 完成 CPU 时间只汇总当前保留成员；退出移除后不冒充应用终身累计。活动 reservation 单列，不加成已消耗 CPU |
| 当前就绪等待区间 | 原 Scheduler `ready_since` | 仅对当前普通 Runnable 且未派发任务计算区间并集及任务时间和；交叠不重复计算墙钟时间。RT 尚待 release-aware 区间，明确返回未知 |

物理驻留、独立 COW 承诺、跨域 backing 出资/显式托管迁属、完整 UNKNOWN 请求数、历史 PSI 和 I/O 停顿目前没有足够同源字段，保留 `UNKNOWN`。这里没有创建 sponsorship 或压力策略的第二份账，也不根据可见进程消失自动消账。元数据和 VM 原账仍可能在诊断时保留其真实费用。

## 采样与开销

Group 内部的 Runtime/OFD/VM 读取受原 metadata custody 保护；返回采样开始、结束时间及精确 Group 身份。Scheduler 是随后单独取得的样本，拥有自己的采样时间与 owner 时间，明确不属于跨 owner 原子快照。

没有新增常驻对象表、计量账或额度。诊断使用 first/latest 两个 80-word 报告、一个 24-word CPU 报告及一个 8-byte 非阻塞发布门，总计 **1480 bytes**，已计入原 `OWNER_CONTEXT_METADATA_BYTES` 的 native-owner 分项。读时数组有固定上界；实际调用成本仍由原执行/恢复预算承担，不能据 host PASS 声称无时延影响。目标链接布局和运行成本由最终构建验证。

报告头尾使用相同非零偶数 sequence；写入期间头为奇数。CPU 查询读取 Group 报告前后重验 sequence，遇到争用或变化直接保留旧样本及其旧时间。非关键诊断不会等待、延长 grant、释放引用或取得完成权。

导出符号：

- `V0303_NATIVE_APPLICATION_OBSERVATION`：1280 bytes，前 640 bytes 为首个退休样本，后 640 bytes 为最新样本。
- `V0303_NATIVE_APPLICATION_CPU_OBSERVATION`：192 bytes，独立 Scheduler 样本。

`tools/native_application_observation.py` 解码原始内存数据，拒绝损坏 Schema、奇数/不等 sequence、错误进程 incarnation 及不守恒的原 OFD 引用字段。它不是原生退休判定器，始终保留 `formal_verdict=false` 和 `whole_work_package_complete=false`。未发布样本为 `null`，未知字段为 `null`，不是成功的零余额。

## 当前验证

1. 新 Scheduler 投影先以仅保留旧 Group 字段的接口接线运行，三个行为断言实际失败；实现后通过。该 RED 是新增接口的行为基线，不是对旧提交可编译 API 的伪称。
2. 新投影 4 个行为测试，原 Group 观察 5 个回归、原默认实时 Scheduler 33 个回归通过。覆盖精确成员/代际、退出保管、并发 grant、只读不结算、当前等待区间去重、未激活/活动 RT 不刷新或退款。
3. 原生聚合 harness 编译并执行实际新增投影函数及原 `ProcessRecord` / `ContextRecord` 生命周期方法。5 个 Rust 行为测试验证父子/地址空间身份、Closing 不消账、原 OFD/VM 总量不按进程重算、缺失不变零、超过 native 16 槽的 FD 表项、first/latest 一致发布，以及跨 boot/不一致 sequence 不读取 Scheduler、争用保留旧 CPU 样本。clock、FD/VM 存储及锁为 host fixture；这些结果不是 guest 或 FrameMeta 回收证明。
4. 宿主 wrapper 将实际 Rust publisher 的 native/CPU 二进制报告交给独立解码器往返验证；损坏的 sequence、原 OFD 引用和进程代际被拒绝。额外重跑生命周期、派发、arena recovery/退出预算及两类等待回归，共 17 个 Python 包装用例通过；负控在编译成功后按预期失败，不把编译错误视为负控成功。

上述测试共享部分基础对象，不与其他 suite 数量混加。原始日志位于本轮验证目录；目标构建与 QEMU 的状态须从本轮最终证据读取，不能继承起点 `e4606cf9` 的 CI 结果。
