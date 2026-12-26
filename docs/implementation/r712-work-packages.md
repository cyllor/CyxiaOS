# V0.4 R7.12 工作包开发进度

2026-12-26 · 代码基线 [#446](https://github.com/cyllor/CyxiaOS/pull/446) `154bccfb` · 设计基线 [#447](https://github.com/cyllor/CyxiaOS/pull/447) `13d4d0e6`

按[实施映射](../design/v0.4/r7.12/implementation_map.csv)列出 15 个分册的 60 项工作。每行给出一个可追踪的主要源码入口和仍需完成的范围。分组只说明本轮代码接入的层次，不能据此推算验收通过率。正式判定仍遵循[总体设计与集成要求](../design/v0.4/r7.12/16_Integration.md#r712-integration)。

本轮在 **30** 项运行路径和 **26** 项选配路径中接入代码，另有 **4** 项验证工具。选配范围含原生自测和须由可信调用方显式启用的接口。

- **运行路径** 已有内核、服务或驱动调用。编译选项和部署条件仍然适用。
- **选配路径** 需要显式开关、特定工作负载或可信调用方，默认不自动激活。
- **验证工具** 读取证据和检查约束。缺少原始测量时保留未测状态。

| 工作包 | 设计标题 | 接入层次 | 源码入口 | 已实现范围 | 剩余条件或缺口 |
|---|---|---|---|---|---|
| R6-F01-D1 | 可信启动与能力目录 | 运行路径 | [cpu_inventory.rs](../../kernel/src/arch/aarch64/smp/cpu_inventory.rs) | 逐核核验身份、指令能力与时钟，封存启动资源，独占登记后绑定 MMIO 功能 | 固定四核平台，其他板卡需独立验证 |
| R6-F01-D2 | CPU/ISA 资格与上下文 | 运行路径 | [pool.rs](../../kernel/src/arch/aarch64/production/signed_business/pool.rs) | 按真实核身份、在线状态与执行能力选择目标，迁移双方保留各自已付的调度预算 | 异构 ISA 切换及宿主线程拓扑尚未验证 |
| R6-F01-D3 | 实际设备及控制拓扑 | 运行路径 | [virtio_platform.rs](../../kernel/src/platform/virt/virtio_platform.rs) | 设备注册、DMA 准入和终止复位前重读总线版本、厂商、设备号与授权地址 | 实体设备和共享电源域需读回 |
| R6-F01-D4 | 版本读者与回退 | 选配路径 | [eligibility.rs](../../kernel/src/platform/virt/virtio_irq/eligibility.rs) | SPI 目标按已发布的 CPU 拓扑和 GIC 实况复验，失效后停止新授权，保留在途回执 | 限原生 IRQ 自测，未接动态带宽或功率来源 |
| R6-F02-D1 | 原生 Agent 身份与绑定 | 选配路径 | [execution.rs](../../crates/prototype/src/domains/tasks/agent_graph_v040/execution.rs) | 显式图绑定在役创建请求、工作线程和组，退出后保留的旧回执不能重新激活 | 缺独立获准的签名图输入 |
| R6-F02-D2 | 资格/park 与普通选择 | 运行路径 | [task_services.rs](../../kernel/src/arch/aarch64/production/signed_business/task_services.rs) | 签名任务组按原身份处理加入、停放与批量唤醒，先核对组成员和未结算义务 | 通用等待与跨核推进仍需签名负载 |
| R6-F02-D3 | 有界图与一次逻辑结果 | 选配路径 | [execution.rs](../../crates/prototype/src/domains/tasks/agent_graph_v040/execution.rs) | 按图依赖和实际执行票推进 CPU 节点，工作线程退役前检查业务与完成结算 | 限显式固定 CPU 图，未覆盖外部设备生产者 |
| R6-F02-D4 | CPU/GPU 协作、普通批及弹性组 | 选配路径 | [scheduler_waits.rs](../../crates/prototype/src/domains/tasks/compute_result_v040/scheduler_waits.rs) | 普通组与图共用多源唤醒批，退役前核实成员已停止且原欠账结清 | 签名主线尚缺独立图输入，未实测模型分段、GPU 和动态组宽 |
| R6-F03-D1 | VM、页与版本化映射 | 运行路径 | [backing.rs](../../kernel/src/arch/aarch64/production/signed_business/task_vm/backing.rs) | 共享同代只读快照，独占末页复用前核对配额、映射、固定、DMA 和失效确认 | 仅适用受保护的文件映射，跨进程压力需实测 |
| R6-F03-D2 | 精确 KV 与增长准入 | 选配路径 | [growth.rs](../../crates/prototype/src/domains/tasks/residency_v040/growth.rs) | 按精确 KV 区间增长，分配 CPU 私有页并核销额度，失败回滚或按原票退役 | 需显式请求，尚缺推理服务和共享前缀接入 |
| R6-F03-D3 | 访问租约及异构迁移 | 选配路径 | [transfer.rs](../../crates/prototype/src/domains/tasks/residency_v040/transfer.rs) | 访问票据与设备提交绑定，按获准区间和真实停止事实交还 CPU | 实体 GPU 迁移和非一致设备需实测 |
| R6-F03-D4 | 压力/回收/分层 | 运行路径 | [task_vm.rs](../../kernel/src/arch/aarch64/production/signed_business/task_vm.rs) | D4.1 解除映射和退出回收页，满额时可释放一页无引用的干净快照缓存。D4.2 选配私有匿名页写回和真实缺页恢复 | v040-cold-anon 默认关闭，仅单槽 RAM，未证明实体磁盘或跨进程压力回收 |
| R6-F04-D1 | 可信 ABI 与异步请求 | 运行路径 | [signed_syscalls.rs](../../kernel/src/arch/aarch64/production/signed_syscalls.rs) | 满队时保管原请求与受保护输入，按原调用票续办，拒绝过期身份和重复执行 | 限当前签名角色和有界消息 |
| R6-F04-D2 | 单次等待与通知 | 运行路径 | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) | 按原请求和绝对期限停放，输出预检失败仅撤回未取票的等待，已取票的等待随原凭据移交 | 跨核等待尚缺端到端负载 |
| R6-F04-D3 | 连续输出及低复制 | 运行路径 | [signed_syscalls.rs](../../kernel/src/arch/aarch64/production/signed_syscalls.rs) | 按序复制和确认，已复制未确认的事实随原票交接，不重复交付 | 独立低复制 STREAM 需要封存与额度 |
| R6-F04-D4 | 完成/收尾/QoS | 运行路径 | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) | 预留完成及停机保管额度，先封新请求再验停机，接手未结请求后才允许恢复 | 跨核完成供给和长期服务质量未验证 |
| R6-F05-D1 | 版本根、文件映射与 CoW | 选配路径 | [versions.rs](../../crates/ai-fs/src/versions.rs) | 首写私有化，多文件分支在一次版本检查后整体提交，冲突保留旧根 | 仅内存文件系统内的有界分支，不包含整卷持久根切换 |
| R6-F05-D2 | 输出对象及范围 I/O | 选配路径 | [versions.rs](../../crates/ai-fs/src/versions.rs) | 完整输出按长度、摘要和权限封存发布，按范围读回固定版本 | 受文件系统单文件上限约束 |
| R6-F05-D3 | 模型制品及 single-flight | 选配路径 | [build.rs](../../crates/ai-fs/src/model_cache/build.rs) | 每个来源只准一个构建者，封存暂存输入，确认前任停止后才允许接替 | 可信构建源由外部提供，限 RAM 缓存 |
| R6-F05-D4 | 持久收据与空间保管 | 选配路径 | [file.rs](../../crates/ai-fs/src/effect_receipt/file.rs) | FILE 核对介质与原票，按实际脏页分段同步，跨段重试保留原进度与未知效果 | 默认客户端限两张脏页，整卷最坏增长受重做日志容量限制 |
| R6-F06-D1 | 切面协调与真实 owner 水位 | 运行路径 | [snapshot_restore_native_v1.rs](../../crates/kernel-core/src/security/snapshot_restore_native_v1.rs) | 从实际 FILE 挂载、索引、权限、inode、重做日志与同步页复核切面和单写者 | 只覆盖验证过的 FILE 切面 |
| R6-F06-D2 | 持久快照与分支 | 选配路径 | [bindings.rs](../../crates/kernel-core/src/security/file_service_v4/bindings.rs) | 单写者发布文件切面并在新启动从介质恢复，核对意图和原始凭据，拒绝过期或未决状态 | 限 FILE，未覆盖跨进程一致快照与持久分支 |
| R6-F06-D3 | 恢复和受控回放 | 选配路径 | [checkpoint_plan_v040.rs](../../crates/kernel-core/src/security/checkpoint_plan_v040.rs) | 恢复先核对原切面与实际文件效果，未决工作保留原票，拒绝重复回放 | 真实恢复范围限 FILE 所有者 |
| R6-F06-D4 | 电源转换恢复协调 | 选配路径 | [bindings.rs](../../crates/kernel-core/src/security/file_service_v4/bindings.rs) | 对照冻结的文件证据、成员读回和截止时间预约电源转换，拒绝重复预约 | 需显式调用，物理停机、掉电与唤醒尚未实测 |
| R6-F07-D1 | 端点授权与连接池 | 选配路径 | [connection_pool.rs](../../crates/net-transport/src/connection_pool.rs) | 按连接代际、域、主体和对端复验，桌面网络读写前重查链路并在撤销时丢弃暂存数据 | 需专用授权方，默认服务未开启工具调用 |
| R6-F07-D2 | 流窗口与输出语义 | 选配路径 | [stream_window.rs](../../crates/net-transport/src/stream_window.rs) | 下游接受后才提交游标并发布首个非空输出，传输结束与业务终局独立记录 | 需可信时间源与有界消费者 |
| R6-F07-D3 | 工具副作用和关闭 | 选配路径 | [tool.rs](../../crates/net-transport/src/stream_window/tool.rs) | 发送及恢复时核查 FILE 介质和原效果键，回复按连接和请求绑定，未知效果禁止重发 | 须启用 tool-file-effects，最终结果仍需远端真实收据 |
| R6-F07-D4 | 网络生命周期资源与退化 | 选配路径 | [tcp.rs](../../crates/net-transport/src/tcp.rs) | 排空应用数据、发送租约、在途网卡描述符与复位帧后释放绑定 | 实体网络断开和恢复仍待验证 |
| R6-F08-D1 | 设备能力与实际命令权限 | 运行路径 | [transport.rs](../../crates/driver-virtio/src/transport.rs) | 按启动目录独占登记设备，授权前复验总线身份、原址和受权范围 | 不具备真实加速器的命令权限证据 |
| R6-F08-D2 | 完成队列、DMA 和中断 | 运行路径 | [queue.rs](../../crates/driver-virtio/src/queue.rs) | DMA 与 IRQ 按设备、队列、目标核和路由代际复验，旧完成只结算原票 | 设备内部完成时刻需硬件测量 |
| R6-F08-D3 | 取消与 reset 责任 | 运行路径 | [network.rs](../../kernel/src/arch/aarch64/production/recovery/network.rs) | 保留 DMA 及发送义务，复位前重查现场身份，确认停止后才允许换址 | 需部署版常驻网络及实体复位验证 |
| R6-F08-D4 | 控制组和媒体授权 | 选配路径 | [device_query_v040.rs](../../crates/kernel-core/src/security/device_query_v040.rs) | 电源申请逐成员复核授权和配置，完成读回后保留原票，失效时拒绝新授权 | 媒体设备和实际传感器缺合格证据 |
| R6-F09-D1 | 单调时钟与时间质量 | 运行路径 | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) | 签名驻留循环复用本轮真实读钟，读数回退或缺失时标记并保留原费用 | 零频率拒绝，跨核校准及漂移仍待测 |
| R6-F09-D2 | 定时器状态机 | 运行路径 | [timer.rs](../../crates/prototype/src/domains/platform/timer.rs) | 重装、取消和关闭共用原槽位，保留旧代际在途回调直到确认结束 | 未覆盖通用定时器分片迁移 |
| R6-F09-D3 | 时限与预算窗对齐 | 运行路径 | [signed_business.rs](../../kernel/src/arch/aarch64/production/signed_business.rs) | 定时器读写在同一物理或虚拟计数器域，按当次派发的最早截止时间约束执行 | 平台干扰、误差与最坏执行时间尚未证明 |
| R6-F09-D4 | 跨设备时间关联 | 运行路径 | [time_quality_v040.rs](../../crates/kernel-core/src/v0302/time_quality_v040.rs) | CPU0 以实际签名读钟更新质量，恢复后先重建可比基线再投影 | 限同域读钟，外部设备关联误差与物理恢复需实测 |
| R6-F10-D1 | 真实成本、热状态和质量 | 运行路径 | [cost_observation_v040.rs](../../crates/kernel-core/src/control_plane/cost_observation_v040.rs) | 复用原始结算记录，缺读显式标记，仅投影同窗口且绑定到实际传感器的样本 | 未实现完整四核逐任务归因与温度实测 |
| R6-F10-D2 | 确定性预算策略与可选建议 | 运行路径 | [activity.rs](../../kernel/src/arch/aarch64/production/signed_resident/activity.rs) | 异常读钟、间断和代际变更后恢复保守上界，单次基线不放宽重入限制 | 平台阈值未冻结，未采用模型自动决策 |
| R6-F10-D3 | 实际控制组转换 | 选配路径 | [group_power.rs](../../crates/kernel-core/src/control_plane/energy_policy_v040/group_power.rs) | 按电源组及成员回执区分期望、已提交与实际生效状态，未知时保留在途义务 | 尚缺硬件控制与断电实测 |
| R6-F10-D4 | 模式转换和用户可见质量 | 选配路径 | [experience.rs](../../crates/kernel-core/src/control_plane/energy_policy_v040/experience.rs) | 将已接纳请求与功耗组绑定，按原探针投影首字节、终局、降级及同窗能耗 | 需启用 edge-observation，实体能耗和用户端语义质量待测 |
| R6-F11-D1 | 注册观察和冷态附件 | 运行路径 | [role_loader.rs](../../kernel/src/arch/aarch64/production/role_loader.rs) | 冷关闭保留本地服务，先封新投递、核实角色停机和私有 IPC 保管，再恢复绑定 | 离线签名仍依赖八包摘要，物理槽仍计费 |
| R6-F11-D2 | 建议有界投递与真实裁决 | 选配路径 | [advice_ledger_v0199.rs](../../crates/kernel-core/src/control_plane/advice_ledger_v0199.rs) | 可选诊断入口先登记建议，按保留的原始决策和实际执行回报核对采纳或拒绝 | 签名主线保持 RuleOnly，尚无获准的真实模型建议源 |
| R6-F11-D3 | 诊断建议与反馈限制 | 选配路径 | [security_finding.rs](../../crates/kernel-core/src/control_plane/security_finding.rs) | 停机后只回收未提交观察，保留已提交发现、扣额与审计，跨代拒绝重复调查 | 跨实例 ATTACHED_DIAG 和实际反馈链未接通 |
| R6-F11-D4 | ON/OFF 和 SHADOW 切换 | 运行路径 | [role_manifest_v0199.rs](../../crates/kernel-core/src/control_plane/role_manifest_v0199.rs) | 关闭新投递后撤表，验停和保管确认完成后，才允许替代绑定发布 | 热切换与辅助模式整机路径未接通 |
| R6-F12-D1 | 多维账本及独立保留 | 选配路径 | [window_admission.rs](../../crates/prototype/src/domains/tasks/scheduler/window_admission.rs) | v040-signed-window 对接根任务准入和派发，按已签发的每核供给下界检查父额度、预付和结转 | 限显式启用的四根配置，缺独立平台供给证据时拒绝新授权 |
| R6-F12-D2 | 实际 admission 与终态结算 | 运行路径 | [realtime_policy.rs](../../kernel/src/arch/aarch64/production/realtime_policy.rs) | 准入前核实执行、停止与完成额度，时钟故障或代际关闭不能生成成功退出 | 平台供给下界、真实硬实时授权仍缺 |
| R6-F12-D3 | 子额度及实时窗口 | 选配路径 | [contract.rs](../../crates/kernel-core/src/v0302/scheduling/realtime/contract.rs) | 校核固定图各核供给与在途执行票，过窗停止新派发并保留原欠账 | 任意动态图和跨设备联合可调度性未证明 |
| R6-F12-D4 | 组合准入与保管 | 选配路径 | [completion_supply.rs](../../kernel/src/arch/aarch64/production/signed_business/completion_supply.rs) | 派发前预付完成轮次，未知零成本保留原票，收到匹配的停止证明后再结算 | 统一池需显式启用并验证远端额度 |
| R6-F13-D1 | 能力查验与真实受理 | 运行路径 | [cap_validate_bridge_v040.rs](../../crates/kernel-core/src/security/cap_validate_bridge_v040.rs) | 复查启动、所有者、目标与原视图授权，拒绝过期或已撤销身份 | 未覆盖全部外部服务 |
| R6-F13-D2 | 权限缩水与创建隔离 | 运行路径 | [child_admission.rs](../../kernel/src/arch/aarch64/production/signed_business/task_services/child_admission.rs) | 先确认私有页表与活跃创建回执，再发布寄存器。进入用户态前重验父子身份、组、预算和调度票 | 限 ABI3 固定任务组，其他执行入口保留各自授权流程 |
| R6-F13-D3 | 撤销和信息域阻断 | 运行路径 | [native.rs](../../kernel/src/arch/aarch64/production/signed_control/native.rs) | 撤销原授权并封闭控制入口，逐字段复查失败仍保留封闭记录，禁止替换绑定 | 跨域及跨重启撤销仍需验证 |
| R6-F13-D4 | 审计和失败关闭 | 运行路径 | [cap_creation_audit_v1.rs](../../crates/kernel-core/src/security/cap_creation_audit_v1.rs) | 每个任务查询叶保留受保护审计，投影按身份及范围过滤 | 审计限本次启动，缺跨启动持久化 |
| R6-F14-D1 | 事实绑定与有界事件 | 运行路径 | [observation.rs](../../kernel/src/arch/aarch64/production/signed_business/realtime/observation.rs) | 区分漏期与丢样，IPC 按角色保留有界入队、出队、超时及覆盖计数 | 事件容量有界，不能补造丢失轨迹 |
| R6-F14-D2 | 追踪与因果诊断 | 运行路径 | [signed_syscalls.rs](../../kernel/src/arch/aarch64/production/signed_syscalls.rs) | 按启动、角色、路由、请求与覆盖计数关联等待轨迹，区分队列采样、首次可运行和实际重试 | 首次可运行记录不能代表准确唤醒时刻，跨域因果未完整覆盖 |
| R6-F14-D3 | 恢复义务与保管 | 运行路径 | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) | 撤表、验停及原票交接分步执行，已复制输出、等待与完成义务随保管方移交 | 未证明全部恢复任务可跨核接手 |
| R6-F14-D4 | 端侧体验分母及状态 | 选配路径 | [experience.rs](../../crates/net-transport/src/stream_window/experience.rs) | 按主体区分排队、运行、等待、取消中、终局及未知，独立保留首字节与终局的时钟质量 | 限单响应流，语义令牌、帧与实体设备需独立探针 |
| R6-F15-D1 | 候选与证据身份 | 验证工具 | [r712_catalog.py](../../tools/r712_catalog.py) | 核验原清单及全部工作包，登记 89 项接口线索和 M0/M1 普通 CPU 参考配置的 41 个入口 | 静态调用和本地宿主记录不能证明目标执行或正式绑定 |
| R6-F15-D2 | 条件、判定与原门 | 验证工具 | [verify_r712_consumer.py](../../tools/verify_r712_consumer.py) | 核对 RT 义务和原始证明要求，8 条条件依赖可单独声明，排除时核对责任方及来源 | 未提交来源的否认仍待定，正式注册表、裁决器和阈值未绑定 |
| R6-F15-D3 | 性能基准与体感验证 | 验证工具 | [verify_r712_consumer.py](../../tools/verify_r712_consumer.py) | 按原基准与混跑变体检查测点，独立处理缺测和截尾，支持本地普通任务与周期作业读回 | 仍缺同一配置逐项正确结果、供给、时钟误差和硬件证据 |
| R6-F15-D4 | CI 与失败证据归档 | 验证工具 | [v0303-preparation.yml](../../.github/workflows/v0303-preparation.yml) | 按工作区源码、测试目标、配置和完整结果核对记录，CI 对 F15 独立采集并回放 | 远端流水线和合格运行环境须分别确认 |

## 复核方法

[接口与调用登记](r712-evidence.md)和[混跑测量说明](r712-measurements.md)分别说明证据来源和缺测处理。工作区摘要覆盖已跟踪和未忽略的新源码、宿主测试、工具、依赖、工作流和 R7.12 实施资料。输出请写入 artifacts/。采集后改动这些输入会导致重放拒绝。

普通条件依赖用配置中 facts 的 `actual_consumes:<消费切片>:<来源切片>` 声明。声明为 false 时，顶层 exclusion_sources 的同名条目须包含消费切片的 owner、scope、reason 和 source_identity。来源缺失仍为待定。该声明不改变必需依赖或正式出口。


[测试映射](r712-work-package-tests.csv)按工作包列出当前源码入口、测试目标、功能开关和用例。主机用例可以覆盖多个包，同一用例在同一配置下只执行一次。工具会核对映射和执行记录。导入的日志只能证明其中记录的测试结果，不能证明生成日志时的源码版本或程序退出码。

在仓库根目录运行下列命令。首次执行时请使用新的输出目录。加入 `--wp R6-F13-D2` 等参数可单独检查工作包。

```sh
python3 -B -m unittest tests.host.test_r712_work_packages tests.host.test_r712_collection tests.host.test_r712_consumer
python3 -B tools/verify_r712_consumer.py --index
python3 -B tools/r712_work_packages.py --run artifacts/r712-host
python3 -B tools/r712_work_packages.py --replay artifacts/r712-host
```

整仓回归及包含选配路径的测试可另行执行。

```sh
cargo test --workspace --locked --offline --no-fail-fast
cargo test --locked --offline -p cyxia-net-transport -p cyxia-driver-virtio --all-features
cargo test --locked --offline -p cyxia-prototype --features unified-cpu-pool --test f12_window_admission
cargo test --locked --offline -p cyxia-kernel-core --features v040-cap-validate-bridge-trial --test cap_validate_bridge_v040
```
