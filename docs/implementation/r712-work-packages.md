# V0.4 R7.12 工作包开发进度

2026-12-26 · 代码基线 [#446](https://github.com/cyllor/CyxiaOS/pull/446) `154bccfb` · 设计基线 [#447](https://github.com/cyllor/CyxiaOS/pull/447) `13d4d0e6`

按[实施映射](../design/v0.4/r7.12/implementation_map.csv)列出 15 个分册的 60 项工作。每行给出一个可追踪的主要源码入口和仍需完成的范围。分组只说明本轮代码接入的层次，不能据此推算验收通过率。正式判定仍遵循[总体设计与集成要求](../design/v0.4/r7.12/16_Integration.md#r712-integration)。

本轮覆盖 **29** 项运行路径、 **6** 项候选实现、 **21** 项选配路径、 **4** 项验证工具。

- **运行路径** 已有内核、服务或驱动调用。编译选项和部署条件仍然适用。
- **选配路径** 需要显式开关、特定工作负载或可信调用方，默认不自动激活。
- **候选实现** 通过局部模型或主机夹具执行，尚缺完整运行链路。
- **验证工具** 读取证据和检查约束。缺少原始测量时保留未测状态。

| 工作包 | 设计标题 | 接入层次 | 源码入口 | 已实现范围 | 剩余条件或缺口 |
|---|---|---|---|---|---|
| R6-F01-D1 | 可信启动与能力目录 | 运行路径 | [cpu_inventory.rs](../../kernel/src/arch/aarch64/smp/cpu_inventory.rs) | 逐核采集硬件标识和时钟，校核启动清单与内存范围 | 固定四核平台，其他板卡需独立验证 |
| R6-F01-D2 | CPU/ISA 资格与上下文 | 运行路径 | [pool.rs](../../kernel/src/arch/aarch64/production/signed_business/pool.rs) | 按核资格和亲和性直接交换已结算的可运行任务 | 异构 ISA 切换及宿主线程拓扑尚未验证 |
| R6-F01-D3 | 实际设备及控制拓扑 | 运行路径 | [virtio_platform.rs](../../kernel/src/platform/virt/virtio_platform.rs) | MMIO、IRQ 和复位域绑定到实际设备及启动代际 | 实体设备和共享电源域需读回 |
| R6-F01-D4 | 版本读者与回退 | 候选实现 | [hal_capability_v040.rs](../../crates/kernel-core/src/security/hal_capability_v040.rs) | 保留旧读者，拒绝同代替换，回读失败后按新代回退 | 原生仍采用固定拓扑，带宽及功率变化需平台提供 |
| R6-F02-D1 | 原生 Agent 身份与绑定 | 选配路径 | [execution.rs](../../crates/prototype/src/domains/tasks/agent_graph_v040/execution.rs) | 已发布图绑定同组已停放任务，校验身份与授权代际 | 缺独立获准的签名图输入 |
| R6-F02-D2 | 资格/park 与普通选择 | 运行路径 | [task_services.rs](../../kernel/src/arch/aarch64/production/signed_business/task_services.rs) | 子任务睡眠及等待退出接入批量唤醒，保留在核欠账 | 通用等待与跨核推进仍需签名负载 |
| R6-F02-D3 | 有界图与一次逻辑结果 | 选配路径 | [execution.rs](../../crates/prototype/src/domains/tasks/agent_graph_v040/execution.rs) | 绑定任务创建回执，按依赖派发，退出结算和清理完成后归还名额 | 限显式固定 CPU 图，未覆盖外部设备生产者 |
| R6-F02-D4 | CPU/GPU 协作、普通批及弹性组 | 选配路径 | [scheduler_waits.rs](../../crates/prototype/src/domains/tasks/compute_result_v040/scheduler_waits.rs) | 停放前核验业务与完成结算，早到通知仅锁存一次 | GPU 协作与动态组宽未实测 |
| R6-F03-D1 | VM、页与版本化映射 | 运行路径 | [backing.rs](../../kernel/src/arch/aarch64/production/signed_business/task_vm/backing.rs) | 同对象同代只读映射共享快照，写入前分离并等待映射失效确认 | 仅适用受保护的文件映射，跨进程压力需实测 |
| R6-F03-D2 | 精确 KV 与增长准入 | 候选实现 | [residency_v040.rs](../../crates/prototype/src/domains/tasks/residency_v040.rs) | KV 退休票据按请求区间去重，拒绝重放再次计费 | 限当前实例，真实模型跨重启未验证 |
| R6-F03-D3 | 访问租约及异构迁移 | 选配路径 | [transfer.rs](../../crates/prototype/src/domains/tasks/residency_v040/transfer.rs) | 缓冲区访问票据与设备提交绑定，短写按获准区间交还 CPU | 实体 GPU 迁移和非一致设备需实测 |
| R6-F03-D4 | 压力/回收/分层 | 运行路径 | [memory.rs](../../crates/prototype/src/domains/tasks/memory.rs) | 按页状态回收，冷页读写票据接入私有页分配、安装和撤销 | 冷页恢复须显式选择单页后端，未接实体磁盘 |
| R6-F04-D1 | 可信 ABI 与异步请求 | 运行路径 | [signed_syscalls.rs](../../kernel/src/arch/aarch64/production/signed_syscalls.rs) | 满队时保留原请求与受保护输入，续办核验原票 | 限当前签名角色和有界消息 |
| R6-F04-D2 | 单次等待与通知 | 运行路径 | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) | 按绝对期限停放，唤醒后重验调用和可运行条件 | 跨核等待尚缺端到端负载 |
| R6-F04-D3 | 连续输出及低复制 | 运行路径 | [signed_syscalls.rs](../../kernel/src/arch/aarch64/production/signed_syscalls.rs) | 按序复制和确认，已复制未确认的事实交给原票接管者 | 独立低复制 STREAM 需要封存与额度 |
| R6-F04-D4 | 完成/收尾/QoS | 运行路径 | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) | 预留完成及关停保管空间，停机确认后交接未结请求 | 跨核完成供给和长期服务质量未验证 |
| R6-F05-D1 | 版本根、文件映射与 CoW | 选配路径 | [versions.rs](../../crates/ai-fs/src/versions.rs) | 锁定同一 inode 的旧版本，首写私有化并重验后发布 | 限 RAM 单文件，未覆盖整卷根切换 |
| R6-F05-D2 | 输出对象及范围 I/O | 选配路径 | [versions.rs](../../crates/ai-fs/src/versions.rs) | 封存实际长度、内容摘要和权限，按范围读回旧版本 | 受文件系统单文件上限约束 |
| R6-F05-D3 | 模型制品及 single-flight | 选配路径 | [build.rs](../../crates/ai-fs/src/model_cache/build.rs) | 同一来源仅有一份构建租约，原构建者停机后方可复用 | 可信构建源由外部提供，限 RAM 缓存 |
| R6-F05-D4 | 持久收据与空间保管 | 选配路径 | [file.rs](../../crates/ai-fs/src/effect_receipt/file.rs) | 挂载收据、请求摘要和主体代际绑定，冷启动保留未知效果 | 需显式 file-effects 和已授权的 FILE 服务 |
| R6-F06-D1 | 切面协调与真实 owner 水位 | 运行路径 | [snapshot_restore_native_v1.rs](../../crates/kernel-core/src/security/snapshot_restore_native_v1.rs) | 复核六个收据页及索引，等候写者与确认队列静止 | 只覆盖验证过的 FILE 切面 |
| R6-F06-D2 | 持久快照与分支 | 候选实现 | [checkpoint.rs](../../crates/kernel-core/src/security/file_receipt_query_v4/checkpoint.rs) | 切面经 FILE 同步写入，在模拟断电后从新启动读回核验 | 需要可信方保管原票，未覆盖多进程持久快照 |
| R6-F06-D3 | 恢复和受控回放 | 选配路径 | [checkpoint_plan_v040.rs](../../crates/kernel-core/src/security/checkpoint_plan_v040.rs) | 恢复原切面，按回放水位去重，缺确认则暂缓发布 | 真实恢复范围限 FILE 所有者 |
| R6-F06-D4 | 电源转换恢复协调 | 候选实现 | [checkpoint_plan_v040.rs](../../crates/kernel-core/src/security/checkpoint_plan_v040.rs) | 逐成员核对期限、义务及供给，协调暂停准入 | 缺实体停机、恢复及断电读回 |
| R6-F07-D1 | 端点授权与连接池 | 选配路径 | [connection_pool.rs](../../crates/net-transport/src/connection_pool.rs) | 固定连接代际、域、主体和对端，拨号及发送前重验 | 需专用授权方，默认服务未开启工具调用 |
| R6-F07-D2 | 流窗口与输出语义 | 选配路径 | [stream_window.rs](../../crates/net-transport/src/stream_window.rs) | 下游接受后提交游标，分别记录首包、首个非空输出和终态 | 需可信时间源与有界消费者 |
| R6-F07-D3 | 工具副作用和关闭 | 选配路径 | [tool.rs](../../crates/net-transport/src/stream_window/tool.rs) | FILE 双提交后按原效果键单次发送，重启保留未知状态，禁止重发 | 须启用 tool-file-effects，最终结果仍需远端真实收据 |
| R6-F07-D4 | 网络生命周期资源与退化 | 选配路径 | [tcp.rs](../../crates/net-transport/src/tcp.rs) | 排空应用数据、发送租约和复位帧后才能释放绑定连接 | 实体网络断开和恢复仍待验证 |
| R6-F08-D1 | 设备能力与实际命令权限 | 运行路径 | [transport.rs](../../crates/driver-virtio/src/transport.rs) | 提交前复验设备功能及登记，身份不符保留在途链 | 不具备真实加速器的命令权限证据 |
| R6-F08-D2 | 完成队列、DMA 和中断 | 运行路径 | [queue.rs](../../crates/driver-virtio/src/queue.rs) | 按原链区分准备、首次可见、CPU 确认并执行 DMA 交接 | 设备内部完成时刻需硬件测量 |
| R6-F08-D3 | 取消与 reset 责任 | 运行路径 | [network.rs](../../kernel/src/arch/aarch64/production/recovery/network.rs) | 常驻网卡关闭后在预付清理轮内核对原代并读回停止状态 | 需部署版常驻网络及实体复位验证 |
| R6-F08-D4 | 控制组和媒体授权 | 选配路径 | [device_query_v040.rs](../../crates/kernel-core/src/security/device_query_v040.rs) | 对控制组逐设备查验权限与回读，未决按原键核对 | 媒体设备和实际传感器缺合格证据 |
| R6-F09-D1 | 单调时钟与时间质量 | 运行路径 | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) | 绝对时限用最新可信读钟，PMU 上界仅用于结算 | 零频率拒绝，跨核校准及漂移仍待测 |
| R6-F09-D2 | 定时器状态机 | 运行路径 | [timer.rs](../../crates/prototype/src/domains/platform/timer.rs) | 对象代际跨槽单调推进，拒绝旧回调及旧通知 | 未覆盖通用定时器分片迁移 |
| R6-F09-D3 | 时限与预算窗对齐 | 运行路径 | [signed_business.rs](../../kernel/src/arch/aarch64/production/signed_business.rs) | 回执保留纳秒，比较器向下换算计数，周期超时保留相位 | 平台干扰、误差与最坏执行时间尚未证明 |
| R6-F09-D4 | 跨设备时间关联 | 候选实现 | [time_quality_v040.rs](../../crates/kernel-core/src/v0302/time_quality_v040.rs) | 恢复时重验频率和时钟代际，拒用旧校准、旧截止及关联式 | 外部设备时基及恢复配对需要真机 |
| R6-F10-D1 | 真实成本、热状态和质量 | 运行路径 | [cost_observation_v040.rs](../../crates/kernel-core/src/control_plane/cost_observation_v040.rs) | 以相邻结算游标派生 CPU0 成本和缺测状态 | 未实现完整四核逐任务归因与温度实测 |
| R6-F10-D2 | 确定性预算策略与可选建议 | 运行路径 | [activity.rs](../../kernel/src/arch/aarch64/production/signed_resident/activity.rs) | 前台积压、实时或恢复压力下限制可选任务重入 | 平台阈值未冻结，未采用模型自动决策 |
| R6-F10-D3 | 实际控制组转换 | 选配路径 | [group_power.rs](../../crates/kernel-core/src/control_plane/energy_policy_v040/group_power.rs) | 转换前核验全员义务，部分成功继续保管原票 | 尚缺硬件控制与断电实测 |
| R6-F10-D4 | 模式转换和用户可见质量 | 候选实现 | [energy_policy_v040.rs](../../crates/kernel-core/src/control_plane/energy_policy_v040.rs) | 有效读回才承认模式变化，未知和迟到留待核对 | 用户端实际质量和物理能耗未取得 |
| R6-F11-D1 | 注册观察和冷态附件 | 运行路径 | [role_loader.rs](../../kernel/src/arch/aarch64/production/role_loader.rs) | 冷关闭跳过五个可选角色加载，验证注册项为空 | 离线签名仍依赖八包摘要，物理槽仍计费 |
| R6-F11-D2 | 建议有界投递与真实裁决 | 选配路径 | [advice_ledger_v0199.rs](../../crates/kernel-core/src/control_plane/advice_ledger_v0199.rs) | 证据入账后更新候选，影子模式按原键终结和核验 | 未接通真实模型向业务裁决方投递 |
| R6-F11-D3 | 诊断建议与反馈限制 | 选配路径 | [security_finding.rs](../../crates/kernel-core/src/control_plane/security_finding.rs) | 同一安全代际按原证据去重并留存独立反馈 | 跨实例 ATTACHED_DIAG 和实际反馈链未接通 |
| R6-F11-D4 | ON/OFF 和 SHADOW 切换 | 运行路径 | [role_manifest_v0199.rs](../../crates/kernel-core/src/control_plane/role_manifest_v0199.rs) | 启动时区分全名册与三角色冷关闭并验证授权 | 热切换与辅助模式整机路径未接通 |
| R6-F12-D1 | 多维账本及独立保留 | 选配路径 | [window_admission.rs](../../crates/prototype/src/domains/tasks/scheduler/window_admission.rs) | 同时扣除实时父额度、普通消耗和完成预付，保留专属账本入口 | 共享物理时钟域必须由调用方明确指定 |
| R6-F12-D2 | 实际 admission 与终态结算 | 运行路径 | [realtime_policy.rs](../../kernel/src/arch/aarch64/production/realtime_policy.rs) | 在激活前检查执行、停止和完成预付，按实际回执结算 | 平台供给下界、真实硬实时授权仍缺 |
| R6-F12-D3 | 子额度及实时窗口 | 选配路径 | [contract.rs](../../crates/kernel-core/src/v0302/scheduling/realtime/contract.rs) | 校核固定图每核供给，过窗停发并保留运行中原票欠账 | 任意动态图和跨设备联合可调度性未证明 |
| R6-F12-D4 | 组合准入与保管 | 选配路径 | [completion_supply.rs](../../kernel/src/arch/aarch64/production/signed_business/completion_supply.rs) | 调度与完成同窗预付，跨窗保管至停止凭据返回 | 统一池需显式启用并验证远端额度 |
| R6-F13-D1 | 能力查验与真实受理 | 运行路径 | [cap_validate_bridge_v040.rs](../../crates/kernel-core/src/security/cap_validate_bridge_v040.rs) | 撤销及复用前复核主体、对象和视图代际 | 未覆盖全部外部服务 |
| R6-F13-D2 | 权限缩水与创建隔离 | 运行路径 | [child_admission.rs](../../kernel/src/arch/aarch64/production/signed_business/task_services/child_admission.rs) | 子任务发布前复验委派和审计，固定栈与动态区分别校验，失败只回滚未发布子任务 | 仅当前 ABI3 授权任务组 |
| R6-F13-D3 | 撤销和信息域阻断 | 运行路径 | [native.rs](../../kernel/src/arch/aarch64/production/signed_control/native.rs) | 撤销原视图并封闭控制入口，不一致时禁止重绑定 | 跨域及跨重启撤销仍需验证 |
| R6-F13-D4 | 审计和失败关闭 | 运行路径 | [cap_creation_audit_v1.rs](../../crates/kernel-core/src/security/cap_creation_audit_v1.rs) | 每个任务查询叶保留受保护审计，投影按身份及范围过滤 | 审计限本次启动，缺跨启动持久化 |
| R6-F14-D1 | 事实绑定与有界事件 | 运行路径 | [observation.rs](../../kernel/src/arch/aarch64/production/signed_business/realtime/observation.rs) | 错过周期按原相位登记，漏期和环满丢样分别计数 | 事件容量有界，不能补造丢失轨迹 |
| R6-F14-D2 | 追踪与因果诊断 | 运行路径 | [signed_syscalls.rs](../../kernel/src/arch/aarch64/production/signed_syscalls.rs) | 记录最近一次 IPC 阻塞、首次可运行及重试结果，停机读取 | 首次可运行记录不能代表准确唤醒时刻，跨域因果未完整覆盖 |
| R6-F14-D3 | 恢复义务与保管 | 运行路径 | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) | 撤表和停止确认后按原票接手等待及完成义务 | 未证明全部恢复任务可跨核接手 |
| R6-F14-D4 | 端侧体验分母及状态 | 选配路径 | [experience.rs](../../crates/net-transport/src/stream_window/experience.rs) | 已交付的字节、确认零输出、缺测与未知分开计数，需要已有主体和请求 | 仅单响应输出流，语义令牌、帧和设备质量需独立探针 |
| R6-F15-D1 | 候选与证据身份 | 验证工具 | [r712_catalog.py](../../tools/r712_catalog.py) | 核验设计清单、来源身份、工作包和接口索引 | 不能由索引推出接口已经绑定 |
| R6-F15-D2 | 条件、判定与原门 | 验证工具 | [verify_r712_consumer.py](../../tools/verify_r712_consumer.py) | 按每条实时义务核对适用条件、配置引用与原始证明要求 | 注册表、裁决器及独立阈值仍待绑定 |
| R6-F15-D3 | 性能基准与体感验证 | 验证工具 | [verify_r712_consumer.py](../../tools/verify_r712_consumer.py) | 按原基准与混跑变体检查测点，保留漏样和缺测 | 真实吞吐、尾延迟、体感与能耗测量尚缺 |
| R6-F15-D4 | CI 与失败证据归档 | 验证工具 | [v0303-preparation.yml](../../.github/workflows/v0303-preparation.yml) | 集成静态检查和证据归档，保留原有触发与运行门 | 远端流水线和合格运行环境须分别确认 |

## 复核方法

从仓库根目录执行下列命令。第一项核验 60 行身份、标题及源码链接。第二项核对设计清单和静态索引。其余命令执行主机测试，不授予真机或正式实时资格。

```sh
python3 -B -m unittest tests.host.test_r712_work_packages tests.host.test_r712_consumer
python3 -B tools/verify_r712_consumer.py --index
cargo test --workspace --locked --offline --no-fail-fast
cargo test --locked --offline -p cyxia-net-transport --all-features --test stream_window_v040 --test tcp_contract
cargo test --locked --offline -p cyxia-prototype --features unified-cpu-pool --test f12_window_admission
```
