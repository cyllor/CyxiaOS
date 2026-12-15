# V0.30.3 重构 R1：首批实施结果、映射与验证边界

日期：2026-12-13（Asia/Shanghai）。本轮代码基线：`ed4bbb006c95f94fa69b3582e4372518fbc3383f`，分支 `work/v0303-refactor-r1-20261213`，集成目标 `work/v0303-unified-integration`。

**最新实现与固定验证见第 14 节及[原生 epoll 交付记录](v0303-refactoring-r1-epoll-20261213.md)：**`587db4d9…` 已接入 AArch64 epoll 20/21/22、复用原 RuntimeOwner 等待并通过 CI 的新增三进程 epoll guest。该源码 native 矩阵为 9/11 success，provider、runtime-continuation 在业务前失败；默认 RT 工作流也失败。两条 Chromium host 门另因来源摘要漂移失败，后续绑定修复取得本地验证，须由自己的新 CI 验证。第 13 节 e775 的全部工程门通过是历史事实，不提升为 587 或后续提交的结果。11 个 WP / 18 个 RF 候选组仍未整体完成。

**历史交付摘要（截至 `ffb030c…/42f6f60…`）：**以下两段和第 8–11 节保留各自源码时点的事实；不作为 b763 或后续提交的实时状态。机器映射的当前固定入口为 `native_epoll_slice_20261213`；`latest_ci_snapshot` 保留 e775 的历史组合 CI，`latest_validation` / `latest_source_manifest` 继续保存 b763 固定来源，旧 `current_validation` / `final_source_manifest` 作为有来源的历史记录保留。

本文及 [机器映射](refactoring-r1-map.json) 是本轮工作的登记入口。当前范围是按 R1 分批实施的**首批有界切片**，不是 11 个工作包或 18 个 RF 候选组全部完成。首批代码已有宿主回归支持；默认 RT 与 native-owner 均在业务开始前触发预算保护，原生门禁仍为 FAIL。x86 正式构建曾暴露测试文件与制品源码闭包差异；测试布局修正后，最后源码的正式构建与制品验证通过，状态为 BUILT_NOT_RUN。交付入口为 Draft PR #350；原生门禁尚未通过，PR 不合并。

**最后交付源码 `ffb030c…` 没有再次执行原生 guest。** 既有默认 RT 与 native-owner 的失败分别绑定第 9–10 节列出的历史源码；这些未通过门禁继续阻断集成，不把前序运行移标为最后提交的运行结果。

历史 [R1 方案及审计](../archive/design/README.md#member-b0f57f51d0e7) 保持原字节和原状态；本文件不修改产品版本、机器 TestRegistry、ABI、权限位或设计包中的历史结果。创建时的 NOT_RUN 登记已由第 8–11 节追加实际结果；源码路径存在、文档映射完整、宿主通过和历史 PR 合入均不等于当前目标配置运行通过。机器映射的 `baseline_commit`、`baseline_chains` 与 `source_manifest` 仍描述原始基线；新增实现、证据和最终源码身份另存于 `implementation_delta`、`current_validation` 与 `final_source_manifest`。

## 1. 当前来源与差异分类

主包修订为 `browser-lac-candidate-integration-r2`，来源见 [包清单](../archive/design/README.md#member-6c99bca9f143)。R1 的原输入提交为 `76e02d75940bc39ca5b56024e60a49175ac0d088`，审计观察提交为 `6ce8f6a887d710a14c4d4cc026bcc4c6cdd99184`。同步记录在 `3120cdbcfc72e876bbd5f940eb68be5f7cc01c19` 已确认 PR #341、#323 合入；本轮基线又包含方案同步 PR #348。原件中的 OPEN 只描述当时观察，不能用来否定当前已有实现。

以下分类用于安排工作，不预报尚未运行的结果：

| 路径 | 基线观察 | 本轮处理 |
| --- | --- | --- |
| 默认原生 RT_SOFT | 已有签名目录准入、普通任务调度、EL0 执行和结算接线 | 复用真实入口及账本；保留原生任务与 Linux 任务的适用范围 |
| 原生 Linux/RuntimeOwner | 已有受保护进程、Group/上下文分离、停止上下文和原请求保管 | 按实际构建特性核对；其 trial 特性不自动成为默认镜像能力 |
| FD/OFD 与 exec | 已有 `Descriptors::prepare_exec` 与 `Process::prepare_exec_descriptors` | 检查准备、提交、关闭及迟报错误责任，不能因方案有此条目就重建一套 FD/OFD |
| futex/epoll/等待 | 已有有界等待票据、对象身份和长期订阅 | 将本轮差异绑定到真实交错；不创建第二调度写者 |
| VM/JIT | 已有 VM 池、JIT 状态机、停止/确认/退休及保管机制 | 核对后端委托和实际 CPU 集合；已有机制不等于完整 V8 工作流通过 |
| 应用资源视图、性能优化 | 方案要求只读原账投影和测量后优化 | 先对账与观测；未测量的加速目标及新增算法保持未启用 |

## 2. 真实入口、唯一写者与完成路径

下面是基线源码导航。每行只证明已识别的调用/责任关系；运行可达性与正确性仍按对应配置取证。机器映射记录准确路径、符号及基线 Git blob。

| 切片 | 正常入口与适配 | 唯一写入责任及执行 | 完成/退休与已有回归 |
| --- | --- | --- | --- |
| 默认原生 RT（WP01/07） | `signed_business::prepare/open`、`security::realtime::qualify`、`VerifiedRealtime::contract_for` | **现行默认路径**使用 `crates/prototype/.../tasks/scheduler.rs` 的 `Scheduler` 及其 `realtime.rs`；`worker` 持同一派发凭据进入 EL0 | `realtime::settle_dispatch`、`Scheduler::finish_realtime_job`；`test_v0303_realtime_default.py`、`verify_v0303_realtime_default.py` |
| 受保护 Linux ABI（WP02/03） | `task_services::Group::syscall`；`linux_process::Process::syscall` 先认证捕获的 root/主体及 `AbiBinding`，再分派 | `security::syscall_binding` 决定 ABI；`Group`、原调度器和 VM owner 各保有本域权威；普通 Linux 编号不回落原生表 | 原 stopped context、单调请求键和 `resume_linux/finish_linux_retirement`；`test_linux_process_owner.py` |
| 原生运行时派生/exec（WP02/04） | `Group::runtime_syscall/runtime_clone/runtime_exec` | `native_runtime::State` 的进程/上下文表；`Descriptors` 引用同一 `Process/OpenDescriptions/Pipes`，不拥有调度器、VM 或能力权威 | `runtime_commit_exec/runtime_finish_exit/runtime_retire`；`test_native_owner_runtime_lifecycle.py`、`spawn.rs` 真实行为测试 |
| 桌面 exec（WP02/04） | `request_exec/exec_process`、`stage_exec_runner` | `Process::prepare_exec_descriptors` 准备私有表，OFD 保持共享对象；桌面路径与签名原生路径分别取证 | `commit_exec_runner/retire_exec_image`；不得以桌面宿主结果替代受保护原生执行证据 |
| 单次等待与长期订阅（WP03） | `runtime_futex/runtime_wait4/runtime_pipe_io`；POSIX `FutexDomain`、`Process::epoll_wait_needs_sample` | 等待 owner 保存原登记与结果；F02 执行实际唤醒；epoll interest 的寿命独立于单次交付 | `runtime_wake/runtime_resume_wait/runtime_cancel_wait`；`test_native_owner_wait_custody.py`、`futex.rs`、`test_epoll_sampling.py` |
| VM/JIT（WP05） | Linux VM 分派与 `Group::native_owner_call`，经 `Vm::jit` | `task_vm` 的 VM/代码对象 owner；F01 执行平台可见性，F02 提供实际执行者事实 | `jit_advance/jit_finish/jit_retire/jit_drain_retirement`；`test_native_jit_owner.py` 及停止保管/墓碑回归 |

不能把候选 `v0302::scheduling::realtime::Task` / `budget::realtime` 的独立模型直接写成当前默认 RT 的执行 owner。两条路径的合同与原证据分别保留。默认 RT 授权目前限于清单选中的原生根任务；Linux 周期接口、DAG 原型和严格实时配置不继承默认 RT_SOFT 的通过结论。详见既有 [默认实时实现](v0303-realtime-default.md) 与 [R1.2 实现](v0303-realtime-r12.md)。

`crates/posix/src/futex.rs` 明确说明其 `FutexDomain` 未接入生产分派。因此该模块的宿主模型和 `Group::runtime_futex` 的真实原生等待分别登记；模型测试不能被写成两者已经委托到同一生产后端的证据。

## 3. 分批工作与出口

| 包 | 本轮映射责任 | 出口与未完成边界 |
| --- | --- | --- |
| WP00 | 固定来源、入口、owner、原回归和直接依赖 | 当前切片边界可追溯；本文不是所有工作包已完成的结论 |
| WP01 | 复用既有事件、原请求键和时间域；有界最小观测 | 原链可关联；缺失、截断、成本可见；关键审计供给保持 |
| WP02 | 复用 Group/执行上下文，收敛派生、exec、退出的委托 | 单任务唯一执行者；实际支持的共享关系、失败和耗尽行为有证据 |
| WP03 | 有界等待终态与订阅分离 | 无丢唤醒、重复终结、旧代际串扰；F02 仍唯一改变可运行状态 |
| WP04 | 先处理 FD/OFD、close、exec 引用，再处理持久优化 | 当前引用切片不宣称 fsync/目录持久或 SCM 全引用图已经验收 |
| WP05 | 复用 VM/JIT 后端与专业停止条件 | 多 CPU 确认、旧引用与回收分开；缺证明继续保管和背压 |
| WP06 | F12 原账的只读应用视图和压力归因 | 不发新额度、不重算 CPU；已承诺 RT 供给不被透明二次节流 |
| WP07 | 复用默认 RT 接线，核对普通入口和冷 OFF | SERIAL/DAG、默认/试验、QEMU/实体分别报告 |
| WP08 | CDCF/CDI/LKC 及真实设备生命周期 | 特定设备的失败清理、迟到完成、生产者关闭和物理停止独立取证 |
| WP09 | 实测热点对应的有限优化 | 无预登记负载/阈值和可重复收益时不进入默认路径 |
| WP10 | 固定动态 CLI→多进程 content_shell→完整浏览器 | 各级独立工作流、配置和清理余额；原分母完整保留 |

## 4. S01：重构阶段与原工程门

S0–S5 只组织重构工作，不替代 LAC L0–L6、Browser B0–B5、既有主线 L1/L2/L3 或正式 G0–G5。当前切片直接依赖的新契约在正式 G2/相应合入前满足 G1 冻结要求；F15 §12 的有界原型单列，不产生正式能力通过。实现产生的运行证据在本阶段出口或能力启用点消费，不倒置成所有实现的共同开工条件。

| 实际切片 | 原需求与独立行为 | 产证/消费位置 |
| --- | --- | --- |
| 默认 RT 与冷 OFF | RF-T02/03/15；原 F15 `V302-CP01` 的任务子范围；原生判定器的 `periodic-on`、`periodic-off`、`budget-off`，宿主 `RealtimeDefaultTests` | S1/S3 产生当前构建证据；适用 G2/G3/G4-QEMU 逐项核对。三个 RT 场景不覆盖 CP01 全部文件、网络、设备分母 |
| LAC FD/exec | LA-R03/05；LA-T03/08/09、审计场景 V01/V02；`spawn.rs` 的 exec 准备/提交行为测试 | S2 产证，LAC L2 对应出口消费；动态 CLI L3 另需当前闭包运行结果。LAC 原计划没有独立子 case ID，不自行发明编号 |
| LAC 等待 | LA-R03/05；LA-T05/08/09/11，原生 wait 保管测试与 futex 交错测试 | S2 产证，LAC L2 出口消费；宿主断言不替代原生多核、冷 OFF 与目标入口证据 |
| Browser 依赖 | BR-17/18/19/20/21/22 及原独立 BP-T case，见下一节 | B0 只绑定输入；B1/B2/B3/B4 按原 case 的 producer/consumer 与 BP-C 条件产证/消费；RF-T18 不代替原 case |

机器映射从本次固定的两份 `verification_plan.json` 读取原 ID、要求、阶段和 Profile 键；保留 Browser **28 BR、28 BP-T、124 独立 case**，LAC **10 LA-R、19 LA-T 组**，主包 **199 继承项 + 8 架构候选**分别记账，不相加为通过数。

## 5. S03：浏览器五类契约

| 契约与责任 | 原 case 与必需 Profile 绑定 | 消费边界 |
| --- | --- | --- |
| VA/guard/预留，F03/F01/F12，WP05/06 | BP-T22-01…05；`platform.va_layout`、`v8.reservation_layout`、虚拟范围/实页元数据预算 | B1 产生，B1/B2/B4 消费；RFA-R01 只约束实际绑定该布局的切片 |
| 正常 JIT 全写入及退休，F03/F01/F02，WP05/09 | BP-T17-01…06；`v8.jit_write_inventory`、`v8.publication_contract`、`features.wasm_scope` | 保留每个 case 原 producer_stage；启用 Wasm 时第 06 项必需；旧栈/返回地址无证明不释放 |
| 受保护 ABI/原生沙箱，F04/F13，WP02/03 | BP-T18-01…05；`security.abi_native_bridge`、`security.process_templates` | B1/B2 的实际入口结果；原生编号、wire、reserved 不变 |
| zygote 继承与首次沙箱，F02/F04/F13，WP02/04 | BP-T19-01…05；`security.inheritance_matrix`、模板、撤销/退休、进程线程预算 | fork 无 exec 路径独立净化；首条不可信指令前完成提交；不以 CLOEXEC 代替 |
| 可信网页主体，Browser/broker 与 F13，WP02/03/10 | BP-T20-01…05；`security.web_principal_binding`、撤销/退休；交叉保留 BP-T15/16/21/23 原 case | frame/worker、origin、partition、导航/权限代际及用户选择同当前原生授权求交 |

机器映射保存上述实际 case 的原生产阶段、消费阶段、条件和全部 Profile 键。它只是要求到实施的对应；尚未检查的可信网页主体运行闭包保持待核验，不能用存在 `security/process_templates.rs` 推断完整网页主体授权已接线。BA-01…07 和原 Profile 的状态不在此处关闭或提升。

## 6. S02：切换和回退消费点

RF-T16 包含旧→新及新→旧的双向程序/owner 切换。WP02/03/06/07/09 受影响能力在**首次启用回退前或本切片出口**消费适用证据，不统一推迟到 S4。原代际、当前授权、防回滚水位、唯一执行权、UNKNOWN、在途引用及必要完成/恢复供给在两个方向都保持。

首先采用新对象或受控重启选择新实现。确需活对象切换时，关闭尚未承诺的新受理及对应生产者，原 owner 继续完成旧义务；完成记录连同真实预留原子转交，或留在原 owner。设备停止、上下文停止、映射失效与旧引用终结分别取证。只读影子不准入、不扣额、不登记真实等待、不提交 I/O/页表/JIT 副作用。迟到回调按原身份回到原责任记录或有证据的转交记录。

RF-T17 分两类消费：程序/配置/授权回退始终按当前权限与单调配置事务判断；数据回退仅在确有不兼容格式变化时适用。本轮没有格式变化的切片，不等待无关数据迁移测试。若后续新增格式写入，启用数据写者前绑定兼容桥、反向迁移或明确恢复点和数据损失界限，禁止旧写者盲写新格式卷。

实际启用运行时升级/回退时，沿 LAC LA-T16/V05 及 LA-C16/29/30/31 消费证据；Browser 更新沿 BP-T27-01…05。代码回退不复活被撤销运行时、不降低持久水位、不清空 UNKNOWN、不重放未知请求。RT 合同的未来释放、相位和期限不得为制造静止点而暂停或顺延；没有合法过渡时延后或拒绝。

## 7. S04：遥测读取与保留

遥测沿 F13 当前授权执行，采集权和读取权分别检查。普通应用只取得授权主体/scope 内的字段投影；运维消费者按当前授权读取相应范围；AI 仅消费有限脱敏汇总，不因可读遥测而获得其他主体原始计数、网页正文、Cookie 或历史记录。内部调试/测试导出保持其原用途，不自动成为用户态公开 API。

读取、订阅、缓存均保留来源/主体/对象代际。撤权后拒绝继续读取与新订阅，缓存失效规则绑定同一授权代际；已按原协议保管的关键审计义务仍由原 owner 完成。遥测的丢失、超期或截断只降低观测完整性，不修改业务事实，也不授予原始审计 ACK、清空、重置或删除权。

每 CPU/owner 缓冲、聚合工作和保留量必须有明确容量/费用来源。普通统计丢失记为 PARTIAL 或判定所需的失败状态；不得挤占关键审计、已受理完成、停止和恢复储备。关闭/最小/详细模式独立记录 CPU、内存和尾延迟成本；不能将不同模式混成同一性能比较。

## 8. 首批实际改动

### 8.1 WP00：固定原回归与可执行检查入口

第 2–7 节和机器映射保留正常入口、真实 owner、完成路径、S01–S04 对应、五类浏览器契约和双向回退语义。原 Browser 124 个独立 case、LAC 19 个测试组和 RF 18 个候选组继续分开记录，没有按本轮宿主断言数改写原分母。

CI 已纳入新增等待终态和 RT observation 检查：`native-owner-executors.yml` 增加 `test_native_wait_resolution` 的触发路径及测试入口；`v0303-realtime-trial.yml` 增加 observation 子目录、测试文件与执行入口。另修复两个既有提取测试的接线：`test_native_owner_stop.py` 使用仓库现有 `owner_host_module`；`test_native_arena_recovery.py` 先限定真实 parallel 分支，再提取失败结算，避免匹配其他分支或依赖调用参数的换行。这两处没有改生产停止、恢复或结算逻辑。

### 8.2 WP01：有界 trace 的公平交付与输出接纳后退休

默认签名 RT 路径继续使用每 CPU 单生产者、CPU0 单消费者的原有固定容量队列。队列实现移入 [observation.rs](../../kernel/src/arch/aarch64/production/signed_business/realtime/observation.rs)；`realtime.rs` 通过显式子模块路径装配，`queue_trace` 仍走原来的可信启动控制台和 Coordination 计费路径。

持续溢出时，原来优先报告新增丢失数会推迟队列中已保留记录的交付。本次保证有保留记录时，两条保留记录之间至多交付一条丢失报告；丢失计数饱和后保持“至少丢失这么多”的信息，序号耗尽不复用旧位置。只有完整输出帧被原输出队列接纳后才推进读取位置或丢失水位；输出拒绝保留原记录及水位。轮询仍有界，发布与退休沿原 Release/Acquire 关系，新增状态计入 `TRACE_BYTES`。

这是被动观测行为修正，不改变任务准入、RT 预算、结算或完成事实；没有增加应用/AI 原始 trace 读取、清空、订阅或审计 ACK 接口。宿主用例覆盖持续溢出、公平交付、拒绝输出、饱和及并发身份守恒。宿主测试初版没有验证真实生产模块装配，首次 AArch64 构建因此暴露 E0583；显式路径修复及其失败记录均保留。修复后构建成功不等于 RT 业务通过。

### 8.3 WP02/WP04：按实际 alias 数准备引用，统一 FD 元数据复制

[OpenDescriptions::Table::retention_additions](../../crates/posix/src/open_description.rs) 为现有 OFD 表计算本次需要的确切引用增量。只读 `validate_retain_many` 不预留引用；提交时 `retain_many` 重新验证并在同一表借用期间一次性应用。任一旧 handle 或累计溢出都在写引用前拒绝，多个 FD 指向同一 OFD 时按实际次数累加，没有第二份引用账本。

映射 spawn 以前用 `references + OPEN_MAX` 作保守预检，现在以实际请求 alias 数判断。这会接受原先误拒绝、但容量实际足够的请求，是明确的容量判定修正。fork 和 exec 共享 [copy_descriptor_table](../../crates/posix/src/spawn.rs)，复制 cwd/root、限制、seccomp、mask 及适用文件名等既有元数据；exec 仍先筛除 CLOEXEC，再执行原凭据 `after_exec`，提交、旧表关闭和 OFD 最终释放责任不变。

临时计数空间仍由 `CAPACITY` 个 `u16` 限定；没有测量或声称优化后的机器栈帧大小。跨进程 `CLONE_FILES`、多线程 exec 及完整 SCM 引用闭包不因本切片获得支持。WP04 的持久成功、fsync、目录更新、介质故障与数据回退另行验收。

### 8.4 WP03：原等待登记只发布一次终态

fixed 和 arena 两条原生 RuntimeOwner 路径复用 futex/pipe 就绪探测和 [runtime_publish_wait](../../kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs)。该函数只终结当前 context 仍持有、尚未生成回复的原登记；已提交的唤醒、超时或错误保留到原 context 消费。重复取消不能改写先前终态，D01 暂时 Busy 时也保留回复。尚未生效的 pipe CopyInput 准备仍可取消，其原 lease 和 Release 阶段继续负责清理。

Futex 临时 VM 保管不改变原登记或绝对期限；身份失效按原 frame key 检查，pipe 副作用、lease、长期 epoll interest 和实际调度唤醒仍属于各原 owner。本次没有新增等待表、第二调度写者或 I/O 完成事实。宿主提取测试覆盖固定/arena 路径、唤醒与取消交错、重复终结和暂时不可用；测试中的键接口不能替代真实 `FrameMeta` 复用、多核停止和目标执行证据。

### 8.5 WP06：真实 D01 消费者使用类型化只读 group 观察

[Scheduler::group_observation](../../crates/prototype/src/domains/tasks/scheduler.rs) 从原 group/thread/weight 状态投影 `GroupObservation`，包含精确 group 身份、采样时间、thread/runnable 数、当前 weight 和版本。方法借用 `&self`，旧 `group_threads` 和 weight 查询继续兼容；没有加入全局用量冒充单应用用量、额度重算、第二账本或新用户接口。

真实 `signed_d01::observe` 已接入该投影。原授权、epoch、quarantine 检查、wire 字段、字段 mask 及 `[Some(runnable), None, None, None]` 的对外形状保持。五个新增测试覆盖 group 代际、runnable/blocked/exited 区分、策略过期、CPU credit/debt 不变及 carry/quarantine 保留。这只完成已有消费者需要的调度 group 观察，不宣称完整应用资源归因和压力治理已经验收。

### 8.6 WP08：冷启动 reset 等待收敛到 Transport

通用 `Transport::negotiate`、单次 block attach、无 checkpoint 的 batched block attach、非严格 net 协商分支，统一调用 [Transport::reset_for_negotiation](../../crates/driver-virtio/src/transport.rs)。复用既有 100 ms 截止、`2^20` 次轮询上界和 `now_ms()`；每轮读取 status 后采样时间，先拒绝到期及相邻采样回退，再接受 status 为零。立即 ready 的第一轮也要检查时间。

这是带有保守拒绝修正的收敛：停滞时钟有轮询上界；设备在两轮间清零、但本轮采样已到截止时仍拒绝；`0 → 90 → 80` 的回退在 busy 和 ready 状态下都拒绝。失败发生在 DMA 准入、队列地址发布和 DRIVER_OK 之前。PCI status 继续按 8 位访问。

严格 checkpoint、MMIO/PCI 物理停止观察、`ResetProof`、UNKNOWN 保管和恢复重绑未改。冷协商 helper 不生成停止证明，也不授予释放旧义务的权限。八个新增用例覆盖以上边界；默认 driver 套件 192 项、`linux-ring-compat,port-rust-rng` 配置 197 项通过，两组有重叠。原循环的停钟、迟到 ready、中途回退三个有界负对照均按预期失败，随后还原源码并重跑两配置全套。这个结果不等于设备物理停止或完整生命周期门禁通过。

### 8.7 构建清单接线：CDCF 输入身份

WP08 改变了被 CDCF 锁定的 driver 源字节。`8267d75…` 的 native-owner 首轮三个 case 均被 unsigned build 的源摘要检查拒绝，**没有启动 guest**。这是漏同步构建清单的失败，不能写成目标运行失败，更不能绕过检查器。`ee79d18…` 已将审查及 driver 回归所对应的准确摘要同步到 `kernel/build/cdcf-policy.json` 的 `packages.cyxia-driver-virtio.inputs_sha256`。本次只改这一字段；原 `source_manifest` 检查和 13 项 CDCF 拒绝回归通过。其后 native-owner 三个 case 的 unsigned/signed release 构建均通过并启动 guest，但均在业务前触发 Coordination overrun。摘要同步解决的是构建输入身份，未解决运行时预算阻断。

### 8.8 测试布局与正式制品源码闭包对齐

`ee79d18…` 的最终 x86 尝试完成 Cargo 编译/链接，但官方 package receipt 拒绝 `transport/reset_tests.rs` 的源码闭包差异：这个独立文件只被 `#[cfg(test)]` 引入，正式运行时的 compiler dep-info 不含它，而 CDCF 已批准的 `src/**/*.rs` 清单包含它。没有有效 build manifest，也没有通过官方制品验证；这是实现布局与制品契约不匹配，不能归因于缓存或靠重试消除。

`ffb030c…` 已把同一 8 个测试原样内联到 `transport.rs` 的 `#[cfg(test)]` 模块，删除独立测试文件，并同步准确 driver 摘要。运行 helper 算法、测试断言、source validator、package receipt 及拒绝条件保持。布局调整工作树的 driver 功能组合 197 项通过，最终提交的 CDCF 13 项检查通过；x86 官方 build 与 validate_build 均通过，manifest 明确为 BUILT_NOT_RUN。最后源码上的 workspace 独立重跑已通过 3499/0/1；原 `export_native_power_cases` 继续 ignored，未计为通过。`ee79d18…` 的三次 guest FAIL 保持原身份，不将新源码写成当时运行过的同一二进制。

## 9. 源码快照与证据归属

| 快照 | 本地 / 对象 API 中的等价提交 | tree 与用途 |
| --- | --- | --- |
| 工作基线 | `ed4bbb006c95f94fa69b3582e4372518fbc3383f` | 第 1–7 节与原 `source_manifest` 的历史基线，保持不变。 |
| 首批 trace/FD/wait/group 代码 | `9cad3a52620e0f2009a37e86f6ff48d7c6b3ae55` / `05db4694788436ab56d9318719d267328f036312` | 相同 tree `72f28c159c961f7cd32d9c60e03c933e953530cb`；原宿主证据包只绑定这一历史快照及其登记文件。 |
| RT 子模块路径修复 | `fcec89a9bfd28b9f770c421d3fb0e9d89fb9fea4` / `03813360f5a5dcf4ddce32801b5f1b22c565b30e` | 相同 tree `205d54287d6f88893d05cf77e92e33d60f2e858d`；修复后的三例默认 RT guest 证据绑定此快照。 |
| 冷 reset 与两项 CI 提取修复 | `8267d757ade5ab036e5ccc8b597d664a83da964b` / `c1a7c188f911011e68eb837dc19e997bdbe0e918` | 相同 tree `0c6ac27cc7cb6394b805e1d953eb7ee2c5999070`；布局调整前的 workspace 和 37 项 Python 入口运行绑定此快照。 |
| CDCF 清单同步后的原生快照 | `ee79d18ec85ab5f03b4e50828b6f89f0e2430d7f` / `fa72062b96cbd2916b5a9f53f03d233d56f48d1f` | 相同 tree `f3593b8d84e556e990bbcb57bfa455badff2520b`；相较上一行仅修改 driver 输入摘要。三个 native-owner guest 均业务前 FAIL；x86 官方收据检查失败。 |
| 测试布局对齐后的最终源码 | `ffb030ca727fecacfc56f2757f8d65745ebffe07` / `42f6f601d5aa8cad64e58256440ad5c68398df36` | 相同 tree `02a431e63b071ddb121ec818c34a876828e984f5`；后续只更新文档与证据。最终 CDCF 检查、workspace 回归及 x86 官方构建分别绑定自己的原记录。 |

[历史宿主包](evidence/v0303-refactoring-r1-20261213/README.md) 固定保存 `9cad3a5…/05db469…` 的事实，包括 3491/0/1 的历史 workspace 计数与当时 x86 的 BUILT_NOT_RUN。后来的 3499/0/1 不覆盖它。未提交工作树上运行的早期记录继续保留原 `source_head`；能对账的逐文件哈希只绑定那些文件，不能补造当时整个工作树。

[默认 RT 原生包](evidence/v0303-refactoring-r1-native-20261213/README.md) 保留首次编译失败、显式路径修复后 guest 失败及原基线 guest 对照。[后续 host/device、CDCF、native-owner 与最终 x86 包](evidence/v0303-refactoring-r1-final-20261213/README.md) 另存相应源码快照；原始日志中的失败、负对照、警告、绝对路径和源码身份均保留。后续文档/证据提交不改变冻结产品源字节；机器映射中的最终 manifest 不将自身或证据包纳入自引用哈希。[交付源码等价记录](evidence/v0303-refactoring-r1-final-20261213/records/source-equivalence-delivery.json) 绑定最后本地/远端源提交与 tree；transport 的生产代码前缀与 ee79 完全相同只说明这一部分源字节保持，不能证明整幅二进制相同或补造一次原生运行。

## 10. 已执行结果与当前门禁

### 10.1 宿主支持证据

| 范围 | 记录结果 | 源码与解释 |
| --- | --- | --- |
| 布局调整前 workspace Cargo 回归 | **3499 passed / 0 failed / 1 ignored；266 个 Rust summaries** | `validation/workspace-host-final.json`、`.log`；源码 `8267d75…`。此原记录不改写成在 ffb 提交执行。 |
| 最后源码 workspace Cargo 回归 | **3499 passed / 0 failed / 1 ignored；266 个 Rust summaries** | [运行记录](evidence/v0303-refactoring-r1-final-20261213/records/workspace-host-delivery.json) 绑定 `ffb030c…`；日志 SHA-256 `a401ab9bdaea88244088ddc9bfe7b308ff4e84a75a729e8aadcf3d0864c328f8`。 |
| 定向 Python 入口 | **37 个测试方法通过，来自 11 个模块** | [运行记录](evidence/v0303-refactoring-r1-final-20261213/records/final-focused-host.json) 保留源码 `8267d75…`，相关行为源码及 harness 此后未改；没有将其移标成 ffb 的重跑。内嵌负对照的预期失败不等于外层失败。 |
| FD 支持回归 | 默认 **552**，native-ipc **572** 项通过；基线新断言 1 项 RED | 历史宿主包保留原文件 SHA-256；两配置与 workspace 重叠。 |
| wait 支持回归 | 基线 6 个 Python 包装测试通过；RED 涉及 3 个不同契约；GREEN **16** 个包装测试通过 | 保留 fixed/arena 与 4 个新增 futex 交错用例，包装层不与内部 Rust 断言相加。 |
| Group 只读视图 | 主套件 **145** 项通过，含 5 个新增用例 | 5 项定向复测和独立执行是重复证据；没有独立原生 D01 运行结论。 |
| 冷 reset | 默认 **192**、功能组合 **197** 项通过；3 个有界旧循环负对照按预期失败 | `validation/device/default.json`、`features.json`、`negative-control.json`，以 6 个文件哈希和补丁身份绑定；不按不同配置累加为独立用例。 |
| CDCF 精确摘要及拒绝检查 | 两次绑定分别验证；最后源码 **13 项通过** | `validation/inline-cdcf-gate-final.json` 绑定 `ffb030c…`。更早的 `cdcf-source-gate.json` 保留 `8267d75…` HEAD 和已修改 policy 的工作树哈希，不改写历史身份。 |
| 内联测试后的 driver 配置 | **197 项通过** | `validation/inline-driver-host.json` 的 HEAD 仍为 `ee79d18…`，实际是内联测试后的未提交工作树；保留这个边界，不用该 HEAD 字段独自证明完整 ffb 树。 |
| 最后源码格式检查 | **通过** | [delivery-format](evidence/v0303-refactoring-r1-final-20261213/records/delivery-format.json) 在 `ffb030c…` 执行 `cargo fmt --all -- --check`，返回 0。 |

最后 workspace 的唯一 ignored 项为 `export_native_power_cases`，它需要写入显式指定的一次性冷启动输入目录；不计为通过。

workspace 命令为 `cargo test --locked --offline --features cyxia-kernel-core/v0301-candidate,cyxia-kernel-core/v0302-candidate,cyxia-net-transport/tls`。定向 Python 的 11 个模块、driver 两种配置命令、源码身份和日志哈希完整登记在机器映射，后续记录归档于 `v0303-refactoring-r1-final-20261213`；原件路径与压缩表示以其清单逐一追溯。该计数仅描述实际执行，不提升任何 RF、LAC、Browser 或正式 G 门状态。

### 10.2 默认 RT：实际 guest 失败与基线对照

| 源码 | periodic-on | periodic-off | budget-off |
| --- | --- | --- | --- |
| `0381336…` | FAIL，Coordination overrun | FAIL，Coordination overrun | FAIL，Coordination overrun |
| 原基线 `ed4bbb0…` | FAIL，Coordination overrun | FAIL，Coordination overrun | FAIL，Recovery grant overrun |

两组均为预登记的每例一次启动，均完成签名 release 构建并进入 guest；六次都在业务工作负载开始前触发 `signed_roles_fenced`，业务 probe 为零，没有 role-grant 进展。没有为通过而改预算、阈值或重试计划。基线 budget-off 的 Recovery 过限与当前 Coordination 过限属于不同检查，不能笼统写成“完全相同的失败”。

对照只说明基线也会出现启动预算失败。不同区间与费用、单次运行和未封口 trace 均不足以定位根因、证明统计等价或排除重构导致的时序回归。六份预算 trace 都被官方 verifier 以未封口拒绝；按实际布局读取填入前缀只是停止 guest 后的诊断数据。**正式 RT 结果维持 FAIL，不把诊断读取或构建成功记为通过。** 细节和原始字节见原生包与 `validation/rt-baseline-comparison.json`。

### 10.3 Native-owner 与 x86

Native-owner 的 `runtime-thread`、`runtime-continuation`、`runtime-arena` 首轮绑定 `8267d75…`，三个 case 均在 unsigned build 被 CDCF driver 摘要检查拒绝，`guest_execution=false`。清单同步后以 `ee79d18…` 重新登记每例一次运行，三例均完成 unsigned/signed release 构建并启动 guest；三例官方结果均为 **FAIL**。

| case | 目标配置 | 构建与 guest | 业务结果 |
| --- | --- | --- | --- |
| runtime-thread | `v0303-native-owner-trial` | unsigned/signed release 通过；guest=true | 业务前 COORD_OVERRUN → signed_roles_fenced；未取得线程/等待行为通过。 |
| runtime-continuation | `v0303-native-owner-trial` | unsigned/signed release 通过；guest=true | 业务前 COORD_OVERRUN → signed_roles_fenced；未取得 pipe continuation 行为通过。 |
| runtime-arena | `v0303-group-arena-trial` | unsigned/signed release 通过；guest=true | 业务前 COORD_OVERRUN → signed_roles_fenced；未取得 arena/Poll 行为通过。 |

原构建拒绝和后续 guest 失败分开保存，预算及阈值没有调整。当前直接阻断是启动 Coordination/Recovery 预算边界，不能用 build 通过覆盖目标业务未执行的事实。对新布局最终源码也不自动继承这些二进制的运行结果；原生 gate 仍为 BLOCKED。

x86 的历史正式入口构建在 `9cad3a5…` 上完成并验证 manifest，状态为 **BUILT_NOT_RUN**。`ee79d18…` 的 Cargo 编译/链接成功，但官方收据检查因独立测试文件闭包差异失败，没有有效 manifest，不能记为 BUILT_NOT_RUN 通过。测试布局对齐后的 `ffb030c…` 正式 build 与 `validate_build` 均返回 0，manifest 状态为 **BUILT_NOT_RUN**。原记录为 `validation/x86-final-official-r2.json`，build manifest SHA-256 为 `4a29c6daf82eed99dee45ea84f4a3a33dea100e0d3ba65d3a1626ec531946487`；源码清单 hash 为 `e20ca2b0c6d2fbafbd87fd0e7d4f3f0ade9da62e650c111252678eb544625cdc`。没有启动 x86 guest，不产生 x86 运行通过结论。

### 10.4 历史 CI 记录的身份与范围

最终证据包保留两条历史 CI 日志。job `150941791287` 实际 checkout `03813360…`，外层 341 项运行以 2 个提取/导入错误失败；这与第 8.1 节修复的两个 harness 入口相对应，日志内明确标记的负对照失败不能另计为最终产品失败。job `150942394572` 使用 GitHub 临时合并提交 `5fe39c9d8e8001c20fbe841b121d63e687b91032`（03813360 合入 ed4bbb），reference-registers 报预期 software terminal origin 未封口。两者均不是最后产品源码的 CI 验收结果；后来的定向宿主通过也不改写这些历史 job 的状态。

## 11. 尚未完成的范围与直接下一项

| 范围 | 当前判定 | 下一项及直接入口 |
| --- | --- | --- |
| 首批集成出口 | 宿主支持成立，原生门禁因启动预算边界阻断；Draft PR #350 不合并 | 最终源身份、原检查器和 x86 制品闭包已登记；最后 workspace 已通过；下一项是处理启动预算边界，并取得默认 RT 与 native-owner 的业务阶段证据。 |
| WP01/WP07 默认 RT | 业务前 FAIL；不能排除时序回归 | 沿原 `tools/verify_v0303_realtime_default.py` 和预算记录定位启动 Coordination/Recovery 成本，在原预算、原失败语义下建立可消费目标证据；正式时间保证继续单列。 |
| WP02/WP03 | FD 与单次等待切片已有宿主证据，完整派生/等待兼容未关闭 | 保留 fixed、arena、真实 frame key 和 D01 唯一调度责任；先解决启动预算阻断，再取得匹配源码的 runtime-thread/continuation/arena 业务结果；按原 LAC/Browser 直接依赖补齐实际交错。 |
| WP04 持久 | 本批只处理引用准备与 FD 复制 | 持久成功、close 迟报错误、fsync/目录、介质故障与兼容回退仍按原 F05/F06/F08 合同；设备介质切点入口为 `tools/verify_cdcf_media_cut.py`，不能用 FD 测试代替。 |
| WP05 VM/JIT | 已有真实适配器与 owner，未做重复重写；本批无新目标证明 | 继续用现有 JIT/stop/custody/tombstone 测试、`tools/test_chromium_jit_bridge.py` 和真实目标 case 核对写入、执行者、ACK、旧引用与回收。完整 V8 GC、旧栈/返回地址、共享 JIT 与 VA 复用分别取得证据。 |
| WP06 资源视图 | 仅已存在 D01 消费者的 group 观察完成 | 在实际新消费者确有需求时扩充原账只读投影，逐字段记录来源、主体和时域；完整应用费用归属、压力与 RT 供给保持独立。 |
| WP08 设备 | 冷协商等待完成有界修正；完整生命周期未完成 | 沿现有 `BatchQueue`、`BlockSessionV1`、Transport reset 与 PortRng 适配器消费实际设备证据；入口包括 `verify_cdcf_devices.py`、`verify_cdcf_pci_recovery.py`。物理停止、旧请求 UNKNOWN 与重绑分开证明。 |
| WP09 性能 | 缺当前工作负载测量与预登记阈值，本批没有新增复杂算法 | 先选真实热点，用 `scheduler_bench`、`benchmark_cdcf_rng.py` 或 `benchmark_cosmic_mappings.py` 的适用入口记录基线、观测成本与尾部指标；证据不足时保留现有算法和额度。 |
| WP10 CLI/Chromium | 动态 CLI、content_shell、完整浏览器均有独立未验范围 | 按 LAC L3 与 Browser B0–B5 原 case/条件逐级消费实际构建、运行闭包和清理余额；不把本批 host/RT/native-owner 计数包装成完整浏览器支持。 |

回退继续按第 6 节消费：本批没有介质格式变更，程序回退不能复活撤销授权、降低水位、抹去 UNKNOWN 或遗弃原等待/引用。首批有限改动没有新增全局资源账本、权限位或公共 ABI。性能收益、实体设备资格、严格时限及完整应用支持都不在此次宿主通过声明中。

## 12. 后续修复与重新复核（b763 源码快照）

### 12.1 实际修复

本地 `ee2883292f2ca485bca06a8c6ceb97342eb7fa9a` 与已发布 `b7632052e2ccb84df541cf953db5072b10e66d8d` 具有同一 tree `69ebfff8692a239193bd3484e932a4fa3ec5ddb6`。这次在原有限切片上处理两个实际阻断，并同步所有真实输入绑定。

| 变化 | 原因与实际行为 | 不变的合同 |
| --- | --- | --- |
| Arena pending frame 紧凑表示 | 每行 120→96 字节，2,048 行节省 49,152 字节；完整 table/index/owner slot/owner generation/frame generation 保留 | 相同原生 owner、容量、页数和 FrameMeta 身份；元数据总额仍受原 512 KiB 检查 |
| Arena 总额编译期门 | 编译期和原运行时共同使用 `kernel_metadata_charge()` 及原 Row 上限 | 防止将不能准入的元数据布局交给运行时才发现；未扩容 |
| 原生 typed single-action 注册 | 由规范编码形成私有不可变 token，精确字节匹配后复用一次解析结果 | 原 wire API 保留；ABI、能力、授权、代际、hash、TTL、重试与拒绝语义不变 |
| D01 quarantine 读取 | 用已有 `quarantine_mask()` 读取同一字段，避免为此执行无关 runnable 扫描 | 原 Scheduler 仍是唯一执行事实来源 |
| Source-binding 与 harness 接线 | 补实际 RT 依赖及精确源摘要，提取真实 compact 类型；保留历史原始 serial 字节 | 不提高 candidate/native-ready/formal 状态；不替换判定器或改写历史失败 |

实际旧 arena ELF 的 charge 为 **562,411 / 524,288 字节**；新 ELF 为 **513,259 / 524,288 字节**，余量 **11,029 字节**。两份链接产物报告分别绑定自己的 ELF 摘要。CI 串口又观察到同一新总额，并经原运行时检查进入业务。旧布局不能因可 git revert 就当作已验证的可运行回退目标。

### 12.2 已执行的原生出口

| 固定来源与配置 | 原判定结果 | 解释 |
| --- | --- | --- |
| b763 默认 RT 的 periodic-on / periodic-off / budget-off | **3/3 PASS** | 原 judge 独立重放相同；默认 RT_SOFT，formal/hardware 资格仍为 false |
| b763 native-owner 的 10 个 case | **10/10 native-executors success** | native-inputs 同时通过；整个工作流仍受 host-contracts 失败阻断 |
| b763 arena 三角色 fixture | **PASS / RUNTIME_QEMU** | 3 进程、3 地址空间、2 次 wait、3 次退休；VM/OFD/等待最终余额为零；完整 Chromium NOT_RUN |
| 本地 ee288 RT periodic-on | **FAIL** | 业务前 Coordination 5,884,539 / 2,000,000 ns，启动等待区间占主要观测费用 |
| 本地 ee288 arena | **FAIL** | 业务前 FrameMeta 启动步骤 16,056,108 / 8,000,000 ns，随后预算保护 |

上表的本地失败和 CI 成功是不同运行的事实，全部保留。源树相同不能覆盖失败，也不能直接证明某一环境或硬件是根因。原 Coordination 2 ms、Decision 500 μs、Recovery 8 ms 与 snapshot TTL 100 ms 没有提高。成功 capture 不含 Resolve 精确耗时，未声明加速百分比。

### 12.3 CI 后续修复及当前交付边界

b763 的 development、Linux process native、SDK/runtime closure、LAC host、design/skills 及 RT 工作流成功；native-owner 与 Chromium foundation 的共同失败是 `test_native_vm_fault_cost.py` 三个包装用例提取旧表示后无法编译。它们是测试适配遗漏，不能仅因其他 case 成功就跳过。

两文件修复让夹具导出真实 StoredHandle，并通过实际 `PendingFrames::handle` 和 `From<Frame>` 访问新表示；保留原页数/额度/工作量/提交/发布/回收断言。3 个包装用例由 RED 转 GREEN；正例 9 项 Rust case 通过，两负控均先编译成功、再因预期行为断言以 101 退出。默认共享 VM 185 项及 browser/segmented/image 的 6/6/8 项分别通过，编译失败不计负控成功。

RT 工作流补齐四个实际源依赖的 PR/push paths，8 个单文件选择检查通过，其他 workflow 字段保持。当前文档索引区分默认 prototype Scheduler、各配置下已有 `v0302` 接线/候选模型与原生 RuntimeOwner，历史 R1 原件及 SHA256SUMS 保持原样。

提交前发现集成目标已通过 PR #349 移动至 `0deb5db067f82a639ce289f71502c5a8d73c3d3f`，仅增加 opt-in native IPC/segmented FILE 的 CI 选择并适配其 fixture 签名。随后提交须包含这两项变更并取得新组合的结果。b763 旧基线的 CI 不自动提升为新集成结果，最终实时状态见 [PR #350](https://github.com/cyllor/CyxiaOS/pull/350)。

完整原始证据、源码等价关系及精确 CI 链接见[后续证据包](evidence/v0303-refactoring-r1-followup-20261213/README.md)。工作包剩余范围和优先顺序见[缺口复核](v0303-refactoring-r1-reaudit-20261213.md)：动态 FILE/FD 共享、真实等待适配、应用原账只读视图和 V8 精确旧引用终结仍是后续实施；配置覆盖、合法回退目标、观测成本与完整应用工作流分别消费自己的出口证据。

## 13. 当前组合 e775 的首批工程门通过

`e775fc94d1101cd8fb884d03bd3d465a1ac25633` 与实际 PR merge checkout `98f2924b0046d9c0ad042dc9a05c9a4cdf8f1051` 的 tree 均为 `5a7d3c6052362b11e52f298d6b6116d74273820a`。当前 target `0deb5db0…` 的新增 opt-in IPC/FILE 检查已实际执行；不是复用 ed4 旧基线结果。

8 条 PR 工作流 success，Native dynamic SDK 按原条件 skipped。开发 required host/native-builds/reference-registers 全部 success；Native owner 的 host-contracts、native-inputs、10 个真实 guest case 全部 success；Chromium foundation 的三个 job 全部 success。原三个 fault-cost 包装用例在两条 host 门均实际通过。

默认 RT ON/OFF/budget-off 三例通过，3,023 项源摘要匹配当前不可变 Git blob，新 capture 的 judge 只读重放一致。隔离 cold OFF 与 strict trial 各五次成功，配置独立。没有放宽原资源、时间或测试判据；正式/硬件资格及完整 Browser 边界仍保持。新增 IPC 两套各 7 个 Rust case、FILE 两模块 15 个包装方法有原日志与退出码，不将重复内嵌计数累加。

完整 ID、原始日志和小型二进制报告见[当前 CI 快照](evidence/v0303-refactoring-r1-followup-20261213/ci-e775-snapshot.json)及[证据说明第 6 节](evidence/v0303-refactoring-r1-followup-20261213/README.md)。本节固定绑定 e775；后续文档提交保留独立身份和 CI。首批工程门通过后，仍按缺口复核逐项推进动态共享/等待、完整应用资源视图、V8 精确引用终结、合法回退和真实应用工作流，不能据此将整项 WP/RF 标记完成。

## 14. 原生 epoll 等待适配与 587 固定结果

实现提交 `587db4d9171ca34bb512608bbecce4690143d2fa`（tree `bfa1099fd12165e76297d033f14815ba13f39b07`）完成 WP03 的原生 epoll 有界切片。20/21/22 接到既有 Descriptors/OpenDescriptions 和 RuntimeOwner；单次等待复用原 Poll slot，事件在复制成功后提交，原 epfd/ctl target 身份绑定以及信号/输出竞争获得实际行为回归。原十个 native case 保留，新增第十一例 runtime-epoll。

新增三进程 epoll guest 在 CI 通过，固定 587 的原判定器只读重放通过，三个进程/地址空间退休，VM、OFD、等待余额归零。原生 metadata 为 515643/524288 字节，2048 行容量保留；signed dynamic-channel 的独立真实目录编译/链接通过，但没有动态 epoll 运行证据。

当前 native 矩阵 9/11 success，provider 与 runtime-continuation 分别在业务前遇到 Recovery deadline 和 CPU 预算失败；默认 RT ON 因控制器角色 503177/500000 ns 拒绝，OFF 和 budget-off 通过。本地 epoll 首轮另有启动 Coordination 3839597/2000000 ns 失败，所有历史和当前失败独立保留。两条 Chromium host 门因源码绑定遗漏失败，后续修复已通过本地检查；新提交 CI 不继承 e775 或 587 的结果。

完整支持范围、原 RF/LA/BP 子场景、源码绑定修复、配置、原始记录及回退边界见[原生 epoll 实施记录](v0303-refactoring-r1-epoll-20261213.md)与[证据说明](evidence/v0303-refactoring-r1-epoll-20261213/README.md)。本切片不关闭整项 WP03 或正式 G/L/B 门；Draft PR #350 保持未合并。
