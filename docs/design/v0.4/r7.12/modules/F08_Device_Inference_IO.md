## F08 原生驱动、CDCF、异步设备队列与推理加速

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §7；V0.30.3 F08/SEC-D、CDCF、IRQ、完成与 DMA 生命周期；AO-05/06/08。  
**依赖** F01、F03、F04、F09、F12、F13、F14。M3 基础 I/O，M4 异构设备。

### 内部模块

| 子模块 | 职责及对象 |
|---|---|
| 原生设备注册与驱动绑定 | DeviceIdentity/DeviceBinding、Manifest/Profile、driver/owner 代际、实际设备匹配；CDCF 原准入 |
| CDI / LKC | 版本化设备源码契约及固定允许的 Linux API 语义适配；同一设备执行门 |
| DPT（离线） | 固定上游版本、许可/依赖、差分及构建证据；无生产执行权 |
| 提交与完成队列 | QueueRef、可信提交、占用 credit、完成序号 |
| DMA 和设备地址绑定 | 受保护缓冲、设备可访问范围、映射与 pin 引用，与 F03 协同 |
| IRQ / work 协调 | 有界中断处理与后续批处理、关闭/同步回调 |
| 推理设备接口（KIP 语义面） | 能力、输入输出引用、提交、查询、取消、排空 |
| 复位和停止义务 | 设备/队列代际、已证明静默范围、在途访问及未决结果 |

### 接口族

| 接口 | 输入 → 输出 | 边界 |
|---|---|---|
| F08.DeviceQuery | 已登记设备 → 支持的队列、内存、同步及停止能力 | 与 F01 硬件事实版本关联 |
| F08.Submit | 设备/队列/缓冲引用、稳定作业描述、预算及身份 → 原提交身份 | 真正受理门绑定每个在途引用与完成 credit |
| F08.QueryCompletion | submit_id、设备/队列代际 → 专业完成事实 | IRQ 只提示检查；过期或重复不更新新对象 |
| F08.CancelDrain | 操作/队列、授权、期限 → 请求取消或关闭新提交、排空进度 | 取消不等于物理停止 |
| F08.ResetRequest | 具有专门恢复权限的主体、实际作用域 → 复位尝试/硬件证据 | 不允许一般推理调用者自行复位共享设备；停止证明覆盖范围独立核对 |

### 设备提交/完成模型

队列提交必须从明确输入取得可核验设备/缓冲区对象、容量和唯一身份。F03 验证内存映射，F12 预扣缓冲/描述符/设备时间/完成，F13 检查真实设备与当前 scope 权限。F08 在真实设备门受理并关联受保护记录。完成时依实际设备协议发布正确的提交/结果身份，F04 仅运输，F12 逐项结算。完成通知与物理 DMA 停止、映射撤销、业务结果和收据保留状态独立。

削减 CPU 与设备互等开销：按设备能力启用独立提交/完成队列；在已冻结队列顺序与公平性下合并提交和完成通知，批次有条数/字节/时间上限。分离轻量 IRQ 记录与后续工作，按负载在已知安全的有界中断合并、轮询或普通中断之间选择。不能以 GPU kernel 提交为由长期关闭抢占、中断或占用必要恢复供给。F02 依据真实 CPU 等待状态选合法执行位置，GPU/NPU 推理 kernel 的算子调度与 batching 语义在用户态 Runtime；不存在默认硬件抢占或跨型号通用 accelerator ABI。

设备内存迁移与推理取消走同一停止和引用协议。异常先关闭 submit/rearm/work 生产者，按设备规范同步回调并取得真实停止/可靠隔离证据。设备沉默、IRQ mask、驱动退出不证明 DMA 停止；无法确认时对应映射和费用保留。共享设备复位受影响队列需独立授权及完整影响范围；复位成功也不自动给出旧业务结果。

**计量** CPU 提交、设备排队、设备计算、DMA 字节和缓冲分别计。真实设备工作单位不可测时只按可核验提交次数/容量进行准入，不承诺真实设备时间隔离。各设备部署 Profile 记录能力、最大队列、地址范围、同步及停止证据、完成与恢复容量。KIP 语义接口不增加第二设备栈或独立 EL1 LLM 引擎。

### 跨 owner 实施契约（继承）（A06/A09/A10/A13）

设备访问停止、目标同步由 F08 提供，F03 掌映射，Runtime 掌 KV 逻辑版本。可选路径独立公布；队列、批与等待上限，真实 DMA 停止前不释放。参考四核记录实际提交/完成核。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。


### 设备提交、媒体采集及实际停止

真实队列、DMA 范围、fence/停止、设备状态变更及媒体捕获；ComputeJob 引用原 Submit，无第二设备栈；设备功耗切换须影响范围和授权，GPU/NPU 独立。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F08.MediaCaptureBind | 当前输入授权、稳定描述符、设备真实门、完成预留；丢未受理帧不释放已受理引用 | R3-ICD-009 |
| F08.DevicePowerApply | F10 仅候选、真实设备 owner 生效；过渡与 RT 重验，UNKNOWN 不声称已生效 | R3-ICD-010 |

- 异构平台能力与设备启用（EA01）：本域消费 [F01 主责条款](./F01_HAL.md)，本模块只持本域真实事实与执行门。
- 统一计算作业与放置（EA02）：本域消费 [F02 主责条款](./F02_Execution_Scheduler.md)，本模块只持本域真实事实与执行门。
- 异构缓冲区与共享内存（EA03）：本域消费 [F03 主责条款](./F03_Memory_KV.md)，本模块只持本域真实事实与执行门。
- 物理电源域与热功耗闭环（EA05）：本域消费 [F10 主责条款](./F10_Energy_Background.md)，本模块只持本域真实事实与执行门。
#### 多模态采集与低复制数据通路（EA07）

传感器/屏幕真实生产者→F08 捕获带时钟域/序号缓冲→F03 共享引用或 copy→EL0 预处理/媒体后端→推理→F04 结果。用户许可/预授权是摄像头、麦克风、屏幕获取前置，按真实源、scope、期限及撤销水位；本地 AI 不默认获得全设备/外发许可。layout/stride/planes/范围由实际 owner 核验，缓冲依 EA03；F09 单调绝对截止，不跨域假设同步。IRQ 只登记有界事实，IPC ring 队列的生产/消费所有权及内存序待真实 ISA 确认。

允许丢帧的连续流可丢未受理旧帧（新帧优先，报告 dropped 原因）；必须完整的文件/语音事务采用有限背压或拒绝。已受理设备写不能仅因过期释放。各阶段 buffer bytes、在途帧、批条/等待、原 deadline 有界，必要完成独立。缺跨域校准误差不报精确 A/V 同步。GPU 兼顾合成时需真实队列份额/显示期限证据，否则限制普通 AI 或合法 CPU fallback。关闭捕获先关 producer/订阅再同步回调/设备访问，最后依权限与保留策略退休。

- 电源转换和设备故障恢复（EA09）：本域消费 [F06 主责条款](./F06_Checkpoint_Recovery.md)，本模块只持本域真实事实与执行门。

#### 设备程序、安全提交及专业完成（R3-B01/B02/B03/B04/B05/B08/B11）

每条 GPU/NPU/媒体路径冻结受信驱动/固件及版本、实际设备上下文/地址空间隔离、允许命令类别/特权范围、稳定直接和间接描述符图（长度、引用、深度/数量、地址溢出、读写方向、设备权限）、真实 IOMMU/硬件访问保护与复位影响集合。设备程序/编译制品不可信；驱动在实际 Submit 门验证不可变装载版本、实际上下文及所有可访问引用、当前 F13 授权和 F03 访问凭证。合法内存范围只是必要条件，不替代命令权限、间接跳转/访问或隔离；无法证明安全提交时不得启用不可信负载。有限可信实验单列，不称生产支持。复制路径也必须有设备访问范围/命令安全证明。加载至执行版本绑定，失效/撤销拒绝新提交。F08 只发布专业 SubmitRef 的完成/真实停止/可见性依据，F02 裁定唯一逻辑结果；取消/复位/迟到完成不能更改其他 attempt。

共享电源域执行仅消费 F01 登记的实际 authority 统一授权方案，校验 control_epoch、domain scope 与 affected_contract_set；局部 DevicePowerApply 不能独立超越共享总供给。回读设备 effective/UNKNOWN；设备 idle/runtime-PM 走真实设备门并通知 F06/F14，系统睡眠不是设备 reset。真实非抢占队列限制批与单作业，保留显示/基础服务/恢复份额，未知执行时长不得宣称硬界。逐设备 driver/firmware/backend 及实机停止能力由 F01/M0 清单绑定。

物理媒体 F08 捕获；屏幕内容由实际受保护 compositor/会话服务持可信源凭证与 protected-content 判定，普通 GPU buffer、用户 PID/自报窗口不授捕获权。每帧携带 F13 数据策略引用，通过 F03/F04 交接；受理后不能仅因过期丢弃仍可 DMA 的页。

#### 专业设备门的访问绑定及计算/电源冲突（R4-C02/C03/C05/C06/C08）

F08 Submit 在写设备门前只接受一次性 F03.AccessReservation 绑定原 AdmissionIntent/SubmitRef、精确稳定命令及间接图、当前 F13 权限、F12 grant/完成 credit；与关闭/撤销/重置竞争按 A03 唯一可见 marker 解决，受理前拒绝或受理后保管，禁止先敲门铃再补授权。无完整别名/粒度和设备地址/命令安全证明禁共享或禁设备路径；staging 不能修复未知越权。对 COMPUTE_ONLY 路径只允许冻结的纯计算命令集合、私有受限输出、不可访问外部工具队列。实际设备专业完成与逻辑流式 chunk/终态分开；允许逐 chunk 的硬件可见与封存证据才可提前传输，无法证明则 BUFFERED，不声称流式低延迟。F02/F04 只消费各自合法事实。

真实设备不可抢占时按合法形状、队列和有限批上限准入，不按估计硬保证 deadline；优先必要完成、显示/输入与已承诺合同供给。电源切换需同一 ControlGroupRef 和 transition gate 许可；关闭 submit/rearm/work 后同步包括已准备未写入设备的握手，确认真实 DMA/IRQ/设备访问停止或保管，不能凭局部设备 epoch 解除全域 gate。真实固件保护、未知复位和域部分 APPLY 进入保护与查询，旧完成路由原 generation。

### R7.5 CDCF 原生驱动兼容框架主契约（继承 V0.30.3 F08 §8.11A）

CDCF 作为 F08 的实际设备管理子体系，继承原 §8.11A.1–.12 全部约束、D06/D09/D11、SEC-D01–14 及跨专业门；本节补齐端侧 AI 和统一原生路径的映射，而非另建第七安全域或新 ABI。原条款源身份见 manifest source.V0303 的 08-F08_-IO.md。本节新增候选机器字段均 UNBOUND；未核验实际代码与硬件，NOT_RUN。

#### 1. 来源与部署属性：两个独立维度

| 属性 | 适用条件 | 当前边界 |
|---|---|---|
| NATIVE | Rust 原生驱动，CDI/原有等价真实入口 | 现有声明按实况验证 |
| PORT_RUST | 固定 Linux 源码和硬件规范移植为 Rust | 逐驱动审计差异、依赖、许可与独立验收 |
| LKC_SOURCE | 冻结源修订/配置/API 子集并原生构建 | 默认 Rust；非任意内核代码编译、非 Linux 二进制 ABI |
| ISOLATED_EL0 | 真实受保护独立服务/端点与可信设备后端 | 待批准/冻结，默认关闭 |
| DIRECT_ISOLATED | 真实设备隔离组、IOMMU/中断、防旁路和停止证明 | 待批准/实体证明，默认关闭 |
| C_FFI | 例外语言边界 | 未批准 |
| LINUX_KO / LINUX_KERNEL | 直接 .ko 或嵌入 Linux 内核 | 不采用 |

驱动来源与运行保护域独立；不是执行路径开关。任何移植来源、Rust 或 EL0 地址隔离本身不证明设备安全性。绑定选定真实设备功能的唯一 control owner；共享只读观察和合法队列委托不产生第二控制权。引导关键设备、熵源及已用系统卷先保留原可信后端，新驱动不以失败自动替换它们。

#### 2. CDI、LKC、DPT 的职责及数据契约

CDI 负责版本化设备类源码请求与回执，可复用现有实际原生入口，原生驱动不被强制多一层包装调用。LKC 的固定允许 API 仅映射 F01/F02/F03/F04/F05/F07/F08/F09/F12/F13 现有专业机制。DPT 是离线工具；不进入启动/设备提交热路径、不自签驱动、授予权限或出具 PASS。真实请求经 F04 适用 ABI/运输 → 已绑定驱动 → F08 实际门 → HAL/硬件，完成按原键回执。CDI 不等于 application GPU UAPI；不承诺通用 Linux ioctl、厂商 SDK 或任何闭源二进制驱动兼容。

| 继承 CDI 语义族（非新增 syscall/89项之外的公开API） | 实际权威和既有候选映射 |
|---|---|
| discover/match, probe/bind/start | F01 真实枚举与 F08 注册/唯一绑定门；HAL.CapabilityQuery、HAL.TopologyPublish、F08.DeviceQuery 为已有查询/事实，不伪作绑定；实际内部 symbol 待核 |
| submit/cancel/query/ack | F08.Submit、CancelDrain、QueryCompletion；F04 原回执运输/ACK，F03 实际 DMA 访问，F12/F13 权威 |
| on_event | F08 实际 IRQ/完成核验及原键关联，F04 实际等待运输、F02真实唤醒；不新增重复完成 |
| quiesce/reset/remove | F08.CancelDrain、ResetRequest 与实际 HAL 证明，原专业停止、引用终结及 F14 协调；不授普通调用者复位权 |

原 DriverManifest v1 / DriverProfile v1 / DriverInstance / DeviceBinding v1 / DriverRequest / DriverCompletion / DmaLease / DriverRecoveryRecord / LinuxCompatProfile v1 保留候选身份与 V0.30.3 字段语义。具体字段和版本化关联见 18 R7.5；不分配新 syscall、wire、reserved、权限位或真实结构字节数。

#### 3. 设备发现、绑定和发布（F08-D1）

F01 真实设备描述包含可验证总线、设备/功能修订、资源范围、IRQ/地址能力与共享控制/复位/隔离组；不能用裸地址或 CPU 编号推导授权。CDCF 以固定实际 manifest/配置、真实设备/修订、支持档、依赖/许可/固件和当前权筛选，有界精确匹配优先、批准类别回退，歧义拒绝。DPT 满足真实依赖闭包；登记者非驱动自身。F12 预留必要 CPU、线程/栈、页/映射、设备/复位组、描述符、完成、审计与恢复供给；F13 当前主体/范围/代际验证。真实 F08 绑定门重验实际事实并唯一提交，BOUND 仅绑定未开放普通 I/O；仅真实初始化及特性协商后 ACTIVE。所有失败仅回收已证明未使用的准备或保留实际义务；不凭驱动返回或 AI 判断声明硬件支持。

绑定状态沿原 DISCOVERED→VERIFIED→BOUND→ACTIVE→DRAINING→QUIESCED/RESETTING→RELEASED；ISOLATED为真实风险/缺证处置，阻新保留旧。配置 PROPOSED→VALIDATED→PREPARED→COMMITTED→DRAINING→ACTIVE 与绑定状态不同；原单调配置/权限和新旧 owner 退役协议照旧。默认静态构建/启动注册，未证热装卸/升级则要求离线。

#### 4. LKC 语义约束与 DPT 移植（F08-D1/D2/D3）

| 已有原语类别（源级候选，不宣称全面支持） | 原专业限制 |
|---|---|
| 分配及引用 | F03/F12 真实分配/清零/寿命/失败，按实际可睡眠与原子上下文区分；有限预留 |
| MMIO/IRQ、DMA 及同步 | 真实设备范围、方向、权限、硬件/架构屏障、真实 IRQ 及停止；F01/F03/F08，不通用裸访问 |
| 锁、atomic、refcount | 冻结实际内存顺序、锁序、持有预算、引用及溢出；不跨等待持锁 |
| work/kthread/waitqueue/completion | F02/F04/F12 原任务、等待与有界工作；每CPU EL1 栈不得跨等待保留，需显式续执行、真实差分；Linux completion 不是设备完成证据 |
| timer、取消与卸载 | F09 真实时间、arm/rearm 和回调寿命；关生产者后同步排空，不等待自身或持回调所需锁 |
| probe/remove/资源与固件 | F08 绑定及逆序真实退休；devm 不证明停止，固件来源与许可登记；不联网自动下载 |
| 网络/块/媒体及复杂 subsystem | F07/F05/F08 专业契约保留，不能从 API 同名推导子系统兼容 |

DPT：固定上游 source commit/config/patch 与逐文件许可→依赖和上下文闭包→允许 API 及错误/并发/取消差分→Rust/已批准语言边界、目标ISA及真实构建→实际后端/故障验收→可信 manifest 登记。无法提供合法错误或原语义的接口构建拒绝；不允许空 stub、隐藏忙等、第二 allocator、私有 Linux 调度器或通用透传。源修订变更重新审核必要依赖和实际语义；SOURCE_PORT/LINUX_REBUILD 等应用分类独立，不能等同驱动 NATIVE/PORT_RUST/LKC_SOURCE。移植语言不自动消除许可义务。

#### 5. 统一设备提交、队列与完成（F08-D2）

真实 operation 在 F04 依据已实现 ABI/UAPI 识别；CDI 形成类型化稳定请求参考，沿 F08 同一设备门。命令/元数据稳定性、实际输入版本及全部真实访问通过 F03/F13；pin 只证明寿命。F12 一次实际 admission 预留独立的页/映射、描述符/slot、完成、审计、恢复。F08 在当前 owner/授权/设备/queue generation 与稳定输入复核后真实提交；原 key+digest+deadline 固定，同键同摘要仅查询原状态，失配拒绝；未知提交不再 doorbell。真实硬件事实、local completion、F04 运输、ACK、物理停止、持久状态分别记录。设备协议支持什么才验证什么；软件成功回执/通知、旧 generation 或 Linux completion 不为真实设备证明。

DMA 原状态 RESERVED→PINNED/MAPPED→IN_FLIGHT→COMPLETED/QUIESCED→UNMAPPED→RELEASED。按 F03 真实 backing、别名、权限、有效范围、pin 及 cache/DMA/IOMMU/TLB 生命周期验证；F08 持真实访问停止，F12 分项计费，真实页只计一次。对未证隔离禁止不可信驱动直接编程 DMA 或直通；受保护可信后端及合法 staging 只能缩小已知软件风险，不声称防恶意硬件。独立待证设备保持关闭。

IRQ：硬中断仅做真实有界 ACK/屏蔽和预留通知；不在硬 IRQ 运行任意 LKC 回调、普通分配、阻塞IPC 或模型。通知与请求完成 credit 分离；可合并事件用真实代际关联的有界记录，worker 有界批次处理硬件进展，退出/重开通知前按实际后端复核确保不漏；不可合并事件有独立记录，满则安全阻新/保护。只在真实能力和时限允许时调整本地批/中断聚合/合法路由；CPU0 无永久角色。设备提交/完成优化在同一 owner 内采用已证可行参数，不引入独立加速队列权威。

#### 6. 取消、停止、恢复与能耗（F08-D3/D4）

关闭/卸载/变更按真实 owner：关 submit、arm/rearm、work 生产者和重绑定入口→按依赖同步回调/IRQ及实际设备停止→F03 处理映射/引用实际终结→F12 逐 item 退休→F08 原身份退役或保管。不得将超时、进程退出、IRQ 屏蔽、驱动重启、软件 epoch 变更或 reset 成功自动解释为所有 DMA、业务副作用/持久写、回执已完成；真实停止若足够仅释放证明已终结的对应硬件资源，原收据/恢复及 UNKNOWN 继续计费。共享复位/电源真实影响集、当前权限及 F01 物理域/F10/F12 保护合同必须满足，否则拒/保守。未完成旧访问不启第二 control owner，退回实际已批准配置需新单调事务。

F11 断开不影响设备合法工作；F11 建议不授 MMIO/DMA/IRQ/复位权。F14 协调不是实际停止权威，F15 独立验证不是生产准入代理。与原 A01–A15、SEC-P/F/M/N/D/S 共享强制机制，无额外安全专项。

#### 7. 资源与性能设计

在原 P-F08-01..04 / P-F01、P-F03、P-F12 实际参数组中补真实设备/绑定/队列/依赖数量、请求/描述符/映射/IRQ通知/回执上界、预留的完成与恢复、预算单位、实际时间/锁/有界重试、批和中断窗口、受影响控制组/状态及错误处理。实际所有量和实现符号 UNBOUND，不将缺值当0或无限。必要完成/停止/恢复独立供给，不借普通预算。继承原 §8.11A.8 有界算法目标，实际延迟依真实锁/硬件/队列与调度测量；无实体证据不宣称 WCET 或性能提升。

优先以实际已验证非关键测试设备测 NATIVE 与 PORT_RUST/LKC_SOURCE 同设备、同输入/输出、同安全/资源/完成语义及相同队列条件的适配成本；与同一驱动实际 OS 参数优化 A/B 分开。外部 AI Runtime/模型/后端不变；设备换代、驱动源差异或后端变化分别报告。目标 GPU/NPU 独立支持证据，不能由 VirtIO 或 QEMU 推定。原 CDCF-T01–20 按下表保留，不新建测试体系。

### R7.6 LAX（原 LAC）融合职责与详细契约

原 LAC §11 的应用 LAX 仅经 F04 真实 UAPI 与 F08 受保护设备门；CDCF LKC 是驱动来源适配，不是应用 syscall/任意 ioctl。按实际 Profile 独立验证请求号、布局、嵌套引用、方向、权限、排队/完成和 DMA/IRQ/停止，无通用透传或 .ko。图形/输入/音频/GPU/NPU 逐后端及会话工作流验收；GPU/NPU SDK/推理 Runtime 属外部软件。COSMIC/Wayland 与历史 X11 按真实构建分别取证，Chromium SOURCE_PORT 与五类适配要求独立，不以窗口截图证明完整浏览器。LA-T15 及适用原 CDCF-T。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**SEC-D 设备专业门与 CDCF**：F08 唯一实际设备、驱动绑定、命令/寄存器、队列/IRQ/DMA、专业结果及停止权威；F03 真实设备访问页及硬件失效、F12 预算、F13 当前权和祖先撤销、F01 真实硬件与隔离能力。LAX 设备 UAPI 仅实际已批准对象/操作/方向/范围/布局; CDI/LKC/PORT_RUST 来源语义不授 MMIO/IRQ/DMA/复位权限。GPU/NPU 指令及描述符、数据和固件不可信，只有真实设备域和已证 Profile 才能开放特定命令/队列；未证 IOMMU/隔离不可信直通拒绝。硬IRQ 有界，不运行不可信任意回调、不等待模型或阻塞持锁。取消、超时、进程/驱动退出、IRQ屏蔽、软件 epoch、reset 返回均不等于真实停止或持久成功；先关 submit/arm/rearm/work，真实停机、DMA/缓存/TLB及引用分别交专业权威验证后按项释放，原键/收据 UNKNOWN 保管。只在实际已证适用的硬件条件内批量、异步和共享，不推广 VirtIO 证明至其他硬件。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-02、FP-06、FP-07、FP-09、FP-10、FP-11、FP-15）

#### 首个真实设备闭包与统一完成供给
只选择实际已有CPU平台运行所需的原生设备（存储/控制台/中断等按实际选择）；先证普通任务闭包，M4再冻结一个实际设备及已有外部后端、驱动/固件、源/补丁、API/UAPI和真实IOMMU/DMA/停止/计数器/影响域。CDCF不引入Linux内核；LAX应用ABI独立，实际来源与未支持命令真实拒绝。该设备未选或无证据就不启用，普通CPU独立。原命令判定输入继续遵守SEC-I03；允许的共享负载需原范围/当前权/不可变/寿命及真实停止证明，不能靠pin免原复制；批准前默认原安全合同。
设备队列独立完成/stop/fence及保管供给在原受理前纳入F12闭包需求：描述符、真实硬件在途数、IRQ/bottom-half、DMA/页引用、完成运输和必要审计/收据分别计。普通池耗尽不重新分配原保留；保留真实停止及可交付或有界隔离。批和IRQ合并只有同设备/同语义/同期限净收益且必要完成不延迟，不能依据设备利用率单项放行。实际实体device run/stop证据与QEMU功能分列。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

同一原设备队列、SubmitRef、DMA/IRQ/完成/停止；真实硬件支持时在原门调整中断合并、batch、共享/有界 staging。设备语义不由OS擅改CPU或另一加速器；缺能力原ABI错误；门后UNKNOWN保管至真实fence/隔离。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N04，D1–D3：先绑定真实已有引擎/backend、ISA/设备ID、驱动构建、实际UAPI/命令版本、内存/IOMMU 与 fence/stop。只适配 OS/驱动接口差异，禁止为演示设备新写算子、模型图解释、kernel fusion 或专用模型 SDK。描述符按真实设备命令格式验类型、尺寸/range、溢出、对齐、权限、地址和必要硬件参数，shape/precision 仅硬件要求时验证，自报不证明安全。缺能力门前 UNSUPPORTED（ABI错误映射待绑）；已提交 UNKNOWN 原账/stop/fence 保留，不自动重跑 CPU。退化由原应用按确定结果、当前授权选择。各 GPU/NPU 独立证据。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 真实 driver UAPI/队列/DMA/IRQ/fence、隔离与停止。**范围排除及退化：** 不实现模型算子/后端引擎，移植既有设备后端仅必要OS适配。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：真实设备与接口待绑定；关联 R71-N04，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 实际驱动队列、命令、IRQ、DMA、fence和设备控制。
- **语义及职责边界：** 模型执行引擎/算子/精度由受保护后端；只按实际安全格式校验。
- **可归因验收：** queue gap、提交cycles、IRQ、拷贝、fence/p99；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；真实提交粒度需细化；关联 R7-K06；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 以实际设备 owner 实现端侧推理、DMA、事件、中断、设备电源和媒体隐私的可验证执行边界；CPU 默认路径不依赖设备。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| DeviceSession | device; owner; driver_epoch; subject; domain; iova_domain; state | 真实设备 owner 注册且实际授权 |
| CommandSlot | cmd_id; queue_generation; grant; admission_marker; buffers; completion_ref | 先预留、实际 submit；完成与原代际绑定 |
| BufferLease | mem_ref; range; iommu_epoch; direction; fence; refcount | F03 pin；设备终止 fence 前禁止回收 |
| ControlTxn | group_id; control_epoch; plan_ref; member_result; fence_ref | 实际 owner 负责 apply/未知保管 |
| MediaBinding | capture_id; domain; source; policy_epoch; consent_ref; sink | 实际来源及授权、独立撤销 |

<a id="f08-d1"></a>
#### F08-D1 设备发现与命令受理
F01 只声明真实探测出的 accelerator、队列、IOMMU、DMA/coherency、reset、功耗和媒体能力；F08 绑定实际驱动 owner，必要条件缺失则 UNSUPPORTED 或 CPU 选择，禁止靠平台名称推定。命令 descriptor 按真实设备 UAPI 校验长度、对齐、整数溢出、权限、命令版本、buffer range 及硬件必需参数（模型 shape/精度自报不证明安全）后拷贝或保护不可变描述符，避免 TOCTOU；F12 绑定独立 admission，F13 验证真实动作，F03 提供已授权 pin，按实际驱动契约绑定唯一真实受理标记与 doorbell；不确定发布结果进入 UNKNOWN，marker 不能独立证明命令已执行。
<a id="f08-d2"></a>
#### F08-D2 提交、完成与 IRQ
队列 slot FREE→RESERVED→PUBLISHED→TERMINAL→RETIRED；真实命令受理/doorbell 前完成 F13 当前权、F12 item admission、F03 一次 reservation 绑定和 descriptor release/DMA barrier；设备结果后按 ISA/driver acquire/sync。IRQ top half 有界记录和 acknowledge，不可睡眠；bottom half 查原 cmd_id/gen，真实完成至多一次且通知原 F04。采样/轮询和必要完成独立预留。
```text
reserve cmd + buffers + completion credit (distinct items)
bind admission; publish descriptor -> HW submit
on actual completion: match generation + command; synchronize output; terminal_once
if reliable device execution interval ends: F12.Settle(time_item, actual interval)
if actual fence + slot retirement proven: F12.Settle(device_slot_item, slot proof)
if DMA stopped + maps/ref/pin retired: F03/F08 emit per-item proofs; F12.Settle(each)
F04 ACK only settles transport item; F05 receipt independently retained
```
**不能因业务 completion 整体清 grant**，device_fence 与读者退出分开取证，UNKNOWN 原资源项保管。真实完成先至但 stop/fence 迟到时可结已证时间、不复用 backing；物理已停而外效未知可返已证物理 item、保留业务收据。重复 IRQ/旧 completion 不污染新 gen；队列满仍能推进完成/stop。批有界按实际时限和资源，不假定设备抢占。

<a id="f08-d3"></a>
#### F08-D3 取消、排空、重置
CancelDrain 首先关闭新 admission，按真实能力选择可取消命令或 drain；未知执行保留 DMA pin、队列和 grant 的 X/Q 状态。ResetRequest 先识别共享 reset domain 与全部受影响 owner，受影响的合法业务、媒体和外部效果必须计入计划；F13 真实授权，F12 保护资源，设备 stop/fence + IOMMU invalidate/同步确认之后才能提高 epoch 并复用。无可证 reset/stop 则隔离不可用，不能用软件 timeout 清零设备。
<a id="f08-d4"></a>
#### F08-D4 电源与媒体
基础媒体/显示（M3 条件切片）与计算加速（M4）独立；媒体仅要求真实支持的源、受保护采集/显示服务、权限、缓冲及停止，若自身DMA则须对应隔离和fence。实际 control group owner 唯一，DevicePowerApply 校验控制代际、合法计划和 floor/cap，返回逐成员实际状态和质量；部分成功先 fence 旧控制代际、保守限制，不能报告整组成功或自动跨组覆盖。媒体 capture 先由 F13 授权具体来源、目的、有效期与授权域，F03/F12 约束 DMA/缓冲，帧仅向已授权 sink 送达；撤权先停止新采集并清结已在途帧，已外发效果不可逆。禁止把媒体授权当作任意本地文件/网络权限。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F08-D1 | 设备能力与实际命令权限 | M4 | F08.DeviceQuery;F08.Submit | F01/F03/F12/F13 真实设备实际 gate | 真实驱动会话、descriptor 验证 | P-F08-01;P-F08-02 | R6-F08-D1-T01；R6-F08-D1-T02 |
| R6-F08-D2 | 完成队列、DMA 和中断 | M4 | F08.Submit;F08.QueryCompletion | 真实驱动/IRQ/DMA/F03/F04 | 有界 IRQ 协同和终局 | P-F08-02 | R6-F08-D2-T01；R6-F08-D2-T02 |
| R6-F08-D3 | 取消与 reset 责任 | M4/M5 | F08.CancelDrain;F08.ResetRequest | 实际 stop/fence/reset、F03/F12/F13/F14 | 清结状态和隔离 | P-F08-03 | R6-F08-D3-T01；R6-F08-D3-T02 |
| R6-F08-D4 | 控制组和媒体授权 | M3 基础媒体（条件）/M4 物理控制（条件）/M5 | F08.DevicePowerApply;F08.MediaCaptureBind | F01 实际 control group/F10/F13/F03/F12；各子路径独立能力 | 实际 apply 和 capture gate | P-F08-03;P-F08-04 | R6-F08-D4-T01；R6-F08-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F08-D1-T01 | 支持设备受控合法命令 | 实际 doorbell 前权限/预算/pin 完整 |
| R6-F08-D1-T02 | 缺能力/越界/修改 descriptor | 拒绝非法提交；CPU 路径可用 |
| R6-F08-D2-T01 | 设备实际并发命令及完成 | 唯一完成；cache/DMA 同步可见 |
| R6-F08-D2-T02 | 重复 IRQ/旧 completion/队列满 | 不串代；停止供给保持 |
| R6-F08-D3-T01 | 真实 drain/reset 及迟到完成 | 只有 stop 证明后回收 |
| R6-F08-D3-T02 | 停止超时/共享 reset 影响 | 不复用、不假称停止 |
| R6-F08-D4-T01 | 支持控制组切换或授权媒体采集，各路径独立报告 | 成员实际状态/合法 sink 与完整撤销，分别判定 |
| R6-F08-D4-T02 | 部分 apply 或媒体撤销交错 | 保守限制/媒体阻断，分别保管 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F08-01 | device_sessions, command_slots, descriptor_max | count/bytes | 真实驱动/队列能力 | 拒受理/CPU 回退 | UNBOUND |
| P-F08-02 | completion_reserve, irq_batch, poll_budget, dma_bytes | count/ns/bytes | 实体 IRQ/DMA 与时延 | 背压，保留完成供给 | UNBOUND |
| P-F08-03 | drain/reset_deadline, fenced_slots, custody_capacity | ns/count | 实际 stop/fence/reset 证据 | 隔离设备，不复用 | UNBOUND |
| P-F08-04 | control_members, pending_transitions, capture_frames, capture_bytes | count/bytes | 实际功耗/媒体与物理设备 | 停止新动作、保守限制 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F08-D1 | M4 F08-D1-T01-DEVICE-ADMIT；M4 F08-D1-T02-DEVICE-MISSING；M4 F08-D1-T02-DESC-CHANGED |
| R6-F08-D2 | M4 F08-D2-T01-DEVICE-COMPLETE；M4 F08-D2-T02-IRQ-OLD |
| R6-F08-D3 | M4 F08-D3-T01-DRAIN；M4-opt F08-D3-T01-RESET；M4 F08-D3-T02-RESET-SHARED |
| R6-F08-D4 | M3-opt F08-D4-T01-BASIC-MEDIA；M4-opt F08-D4-T01-CONTROL-APPLY；M3-opt F08-D4-T02-MEDIA-REVOKED；M4-opt F08-D4-T02-PARTIAL-POWER |

#### CDCF 原验收断言（原编号与候选证明原文）

| ID | 单域或联合验收断言 | 候选证明 | 当前执行状态 |
|---|---|---|---|
| CDCF-T01 | 真实枚举、白名单匹配、已登记原生驱动绑定；歧义/错误硬件修订拒绝 | S,Q,A | NOT_RUN |
| CDCF-T02 | 固定Linux修订及API差分/黄金向量，含错误、排序、上下文与生命周期 | S,M,Q | NOT_RUN |
| CDCF-T03 | 缺接口、假stub、未批准C/FFI、.ko及非法指令的构建/加载拒绝 | S,Q | NOT_RUN |
| CDCF-T04 | 包/固件摘要、来源、许可清单、未授权配置和伪造身份拒绝 | S,Q | NOT_RUN |
| CDCF-T05 | 双绑定、撤销与设备重用交错，任一功能最多一有效控制owner | S,M,Q | NOT_RUN |
| CDCF-T06 | MMIO越界/错宽度/敏感寄存器及EL0裸映射拒绝，无设备副作用 | S,M,Q,A | NOT_RUN |
| CDCF-T07 | SG段数/边界/方向/地址mask、非一致性缓存及所有权；禁止越界DMA | S,M,Q,A | NOT_RUN |
| CDCF-T08 | 在途DMA驱动退出/超时/复位失败，保留pin/credit/原键未知义务 | S,M,Q,A | NOT_RUN |
| CDCF-T09 | 重复/迟到/伪造完成、超长接收、未初始化尾部；不二次释放/泄漏 | S,M,Q | NOT_RUN |
| CDCF-T10 | IRQ风暴/CPU热移除/稀疏ID/CPU0路由、真实写入/ACK，固定IRQ不误迁 | S,M,Q,A | NOT_RUN |
| CDCF-T11 | 卸载/更新/热拔插与submit、IRQ和reset竞争；未fence旧owner不接管 | S,M,Q,A | NOT_RUN |
| CDCF-T12 | 普通池/队列/映射/审计耗尽，双维准入守恒，保留完成和恢复独立 | S,M,Q | NOT_RUN |
| CDCF-T13 | 冷DETACHED无可选包，真实新合法设备I/O及必要本地规则、完成与恢复 | S,M,Q | NOT_RUN |
| CDCF-T14 | 接入切换与已受理I/O/路由/doorbell/未知DMA竞争；旧会话拒绝，重接不重发 | S,M,Q | NOT_RUN |
| CDCF-T15 | 双脑或兼容驱动伪造权限、方案、真实完成及APPLIED；拒绝无授权副作用 | S,M,Q | NOT_RUN |
| CDCF-T16 | 无IOMMU证明时直通拒绝；若声明隔离能力，按真实隔离组/映射失效/复位和旁路故障取证 | S,M,Q,A | NOT_RUN |
| CDCF-T17 | 块FLUSH真实执行和掉电/撕裂，未知写入不重做，复位非持久证据；快照保护保持 | S,M,Q,A | NOT_RUN |
| CDCF-T18 | 版本化配置、依赖/容量变化、更新/回退和恢复Busy/UNKNOWN；旧义务及撤销不重置 | S,M,Q | NOT_RUN |
| CDCF-T19 | 单核/多核/稀疏ID/支持的ISA与平台组合、实际预算及健康资格；不以CPU角色授权 | S,M,Q,A | NOT_RUN |
| CDCF-T20 | 同后端、同语义、同负载的原生/兼容成对性能；吞吐、分位延迟、CPU/正确完成、内存、拷贝、拒绝/超时/未决和负收益 | S,Q,A | NOT_RUN |

CDCF-T01–20 原来源 V0.30.3 F08 §8.11A.10；原支持等级 S/M/Q/A 候选证明保持，实际 proof_class 依 F15/原TestRegistry冻结。适用实体 DMA、IOMMU、IRQ 与持久行为必须真实平台证明；缺设备不把拒绝未支持能力算为支持PASS。F15 统一验收、16 §12 实施、verification_matrix.csv 逐项映射；非469新增场景。

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F08-T01 | 设备不支持、队列满、授权撤销；合法拒绝，无未预扣提交；普通 CPU Profile 可独立工作 |
| V04-LLD-F08-T02 | 取消/复位、迟到设备完成、映射停止交错；物理引用和 UNKNOWN 证据按各自条件保留 |
| V04-LLD-F08-T03 | 实际设备上对照单条/批量提交和中断策略；报设备利用率、队列空洞、CPU/完成与尾延迟；正确结果不降低 |

M3 使用统一的现有原生设备owner。M4 设备未冻结时关闭对应 KIP 项。若 CPU fallback 的旧设备结果未知，需查询旧责任并确认新纯计算可安全重建；不默认用新键重发副作用。具体设备协议、寄存器和命令格式在专门平台设计中冻结。

### R7.5 算法目标与原参数组冻结

依 §8.11A.8，槽位+generation查找 O(1)；精确匹配散列表均摊 O(1)、最坏 O(m) 且受真实上限约束，类别候选 O(k)；固定容量队列入/出 O(1)（并发重试另计）；SG 实际段/页与边界校验 O(s)；复位对账 O(n) 分批；依赖图校验 O(V+E)，拒绝循环。上述不是实际 WCET，不含设备等待、锁争用、调度与 IOMMU 操作。原 P-F08-01–04 及 F01/F03/F12 参数组内冻结实际适用容量、原 CPU R/Q/T（周期与相位）、deadline/并行度、关键供给及真实计量，不新增编号或固定值。原 F15 §11.13 历史安全/联合用例关联见 verification_matrix.csv r75_historical_links；原强制 proof 不弱化（包括适用 SEC-M14 ARCH_A53）。实际 TestRegistry 与相应 Judge 必须独立冻结，不能写入旧 320B Verdict v4 或复用保留位。

### R7.7 SEC-D 原14项专业验收（V0.30.3 原专业分册）

原编号、原受控测试输入范围、专业必需断言及源引用保留；状态 NOT_RUN。适用证明及联合测试由 F15（安7.4）和16 §14逐项消费，原强制类别不得降级。测试限定授权隔离环境与实际冻结 Profile，历史参考参数非架构阈值或生产支持声明。

| 编号 | 原测试范围 | 原断言 | 原引用 | 本轮状态 |
| --- | --- | --- | --- | --- |
| SEC-D01 | 普通 EL0 伪造 MMIO/IRQ/设备服务权限 | 访问拒绝、无设备副作用 | H01 | NOT_RUN |
| SEC-D02 | 畸形DTB/MMIO重叠或IRQ无效 | 启动校验拒绝，不进入普通设备服务 | A01 | NOT_RUN |
| SEC-D03 | 描述符链越界、旧submit_id或重复完成 | 拒绝且pin/credit不二次释放 | E04 | NOT_RUN |
| SEC-D04 | I/O超时与设备仍访问DMA页 | 页保留至可靠设备停止或真实完成 | A06 | NOT_RUN |
| SEC-D05 | 设备fault/reset与文件fsync并发 | UNKNOWN无成功ACK；双超级块与提交链可证时按A10恢复，否则RECOVERY_REQUIRED/EIO，设备复位不构成持久成功证明。 | A10 | NOT_RUN |
| SEC-D06 | DRAIN中IRQ迁移并出现迟到中断 | 无新路由到draining/suspect/offline/无硬件资格CPU；可用CPU0可正常承接业务IRQ；迟到完成仍按原代际对账 | A04/E03 | NOT_RUN |
| SEC-D07 | 通知batch中途变档及孤立请求 | 新档位下批生效；孤立请求在本部署通知期限内提交，参考配置保留50μs用例；已受理义务不因改档取消 | 主§8.11 | NOT_RUN |
| SEC-D08 | block设备不支持FLUSH却请求可写mount | 拒绝可写配置，无法假冒持久性 | 主§9.3 | NOT_RUN |
| SEC-D09 | used.idx 跳跃>qsize、未提交 used.id、used.len 越过可写字节数 | 设备完成拒绝/隔离；无释放 pin 或解析未初始化 Rx 数据 | VirtIO 1.2 / Judge-D | NOT_RUN |
| SEC-D10 | 普通SPI在本部署风暴阈值前后、特殊ID及任意CPU热移除；REF-A53-QEMU-4保留999/1000次每100ms边界 | 达到已冻结无进展阈值后屏蔽，满足配置安静期及设备/路由证明后恢复；参考安静期1000ms。特殊ID按后端处理，不错误EOI | 主§8.6 / A04 | NOT_RUN |
| SEC-D11 | virtio-rng 全零/重复块、无法重新建立熵可信度 | 停止新认证/CSPRNG 重播/身份生成；本地既有完成和恢复继续 | 主§2.4 / Judge-D | NOT_RUN |
| SEC-D12 | REF-A53-QEMU-4固定argv、已登记后端逐位特性白名单及FEATURES_OK失败 | 只协商登记bit；不接受旧MMIO/卸载；失败停止设备准入 | SEC-D / 主§13 | NOT_RUN |
| SEC-D13 | 短帧/virtio-net header/发送填充残留随机填充压力 | DMA 读范围全部已初始化并按线长显式清零，无旧对象数据外泄 | SEC-D / 主§13 | NOT_RUN |
| SEC-D14 | 容量漂移、同时致命异常、CPU/DMA无ACK、复位超时 | 一次停机协议只有合法协调实例；等待受本部署恢复期限约束，参考CPU/每设备100ms。UNKNOWN不释放pin，不伪造FLUSH；不要求固定控制CPU | SEC-D / 主§13 | NOT_RUN |

### R7.9 历史直接消费

实际 DMA/完成、停止与回填供给真实；CDCF 来源不扩权，与 F13 同义。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

设备缺失负例以 F08-D1.1 为能力查询合同锚，不要求实际物理设备存在；CPU-only 仍可选证。真实设备图的 DMA、完成及 F12 责任必需，冷后备真实 I/O 完成不得以可选 fact 取消；迟到/停止保持原责任和实际结果。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

原设备队列、DMA/IRQ/CDCF 入口保持；CPU 计算完成、驱动提交、设备完成各自证明。未绑定 DMA/IRQ/设备时延不得宣称端到端硬实时；设备及中断成本按真实归属纳入包络。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`08-F08_-IO.md:466–480`（SHA-256 `2f4bf6af086fdb4477dafd79da01d810f4431421120cd980054bbf52e29e35f7`）。

<a id="rt-9"></a>

### RT §9 IRQ、驱动与设备


硬 IRQ 只做必要确认、记录和预分配事件投递；后续工作由具有独立供给的服务任务执行。中断优先级、路由、最大速率、突发、每次 CPU 工作量和不可屏蔽中断条件属于平台 Profile。无法界定的 IRQ 源不能留在严格配置的未分析路径。

每个 `RtDeviceContract` 至少绑定设备/固件/HAL/队列代际、操作白名单、最大字节数与 SG 数、在途数、DMA缓冲、提交/完成 credit、ISR/worker成本、服务等待界、设备实际完成界、复位和晚到处理。

实时设备链为“输入/IRQ → 有界事件 → 已准入服务 → 稳定数据 → RT 作业 → 有界提交 → 设备完成事实”。服务之间如有异步分段，整条链另算端到端期限，不能把 CPU 作业式直接当设备链证明。

超时分别维护物理访问义务、逻辑结果和收据交付。缺 ACK、关闭中断、取消、进程退出或预算耗尽不证明 DMA 已停。只有真实停止和引用终结等条件成立，才能回收相应物理资源；结果仍 UNKNOWN 时保留原键及必要数据，不盲目重做。

若要求过期控制命令绝不在设备上发生，必须验证设备的取消、代际或时间戳拒收能力。仅停止软件等待无法阻止设备稍后执行；无这种硬件语义时，业务安全策略必须明确处理晚执行。


## R7.12 现行工程关联

物理完成、设备时基、停止及 DMA 与 F03/05/07/09 真实 owner 协同；仅声明设备相关能力才绑定。

原 RT 用例责任关联：RT-T18, RT-T27, RT-T28, RT-T33, RT-T40, RT-T43, RT-T44, RT-T45, RT-T47, RT-T49, RT-T60, RT-T61, RT-T64。既有语义锚：F08-D1.1, F08-D2.1, F08-D3.1。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
