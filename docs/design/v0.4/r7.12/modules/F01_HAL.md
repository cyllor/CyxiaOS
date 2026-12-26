## F01 原生启动、HAL 与异构平台能力

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §§4–7、17；V0.30.3 F01 平台能力、统一 CPU 身份与配置准入；AO-02/03/04/05/12。  
**直接消费者** F02、F03、F08、F09、F10、F12。M0 必需 CPU 能力；M4 增量异构设备。

### 内部模块

| 子模块 | 职责与持有的数据 | 关键边界 |
|---|---|---|
| 平台发现 | ISA、在线 CPU、缓存层次、NUMA、内存资源与距离、设备 | 实际拓扑的唯一事实源，模拟平台标识 |
| 硬件能力注册 | MMU 页尺寸、地址范围、缓存同步、DMA/IOMMU、设备可见性、计数器、复位范围 | 能力是可核实事实，不能由软件希望推导 |
| 拓扑版本发布 | immutable topology view、topology_epoch、cpu_generation | 热插拔与失联分别报告，版本更新不证明旧资源停止 |
| 能力适配 | 原生体系结构及设备适配、同步/时钟操作 | ISA 特定实现保留实际硬件语义 |
| 配置准入 | 与实现极限、Profile 检查供给 | 依赖不满足的具体能力关闭，基础启动保留 |

### 接口与性能机制

| 接口 | 输入 → 输出 | 提交及失败 |
|---|---|---|
| HAL.CapabilityQuery | 资源类别和当前平台 → 版本化能力快照 | 未知字段显式 UNKNOWN；不推定支持 |
| HAL.EligibilityView | CPU/设备类别、所需特性 → 候选合法集合及拓扑版本 | F02/F08 在实际派发门重验健康和准入 |
| HAL.TopologyPublish | 可信平台事件、实际变更证据 → 新不可变视图 | 旧视图保持至读者释放；失联不代表停止 |

快速查询使用有界稳定快照，避免调度器在每次派发重新探测硬件。初始化预建 CPU→NUMA→内存/设备距离索引；拓扑变更走慢路径。放置成本包括实际访问延迟、带宽及设备数据位置；没有传感器/计数器时退化到合法集合与保守默认放置。

硬件连接不等于一致性。CPU 与 GPU 地址可见性、IOMMU 隔离、HBM、CXL、RDMA 和设备重置范围按独立能力登记。MMU/TLB 操作由 F03 发起，F01 只提供实际体系结构原语。设备复位由 F08 掌握设备责任。监测和变更必须保留实时供给；F01 不自行发行资源或授权。

**有界配置** 拓扑节点、设备数量、视图记录字节、同时持有版本、硬件操作最大批次。必要能力缺失时拒绝依赖路径，CPU 参考路径独立存在。

### 跨 owner 实施契约（继承）（A09/A13）

公布每一迁移路径独立能力和四核实际拓扑；输出实际 CPU 标识及代际，不将无 CXL 当作全局禁用；迁核、设备能力另按对应 Profile 验证。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。


### 硬件能力、上下文及物理域契约

平台特性与路径独立探测，验证 CPU 扩展寄存器状态保存，发布内存/一致性/设备和传感器、电源域能力。不能凭 APU 系列或拓扑变化推定能力/停止。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| HAL.AIPathView | 仅公布真实路径和 ISA/设备/电源能力，未验证 UNKNOWN；拓扑变更需重验 | R3-ICD-001 |

#### 异构平台能力与设备启用（EA01）

PlatformAIView 由 HardwareCapabilities、ImplementationLimits、DeploymentProfile 共同约束，绑定 topology_epoch、cpu_generation、device_generation、driver/firmware/version、ISA 和扩展寄存器上下文保存特性、内存域/地址可见性、缓存一致性、DMA/IOMMU、队列/抢占/停止/复位、传感器及误差、电源域/频点/控制权限。HAL 只公布可核实事实，算子/图兼容由 Runtime 后端确认。CPU 特性需验证指令集及 OS 保存/恢复（如 x86 AVX 扩展状态），不能只看 CPU 名称。能力独立取 SUPPORTED/UNSUPPORTED/UNKNOWN，后两者不开相应路径。F02/F08 在实际派发门重验。

| 候选 Profile（非实测） | 依赖 | 缺条件处理 |
|---|---|---|
| EA-CPU-REF | CPU、已支持的 ISA、内存、文件、合法 Runtime | 普通/标量后端，不要求 GPU/NPU |
| EA-APU-GPU | 实际 iGPU、驱动、后端、内存访问隔离与停止证明 | 关闭 GPU，CPU 照常 |
| EA-ACCEL-DISCRETE | 独显、专用内存、实证传输路径与峰值预留 | CPU 或其他合法后端 |
| EA-APU-NPU | NPU 固件/驱动/编译、算子/精度/形状、隔离及完成 | 关闭对应 NPU 路径 |
| EA-MEDIA | 真实摄像头/麦克风/屏幕、媒体设备能力和当前授权 | CPU 预处理或关闭对应输入 |

AMD Ryzen AI 类笔记本为候选平台；具体型号、CPUID、PCI/ACPI、内存通道、驱动及板级温度/功率限制 UNBOUND。AArch64 与 x86_64 各自证明；第三方 Runtime 可移植或走受保护兼容层，实际闭包另验。原 ABI 不变。

- 内存带宽、压力和驻留（EA04）：本域消费 [F03 主责条款](./F03_Memory_KV.md)，本模块只持本域真实事实与执行门。
- 物理电源域与热功耗闭环（EA05）：本域消费 [F10 主责条款](./F10_Energy_Background.md)，本模块只持本域真实事实与执行门。
- 联合性能与品质基准（EA11）：本域消费 [F15 主责条款](./F15_Validation.md)，本模块只持本域真实事实与执行门。

#### 平台资格、扩展上下文与物理域登记（R3-B04/B05/B07/B11）

HAL 按实际 ISA/扩展能力与 OS 保存协议登记 CpuExecutionFeatures：EL0 可用指令、EL1 允许使用范围、异常/IRQ 保存规则、状态长度/对齐、在线核集合、微架构差异。x86 的 AVX/扩展状态需实际 CPUID 与 OS 配置并验证保存恢复；AArch64 按实际扩展寄存器和异常级配置。F02 在每次派发/迁核重新求合法集合，F12 为每任务额外状态计账；未证禁用扩展，标量 CPU 路径独立。

F01 登记 PhysicalDomainRef（真实供电、热、频率、内存控制域及成员；重叠关系用实际拓扑描述）、唯一控制 authority、控制作用范围、支持的状态、可测事实、固件保护优先级和 generation。F10 只能提出候选，F02/F08 不能以局部子域权限改变共享总域。系统 sleep/hibernate 的实际平台控制与 F06 协调计划分离，确认 transition_ref 与实际恢复身份。

M0 必须形成可核实 Platform/Runtime 清单：目标机型/板卡/ISA、CPU0–3 实际拓扑、内存通道/容量、CPUID 或等效寄存器、PCI/ACPI 或 DT、启动/IRQ/IOMMU/设备发现、固件及驱动来源与许可，Runtime/编译器/ABI/依赖/模型格式、精度、输入和质量判据。具体值现 UNBOUND；候选 CPU-first 路线为受保护原生 CPU Runtime，先用小型可验证模型，之后固定真实 LLM 模型和请求集；GPU、NPU 每个分别登记内核驱动/固件/用户态算子编译运行时、可用命令、DMA/同步/停止证据。不得用 Linux 驱动存在推定本 OS 可用，设备缺失不阻 CPU。

#### 控制域拓扑、冲突集合与 CPU 最小能力（R4-C05/C11）

PhysicalDomainRef 是实际域描述，不是资源账户。F01 枚举受控旋钮（CPU 频点/核、设备时钟、电源状态、共享带宽）到物理影响域的多对多映射，按影响关系建立 ControlGroupRef（含全部关联域、成员、实际 authority、topology/control_generation）、明确实际可用控制端点及其互斥边界。以实际副作用范围为准：若两个控制事务影响交叠成员或共同约束，则加入同一冲突组或以已证全组事务串行，不能仅按 domain_id 各自独立受理。F01 只登记事实，F10 不拥有控制权，F12 不操作设备；平台 owner/现有受保护控制入口持实际组操作，若无可证明唯一入口或硬件能力，候选动态控制关闭。固件保护可异步覆盖，记录实际事实。系统转换与控制组共用受影响范围的生产者 fencing，详 F06/F10。

M0 登记 CPU-only Profile：实际 ISA/启动、内存页粒度、CPU 扩展状态与时钟、真实运行时二进制/编译链、加载方式、最小文件/VM/ABI/线程同步及模型/输入闭包。M1 可以先用受保护已验证的静态小模型/本机文件加载后端，不要求 F08 计算提交、GPU/NPU、CXL、持久快照或 M2 优化；真实运行时来源和模型具体值 UNBOUND。四核参考必须 CPU0–3 全部真实覆盖；其他核数以独立 profile 说明，不借参考结论。真实最小模型推理证据与后续大模型性能基准分开。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

实际 HAL/总线枚举、真实资源区间、ISA/硬件屏障、IRQ与 DMA coherency/隔离能力及共享复位/电源控制组。向 F08 提供真实代际和事实，不将自报设备、CPU编号或 QEMU能力推定用于实体；F08 负责绑定。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

同 ISA、端序、页尺寸、上下文、cache/TLB 和硬件 feature 以 F01 事实为准；F02/F04 使用真实 HWCAP、时基与保存恢复事实。原 LA64-STATIC-v1 候选 AArch64 静态 musl 1.2.6 ET_EXEC；LX64-CLI-v1 独立平台及布局证据。REF-A53-QEMU-4 非架构规模上限；不以 CPU ID 授权或以版本字符串虚报功能。LA-T01/02/13/19。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**平台保护事实**（SEC-P/M/D/S 的共同输入，非额外安全专项）：真实 ISA/异常级、页表/TLB/ASID、缓存/远核同步、IRQ、DMA/IOMMU、控制/复位组、可信启动/时钟和熵实际能力与代际，由 F01 按原平台契约提供。不可由 CPU0/角色名、模拟成功、固件字符串或驱动自报推出授权。F02/F03/F08 取得实际停止/清理证据，F14 仅协调；无实际 IOMMU/隔离声明不得开放不可信直通。先保留已证必要 CPU/设备，不将未来平台保护功能设为所有启动前提。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-01、FP-02、FP-09、FP-11、FP-12、FP-15、FP-16）

#### 原生能力与优先开发目标
M0实际 CPU 参考配置先冻结真实 ISA/页大小、启动方式、计时与 CPU0–3 可用性，从现有程序真实 ABI 与工作负载验证出发；另选实体机器用于热/驱动证据，具体型号、源码/固件、后端仍 UNBOUND。CPU基准只依必须的已有存储/控制台/中断路径，不消费未来GPU/NPU/CXL。每一设备注册能力必须给出实际可见的内存域、隔离、DMA、非一致性、真实停止、计数器/温度/能耗质量和影响集；不凭名称假设，分别记录未知。原器件IRQ绑定/亲和/扩展寄存器保护保留，CPU0不是永久控制核。以实测事件频率、IRQ/交接时间和计量误差评估是否需要新优化；硬件差异只按独立Profile取证。F01给出F12总有效供给的物理实例与质量，不发布余额。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

发布真实 ISA/拓扑/能力/代际，不产生全局路径标志。硬件变动通知原受影响owner；CPU0无固定角色，缺设备不影响合法CPU；物理域冲突及过渡按原事实与实际控制authority。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N04/N07，D1/D3/D4：以真实 ISA、拓扑、DMA/IOMMU、队列/可见性、IRQ、reset 和计量事实供给 owner；分别记录 DEVICE_PRESENT、DRIVER_BOUND、UAPI_VERIFIED、BACKEND_VERIFIED（候选证据标签非新 ABI）。前两项不推导后两项；F15 组合验证外部后端，不污染 HAL。缺设备只关闭对应 Profile，CPU0–3、冷OFF 独立。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 硬件能力、ISA、NUMA/时钟/计数器；不选模型引擎。**范围排除及退化：** 后端/设备能力作为事实，支持范围逐实际驱动/应用 Profile。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：符合方向，实际硬件待证；关联 R71-N04，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** HAL能力/ISA/NUMA、实际IRQ/计数器及安全同步；先用稳定拓扑。
- **语义及职责边界：** 平台探测/用户Backend选择不得变成模型编排；不设永久控制核。
- **可归因验收：** 核资格正确、cache/TLB/拓扑读取和设备可见事实；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；实际平台取证待验证；关联 R7-K06、R7-K07；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 原生硬件事实、CPU 最小启动闭包、跨 ISA 资格与受控设备能力；不拥有调度、映射、驱动提交或授权。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| BootFact | boot_epoch, isa, board_id, firmware_digest, boot_manifest, clock_domains, online_mask | 初始化可信阶段一次发布；事实未知不得伪造默认平台。 |
| CapabilityRecord | cap_id, version, value/status, producer, evidence_ref, valid_scope | SUPPORTED/UNSUPPORTED/UNKNOWN；按实际能力源更新；只读投影。 |
| CpuEligibility | cpu_ref, cpu_generation, ISA_mask, xstate_layout, health, topology_epoch | F01 提供事实，F02 在派发时求交；离线不自动证明停止。 |
| DomainGraph | domain_ref, member_set, overlap_edges, control_group, topology_epoch, authority_ref | 不可变拓扑版本，组权威来自实际平台 owner；不是账本。 |
| PlatformViewRef | snapshot_version, ref_count, fence_generation, reading_scope | 版本读引用有界，旧快照无新派发权；真实读者退休后回收。 |

<a id="f01-d1"></a>
#### F01-D1 启动事实与分层 HAL
启动顺序为可信启动输入校验→架构基础原语（异常向量、时钟、页尺寸、内存图、CPU 扩展）→内存及 CPU 最低在线事实→设备探测（可选）→能力快照发布。将架构层、板级层、总线/固件探测层与通用 Facade 分开；真实寄存器/MMIO 的访问条件由目标平台证据及原 HAL 规范决定，不预写寄存器地址。未就绪的设备不进入合法 capability 集合；保留原生启动、已验证 UEFI/DT/ACPI 等**实际采用方式**的独立事实。HAL.CapabilityQuery 返回真实测量或可验证枚举、版本和质量，不读取调用者提交的“硬件支持”字段。
```text
boot():
  manifest := verify_actual_boot_input()
  if mandatory_facts_missing(manifest): enter_existing_protect()
  base := discover_arch_cpu_memory_clock(manifest)
  publish_immutable(base, boot_epoch, topology_epoch)
  for device in bounded_discovery_set:
      register_probe_fact(device, SUPPORTED | UNSUPPORTED | UNKNOWN)
  publish_new_snapshot()
```
探测索引按实际资源类、实例和世代定位，热路径只读缓存，不同步扫描 PCI/固件；慢路径扫描受固定最大条数及时间限制。
<a id="f01-d2"></a>
#### F01-D2 CPU 特性与迁核条件
每核独立登记支持特性、状态保存描述、在线、健康、分区信息。实际 EL0 扩展使用须由 F02 已保存上下文、F01 已证 OS 启用与硬件支持交集决定；EL1 默认禁止未登记 SIMD 使用；如有特权例外，必须保存原用户向量上下文并验证异常重入。CPU0 与其他在线核同资格，不保留永久控制身份。HAL.EligibilityView 返回候选集合与快照代际；F02 在真实派发时进一步校验亲和、预算、停止证明并提交资格。热插拔过程 ONLINE→DRAIN_REQUESTED→OFFLINE_CONFIRMED，DRAIN 不等同停止；迟到中断绑定原 CPU/device generation。
<a id="f01-d3"></a>
#### F01-D3 异构平台与控制冲突图
对 GPU/NPU/显示/网络/NVMe 分别登记总线发现、驱动与固件身份、命令能力、DMA/地址隔离、缓存同步、真实停止及电源状态支持；IOMMU、共享虚拟地址、coherence 各为独立事实。建立旋钮影响集合到物理域的边，连通冲突组可用有界并查集或现有图索引离线构建；相交控制事务交给已验证的 actual authority，动态控制组重建时先关闭普通控制再发布；平台缺权威/拓扑证据时禁动态，仅观测。F01 不执行 F08 设备队列，不对 F12 发行额度。
<a id="f01-d4"></a>
#### F01-D4 错误、快照生命周期与复杂度
拓扑发布用稳定不可变快照与同一 owner 的 generation CAS，发布前校验实际成员/读引用容量；读路径先取得有效引用再读取字段，读者不得持跨域硬件锁。更新失败保留旧事实但标 STALE，实际派发/控制重新核验；旧事实不能使失联硬件重新上线。查询目标 O(1) 或有界 O(log N)，资格扫描最多 K 个候选，慢路径拓扑构建 O(V+E) 或 O(E·α(V))（取决于实际索引），空间 O(V+E) 且元数据/退休快照计账。并不主张实体延迟。真实物理平台与 QEMU、其它 ISA 分开取证。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F01-D1 | 可信启动与能力目录 | M0/M1 | HAL.CapabilityQuery;HAL.TopologyPublish | 实际启动/平台事实及原 HAL 入口；F12 基础容量 | _boot fact_、能力目录和单调发布；CPU 基础不依设备 | P-F01-01;P-F01-04 | R6-F01-D1-T01；R6-F01-D1-T02 |
| R6-F01-D2 | CPU/ISA 资格与上下文 | M0/M1 | HAL.EligibilityView;HAL.AIPathView | D1；F02 现有上下文/迁核 | 按 CPU generation 的真实资格矩阵和扩展保存条件 | P-F01-02;P-F01-03 | R6-F01-D2-T01；R6-F01-D2-T02 |
| R6-F01-D3 | 实际设备及控制拓扑 | M4/M5 | HAL.AIPathView;HAL.TopologyPublish | D1；设备协议/固件实际证据；F08/F10 直接消费者 | 按路径可见性、DMA/停止及 conflict graph | P-F01-04 | R6-F01-D3-T01；R6-F01-D3-T02 |
| R6-F01-D4 | 版本读者与回退 | M0/M5 | HAL.CapabilityQuery;HAL.TopologyPublish;HAL.EligibilityView | D1；F12 版本及引用预算 | 快照保留与原代际 fence | P-F01-01 | R6-F01-D4-T01；R6-F01-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F01-D1-T01 | 正常启动缺 GPU/NPU | 最小真实 CPU 能力发布，GPU/NPU UNKNOWN/UNSUPPORTED；无非法设备调用 |
| R6-F01-D1-T02 | 启动输入缺关键事实或探测溢出 | 拒绝不安全新能力，基础或保护路径按既有规则；不将缺失变零 |
| R6-F01-D2-T01 | 四核真实 CPU0–3 与 ISA 特性验证 | 每核正确运行且扩展状态隔离；无固定控制核 |
| R6-F01-D2-T02 | 离线、过期快照、扩展状态未知 | 旧资格拒绝，不以离线替代停止；只走合法标量/其它核心 |
| R6-F01-D3-T01 | 设备能力和相交物理域枚举 | 支持状态有真实依据，交叠组只有一个实际控制权 |
| R6-F01-D3-T02 | 缺 IOMMU/停止或 topology 变化 | 不错误打开共享/设备动态控制；CPU 基线独立 |
| R6-F01-D4-T01 | 多核并发读稳定版本并更新 | 每次读同一不可变版本；真实回读后才新派发 |
| R6-F01-D4-T02 | 读者超限/代际耗尽/迟到 ACK | 拒绝新版本或保留旧责任，不复用未知引用 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F01-01 | capability_records, snapshot_readers, retired_versions | count | 按真实拓扑、最大并发消费者及退休窗口计算 | 不足拒绝发布新快照；实际派发重验 | UNBOUND |
| P-F01-02 | cpu_count, eligibility_scan_k, scan_time | count/ns | 实际核数/拓扑与扫描测量 | 扫描异常回已有合法资格，CPU0–3 参考独立 | UNBOUND |
| P-F01-03 | xstate_bytes, alignment, permitted_isa_mask | bytes/bytes/bitset | 真实 ISA 与保存恢复协议 | 未证扩展禁用，标量路径可用 | UNBOUND |
| P-F01-04 | device_count, control_edges, group_size, discovery_window | count/ns | 实际板卡、设备与电源拓扑 | 未知设备/动态域关闭，不阻 CPU | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F01-D1 | M0 F01-D1-T01-CPU-BASE；M0 F01-D1-T02-BOOT-INVALID |
| R6-F01-D2 | M1 F01-D2-T01-CPU4；M1 F01-D2-T02-OFFLINE；M1 F01-D2-T02-ISA-FALLBACK |
| R6-F01-D3 | M4 F01-D3-T01-PHYSICAL-GROUP；M4 F01-D3-T02-NO-IOMMU |
| R6-F01-D4 | M0 F01-D4-T01-VERSION-READ；M0 F01-D4-T02-READER-PRESSURE |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F01-T01 | CPU-only、缺失加速器/IOMMU；只公布真实能力，合法 CPU 路径可用 |
| V04-LLD-F01-T02 | 拓扑变更与旧快照读者交错；新版不赋予旧失联 CPU/设备新执行权 |
| V04-LLD-F01-T03 | 基准拓扑查询与预建索引对照；测查询 CPU/次、p99 与峰值记录，结果集合一致 |

关闭优化时回到已验证的平台查询及普通放置，旧版本按真实引用退休。新硬件能力需 F01/F08/F03 联合取证，QEMU 仅证明其模拟范围。

### R7.9 历史直接消费

真实平台容量、时钟质量按 r79 参数；无 Device 扩展仍支持普通合法路径。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

CPU 与实际扩展 ISA 资格分开；R7-F01-D2-T02-ISA-FALLBACK 以 F01-D2.1 为普通合约锚，未知扩展是选定负例的输入，实际 F01/F02 合法标量入口仍待绑定。不能以无扩展而跳过检查。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

HAL 提供真实在线 CPU、执行/中断能力与共享域/供电拓扑、时间质量；CPU0–3 是候选覆盖而非永久分区。平台变更使证明失效时停止新受理，旧义务仍受保护；不可将模拟时钟、设备或 SMT 视为真实满额供给。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`15-F01_-HAL.md:299–304`（SHA-256 `ce87de178b509d045ce9f1066456e54d15ae47d2f41a950caa52750d46dc5a19`）。


### 实时配置的跨册约束

平台须为抢占点、IRQ/IPI、缓存与 TLB 维护、固件停顿和核间计时偏差提供可复验上界。CPU 恢复上线须重新核对时基及执行资格，单次测量不得充当整个配置的最坏值。

详见[实时需求](../16_Integration.md#rt-4)与[取证计划](../16_Integration.md#rt-matrix)。

## R7.12 现行工程关联

平台事实及共享物理域界在实际选定配置下绑定；缺平台能力本身可作为负例；无实体界不声明严格通过。

原 RT 用例责任关联：RT-T07, RT-T09, RT-T12, RT-T13, RT-T18, RT-T24, RT-T30, RT-T38, RT-T45, RT-T55, RT-T62, RT-T64。既有语义锚：F01-D1.1, F01-D2.1, F01-D3.1, F01-D4.2。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
