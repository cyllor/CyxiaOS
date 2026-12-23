# CyxiaOS V0.30.3 原生启动与平台HAL

> [总体架构](../01_总体架构设计.md) · [接口与责任](../02_架构决策与接口契约.md) · [需求与验收](../03_需求与验收追溯矩阵.md) · [实施边界](../04_实施阶段与开放事项.md)
>
> 本册承接 F01 设计责任。原专项节号保留作检索键，历史运行只适用于所列提交、配置及平台。

| 项 | 内容 |
| --- | --- |
| 职责范围 | 引导、平台发现、HAL、寄存器与向量、熵与随机化 |
| 相关不变量 | N3、N9（定义见[总体设计 §5](../01_总体架构设计.md)） |


V0.30.3　F01　功能设计规范

V0.30.3 DRAFT。文档日期：2026-12-06。G0 REVIEW_PENDING；G1 NOT_READY；G2/G3/G4-QEMU/G5-ARCH NOT_RUN。

本册为V0.30.3完整整合正文：继承R2/R3有效条款，应用本轮CyxArch审核修订，并补入本册V0.30.3细化章节。统一CPU调度和控制面可选接入由用户本轮明确确认；其他新增细化为Proposed，精确机器契约与运行证据仍待对应门禁。原章节键、测试ID和协议/介质版本保留，历史修订记录不构成本版运行通过。

职责与范围：启动链、程序包装载、EL1/EL0 寄存器及异常向量、平台完整性、熵与硬件安全能力；控制面可选接入的冷启动独立性、能力声明及启动包边界。

原条款定位：1.2；2.1–2.1.2；2.2.1（寄存器与向量）；8.15/D15；13.2；13.3（随机化与熵）；13.9；13.13–13.13.1。

引用约定：主§、安§、既有测试ID和协议版本保留为稳定定位；本册当前设计身份为V0.30.3。章节中的旧版号若用于历史来源、兼容格式或引入版本，保持原义。新增审核条款以所列问题编号追溯；源文与修订映射见[追溯矩阵](../03_需求与验收追溯矩阵.md#sources)。

共同基线：SAD-00 总体架构设计。关联阅读（非新增运行依赖）：F02 CPU调度与进程管理；F03 内存管理与地址空间；F04 系统调用与IPC；F07 原生网络与认证隔离；F08 设备驱动中断与IO；F13 统一安全底座与审计；F15 验证验收与工程交付。

下文保留有效的原编号与安全语义，逐处修订固定核归属及实例容量。REF-A53-QEMU-4仅为可复现实验参考部署；LEGACY-V0301-WIRE仅标识旧冻结封包的解析约束，不保留旧控制核/业务核语义。其他部署必须经过能力、配置与准入核验。

### 1.2 实现边界与构建契约

Rust 为 CyxiaOS 项目编程语言；内核、AI 控制面、资源执行子系统与系统服务均以 Rust 实现。EL1 与最小原型原生 EL0 采用 Rust（#![no_std]），必要架构操作保留 AArch64 汇编；量化推理采用有界整数算子。密码/TLS 库须编译为客体原生代码并通过相应标准向量。CyxiaOS可在裸机或虚拟机中原生执行自身内核、服务、推理与资源机制；作为Guest运行不要求宿主应用代理。Hypervisor可提供已声明的vCPU、虚拟中断、时钟和设备机制，但不得代理CyxiaOS授权、模型分析或恢复真值；宿主测试和离线训练证据与客体运行记录分离。

以下编译目标与A53寄存器限制属于REF-A53-QEMU-4的后端契约；其他ISA/特性组合须登记独立且经验证的构建后端，不由CPU数量配置暗改。EL1 构建门禁：aarch64-unknown-none-softfloat，-C target-feature=-neon,-fp-armv8 或锁定工具链证实等效配置；panic=abort 接确定性 fail-stop，release overflow-checks=true。普通准入使用固定池或 try_*，禁止 OOM panic 的隐式分配。最终 ELF 禁止 FP/AdvSIMD 运算；唯一例外为经白名单逐指令审计的用户 V0–V31、FPCR/FPSR 保存/恢复及新任务状态初始化汇编桩，不得在一般 EL1 Rust/库中使用。审计覆盖所有链接库与汇编，softfloat 名称本身不是证明。 此禁令仅针对EL1 ELF及其链接库；普通EL0按已登记程序包/CPACR约束可使用FP/SIMD。A06/SEC-M08的专用EL0寄存器压力包登记独立hash和最小cap，不能映射EL1或绕过W^X。 EL0普通业务及控制角色统一使用独立锁定的aarch64-unknown-none hardfloat ABI、-C target-cpu=cortex-a53（禁用未由目标ID寄存器/清单许可的扩展）；EL1仍为softfloat与专门保存/恢复桩。EL0 AAPCS64函数ABI与系统调用x8/x0–x5不混用，构建清单分别记录target/feature/ELF/FP压力包hash；实际工具链支持/反汇编和真机寄存器证据待STATIC_EL1/ARCH_A53。

REF-A53-QEMU-4的可复现构建清单要求如下；通用部署依据HardwareCapabilities与DeploymentProfile选择已支持后端并冻结实际参数。实际构建须生成清单：rustc、Cargo 与链接器版本及选项、Rust edition、目标规格、启用的 features、Cargo.lock 与依赖修订及散列、QEMU 二进制散列、版本化 machine、启动命令、DTB、本地底座/服务镜像、RuleProfile、全部适用 Schema 以及实际装载的控制面包/模型散列；未装载的可选包和模型显式记为未装载及其能力状态，不要求 OFF 部署提供不存在的包字节或伪造散列。适用清单字段缺失仍不通过可复现性验收。本机 MAC、静态 IP、允许的服务与客户端公钥指纹、网络 profile 和可写磁盘配置一并冻结；私钥不得写入构建报告或遥测。 QEMU 启动强制冻结 -global virtio-mmio.force-legacy=false 并核验 virtio-mmio Version=2；关闭 CSUM、TSO、GSO、MRG_RXBUF 等所有 VirtIO-net 卸载功能，设备协商仅接受显式安全白名单。Arm 架构寄存器文档的日期/版号/散列进入清单。

构建清单锁定Rust目标、rustc -vV、链接器、最终指令清单、栈深/unsafe、PIE工具及依赖审查散列。A53勘误819472/824069/826319/827319/845719/843419/835769逐项登记MIDR范围、触发条件、代码位置、规避手段、规范来源及结论。前四项按实际clean-cache/IVAC触发条件核对，不能统一替换某一指令。845719针对AArch32 EL0取数异常：当前拒绝AArch32，设计上不适用；实际异常入口/返回证明缺失时不得确认不适用。843419使用经验证链接器--fix-cortex-a53-843419并审计重定位；835769为AArch64乘累加相关勘误，必须在代码生成阶段验证规避，锁定LLVM后端feature +fix-cortex-a53-835769（候选Rust参数 -C target-feature=+fix-cortex-a53-835769），覆盖EL1、EL0、所有库和手写汇编；不可把843419链接器选项当835769规避。实际rustc/LLVM支持、最终反汇编及MIDR适用性均待验，不声明已通过。

参考：Arm Cortex-A53 MPCore Software Developers Errata Notice（https://documentation-service.arm.com/static/5fa29fddb209f547eebd361d）；LLVM AArch64A53Fix835769（https://llvm.org/docs/doxygen/AArch64A53Fix835769_8cpp_source.html）及AArch64Features.td；Linux arm64 Kconfig ARM64_ERRATUM_845719（https://github.com/torvalds/linux/blob/master/arch/arm64/Kconfig）。交付时锁定具体版本/修订和原文字节散列，静态核验不等于真机证据。

供应链门禁：锁定依赖来源、Cargo.lock、crate/工具链hash、许可证、已知漏洞清单；禁未审查build.rs/proc-macro/unsafe及网络构建，离线可复现构建。每个unsafe块登记不变量、调用方、审查者与测试；新增/变更须独立复核，未修高危漏洞或工具缺失阻断G1。最终ELF白名单审计允许的上下文FP桩，禁止普通EL1 FP运算、递归和无界分配。

### 2.1 最小部署与启动

| 运行位置 | 逻辑职责与保护边界 |
| --- | --- |
| EL1 可信机制 | 异常入口、上下文切换、SMP/IPI、页表与页所有权、能力、IPC、计时、资源账本、策略校验及最终执行门；原型 PL011/VirtIO 驱动留在 EL1。 |
| 本地底座与可选控制面 EL0 | 本地底座的确定性裁决、唯一发布、权限/资源准入、审计和完成恢复，与可选控制面的运营AI、安全大脑、分析/优化及模型管理按职责分离；其EL0角色仍为独立受保护任务，可在任一合格CPU运行、迁移与并行。不划分控制核/业务核，不设全控制面单运行槽。底座始终掌握规则、资源与配置最终权威；控制面仅经已接入的本机受保护接口提供提案。两脑各自隔离地址空间、能力、模型、队列与可写工作区；接入不授予底座写权。身份唯一性按真实主体及代际核验，不由CPU或是否接入推导。 |
| 业务面 EL0 | 文件、原生网络/TLS、诊断服务及用户任务共享统一可调度CPU资源池，任何合格CPU均可运行普通业务。任务和资源域按授权与预算隔离；服务异步执行已批准策略，无AI建议时继续确定性运行。 |

启动顺序为 EL1/DTB、内存/中断/计时、SMP/任务/能力/IPC、SAFE_EXEC 与独立恢复资源、本地底座确定性服务、文件日志恢复及本次 BootEpoch 持久分配。底座规则、授权、资源账本、审计与执行完成路径就绪后即可创建新任务、受理新文件/网络等获准业务；即使启动镜像不包含可选控制面包，也不得等待控制面注册、RPC、快照、模型或旧租约。control_plane.enabled 的未配置初值为 true；显式 false 按受保护配置持久保存，重启不因默认值重新开启。true 仅请求在本地底座就绪后接入，须经能力、身份、配置和资源核验才报告 ATTACHED；接入不可用时按本地规则继续并报告原因。模型加载、自检及 AI_DISABLED/SHADOW/ASSISTED 是接入后的独立许可维度，接入不把默认 SHADOW 升为 ASSISTED。网络按第2.4节独立启动。普通EL0、新认证和本地新计划仍必须完成 SecurityStateStore、离线规则、BootEpoch、熵/随机化及相应服务自检；缺少这些本地安全证据按原 SECURE_DEGRADED/SAFE_EXEC 边界处理，不能因控制面关闭绕过。

BootEpoch（本地 boot_epoch）是持久 u64 启动代际，由本次引导在文件恢复完成后持久递增并确认，随后在本次启动内固定；存储和计账按第 9.6 节。首次带启动身份的执行计划及反馈登记前必须完成分配。提交结果未知时先查证同一目标值，不能因重试反复递增；分配未确认、记录损坏或计数溢出时禁止新计划发布，保留 SAFE_EXEC、必要本地完成与诊断。可选控制面接入/断开、AI辅助服务、本地确定性控制器或网络服务自身重启均不改变 BootEpoch；各实例重建按其实际生命周期推进对应代际，单纯接入变化不得重置本地 owner/authority/controller、对象或预算。

REF-A53-QEMU-4的QEMU virt裸机ELF在RAM起点0x40000000查找DTB，链接入口0x40200000，前2MiB保留经长度校验的DTB及引导对象。[1] 其他已登记后端按HardwareCapabilities报告的启动协议和地址布局装载，不能沿用未验证常数。校验CurrentEL、平台描述、CPU启动方法、内存和设备后登记统一CPU集合；此前不开放普通EL0。启动CPU的逻辑ID由登记映射得到，可为非零或稀疏值；文中CPU0仅指某些参考部署的命名，不授予任何运行时角色或权限。

#### 2.1.1 EL0 登记包加载器与异常归因

受信任程序包清单只存放于本次构建散列已锁定、启动后不可从 EL0 修改的只读启动镜像；普通文件系统、网络和 AI 输出均不得替换加载清单。本版登记加载器允许可信静态 AArch64 ELF64 小端 ET_DYN/PIE（受保护构建清单提供独立 RELATIVE 重定位边表，不需要动态解释器或 PT_DYNAMIC）；普通程序不再加载固定地址 ET_EXEC；由可信加载器将登记包完整复制至受保护且独占的临时缓冲，再对该副本计算 SHA-256、核对不可变清单，并只从此副本解析和装载。程序包大小、段数和并行装载数由已登记加载器能力与DeploymentProfile共同限制，并先预留暂存、完成及清理额度；REF-A53-QEMU-4取8MiB包上限和1个并行装载。其他部署在支持范围内准入，不能只改配置绕过解析器长度或元数据上界；不足前置EAGAIN/ENOMEM。校验和复制之间不存在重新打开不可信源的窗口。 链接器锁定-z max-page-size=4096、-z common-page-size=4096或等效实证；可信sidecar工具提取RELATIVE重定位后移除PT_DYNAMIC及动态链接依赖，重新验证段表/RELRO和最终包散列；重定位不得越界或写正式RX。

| ELF 字段/对象 | 必须满足的解析与映射断言 |
| --- | --- |
| ELF 头 | magic/class=ELF64/data=LSB、e_machine=EM_AARCH64；仅允许 ET_DYN 静态 PIE、拒绝 ET_EXEC/PT_INTERP/PT_DYNAMIC/外部符号链接；仅从可信清单附带的重定位表应用 R_AARCH64_RELATIVE，拒绝其余重定位与越界偏移。 |
| 程序头 | e_phoff+e_phnum×e_phentsize checked；段数受已登记解析器与部署预算约束（REF-A53-QEMU-4为≤16）；仅PT_LOAD、PT_PHDR（须指向已核验头）、PT_GNU_STACK（不得PF_X）、PT_GNU_RELRO（完整落入RW LOAD且发布前转RO）、PT_NOTE（有界只读校验后忽略内容）、PT_NULL（无映射）；PT_INTERP/PT_DYNAMIC及其他拒绝。 |
| PT_LOAD | p_filesz≤p_memsz；p_offset/p_vaddr 的页内偏移一致；对齐合法；虚拟段互不重叠、落在经确认的 EL0 地址区间；每次地址/长度计算防溢出 |
| 权限与入口 | 拒绝 W+X；RX 代码、RW+XN 数据；入口 e_entry 位于已核验 RX 映射，不在 BSS/空洞；BSS 全量清零并在可执行发布前完成 |
| 原子发布 | 先用未公开的页映射完成拷贝/清零/属性核验；全部通过后发布 RUNNABLE，失败销毁临时对象并按已有账本回收 |

EL0 的同步非法指令、地址/权限异常、对齐异常及 BRK，经 ESR/FAR 核验能够可靠归因后，记录最小诊断并使当前任务走 EXITING；SError、EL1 内部栈溢出、无法归因的硬件错误不得一律当作 EL0 任务故障，按可靠隔离证明选择设备隔离或 fail-stop。任何异常路径均须保留已受理 I/O、DMA 与持久事务的真实责任。 额外定义：EL0 访问 CTR_EL0 被 UCT=0 陷入后，由 EL1 仅模拟允许的只读 CTR 值并推进 ELR，不以一般非法指令退出；SPSel=1 是全部正常 EL1 执行的恒定约束。低异常级 AArch32 的四类向量不提供任务可继续执行的路径，进入受控 fail-stop/隔离并保存 ESR 证据。

#### 2.1.2 早期熵、平台一致性与启动阶段

| 阶段 | 确定性条件与失败边界 |
| --- | --- |
| S0 物理入口 | 验证CurrentEL、处理器身份、平台描述、RAM和设备；使用独占早期栈、静态引导页表及最小向量。引导状态未完成前不开放普通EL0；独占早期栈不构成运行时专核。 |
| S1 一致性与早期映射 | 真A53由固件或EL1在cache开启前确认CPUECTLR.SMPEN；早期仅映射启动代码/页表/DTB/必要MMIO，属性与正式映射一致；不建立永久RWX。 |
| S2 早期熵 | 使用可信EL1 virtio-rng现代MMIO最小轮询队列、预留DMA/描述符、已协商Version=2；成功取48B初始化DRBG；不等待AI。取熵/设备不确定则关闭新准入，保留DMA直到可靠复位。 |
| S3 KASLR | 选高VA slot、重定位、按主§13.2发布RX，切正式页表和VBAR，撤销早期可执行/可写别名；保留受保护物理次核启动桩至次核全部完成或可靠隔离。 |
| S4 次核和服务 | 单核部署不要求启动第二颗CPU；多核/热增CPU按已登记HAL启动方法逐个完成一致性、栈、寄存器、计时、IRQ及代际校验，再发布到统一可调度集合。AArch64 PSCI为本版参考后端；其他后端须独立登记。撤销不再需要的早期启动桩映射并保留经审计恢复入口；日志/安全状态/BootEpoch确认后开放获准服务。 |

实体A53若进入EL1时cache已启用，须由可信固件证明SMPEN此前正确配置并逐核读回；无法核实则实体启动拒绝普通EL0，不盲写。QEMU TCG若未实现该实现定义寄存器，仿真清单明确能力缺口，按仿真门槛验证其余可观测行为；不得据此生成ARCH_A53 PASS或允许实体部署。

#### 2.2.1 Cortex-A53 EL1/EL0 强制寄存器基线

条款定位：本段保留原§2.2.1 的寄存器及异常向量要求；同节末尾的调用号总表移至 F04。

下表为REF-A53-QEMU-4及匹配实体A53的冻结寄存器后端，不是所有CPU数量、ISA和虚拟化平台的统一参数表。每个可执行CPU须满足所选后端的ISA/ABI、寄存器、安全机制、代码发布ACK和时钟要求；未知或不等效能力拒绝相应任务准入。QEMU未建模特性单列缺口，两套证据与门槛按主§11.5及安§7.4区分。

| 寄存器/页属性 | 基线要求 | 验证点 |
| --- | --- | --- |
| EL0 页表属性 | 所有可由 EL0 访问的页 PXN=1；代码仅 RX、数据/栈仅 RW+UXN；禁止 W+X | EL1 无法执行用户页，EL0 不可执行数据或进入 EL1 私有映射 |
| SCTLR_EL1 | UMA=0；nTWI=0；nTWE=0；UCT=0；UCI=0；DZE=0；WXN=1；SA/SA0=1；M/C/I=1、EE/E0E=0 | 逐核读回，EL0 试执行 DAIF/WFI/WFE/CTR/DC ZVA 限制路径 |
| CNTKCTL_EL1 | EL0PCTEN=0、EL0VCTEN=0、EL0PTEN=0、EL0VTEN=0；EL0 时钟通过 read_clock；EVNTEN=0 | EL0 无未经授权物理/虚拟计数器或计时器访问 |
| PMUSERENR_EL0 | 用户 PMU 访问使能位全部为 0 | EL0 读写/溢出功能不能未经授权运行 |
| TTBR0_EL1/TCR_EL1 | A1=1；EL0 nG=1，内核ASID=0、用户ASID1..255；T0SZ=T1SZ=25，TG0=0b00、TG1=0b10（4KiB），IPS=0b010（40bit），AS=0，TBI0=TBI1=0，EPD0=EPD1=0；copy仅受保护TTBR1临时窗。按ID_AA64MMFR0核验。 | 从 EL0 入内核后（包括 TLB 热命中）无法通过原用户 VA 访问；copy 窗口之外不能访问；异常重入与切核仍成立 |
| SPSR_EL1/ELR_EL1/ERET | 回 EL0 前确认 EL0t 模式、ELR 落在合法用户可执行区、SP 合法与对齐、DAIF/异常掩码为允许状态；不以用户参数构造更高 EL 返回目标 | 伪造 SPSR/ELR、异常嵌套与非 SVC 返回测试 |
| 异常入口/退出 | 每CPU执行/IRQ/应急栈各guard；入口scratch先保存、检查SP；同步归因与SError区分；阻塞不保留每任务EL1栈 | 越界进入 guard 后不得污染相邻栈/控制面 |
| CPUECTLR_EL1 / ACTLR | 真A53 CPUECTLR_EL1.SMPEN bit6=1，cache开启前由可访问的固件或EL1设置/验证；锁定MIDR/TRM、ACTLR_EL2/EL3访问许可及实际一致性拓扑，不对未知实现定义ACTLR位盲写。 | 逐核读回、固件入口证明、跨核共享页/DVM/TLBI；TCG不等价 |
| CNTP / CNTFRQ_EL0 | REF-A53-QEMU-4使用EL1物理计时器CNTP_CTL_EL0/CNTP_CVAL_EL0并读CNTPCT_EL0；CNTFRQ非0且与平台实测一致。其他部署由HAL提供经验证的单调时钟及期限编程能力，登记频率、偏移、精度、虚拟化/暂停语义和跨CPU一致性；不得假定vCPU频率等于pCPU频率。换算使用checked宽整数，未就绪的计时源不进入调度。 | 冻结DTB计时器PPI，跨核单调读回；不允许EL0直接计时器访问 |
| GICv2 | REF-A53-QEMU-4中：本原型固定nonsecure单组可访问接口；PMR=0xF0，BPR=0（读回按实现有效位），优先级IPI/stop=0x20、timer=0x40、普通SPI=0x80；若实际有效位使顺序不可区分拒绝。FIQ不投递；Group配置按安全扩展能力/实际访问视图核验。 | 优先级、PPI/SGI/SPI分组、屏蔽、读回和异常负例；不把安全扩展专属位当通用可写位 |

软件 PAN：TCR.A1=1，用户映射 nG=1，ASID 1..255；0 保留内核。EL0 入 EL1 后在首次普通访存前以全局可信入口页完成保存，先将 TTBR1 ASID 改0、ISB，再将 TTBR0 改空根、ISB；两步间不访问用户VA且 DAIF 屏蔽。EL1 只用 TTBR1 可信映射；嵌套入口不恢复用户 TTBR。返回前在 IRQ/FIQ/SError 屏蔽且无临时窗口时，先装经核验的用户 TTBR0、ISB，再装 TTBR1 用户 ASID、ISB，随后仅可信返回桩 ERET。ASID 复用必须先收齐相关 CPU 的失效 ACK；不得每次 SVC 全量 TLBI。copyin/out 走经 VMA/PTE/owner/权限核验并 pin 的每CPU TTBR1 临时窗口；撤窗完成本地失效再解除 pin。EPD0 单独不构成 PAN。

系统调用 ABI v3：x8 为调用号、x0–x5 为参数、仅 x0 为返回值；SVC 入口保存全部用户通用寄存器，正常返回保持 x1–x30 原值，x8 亦保持，EL1 私有临时寄存器绝不回写用户上下文。ERET 前必须验证 SPSR.M[4:0]=0b00000 (AArch64 EL0t)、PSTATE.SS=0、DAIF 为冻结允许状态、ELR 与 SP 合法。非 SVC 异常若能安全返回则恢复原上下文；无权对象与不存在对象均对非授权调用者返回 E_AUTH，不承诺两种拒绝路径严格常量时间。

CPACR_EL1.FPEN=0b11 允许 EL0 FP/SIMD；A53 不支持允许 EL0 同时单独陷入 EL1 FP。EL1 普通代码禁 FP/AdvSIMD 运算，只有 主§1.2 审计白名单汇编保存/恢复用户 V0–V31、FPCR/FPSR 或初始化用户状态；在切换任务前完成保存、在 ERET 前恢复，内核其他路径不读写该状态。

TCR_EL1/TTBR/MAIR基线以主§2.2.1寄存器表与PlatformSchema为唯一来源。启动校验ID_AA64MMFR0_EL1的PARange/ASIDBits/粒度；未支持目标基线则停止相应平台普通准入，不猜测回退。

MDSCR_EL1.MDE=0、KDE=0、SS=0、TDCC=1；OS Lock 按实测实现的寄存器能力设置并读回。CNTKCTL_EL1.EVNTEN=0，SCTLR_EL1.M=1、C=1、I=1、EE=0、E0E=0（按冻结 little-endian 原型），同时冻结 UMA=0、nTWI=0、nTWE=0、UCT=0、UCI=0、DZE=0、WXN=1、SA/SA0=1。VBAR_EL1 指向 2KiB 对齐的只读可信异常向量；ARMv8.0 不假定存在 VBAR 硬件锁，最终 ELF 中的 msr vbar_el1 仅允许在启动受保护初始化桩，完成后从可执行页表移除该桩并禁止其它运行时写入。所有进入 EL1 的正常线程使用 SPSel=1（SP_EL1）。

EL1 16 个 AArch64 异常向量逐入口处置矩阵（当前 EL SP0/SPx、低 EL AArch64/AArch32 × Sync/IRQ/FIQ/SError）：

| 向量来源(4类) | 类型(4类) | 定义的处理、退出与禁止行为 |
| --- | --- | --- |
| 当前EL / SP_EL0 | 同步 | 统一禁止：全类禁止；切换每CPU应急栈、停新准入、记录最小错误，触发SMP安全停止 |
| 当前EL / SP_EL0 | IRQ | 统一禁止：全类禁止；切换每CPU应急栈、停新准入、记录最小错误，触发SMP安全停止 |
| 当前EL / SP_EL0 | FIQ | 统一禁止：全类禁止；切换每CPU应急栈、停新准入、记录最小错误，触发SMP安全停止 |
| 当前EL / SP_EL0 | SError | 统一禁止：全类禁止；切换每CPU应急栈、停新准入、记录最小错误，触发SMP安全停止 |
| 当前EL / SP_ELx | 同步 | 按主§13.2入口scratch先保存且不触故障栈；SP越界/guard/余量不足→emergency→fail-stop；不得先调用Rust |
| 当前EL / SP_ELx | IRQ | 先入口scratch检查SP/保存；IRQ栈处理合法GIC ID；特殊ID按SEC-D处理，不错误EOI；不调用模型 |
| 当前EL / SP_ELx | FIQ | 原型不启用FIQ投递；到达即屏蔽源、记录并受控停机，不跳至未定义向量 |
| 当前EL / SP_ELx | SError | SError异步且不可默认归因给当前任务；先隔离并核验硬件证据，无法证明继续安全则SMP停机 |
| 低EL / AArch64 | 同步 | SVC64进入syscall；WFI/WFE确认后ELR+4并yield；CTR_EL0陷入模拟只读值并ELR+4；其他同步异常按ESR/FAR归因 |
| 低EL / AArch64 | IRQ | 先入口scratch保存/检查SP，切IRQ栈；合法GIC ID确认，特殊ID不作普通EOI；不调用模型 |
| 低EL / AArch64 | FIQ | 原型不启用FIQ投递；到达即屏蔽源、记录并受控停机，不跳至未定义向量 |
| 低EL / AArch64 | SError | SError异步且不可默认归因给当前任务；先隔离并核验硬件证据，无法证明继续安全则SMP停机 |
| 低EL / AArch32 | 同步 | 不支持低EL/AArch32；无论同步、IRQ、FIQ或SError，统一记录 ESR 与来源并进入受控全局安全停止/可靠隔离，不得按合法 AArch64 IRQ 返回或继续当前任务。 |
| 低EL / AArch32 | IRQ | 不支持低EL/AArch32；无论同步、IRQ、FIQ或SError，统一记录 ESR 与来源并进入受控全局安全停止/可靠隔离，不得按合法 AArch64 IRQ 返回或继续当前任务。 |
| 低EL / AArch32 | FIQ | 不支持低EL/AArch32；无论同步、IRQ、FIQ或SError，统一记录 ESR 与来源并进入受控全局安全停止/可靠隔离，不得按合法 AArch64 IRQ 返回或继续当前任务。 |
| 低EL / AArch32 | SError | 不支持低EL/AArch32；无论同步、IRQ、FIQ或SError，统一记录 ESR 与来源并进入受控全局安全停止/可靠隔离，不得按合法 AArch64 IRQ 返回或继续当前任务。 |


#### 专项融合要点

**增量**
- **VA 后端事实是浏览器的输入**：参考后端 REF-A53-QEMU-4 为 39-bit EL0 VA，总范围 512 GiB，匿名 VMA 候选窗 `[0x0000001000000000, 0x0000004000000000)`（192 GiB）；这些常数不泛化为所有 AArch64 后端。BR 路径 A 要求 HAL 提供 352 GiB 的浏览器 VM/aperture `[32, 384)` GiB，其中包含 256 GiB 专属预留区 `[64, 320)` GiB；无空间、熵不足、对齐失败时 fail-closed。
- **页大小与 CPU 特性**：LAC 首轮固定 4 KiB 小端 AArch64；HWCAP、SVE/SME/MTE/PAC/BTI 以实际保存恢复与安全支持为准，不能靠 auxv 或版本串冒充。
- **平台操作作为 JIT 发布输入**：代码发布消费 W^X、缓存、页表与目标 CPU 确认；A53 的代码发布与缓存要求须有实体证据，模拟器不替代。
- **计量**：RT 的逐核 CPU 计费依赖 QEMU 每 vCPU PMU 补丁与 MTTCG 的 CNTPCT 补丁；计量结果只对该模拟环境成立。

**边界**：RFA-R01（256 GiB 若为唯一合法选址窗则合法基址数为 1）须在布局绑定时澄清，约束消费该布局的切片。
**来源**：Browser §5.3.1；LAC §5.2；R1 WP05；默认实时/R1.2 验证节。

### 8.15 HAL 与平台管理 D15

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | REF-A53-QEMU-4的串口泵观察量与LEGACY-V0301-WIRE特征归一化：PL011输出队列字符:u16/H4096；TX满比例:u16/H1000；泵CPU时间:μs/u32/H100000；输出等待:μs/u32/H1000000。H为该FeatureSchema的编码分母，不自动等于实际队列容量或准入预算；容量变化不得静默改写旧Schema，按F11登记新Schema/适配与模型兼容证据。 |
| AI 建议 / 编码 | action_kind=1：console_pump_chars:u16，为平台串口输出泵一次非关键服务的字符上限。REF-A53-QEMU-4使用{1,8,32,64}；实际允许集合来自已登记RuleProfile与部署配置，并受输出队列、CPU预算和单次执行时界约束。LEGACY-V0301-WIRE仅接受旧枚举表达范围；新增取值须经版本化登记与准入，不能由调用者任意扩大。 |
| 执行 / 生效点 | HAL串口泵在普通可抢占任务上下文读取真实TX状态并按已批准批量输出；满时立即让出，不在硬IRQ内忙等。重试间隔由部署预算与设备能力确定，REF-A53-QEMU-4为100μs；诊断保留通道独立计费。 |
| 硬约束 / 归属 | 关键审计保存在受保护易失内存槽与恢复专用计数证据中；本版不承诺断电后保留审计，不依赖 PL011 串口实时输出。 |
| 反馈 / 验收 | 串口压力下核对实际每次泵输出字符、调用次数及CPU时间与裁决器批准参数一致，分别保存AI建议和最终裁决；队列顺序保持，MMIO屏障语义不变。 |
| 基线 / 失败行为 | 规则基线由已登记配置提供，REF-A53-QEMU-4为8字符/批；队列满对可选输出背压，必要故障诊断使用独立有界通道。 |

### 13.2 EL1 内核完整性与体系结构门

| 机制 | 强制实现约束 | 独立证明 |
| --- | --- | --- |
| EL1 FP/SIMD | EL1普通代码禁止FP/AdvSIMD运算；仅白名单汇编保存/恢复/初始化EL0 FP状态；CPACR.FPEN=11，不能仅凭softfloat或硬件陷阱证明。 | 静态二进制指令清单 + 用户态随机寄存器压力；QEMU 执行仅作辅助 |
| 内核 W^X | text/向量RX、rodata RO+PXN、data/heap/stacks RW+PXN；无RW代码别名；页表仅临时fixmap RW；VBAR仅初始化桩写，非硬件锁。 | 完整页表走查/物理 alias 比对；W^X 故障注入 |
| TTBR0/ASID | TCR_EL1 中 A1、TBI0=0、T0SZ/TG0/AS/IPS/EPD1 冻结；EL0 PTE nG=1。入口启用与用户不同的保留 ASID 和空 TTBR0，用户拷贝通过受保护 TTBR1 窗口与固定 pin；不对每次 SVC 做不必要的全量 TLBI。 本版TCR具体值与用户ASID分离见主§2.2.1。 | 保留 ASID/全局页和 TLB 重用测试 + 真机/模型核验 |
| 缓存与 TLB | 更改有效 PTE 按 break-before-make，TLBI/DSB/ISB 与代际 ACK；ELF 代码发布/复用按 PoU/一致性要求执行数据缓存清理及指令缓存失效。 | 架构白盒时序、真 A53 验证；仅 QEMU TCG 不算独立 PASS |
| 异常/调试 | 16 向量全覆盖；SP_EL0 模式 EL1 入口、FIQ、AArch32 低异常级、SError 有显式路径；MDSCR_EL1 单步/KDE/MDE 与 OS Lock 基线冻结；ERET 清 PSTATE.SS 并检查 EL0t。 | 逐向量注入、GIC Group0/FIQ、调试寄存器读回与故障分类 |
| EL1 栈 | 每 CPU 预留不属于普通回收的 emergency stack，异常向量入口检查 SP 范围后早切栈；禁止递归撤销/长工作在栈上展开。 | guard fault → emergency stack → 诊断/fail-stop，不得异常二次递归 |
| 分配与引用 | EL1 非必须动态对象使用固定池或可失败分配，禁止普通内存压力造成 panic；refcnt/pin_count checked 增量，溢出拒绝新引用，已有对象安全钉住。 | 耗尽注入/最大引用测试 + Rust unsafe 代码审查 |
| SMP 停机 | 首发 CPU 进入 PANIC_STOP，关闭新受理/IRQs，向在线 CPU 发停机 IPI，等待可证 ACK；各 CPU 上报 quiescent/设备 DMA 状态，不能确认则标 UNKNOWN、不释放资源；紧急 UART 单向无锁输出限时。 | 有应答与无应答两路径、不可证停机不宣称全局 fail-stop 已实现 |
| 次核启动 | 新增CPU只能由受保护HAL启动入口带起，完成身份、寄存器、栈/IRQ、时钟、缓存/TLB及代际校验后加入统一可调度集合。启动CPU同样满足检查；所有合格CPU均可执行业务或控制任务，不登记C/B归属。 | 覆盖单核、多核、非零启动ID、稀疏ID、热增/热移除和IPI失败；未通过自检或处于draining/suspect的CPU不得接新任务。 |

EL1采用每CPU预留执行/IRQ/应急栈及guard，不为每个任务复制EL1栈。所有EL0阻塞/抢占在调度前将完整上下文与续执行状态存入已计账任务对象，禁止跨调度保留内核调用栈、临时fixmap或每CPU裸指针。栈尺寸和可恢复嵌套深度由后端静态栈深证明及DeploymentProfile核定；REF-A53-QEMU-4每CPU为16/16/8KiB并各有4KiB虚拟guard，控制EL0每任务32KiB、普通EL0每线程64KiB。总物理预算按实际已准入CPU/任务数量求和，不再写死160/256KiB。

入口汇编：每个已准入CPU预分配经后端证明足够的可信entry scratch（REF-A53-QEMU-4每CPU4KiB，总量按在线及保留对象实际计账），DAIF屏蔽，SPSel=1。首条保存x0至TPIDR_EL1暂存，由受保护启动上下文或已核验的硬件CPU身份→CpuRef映射定位本CPU scratch；映射支持非连续ID且在异常入口无分配、有界查找，不依赖CPU0..3固定分支；先保存x1、取回x0，再保存剩余GPR、SP_EL0、SP_EL1、ELR/SPSR/ESR/FAR、TPIDR_EL0及入口类型，不写故障栈。恢复TPIDR_EL1为可信per-CPU指针；检查原SP在登记栈内、16B对齐且留足固定入口帧512B，正常才切/压对应执行或IRQ栈。异常源为guard、越界、非法SP组或栈帧不足时直接装已登记且预留的emergency SP，封闭准入，进入fail-stop。IRQ栈不允许普通IRQ嵌套；REF-A53-QEMU-4可恢复同步嵌套最多1层且需独立已保存帧；其他后端改变深度须独立栈深与入口重入证明。应急栈不再递归调用，二次致命异常只做最小停止标志和WFE；若入口页/寄存器自身损坏无法证明停止则UNKNOWN，不宣称一定无二次fault。汇编逐指令和静态栈深证明为G1门槛。 scratch仅用于入口最小保存：在允许任何可恢复同步嵌套前，将完整保存帧（含异常级状态）复制到已验证执行/IRQ栈或预分配任务对象并发布scratch_free；每核另有入口深度标记。转存前同步异常/SError为致命，不进入普通递归；二层使用独立帧，第三层停机。TPIDR_EL1暂存及首条指令到标记发布间不可恢复故障按UNKNOWN处理；G1逐指令证明。

内核text/向量RX、rodata RO+PXN、data/heap/stack RW+PXN；线性映射对应text/向量RO+PXN，不得RW别名。页表仅每CPU fixmap 临时RW+PXN，单CPU专属、不可跨调度；映射使用相同Normal/SH属性，撤销后本地TLBI+DSB/ISB再复用。有效PTE输出地址/权限/属性/粒度变化：写invalid→DSB ISHST→按VA/ASID/范围TLBI（跨核共享映射用IS）→DSB ISH→ISB→收齐目标CPU代际ACK→写新PTE→DSB ISHST→ISB；ACK前不得释放旧页。VBAR仅初始化桩可写，之后解除该桩执行映射，无硬件锁假设。

BBM中间态：对每个要改的(address_space_id,address_space_gen,VA/PTE)先在地址空间锁内取得唯一TRANSITION记录及新旧页pin、分配单调transition_gen，标记关闭同VA新映射/缺页准入，再写invalid和DSB ISHST；锁外执行TLBI、DSB ISH、各目标CPU ISB/代际ACK。缺页/并发unmap/map/ASID复用看到TRANSITION只能EAGAIN或有界等待，不另写该PTE、不回收原页/页表。收齐ACK后重取同锁，核验transition_gen、旧/新PTE、对象/页代际及权限，才安装新PTE（或完成unmap）并执行发布屏障；如失配不得盲写新PTE，保留invalid及pin进入确定性取消/隔离。超时TRANSITION保留、不复用VA或页；恢复仅依据真实ACK/可靠停核及权威账本对账，不能重新分配序号来绕过。

LEGACY-V0301-WIRE的TransitionRecord v1保留64B布局：0 address_space_id:u64，8 address_space_gen:u64，16 va:u64，24 transition_gen:u64，32 old_pte:u64，40 proposed_pte:u64，48 pending_cpu_mask:u32，52 state:u16，54 reserved:u16=0，56 owner_cpu_generation:u64；仅限能够无损表达目标CPU集合的兼容档。REF-A53-QEMU-4的每CPU16条/全局128条及8KiB是当前参考容量（TransitionPage v2）；旧64条/4KiB仅作为历史容量参考。通用路径以版本化CpuSetRef及逐项CpuRef+generation登记ACK集合，过渡记录容量来自部署预算；完整新布局与编码未冻结前不得启用超出旧表示的路径，禁止截断位图或把CPU编号作位位置。协议记录所有者不是控制核归属。页pin/对象引用仍由原权威账本持有，未知记录不清，真实完成后才退休。

代码发布：先在不可执行私有RW别名写入/清零/重定位；按CTR_EL0/MIDR裁决DC CVAU或DC CIVAC逐行清理→DSB ISH→IC IALLUIS→DSB ISH→ISB；撤销RW别名并完成必要TLBI后才发布RX。每个可能执行新代码的CPU在进入新generation前执行ISB并回传代际ACK，未确认核不得调度该代码。禁止仅IC IVAU或以QEMU TCG替代ARCH_A53。

SMP启停按HardwareCapabilities登记的启动/停机协议执行；REF-A53-QEMU-4使用已冻结PSCI conduit及CPU_ON 0xC4000003进入受保护次核桩。核验硬件身份、CpuRef代际、CurrentEL、栈、MMU/向量、时钟和IRQ后才发布CPU可调度状态；失败不计容量。热移除先关新派发并完成任务交接、IRQ路由和TLB/DMA义务，未证明停止不能释放资源。致命异常以原子CAS选一次故障协议的PANIC_STOP协调者，并提升panic_generation；这不是常驻控制核。协调者通过预留邮箱收集真实ACK，不取普通锁；期限来自部署恢复预算（参考CPU/每设备100ms、紧急UART总10ms）。未ACK或协调者失联保持UNKNOWN及引用，不另选新实例重复未知副作用；无真实FLUSH不报持久成功。

引用/pin计数及ID宽度由元数据Schema冻结，checked增减，溢出拒绝新引用且不回绕；下溢视为内核不一致。权限链深度、撤销批次和栈工作量由已验证配置限定，REF-A53-QEMU-4沿用u32引用计数、深度8、批16节点、入口帧512B及16/16/8KiB栈。扩大实例容量不自动改变编码或安全证明：须更新相关Schema/ABI、静态断言及峰值预算。队列满保持撤销门并有界续扫；缺证据不得宣称STATIC_EL1通过。

### 13.3 随机化与可信启动边界

条款定位：原§13.3 的随机化与熵在本册；Signer/TLS 验证续段在 F07。

用户装载支持静态 PIE/ELF64 ET_DYN：仅接受可信启动包独立 relocation sidecar 内经独立验证的 R_AARCH64_RELATIVE 重定位（不从 PT_DYNAMIC 动态解析），拒绝 PT_INTERP、任意动态依赖和外部符号解析；用户代码、栈与匿名区使用 CSPRNG 派生随机基址且保持 guard 与页权限。原固定 ET_EXEC 作为旧版本受限兼容路径必须显式禁用普通未受信应用；这改变加载器 Schema，必须独立升版与更新黄金向量。

以下地址仅属REF-A53-QEMU-4；其他已登记后端按已核验引导布局及地址空间契约选址：EL1 KASLR 保留 0x40200000 确定性物理启动入口和 0x40000000 DTB 约束，待可信随机种子就绪后建立高地址随机化内核虚拟映射，处理链接重定位/指针表，关闭早期 RW 执行别名并冻结正式权限。若熵不足：仅允许可信静态最小恢复路径，以 SECURE_DEGRADED 明确报告并禁止新普通程序启动及新的 TLS/SYN-cookie 身份接入；开发专用固定装载降级须受保护明确开关、不得纳入安全 PASS。随机化只是缓解利用，不等于 W^X/CFI 或抗恶意 DMA。

CSPRNG v1：HMAC_DRBG_SHA256（SP800-90A Rev.1），48B初始化（32B熵+16B nonce），personalization=ASCII CYX/DRBG/v1；generate≤4096B，达到65536次或600s或健康失败前必须重播种，reseed使用新32B熵，additional_input为空。每次成功初始化/重播种后生成32B master，HKDF-Extract(salt=32个0字节,IKM=master)，HKDF-Expand(info=ASCII用途标签||0x00||LE64(boot_epoch)||LE64(key_epoch),L=32)。用途 CYX/TLS/v1、CYX/TCP-ISN/v1、CYX/SYN/v1、CYX/ASLR/v1、CYX/ACK/v1 独立；key_epoch单调不回绕。TLS每连接新KeyShare用DRBG独立生成，域密钥不得直接作会话密钥；SYN轮换仅保留当前/上一窗口密钥至到期。旧master/PRK、失效域密钥和临时种子显式清零；重播种失败停止新认证/随机装载，不影响必要本地恢复。QEMU宿主熵可信是前提，健康检测不证明物理熵质量。

REF-A53-QEMU-4地址空间参考实例：EL0 39-bit VA（T0SZ=25）候选窗以4KiB页计：静态 PIE 装载候选 [0x0000000100000000,0x0000000800000000) 按2MiB对齐至少12bit位置；匿名 VMA 候选 [0x0000001000000000,0x0000004000000000)，用户栈顶候选 [0x0000006000000000,0x0000007000000000)，两者按页对齐并与guard独立。随机抽取至多16次，碰撞/空间或熵不足在准入前失败而不是退回固定普通布局。EL1 正式高 VA 处于 TTBR1 规范区域，镜像以0xFFFFFF8002000000 + 2MiB×slot（slot 0..255）映射，物理启动仍固定0x40200000；预留的直映/页表/栈区不与镜像窗重叠。链接重定位 sidecar 统一记录目标偏移和期望段权限，拒绝重复/越界/未受信重定位。KASLR 仅8bit原型演示熵，不声称高强度攻击抵抗。

### 13.9 熵不足降级与代码发布失败模式（不声明安全启动）

随机化先于普通EL0：PIE至少12-bit合法候选、KASLR 8-bit原型缓解；无熵不得固定装载普通应用。代码发布/复用唯一序列见主§13.2，含DC CVAU/CIVAC、IC IALLUIS、RW别名撤销及远核ISB/ACK；QEMU TCG不替代架构证明。

SECURE_DEGRADED 仅运行可信内核/静态最小日志回放/只读诊断/BootEpoch 核验路径；文件恢复服务可以是启动清单内明确批准的静态固定可恢复映像，但不得复用同一模式装载普通应用、启动新TLS身份或签发SYN-cookie密钥；该退化路径及停止边界另作 G4-QEMU可观测行为与G5-ARCH真实架构证据，不按正常 ASLR/KASLR PASS。

### 13.13 硬件安全能力契约与加速后端

| 能力契约 | AArch64 原型后端 | 可扩展平台边界 |
| --- | --- | --- |
| EL0/EL1 地址空间 | MMU、W^X、PXN/WXN、页所有权、guard、无可写代码别名 | 无等效隔离拒绝部署；其他 ISA 独立验证 |
| 用户访问保护 | A53 无 PAN 时空 TTBR0/保留 ASID/受保护 TTBR1 fixmap | 硬件 PAN 等效后端须证明非复制窗不可访问；不强制全量 TLBI |
| 页表与缓存 | BBM、DSB/ISB、代际 ACK、I/D cache 同步 | 缩小合法目标集合、批量同步，不省略必要屏障 |
| 设备及 DMA | VirtIO-MMIO split ring、pin、真实完成/可靠复位；不接直通 | IOMMU/SMMU 可增加独立能力；软件 pin 不等于恶意 DMA 防护 |
| 密码与随机 | 冻结 TLS 1.3 配置；经验证常量时间实现；CSPRNG 失败停新认证 | 硬件 AES/SHA 等指令可用才启用；独立标准向量与测时验证 |
| 异常与 IRQ | EL1可信入口、完整上下文、已登记IRQ控制器与部署维护预算；GICv2为参考后端，不限定系统必须四核。 | 真实平台异常/缓存/TLB/停核与勘误须单独证明 |

启动清单锁定平台 ID、CPU 特征、寄存器期望、编译器与依赖、驱动、加速后端和哈希；探测不匹配时关闭相关能力或拒绝启动，禁止静默退化到不等效安全机制。EL1 普通代码不得使用未批准的 FP/AdvSIMD 指令；加速实现须遵守既有寄存器隔离及 ABI，必要时在独立受信 EL0 密码角色实现。

A53 软件 PAN、BBM、ASID 复用、异常栈、寄存器、缓存和可靠停止保持原有 ARCH_A53 强制证据。QEMU 只能证明客体逻辑，不代表真实微架构或时序安全。密码硬件/软件后端分别通过算法向量、静态分支/访存审查、平台计量和独立判定。

原型保持 A53 软件 PAN、EL1 普通 FP/AdvSIMD 禁令、VirtIO 协商白名单和寄存器强制基线。其他硬件后端不是本版默认已实现能力；AES/SHA等加速仅在受信EL0/合规后端按现有指令与寄存器隔离契约启用。IOMMU缺失时不得宣称恶意DMA隔离；PAC/BTI等如纳入须独立版本化证据。不因加速放宽常量时间、权限、密钥隔离或可靠停止。

#### 13.13.1 硬件加速与公共热路径干扰计量

A53原型仍执行现行软件PAN及TTBR1临时映射，不能跳过用户地址权限/代际/页固定。copyin在受保护副本上一次解析；copyout按固定pin和实际容量，结果失败查询原键；只对已定义只读向量白名单批处理，每项独立核验。不将用户可写页当成稳定输入，不用新硬件特性作为未证授权。

对支持安全等效后端的平台，HAL独立登记硬件/软件路径、寄存器自检、异常重入、屏障、DMA停机及密码向量；默认A53基线无变更。不得将恶意DMA隔离、实体缓存一致性或硬实时主张建立在QEMU通过之上。逐路径记录TTBR/ISB、临时窗建立/撤销、TLB ACK、拷贝字节、每核IRQ维护、密码CPU、缓存/带宽干扰和完整成功率，按§11.6.1判定。

## V0.30.3 平台能力、统一CPU身份与配置准入

本节为DRAFT设计契约；新增Schema、HAL后端和字节布局须G1冻结后才开放。HardwareCapabilities描述CPU身份/特性、拓扑、时钟、IRQ可路由集合、内存与设备；DeploymentProfile在已支持范围内给出实例数量、预算和边界。分别声明本地独立冷启动、控制面启动接入及运行期热接入/热断开能力；只支持启动时选择的后端不得伪称支持热切换。探测能力不授予权限，配置数值不创造物理资源。变化分别由topology_epoch、config_epoch及对象generation标识，不能借用controller_epoch或把cpu_id当授权。

CPU数量N、逻辑分片S及资源域G分别登记；CPU ID可稀疏、非零起始。CPU对象必须经过预留元数据/栈/完成与恢复额度、自检和原子发布。热移除先drain、停止新派发、取得可信停止和相关引用证明，再退休；未证停止不按超时当作容量已释放。单核与多核使用同一角色/能力模型，容量不足按准入规则拒绝，不能要求每个逻辑域占一颗核。

CPU0只是一种参考命名，实际启动CPU的opaque ID可不为0。任何CPU在满足任务ISA/ABI、代码发布代际ACK、时钟/保护机制、设备安全亲和及健康状态后都可承载普通业务。可选亲和仅约束某任务的合法放置，不能创建控制/业务核分类、授予权限或免除计账。

## V0.30.3 调度安全点与虚拟化边界

统一调度不意味着每条内核指令均可抢占。硬IRQ入口、IRQ-off临界区、每CPU scratch/fixmap、页表提交和已声明不可迁临界区保持有界且禁止阻塞/迁移；退出临界区后才能调度。可延后软IRQ、定时器回调、完成工作与控制服务作为有预算的可调度工作共享CPU池，不同步等待模型。线程迁移不能携带源CPU栈或临时窗口。

裸机pCPU与Guest vCPU必须使用不同拓扑/容量解释。Guest原生运行CyxiaOS，不需宿主进程代理；vCPU并不保证一对一pCPU、独占物理核心、固定SMT/NUMA或固定宿主运行时。Hypervisor可报告steal、暂停与路由能力，缺失时标UNKNOWN，不填零伪造保证；不能把Guest吞吐或CPU时间当宿主实时保证。

SMT共调度、缓存/内存带宽干扰、代码同步与DMA隔离按实际平台验证。无IOMMU/SMMU等有效证明不得声称恶意DMA隔离或开放直通。统一CPU池不绕过特性/代码ACK/设备亲和限制，也不把这些临时执行条件解释成固定核角色。

待验收：单核、多核、稀疏ID、非零引导ID、热增减、旧代际、代码ACK缺失、vCPU暂停/steal与IRQ受限场景；核验入口状态、资源守恒及可靠停止。当前未执行新增测试，不形成运行PASS。

## V0.30.3 控制面可选接入的启动与平台契约

control_plane.enabled 是受保护部署配置的接入意图，未配置默认 true，显式 false 跨重启保持；配置缺损、签核失败或恢复未知不能被解释为重新采用 true。DETACHED/ATTACHING/ATTACHED/DETACHING 仅是 SAD-00 §14.4 配置事务的接入观察态，不另设提交协议。false 必须支持底座不装载、不启动可选控制面包仍可冷启动并持续受理新业务；这一能力不由 AI_DISABLED 自动证明。

本地底座持有启动规则、资源与能力权威、可信审计、完成与恢复，并提供自身可用的配置/状态入口。接入管理入口不能由待关闭控制面唯一提供，底座所需程序包与配置不能依赖控制面目录或首次RPC下载。受保护清单分别登记必需底座包和可选控制面包；缺可选包时报告接入不可用，不伪造已连接，也不撤销已合法启动的本地服务。 签名启动目录和装载器须使用同一包分类：所有实际装载的包仍按原签名、完整性与能力规则验证；OFF镜像不得因不含可选包而被拒绝，也不得借可选包缺失豁免必需底座包的校验。

ATTACH 经本机受保护接口建立作用域和当前会话，在允许提案进入前核对真实能力、当前配置、对象与代际、完整本地账本及在途义务；实际本地状态为准，不能用控制面缓存覆盖底座。CPU位置不参与接入授权；无控制核或专用接入核。所有接入准备、同步、重试和退出工作须在有限配置预算内计量，恢复资源不依赖接入成功。

仅有冷启动开关的实现，对不支持的在线变更返回明确不支持及实际状态，不用重启计账或临时断开伪装热切换。接口版本、接入会话绑定、持久化与崩溃恢复字节契约须 G1 冻结；尚未实现的能力保持拒绝，测试为 NOT_RUN。HAL不因接入开关改变CPU资格、IRQ/时钟或设备停止证明。

验收保留全部原平台/启动证明，并补充：无控制面包且显式false冷启动后创建新任务、文件与认证连接；默认true但接入不可用时本地持续服务；显式false重启保持；损坏配置不自动接入；单CPU/稀疏ID/Guest暂停下开启与关闭；不支持热切换时明确拒绝。记录实际镜像/包/配置及能力身份，未运行不记通过。 冷OFF必须实际移除可选程序包及模型后执行，确认本地规则、Controller/Publisher、审计和完成入口存在并可处理新请求。分别登记签名原生组合、诊断组合及各ISA的实际结果，不能继承另一组合的通过记录。

## V0.30.3 原生启动组合与共享状态迁移

平台能力与CPU资格必须接入最终启动和业务派发路径，覆盖编译特性、签名目录、加载器、授权门、运行队列及worker。平台参考核数与数组上限属于有限实现能力；任何合格CPU，包括引导CPU，都能按同一主体权限承载业务。缺少该接线的组合如实声明尚不满足本版统一调度，不通过选择无签名路径掩盖限制。

历史上依赖CPU0单写者的持久保管、恢复工作区和其他共享可写状态，先确定真实逻辑所有者、短临界区、引用与故障接管协议，再开放并行派发。每CPU栈、scratch和fixmap仍受实际执行CPU与不可迁区间约束。删除核号检查不得先于状态所有权、异常/页表、停止证明及计费迁移；修改后的准确组合按F02/F12和F15对应条款复审。

## V0.30.3 本地启动组合与 CDCF 平台契约（V0.30.3整合，机器契约待冻结）

本地启动组合先建立原生HAL、内存/中断/计时、任务/能力/账本、独立完成和恢复供给，随后按受保护本地规则开放已声明设备及业务；必要 Controller/Publisher/监督审计不属于可选包。OFF镜像不加载可选控制面/模型仍可冷启动并处理新合法驱动请求，须用实际装载清单和原生完成验证；不增专用CPU。现有签名/诊断组合及§13.2/13.13真实平台门保持。

HAL提供经验证的总线类型/枚举身份、真实MMIO资源、IRQ路由、DMA地址位宽/缓存一致性、映射/复位/隔离组和支持的后端能力；DTB、ACPI、PCIe等仅在实现声明时接受，不能从驱动请求或模型推定。新的 IOMMU/SMMU、IRQ remap、设备直通能力逐项证明，REF-A53-QEMU-4不宣称支持。设备驱动来源/实例语义由F08 §8.11A定义；平台后端负责真实事实、屏障及硬件安全等效。Rust/no_std及既有实际ISA构建和指令/unsafe审计门保持；默认不引入C/FFI，例外需独立决策。驱动清单绑定实际包/固件散列、上游修订、许可、工具链、依赖闭包与后端支持矩阵；不开放任意动态ELF/.ko。引导关键设备继续已验证原生后端，CDCF能力不可用不阻塞既有合法启动组合。新能力未冻结默认关闭。参见CDCF-T01–04/T16/T19及V302-DB06。

## V0.30.3 CDCF 执行模型与平台声明（审核修订，Proposed）

本节落实 V303-CORE01/04/07。驱动来源模式、运行保护域、所用执行栈及已验证硬件能力分别登记；Rust 原生构建或源码移植不改变 EL1 每CPU执行/IRQ/应急栈的既有约束。EL1 可睡眠逻辑必须在等待之前把继续执行所需的有限状态、持有引用、原请求键及预算归因保存到已计账对象，释放不可跨调度的临时窗口和内核调用栈，再返回安全调度点；恢复时重验对象/权限/配置及取消门。不得将源CPU栈、fixmap、scratch或裸per-CPU指针作为移植驱动的跨等待状态。

允许的执行模型须在 DriverProfile/LinuxCompatProfile 中显式列出并由 F02/F08 共同准入。无法保留上游返回值、取消、内存序和生命周期语义的API不进入兼容白名单；需要新的每任务内核栈、C/FFI或EL0设备代理时分别提出独立决策，在批准及完整契约前保持关闭。现有可信启动设备仍按原后端工作，不能由兼容组件缺席阻断合法冷OFF组合。

平台支持记录必须同时给出实际ISA/ABI、可信后端、设备修订、IRQ触发/屏蔽/重验方式、缓存一致性、DMA地址与隔离组、停止证明和证据类别。QEMU逻辑事件及软件影子表不构成实体DMA、总线顺序或恶意设备隔离证明。验证沿用 STATIC_EL1、ARCH_A53 及 CDCF-T02/03/09/10/19 的适用要求；本次仅形成设计修订，运行状态 NOT_RUN。

## Linux 应用兼容纳入（LAC）

本增补属于 V0.30.3 主包整合修订 linux-app-integration-r1，技术选择仍为 Proposed，新增运行 NOT_RUN。与旧段落的关系按下列原生配置/兼容配置边界解释。

平台提供准确 ISA、端序、页大小、异常上下文和硬件特征报告，供受保护 ABI 选择、ELF 装载、auxv/HWCAP 与信号返回使用。报告只能描述已实现并验证的能力；ELF 标签、CPU 编号或用户可写字段不授予权限。

AArch64 与 x86-64 各自绑定入口寄存器、结构布局、TLS/FP/信号上下文及平台 Profile。公共前端复用不等于跨 ISA 执行，也不继承另一平台 PASS。必要上下文和原生回归证据在对应实现阶段退出或启用前取得。

设计来源：[Linux 应用兼容专章](../01_总体架构设计.md#lac) §5、§6、§7、§8.2、§18；需求 LA-R01、LA-R02、LA-R04、LA-R08；对应候选测试 LA-T01、LA-T02、LA-T04、LA-T13、LA-T18、LA-T19。输入冻结、原型和退出条件分别按专章 §19.2 与本版 F15 执行，不能由文档纳入自动启用能力。


## 浏览器移植纳入（BROWSER）

本增补属于 V0.30.3 主包整合修订 browser-port-integration-r1。浏览器专章修订 0.2；技术选择与新增契约 Proposed，具体配置 UNBOUND，运行 NOT_RUN。

浏览器必须绑定实际 ISA、HAL 修订、用户 VA 位宽/区间、页大小、加载规则和平台特征。REF-A53-QEMU-4 的 39-bit EL0 总 VA 为 512 GiB，既有匿名候选窗跨度 192 GiB；这一参考布局不泛化到其他后端。是否容纳 V8 sandbox/cage/code range、guard、对齐以及其余映射，须按完整包含/不相交布局证明，不能只比较单个预留数字。

浏览器 JIT 发布消费本册已有原生协议。REF-A53 路线保持 UCI 限制及 CTR_EL0 受限只读模拟；按 DC CVAU/CIVAC、IC IALLUIS、RW 别名撤销、必要 TLB 处理和目标 CPU ISB/ACK 完成发布。应用层写入 scope、单次 mprotect 或 FlushICache 调用不构成这些完成证据。

正常 JIT 必须覆盖首次生成、后续 patch/优化/去优化/重定位、GC 退休，以及构建启用的 Wasm lazy/tier-up/并发 patch。新代际在发布确认前不可执行；缺 ACK 或退出后按真实停止与引用证据收尾。QEMU 流程证据与实体缓存/发布证据分开，迁核与 CPU 集合变化不得丢失发布约束。

设计来源：[浏览器移植专章](../01_总体架构设计.md#browser) §5.3.1、§5.3.2、§6.1、§7.1；需求 BR-17、BR-18、BR-22、BR-26；候选测试 BP-T17、BP-T18、BP-T22、BP-T26。具体输入、判据和证据依赖见[验证计划](../verification/browser/verification_plan.json)，变更追溯见[合入记录](../../../archive/design/README.md#member-e79bc5e9310b)。

## 实时配置的跨册约束

平台须为抢占点、IRQ/IPI、缓存与 TLB 维护、固件停顿和核间计时偏差提供可复验上界。CPU 恢复上线须重新核对时基及执行资格，单次测量不得充当整个配置的最坏值。

详见[实时需求](../03_需求与验收追溯矩阵.md#rt-4)与[取证计划](../03_需求与验收追溯矩阵.md#rt-matrix)。

## 浏览器平台边界与随机化

普通任务不继承浏览器 VM 或 FILE 预算。平台报告页大小、合法选址区间、对齐、排除范围与随机源有效期。非固定区域至少要有两个可用位置，有限尝试耗尽即拒绝。固定库和 [V8 外层窗口](F03_内存管理与地址空间.md#browser-vm)单独列出。RFA-R01 在单槽条件下继续开放。实体 A53 仍需补独立的缓存、TLB 与执行发布证据。
