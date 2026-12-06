# CyxiaOS 设备驱动中断与IO

V0.30.2　F08　功能设计规范

V0.30.2 attachment-r2　DRAFT　G1 NOT_READY　G4-QEMU/G5-ARCH NOT_RUN　日期 2026-12-05

职责与范围：D06/D09/D11，设备队列、DMA、GIC 路由、完成证据与 SEC-D。

原条款定位：8.6、8.9、8.11；安5（SEC-D01–14）。架构寄存器/向量见 F01 §2.2.1。

引用约定：主§、安§与既有测试 ID 保留为稳定定位键；本版修订核角色、容量与相关契约。跨册引用按文档索引定位。文档状态为 DRAFT，设计定义、机器契约冻结及运行验收分别记录。

共同基线：SAD-00 总体架构设计。关联阅读（非新增运行依赖）：F01 原生启动与平台HAL；F03 内存管理与地址空间；F04 系统调用与IPC；F05 文件系统与持久事务；F07 原生网络与认证隔离；F12 并发机制与分片资源账本；F13 统一安全底座与审计；F14 诊断故障恢复与安全执行；F15 验证验收与工程交付。

下文保留有效的原编号与安全语义，逐处修订固定核归属及实例容量。REF-A53-QEMU-4仅为可复现实验参考部署；LEGACY-V0301-WIRE仅标识旧冻结封包的解析约束，不保留旧控制核/业务核语义。其他部署必须经过能力、配置与准入核验。

### 8.6 中断与异常 D06

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | 可迁IRQ速率、处理p99、获授权CPU集合的IRQ时间和可迁能力按硬件、统计窗及配置版本采集；不再计算“业务核平均”。REF-A53-QEMU-4的旧H为100000/100000/1000/1；新特征按F11独立登记。 |
| AI 建议 / 编码 | action_kind=1选择真实IRQ可路由集合与健康、非draining、已通过平台安全检查CPU集合的交集，不按控制/业务分类排除CPU0。通用目标采用CpuRef与generation；irq_target_cpu:u16仅用于LEGACY-V0301-WIRE可无损表示的兼容档。候选绑定IRQ对象、route_generation、topology_epoch、配置和资源版本，应用前重新核验；未冻结的新目标表示默认关闭。 |
| 执行 / 生效点 | 本地执行器先屏蔽源并在不持跨模块锁时同步在途IRQ处理，再在路由提交门重验desired、IRQ/CPU代际、实际硬件路由能力及目标健康/非draining状态，完成真实路由写入与读回后开放。CPU0无普通IRQ禁令；硬件PPI/固定路由仍按能力处理。DRAIN阻止新增路由，迁移前对账旧IRQ/DMA和完成责任，真实处理CPU由轨迹记录。可选控制面仅通过有效接入提供提案，路由准入、实际提交和回执不依赖该接入的存活。 |
| 硬约束 / 归属 | 计时器、IPI、关键异常和看门狗不得被该动作迁移/合并。路由操作能力不支持时拒绝；不能仅改软件亲和字段算成功。 |
| 反馈 / 验收 | 在具备路由能力的多CPU配置下观察SPI实际处理CPU变化，覆盖CPU0、其他CPU和稀疏ID；同时注入IPI/计时器，核验无丢完成、无错误授权和计费。单核/不支持迁移的后端验证合法拒绝与本地进度，不伪造迁路由成功。 |
| 基线 / 失败行为 | SAFE_EXEC依据冻结的确定性路由规则，在实际IRQ_ALLOWED、健康和非draining交集中选择合法目标；规则不保留控制核排除位，也不盲目恢复失效启动目标。无目标或迁路由超时保持屏蔽并对账；未获停止/隔离证明前保留设备、页和在途义务。可选affinity受硬件与安全条件约束，不赋予核心类型。控制面脱离本身不要求进入SAFE_EXEC或重新路由；本地规则维持合法现状，只有真实故障或不合法状态才触发相应收紧。 |

### 8.9 输入输出 管理 D09

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | 请求队列、完成p99、后台字节比例和设备忙比例按实际已准入队列容量及统计窗采集。REF-A53-QEMU-4旧H为256/1000000/1000/1000；新特征范围由Schema明确，模型截幅不替代真实容量校验。 |
| AI 建议 / 编码 | REF-A53-QEMU-4的已登记动作候选：action_kind=1：background_share_permille:u16∈{100,250,500,750}，仅影响非紧急后台 I/O 的可用发送份额。 |
| 执行 / 生效点 | 普通发送额度Q与窗口W_io由DeploymentProfile在设备/内存/完成及恢复能力内准入；后台最多floor(Q×share/1000)，前台至少保留其余普通份额。仅另一类无可发送请求时按规则借用空闲份额并单列计量。REF-A53-QEMU-4为4MiB/100ms。紧急fsync/恢复具有已预留独立进度，不与普通分母重复计费。 |
| 硬约束 / 归属 | 事务依赖和 FLUSH 顺序不可重排；fsync/恢复先完成其约定义务。硬件队列吞吐不足时报告服务退化，不伪造带宽保证。 |
| 反馈 / 验收 | 后台吞吐与同步写并发：观察发送字节比例及队列轨迹；flush 前后依赖记录完整，fsync 成功条件不变。 |
| 基线 / 失败行为 | 规则基线由本地合法配置选择，REF-A53-QEMU-4为250；DETACHED下新的合法I/O和必要完成仍独立推进。未知结果保持占用直至实际完成或可靠设备复位，不因窗口更新、接入关闭或重新接入释放或重复授额。 |

### 8.11 设备与驱动管理 D11

| 要素 | 必须实现的内容 |
| --- | --- |
| 观测 / 输入 | 待提交通知、设备错误、在途描述符和通知速率按真实队列与授权范围计量；REF-A53-QEMU-4旧H为256/100/256/100000，其他部署使用已登记观测版本。 |
| AI 建议 / 编码 | REF-A53-QEMU-4候选示例：action_kind=1：virtio_notify_batch:u8∈{1,2,4,8}；仅控制软件合并 doorbell，不修改设备协商后的硬件队列大小。 |
| 执行 / 生效点 | 策略目标为单个VirtIO设备，分别作用于该设备各条已协商split virtqueue；virtio_notify_batch计数完整描述符链，不能跨队列拼批。在驱动私有待提交队列聚合后，统一发布descriptor/avail、执行屏障并按VirtIO规则判断通知，不能压住协议要求的通知。孤立请求、同步请求或从本批首项入队起已准入通知期限到达时（REF-A53-QEMU-4为50μs）发布当前批次。新档位只用于下一批；控制面脱离不撤回已发布avail或通知义务，本地通知期限与完成工作继续独立推进。[2] |
| 硬约束 / 归属 | 队列采用已协商split ring；私有待提交和设备在途链均持有并计账其DMA页、描述符及完成额度。实现不得依赖未协商的通知扩展，不得因不足一批使请求永久停留；改档/到期不释放尚在私有队列或设备中的引用。 |
| 反馈 / 验收 | 分别对block、net、rng的可用virtqueue测试单请求、批请求及batch中途改档；核对描述符链数量、avail发布、实际MMIO notify次数和本部署聚合期限（参考50μs），一个孤立请求也必须完成。无跨队列拼批，所有DMA引用在完成或可靠复位后回收。 SAFE_OVERRIDE期间硬门立即通知单独核验，不虚记APPLIED；正常期才核对批准批量。 |
| 基线 / 失败行为 | REF-A53-QEMU-4的规则基线批量为1；其他部署由本地已登记允许值、设备能力与维护预算确定。控制面关闭时保留合法批量并按本地规则处理后续批次，不以等待重连压住孤立请求。设备错误时停止新提交，先完成或可靠复位后释放在途引用。 |

## 安5 设备安全（SEC-D）

负责人角色：HAL/中断/VirtIO 驱动工作组　|　原文定位：主§1.1、主§2.1、主§3.1、主§3.3、主§8.6、主§8.9、主§8.11、A04/E03/E04

### 目标与不适用范围

保护 MMIO/IRQ/DMA/描述符队列的访问权限与生命周期，避免未授权设备操作、设备完成伪造和超时后释放未完成资源。

EL1 PL011、VirtIO-MMIO block/net/rng、GICv2及split virtqueue；不引入设备直通、不声称防御恶意DMA或物理设备攻击。

### 威胁输入与安全拒绝条件

EL0直接触摸MMIO或伪造设备完成

畸形DTB产生越界MMIO/IRQ注册

描述符链越界、重复释放、页映射复用

设备超时被当成已经取消，DMA仍写旧页

IRQ迁移/热移除时迟到完成到达已draining、失效或不具硬件路由资格CPU

block FLUSH 不受支持却错误报告持久成功

### 受保护对象与最小数据结构

| 对象 | 字段/约束 | 权威来源及生存边界 |
| --- | --- | --- |
| DeviceIdentity（EL1） | device_id、device_generation、MMIO范围、IRQ_ID、feature_mask、owner_role | 由经边界校验的DTB和协商结果登记，EL0无原始MMIO capability |
| QueueLease（EL1） | virtqueue_id、queue_generation、descriptor_ids、dma_pages、submit_id、completion_credit | descriptor、pin、credit 同组预占，未终结不得二次授出 |
| IrqRoute（EL1） | IRQ对象引用、route_generation、目标CpuRef及generation、inflight、masked、topology_epoch；cpu_id只定位，不带授权语义 | 目标必须位于硬件IRQ_ALLOWED与健康/非draining合法集合的交集；固定PPI、timer、IPI、watchdog按各自HAL协议，不由D06擅迁 |
| ResetProof（EL1） | device_generation、queue_generation、reset_status、observed_quiesce、completion_reconcile | 仅有可靠停机/复位证据才解除残留DMA页及设备引用 |

### 对象状态机与线性化边界

| 状态转换 | 确定性前提 / 发布点 | 失败与对账 |
| --- | --- | --- |
| DISCOVERED → VERIFIED | 验证DTB长度、MMIO区间、IRQ和设备身份；确认必要特性和FLUSH | 非法平台描述不能开放普通服务 |
| VERIFIED → ACTIVE | 协商split ring、固定队列边界；预占描述符/缓冲/pin/完成credit | 用户无法直接写avail或设备寄存器 |
| ACTIVE → DRAINING | 设备或路由改变前停新提交；等待已有完成/迁出，不持跨模块锁 | 超时进入UNKNOWN，不先清pin |
| DRAINING → QUIESCED/RESETTING | 核验inflight真实为零或可靠复位程序完成 | 仅CPU静默不等于设备DMA已停止 |
| RESETTING → ACTIVE/ISOLATED | 递增device/queue代际、对账旧提交；成功后合法恢复 | 无可靠证明保持隔离，拒绝新准入 |
| ACTIVE → COMPLETE | 中断仅写预分配完成事件；底半部验证完整submit_id/queue_gen并提交回执 | 伪旧完成不得释放或重复计账 |

### 核心处理流程（可直接转为实现任务）

1. 启动在EL1验证DTB保留区、PL011/VirtIO-MMIO地址/IRQ、CPU启动方法和内存边界；MMIO只映射给驱动内核，不向普通EL0任务授权。

2. 设备提交时一并预留描述符、DMA页pin、I/O额度与完成credit；验证链长度、方向、地址与登记页所属关系，禁止指向内核/控制池/未知页。

3. descriptor/avail发布后执行架构屏障，再按协商VirtIO规则决定MMIO通知；D11批量和期限来自已授权部署配置，不能延迟协议要求、孤立/同步请求或实际到期工作。参考批量1/2/4/8及50μs仅适用REF-A53-QEMU-4。

4. 硬IRQ在有界不可阻塞上下文仅确认并投递已预留事件；可延后软IRQ/驱动底半部按预算在统一CPU池执行，凭submit_id及generation核验完成。重复、伪造或旧代际事件不释放资源；完成归因沿原队列/资源域，不随当前CPU变化。

5. D06先屏蔽并确认在途处理，重验topology_epoch、CPU/路由代际和真实设备能力，仅把可迁IRQ提交到合法CPU；任一合格CPU包含CPU0都可成为普通目标，计时器/IPI按各自协议处理。

6. block在原生驱动内核验FLUSH已协商且实际完成；持久性真值仍由文件日志的两次FLUSH与提交链决定，普通设备超时不得宣称成功。

### 并发交错 / 锁与资源安全

DRAIN与virtqueue新增提交竞争：同一draining门+资源/核心代际先决，不产生迟到新队列所有权。

网络/文件各自队列执行完成中同时触发reset：保存每个submit_id结果，任何UNKNOWN维持DMA pin。

CPU热插拔、任务迁移与IRQ路由并行：无C/B核心归属检查；每次发布仍核验健康、硬件目标集合和对象代际。缺可靠ACK时不释放源引用、不复用DMA页，也不把修改软件affinity当作硬件已迁移。

D11通知批次改变与待提交队列：档位仅下批生效，不能撤回已经发布的avail/notify义务。

I/O排队、普通/控制/恢复完成队列、元数据和进度储备由HardwareCapabilities与DeploymentProfile联合准入，实占不超过已分配物理资源。REF-A53-QEMU-4的256排队、各64完成槽、batch≤8与50μs为参考取值；批处理不能新造硬件队列容量或借用未归还恢复额度。

降级与失败路径：设备错误停止新提交，完成/可靠复位之前保留DMA页和描述符；无FLUSH拒绝可写持久配置；恶意设备DMA仍超出V0.19安全保证，验收不得误报。

### 实现产物与接口责任

device_registry.rs：DTB/设备身份和MMIO边界

virtqueue_lifetime.rs：描述符链、pin和credit所有权

irq_route_guard.rs：中断迁移门、路由代际与ACK

device_reconcile.rs：可靠复位证据和UNKNOWN对账；device_security_tests.rs

### 验收测试：SEC-D01～14（14项）

### SEC-D 实施契约

REF-A53-QEMU-4可复现实验配置（不是架构核数/内存/磁盘上限）：QEMU启动清单固定版本化virt、cortex-a53、-smp 4、-m 1G、gic-version=2,secure=off,virtualization=off、-global virtio-mmio.force-legacy=false、独占512MiB块镜像、隔离二层net、可信rng；记录实际完整argv/二进制/DTB散列。VirtIO特性唯一白名单：公共bit32 VERSION_1必选；block bit9 FLUSH必选；net bit5 MAC必选（核验冻结MAC）；rng仅VERSION_1。其余位不协商，尤其INDIRECT_DESC/PACKED/EVENT_IDX及所有卸载。FEATURES_OK回读失败拒绝启动设备；配置generation稳定读取，容量漂移停止新提交并对账。

所有交给设备读取的 VirtIO 头、短帧填充、发送缓冲从有效字节到提供的描述符末端全部显式初始化，不得把其他任务数据残留给网卡；used ring 的 index/id/len 实测边界必须校验，设备只能以已初始化长度供上层解析。

符合协议的 DeviceStatus 写0后读回0是本原型可靠复位重要证据，但必须结合设备/队列代际、DMA 所有权和未确认操作隔离；它不证明恶意设备 DMA 安全，也不证明块数据持久。SMP fail-stop 尝试关闭新 VirtIO DMA 并在有界期限确认，不能确认时保留 pin 并报告 UNKNOWN。EL1 驱动列入 TCB，遵守 unsafe 审计与设备输入 fuzz。

| 测试ID | 故障/并发输入 | 必须观察到的结果 | 原文回归 |
| --- | --- | --- | --- |
| SEC-D01 | 普通 EL0 伪造 MMIO/IRQ/设备服务权限 | 访问拒绝、无设备副作用 | H01 |
| SEC-D02 | 畸形DTB/MMIO重叠或IRQ无效 | 启动校验拒绝，不进入普通设备服务 | A01 |
| SEC-D03 | 描述符链越界、旧submit_id或重复完成 | 拒绝且pin/credit不二次释放 | E04 |
| SEC-D04 | I/O超时与设备仍访问DMA页 | 页保留至可靠设备停止或真实完成 | A06 |
| SEC-D05 | 设备fault/reset与文件fsync并发 | UNKNOWN无成功ACK；双超级块与提交链可证时按A10恢复，否则RECOVERY_REQUIRED/EIO，设备复位不构成持久成功证明。 | A10 |
| SEC-D06 | DRAIN中IRQ迁移并出现迟到中断 | 无新路由到draining/suspect/offline/无硬件资格CPU；可用CPU0可正常承接业务IRQ；迟到完成仍按原代际对账 | A04/E03 |
| SEC-D07 | 通知batch中途变档及孤立请求 | 新档位下批生效；孤立请求在本部署通知期限内提交，参考配置保留50μs用例；已受理义务不因改档取消 | 主§8.11 |
| SEC-D08 | block设备不支持FLUSH却请求可写mount | 拒绝可写配置，无法假冒持久性 | 主§9.3 |
| SEC-D09 | used.idx 跳跃>qsize、未提交 used.id、used.len 越过可写字节数 | 设备完成拒绝/隔离；无释放 pin 或解析未初始化 Rx 数据 | VirtIO 1.2 / Judge-D |
| SEC-D10 | 普通SPI在本部署风暴阈值前后、特殊ID及任意CPU热移除；REF-A53-QEMU-4保留999/1000次每100ms边界 | 达到已冻结无进展阈值后屏蔽，满足配置安静期及设备/路由证明后恢复；参考安静期1000ms。特殊ID按后端处理，不错误EOI | 主§8.6 / A04 |
| SEC-D11 | virtio-rng 全零/重复块、无法重新建立熵可信度 | 停止新认证/CSPRNG 重播/身份生成；本地既有完成和恢复继续 | 主§2.4 / Judge-D |
| SEC-D12 | REF-A53-QEMU-4固定argv、已登记后端逐位特性白名单及FEATURES_OK失败 | 只协商登记bit；不接受旧MMIO/卸载；失败停止设备准入 | SEC-D / 主§13 |
| SEC-D13 | 短帧/virtio-net header/发送填充残留随机填充压力 | DMA 读范围全部已初始化并按线长显式清零，无旧对象数据外泄 | SEC-D / 主§13 |
| SEC-D14 | 容量漂移、同时致命异常、CPU/DMA无ACK、复位超时 | 一次停机协议只有合法协调实例；等待受本部署恢复期限约束，参考CPU/每设备100ms。UNKNOWN不释放pin，不伪造FLUSH；不要求固定控制CPU | SEC-D / 主§13 |

本版VirtIO-MMIO后端核验Magic=0x74726976、Version=2、登记DeviceID及特性白名单；FEATURES_OK读回后才建受支持split ring，未协商扩展拒绝。block容量必须与本次卷清单/格式支持一致，512MiB仅为REF-A53-QEMU-4参考介质；FLUSH仍是该持久契约的前提。PL011本后端仅TX输出，其他功能须独立登记。

每次 used.idx 变化按 16 位模运算计算前进量，必须 0≤advance≤queue_size 且与真实 inflight 关系一致；逐 used.id 验证其是尚在途的 head 描述符、submit_id/queue_generation 匹配、used.len≤设备可写描述符合计字节数。驱动只解析/暴露前 used.len 字节，设备即使可能写更多也不可把额外字节当作已初始化；越界或重复 used 进入设备故障/隔离，不释放未知 pin。

DEC-03 可靠复位证明：受限于符合 VirtIO 1.2 协议的 QEMU virtio-mmio 设备，先停新提交并冻结 queue_generation，向 DeviceStatus 写 0，经过规定内存屏障后回读 DeviceStatus=0，并验证 QueueReady/队列可用状态复位及旧队列代际不再发布；在这个协议前提下才能登记 ResetProof 并解除旧 DMA pin。此不证明恶意硬件 DMA 隔离，更不证明历史 block I/O 已持久提交；文件事务仍按 redo/FLUSH 证据处理。

ResetProof v1 为 EL1 内部 64B 小端证据：0 magic:u32=0x43595250、4 version:u16=1、6 length:u16=64、8 boot_epoch:u64、16 device_id:u32、20 queue_id:u16、22 flags:u16=0、24 old_device_generation:u64、32 old_queue_generation:u64、40 reset_seq:u64、48 observed_status:u32=0、52 observed_queue_ready:u32=0、56 observed_local_ns:u64。证据必须来自真实 MMIO 读回和已锁定的队列映射/屏障轨迹，不允许驱动自报布尔值替代；重复 reset_seq 返回同一结果，未知旧写入结果继续 UNKNOWN。

IRQ风暴检测按SecurityProfile与DeploymentProfile已冻结的无进展窗口、阈值和安静期执行；REF-A53-QEMU-4为100ms/1000次/1000ms。恢复必须核验设备、队列和路由代际，不能由AI放宽安全门。GICv2参考后端按secure=off核验FIQEn及特殊ID1020..1023规则；其他控制器按独立能力契约处理。Timer/IPI/关键异常不参与可选限流。RNG32B全零/相邻重复只作故障侦测，失败停新熵授权。

### SEC-D / V0.30.1 队列与DMA资源分片

各登记队列按合法描述符、完成credit和DMA引用局部执行；可靠复位、队列迁移和IRQ路由仍走确定性慢路径。绝不以超时释放、跨队列重复授出或用普通额度侵占恢复；IOMMU能力另证。 新增实施细化及复审判据按主§11.8相关V301追溯，不替代原SEC测试。

## V0.30.2 IRQ、完成工作与可扩展设备资源

本节新增对象布局为DRAFT。硬IRQ不可任意调度、阻塞或迁移；它在当前实际投递CPU执行有界确认和事件入队。可延后软IRQ、完成、恢复和设备服务工作由统一调度器按保护预算及真实资源域执行，不固定某核。系统维护/中断计费与任务计费去重，不能把CPU0上的普通IRQ免单。

硬件IRQ路由集合、PPI/SGI语义、设备队列大小及虚拟化限制是HardwareCapabilities事实；配置与AI不能扩大。Guest vCPU可接收虚拟中断但不意味着控制物理中断亲和；实际不支持路由变化时E_UNSUPPORTED并保持可证明状态。

队列、描述符、DMA pin、完成槽和恢复元数据按对象ID+generation及唯一分片账本登记。运行时增容先预留真实内存与清理进度，再发布新配置；缩容先关新提交并等待/转移可证明义务。协议固定宽度与队列最大表示不可由配置直接突破；新后端/表示须升版验收。

所有CPU均可承载普通设备服务，但设备、ISA、安全和NUMA亲和仍限制具体放置。无IOMMU证明不开放设备直通，不把软件pin或某CPU隔离当恶意DMA防护。当前为设计修订，扩容、虚拟化和迁路由新场景尚未运行测试。

## 控制面脱离时的设备进度与真实完成

IRQ、驱动队列、DMA账本、完成credit、ResetProof与恢复入口属于本地运行底座。control_plane.enabled=false的冷启动不加载可选控制面时，仍须按实际设备能力完成枚举、队列协商、新合法I/O、通知、完成及必要恢复；不通过空壳控制面RPC维持这些机制。

脱离在本地控制提案受理门生效后，该旧绑定发起的新D06/D09/D11提案、可选试验及遥测订阅不得再受理；已受理路由变更、描述符、FLUSH依赖和完成报告由原本地权威按原对象/请求键对账。DETACHED不证明设备停止、DMA已完成或页已可释放，控制面ACK也不能替代真实设备完成与隔离证明。

重新接入依据本地真实队列/路由/设备代际、当前配置及未决完成重建视图，不重新发送旧avail或重复执行路由写入。配置、会话身份与对象代际各有语义，不因接入切换重置owner或消费。CPU0及其他合格CPU的设备服务资格保持不变；不借接入开关宣称IOMMU、设备直通或VM host能力已经支持。

验收覆盖冷DETACHED、孤立I/O、正在改路由/发布avail时脱离、控制面无响应、迟到回执、未知DMA及重接；保持全部SEC-D与硬件证明要求。未交付接入Schema及实际后端证据的场景标NOT_RUN，关闭开关不能作为放松FLUSH、DMA或复位证明的理由。
