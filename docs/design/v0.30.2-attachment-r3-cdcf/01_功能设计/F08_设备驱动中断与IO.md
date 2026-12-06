# CyxiaOS 设备驱动中断与IO

V0.30.2　F08　功能设计规范

V0.30.2 attachment-r3-cdcf　DRAFT　G1 NOT_READY　G4-QEMU/G5-ARCH NOT_RUN　日期 2026-12-06

本轮 attachment-r3-cdcf（候选）基于固定 r2 输入 adac91ffe23a9c2ad29f1f61cdf98f2d7fbf65b5，保留以下 r2 及历史条款与证据边界；新增确定性底座四路径和 CDCF 联动条款见本册末尾。历史“本次 attachment-r2”等描述仅指其原修订，当前发布属性以本封面及 SAD-00 §17 为准。新增机器契约未冻结，默认封闭；不宣称实现或运行验收。

职责与范围：D06/D09/D11，设备队列、DMA、GIC 路由、完成证据与 SEC-D；新增 CDCF 原生驱动及 Linux 源码兼容框架。

原条款定位：8.6、8.9、8.11；安5（SEC-D01–14）。新增 8.11A（CDCF）。架构寄存器/向量见 F01 §2.2.1。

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

## 8.11A CyxiaOS 原生驱动兼容框架 CDCF（attachment-r3 候选）

### 8.11A.1 目标、能力与不适用范围

CDCF（CyxiaOS Driver Compatibility Framework）统一 CyxiaOS 原生设备驱动和经批准的 Linux 源码移植驱动；不运行 Linux 宿主代理或嵌入完整 Linux 内核，不承诺 Linux syscall/驱动二进制 ABI，不直接加载 .ko。主契约归 F08；既有 DeviceIdentity、QueueLease、IrqRoute、ResetProof、D06/D09/D11、SEC-D01–14、块设备 FLUSH、网络初始化及安全语义保持。驱动框架不是独立安全专项或第16个AI域，不复制 F12/F13/F14 权威。

| 能力档 | 定义 | 当前边界 |
| --- | --- | --- |
| NATIVE | Rust 原生硬件驱动，调用 CDI | 保留当前已声明后端；新后端另验 |
| PORT_RUST | 按固定 Linux 源码修订及硬件规范移植为 Rust | 候选；逐驱动适配和验收 |
| LKC_SOURCE | 在固定支持 API 子集上复用源码语义并原生构建 | 候选；默认 Rust，不意味任意 C 可编译 |
| ISOLATED_EL0 | 独立地址空间服务，经受保护设备请求进入可信后端 | 新增接口/能力待冻结，默认关闭 |
| DIRECT_ISOLATED | 经独立验证的设备/IOMMU/中断隔离后才可按授权访问硬件 | 新增部署能力待批准及独立证明，默认关闭 |
| C_FFI / LINUX_KO / LINUX_KERNEL | C/FFI 例外；Linux 二进制模块；运行 Linux 内核 | C/FFI 未批准；后两者不采用 |

同一驱动的来源模式与运行保护域是独立维度。Rust 代码、EL0 隔离和 API 兼容均不是硬件安全证明。REF-A53-QEMU-4 仍仅声明 PL011 与 VirtIO-MMIO block/net/rng 等既有设备；PCIe、USB、I²C、SPI、NVMe、以太网、Wi-Fi、GPU、NPU、ISP、基带是候选总线/设备类，实际支持依独立后端及固件、协议栈和硬件证据。禁止通用声称 Linux 驱动全兼容。

### 8.11A.2 组件与权威归属

| 组件 | 功能 | 唯一权威/边界 |
| --- | --- | --- |
| CDI（CyxiaOS Driver Interface） | 版本化源码接口、设备类请求/回执 | F08；只表达操作，不授予资源 |
| LKC（Linux Kernel Compatibility） | 固定 Linux API 子集、数据与错误语义适配 | F08；无私有分配器、调度器、VFS、网络或权限真值 |
| 注册及绑定 | 枚举、匹配、设备功能唯一绑定、驱动实例登记 | F08 DeviceIdentity / DeviceBinding |
| 运行环境 | 驱动包、线程、回调和预算 | F01/F02/F04；真实主体、非 CPU 身份 |
| 设备执行门 | 寄存器操作、描述符、IRQ、DMA 与完成验证 | F08可信后端，F03页权威，F12配额，F13授权 |
| HAL/总线后端 | DTB/ACPI/PCIe等经登记的枚举、资源范围、硬件屏障 | F01；实际硬件能力为事实，非驱动自报 |
| 恢复、审计和遥测 | 原键对账、紧急隔离、复位证明、异步指标 | F08专业证明、F14恢复、F13审计、F11可选接入 |
| DPT（移植工具链） | 源码和许可锁定、依赖闭包、静态/差分测试 | 离线构建工具，不持运行时授权和验收发布权 |

逻辑数据流：应用/原生服务 → CDI 请求 → 原生驱动或 LKC 移植组件 → F08 局部设备执行门 → HAL/硬件；真实硬件完成沿已登记队列 → 本地核验 → 原键回执。权限和资源由各权威对象检查，F12/F13公共机制可被本地复用，不要求集中代理。仅策略变更和复杂准入经过相应本地慢路径。可选双脑通过受保护视图旁路采集和建议，不在这条业务路径上。

### 8.11A.3 注册、匹配、绑定与可信构建

启动或经批准热枚举由 HAL 获得经验证的设备总线类型、厂商/设备/子系统 ID、功能、硬件修订、DT compatible 或其他真实标识、资源区间及中断能力。稳定 device_id 与 device_generation 由受保护注册表生成，不能由裸地址/PCI BDF/CPU ID 推导授权。多功能设备的共享复位、总线控制和 DMA 隔离组作为依赖资源，不能仅按单功能解除物理隔离。

DriverManifest 绑定实际源修订、补丁/源码和二进制摘要、许可证及分发审查、构建工具/ISA/ABI、依赖闭包、设备/后端匹配条件、所需资源/操作与固件摘要、隔离档及证据；注册清单仅由现行受保护配置或已批准构建/离线配置权威登记。驱动不可自注册新权限或修改规则。驱动选择采用精确设备/修订匹配优先、登记允许的类别回退；候选集先按安全/能力/依赖/资源过滤，按冻结优先顺序及稳定 ID 破同分。歧义无法可靠消除即不绑定，AI 排分不构成绑定授权。相同设备功能只允许一个有效 control owner；共享只读观察和受保护队列委托不创建第二控制 owner。

准备时预留线程、地址空间、栈、设备功能/复位组租用、描述符、映射、I/O、完成/审计和恢复预算。绑定提交与撤销/设备失效/配置变更在同一权威门重验 holder、cap、祖先链、对象及硬件代际和影响集；成功 BOUND 尚未开放普通 I/O，完成初始化和真实特性协商后才 ACTIVE。引导关键设备继续原生可信后端；兼容驱动失败不自动替换必要启动、熵源和持久存储。

### 8.11A.4 统一接口和版本化对象

下列为语义草案，非可运行 Rust trait 或 wire。操作按实际保护域转换为函数或既有受保护 IPC/service_call 的独立版本子协议，保留已有19个系统调用号。F04 管传输、F13管权限，F08持对象和操作语义；不复用 LEGACY-V0301-WIRE 保留位或用默认 scope 补授权。

| 接口 | 输入/输出及约束 |
| --- | --- |
| discover / match | 可信设备描述 → 有界匹配候选；只读，不授予权限 |
| probe / bind / start | 已登记包、设备引用和准备资源 → 绑定/启动状态；实际 ACTIVE 前不开放普通 I/O |
| submit / cancel / query / ack | 冻结请求、完整键、缓冲引用与截止 → 受理/原结果/待证状态；取消不代表已无副作用，UNKNOWN不可退休 |
| on_event | 受保护完成队列事件 → 专业核验/登记；不在硬IRQ执行任意移植回调 |
| quiesce / reset / remove | 受保护恢复意图、实际影响集 → 停止/复位/解绑证据；驱动返回成功不是硬件证明 |

| 候选契约 | 最小语义字段及权威 |
| --- | --- |
| DriverManifest v1 | 包/来源/工具链/ABI/许可/固件/依赖/操作集和设备匹配；可信登记者 |
| DriverProfile v1 | 已准入 scope、支持档、资源、权限、时限、依赖、容量、变更模式；部署配置权威 |
| DriverInstance / DeviceBinding v1 | boot_epoch、device_id/gen、driver_instance_id/gen、binding_generation、owner_epoch、scope、config_epoch、manifest digest、状态和引用；F08 |
| DriverRequest v1 | 真实 holder/gen、cap/gen、device/gen、binding/gen、queue/gen、request_id、op、输入摘要、稳定引用、deadline及预算引用；由F13受保护上下文绑定，正文自报无权 |
| DriverCompletion v1 | 原键/摘要、submit_id、真实终态/未知、完成证据引用、实际长度/错误和计账；由本地队列权威登记 |
| DmaLease v1 | map_id/gen、设备/绑定/队列代际、真实页及 pin、IOVA/设备地址范围、方向、段列表、同步/失效和在途引用；F03/F08 |
| DriverRecoveryRecord v1 | 原恢复键、旧/新代际、影响集、fence/停止/复位证明、未决请求及有效配置；F08证据/F14恢复协调 |
| LinuxCompatProfile v1 | 固定上游 commit、配置、允许 API/宏/类型/上下文、语义测试版本、实现范围及缺失项；F08 |

真实请求键至少区分 boot_epoch、scope、真实主体及其代际、设备/绑定/队列代际、request_id；内部 submit_id/descriptor 不作为跨代唯一键。完整摘要绑定操作与原截止；同键同摘要查原状态，异摘要冲突，已退休旧键拒绝。调用者超时只终止等待。新对象 Schema 的具体宽度、布局、字节序、权限位、错误码映射、幂等/退休水位和黄金向量 G1 冻结前不得开放新接口。复用旧对象仅限语义和编码不变；已有 ResetProof v1 只证明其声明的 VirtIO 1.2 后端条件，新设备复位证据独立版本，不以布尔替代。

### 8.11A.5 Linux API 语义适配白名单

白名单按 LinuxCompatProfile、目标驱动和真实执行上下文定义；下列为待实现分类，不是已通过兼容的 API 清单。必须证明调用约定、错误、时限、内存排序、回调/取消、生命周期、上下文限制及数据可见性；不支持且不能合法失败的 API 在移植构建期拒绝。禁止空 stub、假成功、裸指针转物理地址、把无界阻塞伪装成可原子执行。

| Linux 接口类别 | CyxiaOS 适配及特别限制 |
| --- | --- |
| kmalloc/kzalloc/kfree/vmalloc | F03/F12可失败有界分配、清零、归还；按调用上下文/GFP语义区分可睡眠与原子，原子路径只用预留或合法失败；无 OOM panic |
| ioremap/readl/writel | F01/F08受保护寄存器接口；合法区间、宽度、对齐、端序、访问序、设备屏障、敏感位及副作用按设备 profile；禁止 EL0 原始任意映射 |
| request_irq/free_irq/synchronize_irq | 受保护 IRQ 注册、屏蔽、在途同步、事件投递、真实路由代际；不得在硬IRQ睡眠/普通分配，不得阻塞等待自己 |
| dma_alloc_coherent/dma_map_single/dma_map_sg/dma_unmap/sync | 真实页所有权、DMA mask/段数/边界/方向、地址空间及同步；SG映射后段数与原始nents分开，按已锁定API解除映射，不以VA/PA转换替代DMA地址 |
| spinlock/mutex/atomic/refcount | F12锁序及最坏持锁/IRQ-off预算、F13真实生命周期，遵循 acquire/release 与内存屏障；禁止递归锁/等待外部事件/引用计数回绕 |
| workqueue/kthread/waitqueue/completion | 原生统一调度、有界队列/供给、取消/唤醒、停止证据；不得使用第二调度器或未登记无限 worker；Linux completion对象不是设备完成权威 |
| timer/del_timer_sync | F09时钟域、期限、同步取消及回调寿命；硬期限不得参与可选聚合 |
| probe/remove/devm_* | F08设备绑定/资源获取及逆序释放；devm自动清理不能提前解除在途DMA、IRQ或完成credit |
| request_firmware | 经登记且散列/许可核验的固件和加载协议；未批准固件拒绝，不联网自动下载，不把固件哈希当设备可信证明 |
| net_device/sk_buff/NAPI、block/mq、USB等 | 独立类适配契约；F07/F05等保留网络/文件权威，复杂 Linux 子系统非通用 API 自动兼容 |

DPT 离线处理：固定上游 commit、配置及许可（逐文件 SPDX/分发义务）→ 审计依赖和上下文闭包 → Rust 移植及适配 → 未实现接口构建拒绝 → 目标 ISA/ABI/unsafe/栈/锁序/禁用指令审计 → 黄金向量、协议差分、故障注入与实际后端验收 → 可信清单登记。Linux 内核内部不保证稳定 API/ABI；源版本更新按依赖/语义差异重新验收。C 改写 Rust 不自动消除许可证责任；C/FFI 需单独批准 F01 语言例外。离线 AI 可辅助生成候选，但不能自签、授予权限或出具 PASS。

### 8.11A.6 保护域、MMIO、DMA、IRQ 与完成

默认路径使用已审计可信 EL1（AArch64）或等效原生内核后端。非关键移植逻辑可在拟新增独立 EL0 驱动服务运行；在该端点及隔离契约冻结前保持封闭。普通 EL0 无原始 MMIO cap，设备代理只接受设备类有界操作及稳定缓冲引用，可信后端验证并构造实际命令/描述符；拒绝可将任意地址写入 DMA 寄存器、绕开 doorbell/方向/长度/复位组边界的通用寄存器写接口。没有经验证 IOMMU/SMMU 的平台，禁止不受信任驱动直接编程 DMA 或直通；可信后端/受限 bounce buffer 只缩小软件错误范围，不宣称防恶意硬件 DMA。硬件直通扩展须按具体 ISA/总线/隔离组验证 requester identity、地址掩码、IOVA 映射、IOTLB/设备 ATS 缓存失效、P2P/旁路、IRQ remapping（适用时）、复位与停止；功能不足拒绝对应部署。现行 REF-A53-QEMU-4 不证明具备 SMMU/直通。

DMA 生命周期：RESERVED → PINNED/MAPPED → IN_FLIGHT → COMPLETED/QUIESCED → UNMAPPED → RELEASED。每个真实 frame 只计一次物理容量，按 F03 维护引用/pin/在途；设备映射与主体授权配额另计。受理前原子预占实际页/SG段/描述符/提交槽/完成credit及必要审计；稳定输入和初始化发送范围经核验后发布。非一致性 DMA 依据实际后端执行 cache clean/invalidate、屏障及 CPU/设备所有权切换；对接收有效长度和已初始化范围验证，不能将其他内存暴露给驱动/业务。仅真实完成或可靠设备静默/隔离后允许解除设备访问，必要 IOMMU 失效确认和 CPU TLB/引用解除后方可回收页。驱动退出、CPU 静默、屏蔽 IRQ、超时均不等于 DMA 停止；复位证据仅说明声明的停止语义，不证明块数据持久化。

硬 IRQ 在真实投递 CPU 有界 ACK/屏蔽并投递预分配事件；不执行任意 LKC 回调、普通分配、跨模块锁、阻塞IPC或模型。底半部/完成 worker 按统一 CPU 资格和已准入供给执行，核验 submit_id/queue_generation/已提交描述符/长度/设备身份；重复、伪造、旧代际、越界事件不释放任何资源。仅可迁 IRQ 允许按硬件 IRQ_ALLOWED∩健康/非draining/平台合格 CPU 集合重路由，屏蔽→同步旧事件→重验→真实硬件写入/读回→重新开放；CPU0 不特殊排除。不能迁移的固定 IRQ、计时器/IPI/看门狗按原契约。不以软件 affinity 当硬件成功。

### 8.11A.7 状态机、故障、热变更和回退

既有设备状态语义保持；在 CDCF 绑定生命周期增加 BOUND/RELEASED 候选阶段。DISCOVERED→VERIFIED→BOUND→ACTIVE→DRAINING→QUIESCED/RESETTING→RELEASED；有效隔离状态 ISOLATED 可由真实故障/缺证明触发，禁止新准入但保留在途。BOOT/驱动对象/绑定/队列/IRQ/owner/config/authority各代际有独立语义。可靠复位并对账后可建立新 generation 重新绑定；旧事件仍归原键，禁止写新对象或重复释放。

| 交错 | 线性化/处置要求 |
| --- | --- |
| 提交 vs DRAIN/撤销 | 同一真实授权/对象门；先受理保留原义务，后受理必拒；不重放旧操作 |
| 驱动更新/热拔 vs 在途 DMA | 预留目标资源，先 fence 旧新提交、屏蔽/同步IRQ、排空/可靠停止与对账；未证明隔离则保持 ISOLATED/DRAINING、占用和UNKNOWN，不启第二控制owner |
| 复位 vs 完成/FLUSH | 停新提交，按旧代际记录原完成，复位证明仅结束可证明设备访问；持久未知仍由F05事务/FLUSH证据对账，不重做未知写入 |
| 设备/CPU/角色失联 | F14受保护恢复供给；可确定归因的EL0故障隔离；EL1/硬件不明故障按真实影响集安全停止；不能盲目重启关键设备 |
| 重试/恢复 | 前置Busy保留原恢复资格；UNKNOWN只查证；永久拒绝有终态；可靠复位可重新准入已验证配置，非成功假回执 |

设备配置/版本更新复用 SAD-00 §14.4 PROPOSED→VALIDATED→PREPARED→COMMITTED→DRAINING→ACTIVE，绑定生命周期是不同对象的生存状态，不是第二配置提交协议。提交前可 ABORT 未消费准备；提交后回退必须新配置事务，保留旧副作用、审计、撤销和预算债务。默认静态构建及启动注册，在线装卸/升级仅在实际声明能力及授权、依赖闭包和完整停止/迁移证明下开放；不支持则明确要求离线变更。旧版驱动回退也须当前授权、许可和版本兼容审查，不能复活已撤销权限。系统必要设备不能证明切换安全时保持现状、只读或停止受影响服务。

### 8.11A.8 路径与资源预算

每个设备队列/driver scope 使用 F12 §7.5 逻辑分片，独立于 CPU 编号。预留 CPU 的 R/Q/T（周期及相位）/deadline/最大并行度、普通页、DMA固定页/IOVA映射元数据、描述符、在途/完成槽、IRQ/维护、固件与恢复资源；每种资源按真实单位和同质账本分别计算，父子额度与物理总量采用 F12 §7.5.1 原守恒式，不引入第二容量公式。多资源原子受理（页、pin、描述符、slot、credit、配额、关键审计）复用双维组合预留。普通 I/O 预算与 fsync/必要完成/恢复保留分开；恢复保留不借普通工作。CPU实际执行及IRQ/维护计费去重；驱动不可用 CPU time 上限伪造保留供给。容量不以参考配置写成架构上限，扩容先真实预留，缩容先关新准入并排空旧义务。

FAST仅限已登记队列和操作，稳定输入、授权、局部配额/引用/credit充足、已批准参数及硬件安全门均成立。慢路径处理设备注册/绑定、跨片授予、配置与路由修改、复位和其他需同步权威的事务；仅策略决定使用 controller/publisher。PROTECT在权威边界拒绝/撤销/隔离；COMPLETE_RECOVER采用预分配供给收尾。无模型或接入故障不使任一合法执行路径等待控制面。

算法选型目标：稠密槽+generation 句柄查找 O(1)，不等同原始硬件 ID；精确设备匹配散列表均摊 O(1)、最坏 O(m) 受候选数和探测步数上限约束，类别候选 O(k)；固定容量队列入/出队 O(1)（并发重试/等待另计）；SG 校验 O(s)（需检验页/段及边界）；复位对账 O(n) 在途项分批推进；依赖图校验 O(V+E) 且禁止循环依赖，容量由实现 profile 限定。上述不包含硬件等待、锁争用、缓存/TLB/IOMMU 操作和调度，不能宣称 WCET 或已实测收益。所有真实阈值、最大工作量、锁链/有界重试与关键供给 G1 冻结。

### 8.11A.9 AI 接入、控制面脱离与专业安全分工

D06路由、D09 I/O份额、D11设备通知等既有动作仅在其已登记后端/合法集合内使用；其他D01–D15依实际专业领域同等具备观测、建议、确定性裁决、执行及反馈。不得将 VirtIO 批量直接套用到 NVMe/GPU/其他总线。运营AI可分析延迟、队列、利用率、活动代理；安全大脑可分析拒绝、错误、异常完成和风险，但不授予MMIO/DMA/IRQ/复位权、不直接重启驱动、不改变安全门。真实执行回执由专业权威产生；没有独立决定与真实生效不得记 APPLIED。新增特征/动作/恢复配方需独立 Schema、权限、规则、预算及验收，未登记拒绝。

DETACHED 冷启动在无可选控制面包的镜像下仍执行真实枚举、合法绑定、I/O、完成及恢复；不提供空壳RPC。脱离只在本地接入受理门阻止旧会话新建议/治理/试验，不改变设备owner/代际、合法现行参数、已受理义务、credit或债务。重接从真实状态同步，不重发 descriptor/doorbell 或复位。SEC-D为设备专业门；SEC-M为页/映射/TLB；SEC-S为调用/IPC/缓冲；SEC-P为运行实例及任务；SEC-F为持久化/历史保护；SEC-N为网络认证/连接及数据隔离。任何设备成功标记不能替代其他专业证明。

### 8.11A.10 不变量、供给与验收边界

必须保持：设备功能有效控制owner唯一；能力及当前代际在副作用前核验；跨设备/范围/方向未授权操作拒绝；无真实完成/停止不释放 DMA 或 credit；旧键不重做、迟到事件不写新对象；未协商功能及无证明直通拒绝；文件持久真值不由设备复位替代；兼容 API 不假成功；不复制权威及重复记账；无可选控制面仍保持合法服务；新增接口默认封闭；部署按真实能力和已验证 profile 准入。所有原 SEC-D01–14 及其他适用 SEC/P/F/M/N/S、V302/CP 断言保持。新CDCF测试统一由F15 §11.13登记，具体单域断言见下表；所有新ID为候选、状态 NOT_RUN。证明符号沿用 F15 的 S（静态）、M（模型）、Q（QEMU）、A（实体/架构）；适用后端独立验证，不能用宿主夹具/静态或QEMU代替真实DMA/硬件证明。

| ID | 单域或联合验收断言 | 候选证明 |
| --- | --- | --- |
| CDCF-T01 | 真实枚举、白名单匹配、已登记原生驱动绑定；歧义/错误硬件修订拒绝 | S,Q,A |
| CDCF-T02 | 固定Linux修订及API差分/黄金向量，含错误、排序、上下文与生命周期 | S,M,Q |
| CDCF-T03 | 缺接口、假stub、未批准C/FFI、.ko及非法指令的构建/加载拒绝 | S,Q |
| CDCF-T04 | 包/固件摘要、来源、许可清单、未授权配置和伪造身份拒绝 | S,Q |
| CDCF-T05 | 双绑定、撤销与设备重用交错，任一功能最多一有效控制owner | S,M,Q |
| CDCF-T06 | MMIO越界/错宽度/敏感寄存器及EL0裸映射拒绝，无设备副作用 | S,M,Q,A |
| CDCF-T07 | SG段数/边界/方向/地址mask、非一致性缓存及所有权；禁止越界DMA | S,M,Q,A |
| CDCF-T08 | 在途DMA驱动退出/超时/复位失败，保留pin/credit/原键未知义务 | S,M,Q,A |
| CDCF-T09 | 重复/迟到/伪造完成、超长接收、未初始化尾部；不二次释放/泄漏 | S,M,Q |
| CDCF-T10 | IRQ风暴/CPU热移除/稀疏ID/CPU0路由、真实写入/ACK，固定IRQ不误迁 | S,M,Q,A |
| CDCF-T11 | 卸载/更新/热拔插与submit、IRQ和reset竞争；未fence旧owner不接管 | S,M,Q,A |
| CDCF-T12 | 普通池/队列/映射/审计耗尽，双维准入守恒，保留完成和恢复独立 | S,M,Q |
| CDCF-T13 | 冷DETACHED无可选包，真实新合法设备I/O及必要本地规则、完成与恢复 | S,M,Q |
| CDCF-T14 | 接入切换与已受理I/O/路由/doorbell/未知DMA竞争；旧会话拒绝，重接不重发 | S,M,Q |
| CDCF-T15 | 双脑或兼容驱动伪造权限、方案、真实完成及APPLIED；拒绝无授权副作用 | S,M,Q |
| CDCF-T16 | 无IOMMU证明时直通拒绝；若声明隔离能力，按真实隔离组/映射失效/复位和旁路故障取证 | S,M,Q,A |
| CDCF-T17 | 块FLUSH真实执行和掉电/撕裂，未知写入不重做，复位非持久证据；快照保护保持 | S,M,Q,A |
| CDCF-T18 | 版本化配置、依赖/容量变化、更新/回退和恢复Busy/UNKNOWN；旧义务及撤销不重置 | S,M,Q |
| CDCF-T19 | 单核/多核/稀疏ID/支持的ISA与平台组合、实际预算及健康资格；不以CPU角色授权 | S,M,Q,A |
| CDCF-T20 | 同后端、同语义、同负载的原生/兼容成对性能；吞吐、分位延迟、CPU/正确完成、内存、拷贝、拒绝/超时/未决和负收益 | S,Q,A |

参考实验建议选择独立测试用 VirtIO 设备与既有原生路径配对，不替换关键启动/熵源/系统卷。不同 ISA、复杂总线、C/FFI、EL0代理和直通均不得凭本实验宣称支持。此为风险控制的实施建议，不改变任何 D01–D15 的架构地位。G1需冻结完整语义/API/ABI/Profile、真实内存成本、并发状态机、许可审查、恢复/硬件证明及判定器；没有目标设备实际证据不启用新增能力。

### 8.11A.11 外部机制参考（非运行依赖）

Linux Kernel Documentation: The Linux Kernel Driver Interface（https://docs.kernel.org/process/stable-api-nonsense.html）；Dynamic DMA mapping Guide（https://docs.kernel.org/core-api/dma-api-howto.html）；Linux kernel licensing rules（https://docs.kernel.org/process/license-rules.html）。引用用于兼容机制边界和移植审查；实际固定上游修订、规范字节/散列和每 API 差分向量须在 G1 交付。本次未锁定外部文档字节或执行驱动实验。
