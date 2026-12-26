## F03 虚拟内存、工作集与 KV 物理驻留

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §§5–6，V0.30.3 F03 §9.1A/9.1B、SEC-M 与 VM/JIT；AO-03/04。  
**直接依赖** F01、F12、F13；F08 仅设备内存/DMA 路径，持久换出依 F05/F06。M1 消费现有 CPU VM/只读映射，M2 优化，M4 设备扩展。

### 内部模块

| 子模块 | 职责与对象 |
|---|---|
| VM 对象与映射 | AddressSpace、页表、MemoryObject、区间引用、W^X 和 TLB |
| 拓扑分配与大页 | NUMA 本地容量、页尺寸、对齐、连续区间、碎片控制 |
| 工作集观测 | 可用硬件访问/脏页事实、驻留统计、版本、稀疏采样 |
| 共享映射与 CoW | 只读模型权重与基础映像，写时私有化 |
| 驻留及迁移 | CPU/设备资源描述、源目标映射、迁移事务、同步证明 |
| 压力回收与休眠 | 可重建缓存、检查点页、不可回收项，按额度回收 |
| 物理退休 | 引用、页表 ACK、DMA 停止及隔离容量的真实证明 |

### 接口族

| 接口 | 输入 → 输出 | 边界 |
|---|---|---|
| F03.MemoryDescribe | 受保护 MemoryRef → 驻留、类型、代际与可见性投影 | 仅允许授权视图 |
| F03.ResidencyRequest | 显式 KV 版本、页引用、目标域、容量与迁移提示 → prepared/结果 | **KV-ONLY**；普通VM/reclaim 走既有入口；F12 先预留、设备另需 F08 同步 |
| F03.MapSharedReadOnly | 内容版本、ACL/capability、地址空间 → 只读映射引用 | 精确版本共享，独立 mapping 费用 |
| F03.ReclaimRequest | 压力域、允许类别 → 回收证明或保留事实 | 不回收已 pin、未证停或必须保留的内容 |

MemoryObject 语义描述包含真实页/设备 backing 引用、映射代际、访问权限、驻留类别、pin 及共享/脏版本。模型 KV 逻辑块、Tokenizer、量化和前缀于 Runtime 私有索引。F03 不解释自然语言或写设备页表以外的异构地址结构。F08 始终拥有设备映射生命周期中的真实访问和停止证明。

### 放置和回收机制

- 权重加载以只读版本化文件映射复用 CPU 实页，按已准入窗口预热。大页只用于实际对齐且连续的工作集，结合实测 TLB/碎片/迁移成本。随机索引可能继续普通页。所有写路径保留 CoW 与 W^X，F03 若无法安全转换则拒绝。
- 按拓扑把容量与归属分开，先合法设备域，再考虑局部性与容量压力。每层定义高/低水位及并发迁移上限，形成滞回；压力响应先可重建冷缓存，再拥有可信检查点的空闲工作集，最后对普通新准入背压。RT 工作集、独立恢复页、DMA pin 及未证静默的页不能按热度回收。
- KV 共享键由 Runtime 按模型文件身份、Tokenizer、推理配置、精确前缀、授权域及有效期匹配。F13 检验当前共享能力，不能以语义近似或旧权限作为命中依据。
- 异构迁移比较估计成本 T_move = T_queue + T_sync + bytes / B_effective + T_publish，与重算及直接继续成本。只有容量、当前授权、deadline 和安全同步边界满足且具可证收益时迁移。估计值非保证；该源目标路径无有效 B 或所需设备协议时不尝试；仅 CXL 路径需要 CXL 能力。迁移先预留源目标并存峰值，复制成功且目标完整后发布新引用，源访问停止和 TLB/设备映射撤销 ACK 后再释放旧页。中途失败且不能证明未访问目标时保管相关引用。
- 休眠时关闭新执行，保存声明可恢复状态。可重建内容丢弃，其余换出依可信持久/恢复契约。唤醒先准入所需页和恢复带宽，按有限批次回填，避免唤醒风暴。NVMe 仅作为可选冷介质，统计写放大、吞吐与寿命；无可靠介质时只回收可重建缓存。

**容量分账** VA、物理页、页表、元数据、设备内存、pin、交换空间分别记录。共享页只扣一次物理量，每映射/引用独立费用。对源和目标同时存在的迁移不假设瞬时释放。热点采样有界，不在缺页热路径同步调用 AI。

### 跨 owner 实施契约（继承）（A06/A09/A13）

新增 ResidencyFinalize 与版本化迁移交接：固定只读源、预留源目标峰值、验证目标、仅显式 KV 由已有外部 Runtime 条件发布；普通 VM 由 F03 真实映射发布；真实旧访问停止后退休。普通内存以路径能力分层，工作集分三类并按压力滞回，CPU0–3 跨核映射确认需真实 ACK。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。

| 新增候选语义接口 | 输入及输出 | 实施/验收 |
|---|---|---|
| F03.ResidencyFinalize | `migration:Ref;expected_version:VersionRef;target_proof:EvidenceRef;runtime_publish_ref:Optional<Ref>` → `state:Enum;retained:BoundedList<Ref>` | R2-ICD-073；原 owner 门；UNBOUND |



### 物理内存、共享访问及带宽治理

AI Buffer 为 MemoryObject 视图，负责 VA/实页/映射/共享只读/驻留；跨设备同步消费 F08 事实，缺停保管。保守回收、版本精确模型和 KV、实际 copy 峰值。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F03.AIBufferPrepare | 只准备本专业映射及稳定引用；真实设备访问由 F08 唯一受理；源目标峰值先准入 | R3-ICD-003 |
| F03.AIBufferRetire | 全体读写、DMA 停止、映射撤销与真实 ACK 才可回收；缺证明保留 | R3-ICD-004 |

#### 异构缓冲区与共享内存（EA03）

AI Buffer 是 F03 MemoryObject 的用途/映射视图，不另建 allocator。BufferRef 包含 memory_ref、immutable_version、layout_ref、bytes/align、physical_backing_id、map_generation、principal/security_domain、access_policy 和 retention_refs；F08 访问记录带 device/queue_generation、submit_id、range、读写方向、fence。F12 物理 backing 计一次，VA、映射/引用、pin、专用内存、暂存及迁移峰值分别计。

| 状态 | 条件 |
|---|---|
| CPU_WRITE | 获准写者独占；其他访问无冲突 |
| READY_READ | 稳定版本及元数据，实际 cache 同步；各读者有独立引用 |
| DEVICE_ACCESS | 真正受理、范围/方向/设备地址和完成 credit 已验证；CPU 不得冲突修改 |
| COMPLETE / HOLD_UNKNOWN | 真实 fence/硬件事实决定后续合法访问；超时/取消走停止/对账 |
| RETIRE | 全部读写、DMA、映射撤销和 ACK 证据满足；否则保留 Q 或托管 |

共享物理地址不等于共享一致性。零拷贝要求真实可见、对齐、布局、一致性或显式同步、设备访问隔离、稳定可信描述符；失败时有界 copy/staging 并预留双份峰值，无合法路径则拒绝。pin 仅保证寿命；控制元数据需可信快照/排他。重用 slot 带 generation 和 fence，旧完成不得解锁新版本。读写区间冲突依冻结访问矩阵与门裁决；F04 只运输引用与通知，F08 持真实完成证据；完成/停止/恢复独立容量。只读权重和精确前缀按授权域版本共享；可变 KV 遵守 A06，不承诺透明显存交换。

#### 内存带宽、压力和驻留（EA04）

APU 的 CPU、GPU、NPU、显示可能竞争同一 DRAM；独显按实际内存域/链路独立治理。带宽域记录可测读/写 bytes、窗口 ns、计数器质量、队列及资源压力；计数器回绕/误差按真实能力解释，过期 UNKNOWN，理论峰值不作有效 B。复用 A09 迁移公式。高水位持续 H 个窗口则按冻结步长削减 OPTIONAL 索引、预取、迁移与普通批并发；低水位持续 L 个窗口且交互/恢复压力下降，阶梯恢复；中间保持。窗口、H/L、high/low、限幅、冷却、最低进度全 UNBOUND。F10 仅提议、F12 唯一配额、F02/F08 实际执行。缺硬件可验证控制/计量时只承诺队列、容量、并发上限，不能承诺硬带宽。保护显示/输入与已承诺 RT，缺有效估计回固定保守 Profile。

回收按 REBUILDABLE→有可信备份 CHECKPOINTED 的空闲内容→背压新受理；RT/pin/未证停/恢复页不可回收。冷热阈值、预取容量、迁移和回填并发受限。NVMe 仅可选 cold 层，记实际回填、写放大及寿命；不等同 DRAM。模型容量估算 P*b/8 bytes（还需 scale/元数据）；若单序列每 token 确需读取 W bytes 权重、有效带宽 B bytes/s，理想纯权重上界 B/W token/s，非实测。GQA KV 估算 2×层数×KV heads×head dimension×元素 bytes×tokens×独立会话数；实际峰值另计。

- 模型文件、加载与编译缓存（EA06）：本域消费 [F05 主责条款](./F05_Workspace_FS.md)，本模块只持本域真实事实与执行门。
- 电源转换和设备故障恢复（EA09）：本域消费 [F06 主责条款](./F06_Checkpoint_Recovery.md)，本模块只持本域真实事实与执行门。

#### 共享 backing 的访问租约及写权交接（R3-B01/B02/B09）

F03 维护 AccessLeaseRef=(backing,range,version,holder,mode,map_generation,lease_generation) 及完整有界物理别名/CPU/设备引用集合；只读可并存，写者排他（不相交范围只有真实粒度/硬件证明后可并行）。CPU_WRITE→REVOKING_CPU→SEALED/READY_READ→DEVICE_RESERVED→DEVICE_ACCESS→REVOKING_DEVICE→SYNCED→CPU_READ/CPU_WRITE 或 RETIRED；任一阶段不确定进入 HOLD_UNKNOWN，仅保护、查询、停止，不发冲突 lease。

CPU 到设备：关旧写生产者并阻止新 writable alias，撤销全部冲突 PTE/权限，跨核 TLB ACK/正在执行写停止和必要 cache clean/order 后，F03 发布不可变准备凭证；F08 实际提交门再次查版本/range/access 及稳定描述符、设备地址空间和 credit，绑定设备访问。设备到 CPU：先关新提交/写者，F08 提供匹配提交和 generation 的真实 fence、cache/device DMA 同步及停止/隔离证据，F03 证实全部冲突访问结束、完成 invalidate/屏障和映射发布才开放 CPU 写或读。真实完成与地址访问退休分开，旧 ACK/fence 不消费新租约。多设备同理逐实际访问者；pin、共享物理地址及 fence 单项不证明排他或停止。

不可证明别名完整、映射保护或一致性时拒绝共享，采用独立 staging backing（仍须设备安全和范围隔离）；未知旧 backing 保管，新访问不得复用其冲突范围。F12 计源+目的+所有 in-flight attempts 及独立恢复/完成 credit；暂存和 DMA 复制不重复计算物理页但各自计搬运。回收/预取只消费 F10/F12 同代策略约束，不自行恢复超上限；保护未停/RT/pin/恢复页。

#### 原子访问预留、封存引用与页粒度（R4-C01/C02）

在 backing 的实际保护粒度（页、IOMMU granule、设备页及 cache 维护覆盖区间的并集）规范化 range；两个逻辑不相交区间若落在同一不可独立保护粒度即冲突。所有 alias 创建、写权限升降、DMA 映射及低级映射入口通过原 F03/F08 实际门登记；不能证明全部别名则禁共享。AccessReservation=(lease_ref,expected_map_gen,owner,range,mode,version,admission_intent,expiry) 单次准备且有界；F03 门先关冲突生产者与新别名，登记 reservation 及在途绑定 handshake，使关闭/回收可见；F08 在 ACTUAL submit 前消费同一 A03 admission marker，将 reservation 与真实 SubmitRef 绑定：PREPARED→BOUND 或 ABORTED，重复同键查询，不能绑定第二 submit。撤销/关闭先胜则拒绝，受理先胜则保留对应真实访问直到停止；无真实跨 owner 原子门证明不开放共享路径。禁止跨等待持锁；实际协议按原锁序或短握手实现，UNKNOWN 保留 reservation 和完成 credit。不允许仅通过 expire/epoch increment 令旧硬件写者消失。

输出封存由 F03 在已证明无冲突 writer、同步/可见及元数据稳定后创建 OutputVersionRef + retention credit；F02 真实 ResultCommit/StreamAttempt 门获取受保护持有引用（原 A03/F13 共同可见性），F04 每 chunk 独立封存/运输引用。任何回收/重新映射必须在引用退出及实际访问停止后；即使权限撤销禁止新读取，也保留旧责任直到可靠退休。若 CPU 直接写、GPU DMA 仍可能写同一范围，复制须从可证稳定一致版本；不能用未知源的拷贝冒充正确结果。设备隔离不明则连 staging 路径也拒绝。

#### KV 增长、前缀兼容及工作集压力（R4-C07/C08）

Runtime 维护每序列 KV 逻辑版本、block layout、token 增长估计及精确前缀 key：model/weight digest、Tokenizer、adapter/量化/精度、position/rope/attention mask、KV layout/schema、backend 数值兼容、逻辑 revision、前缀完整有效 token 序列、授权域及数据策略水位。hash 只是加速索引，实际 key 及授权必须重验；不以近似文本或跨域 cache hit 赋权。首版只复用同后端兼容、封存且只读的前缀；可变 tail 私有且按版本写，不共享物理写者。不同模型、adapter、position 或 layout 默认 MISS；无法证明数值兼容只重算。

每序列 S 的候选物理预算 B_s = ceil(tokens_reserved / block_tokens) × alloc_block_bytes + metadata + private_tail + temporary_workspace + mapping/pin（不同资源维按实际单位拆账，不当同一物理字节）。alloc_block_bytes 从真实 layout、精度/对齐与页粒度推导；共享 sealed backing 物理只记一次，但每域映射、读者及私有 tail 单独记账。生成长度由合法请求及 Runtime 给出上界候选，实际每次增长在 F03/F12 受理门核验，闭包内先保留下一安全段与输出 credit；缺额度暂停该序列新工作、合法回收/降低批并发，或以明确定义容量终止，禁止隐式截掉历史/降精度来获得性能。允许分段承诺而非全量顶配，但明确哪些长度仅期望、哪些已准入；不能提前承诺未获资源的完整输出。

按 F12 已证有效供给相减出 ordinary 可用容量，再估计下一段峰值：源目标并存、所有在途访问、暂存/metadata、保留/完成 credit；比较可重建 cache 淘汰收益与重算/回填成本，冻结低/高水位、最小驻留及冷却，限制迁移和同时唤醒次数，防止抖动。优先本地 NUMA/普通页的安全基线，只有 TLB/带宽实测受益时开启大页和跨设备驻留。CPU-only 物理 VM 与模型只读映射在 M1 消费已有原生基础能力，不等待 F08 设备；M2 专注增量共享、迁移、冷层。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

真实 backing、pin、DMA/IOVA/访问租约、全部CPU/设备别名及缓存/TLB/实际同步；与F08实际完成/停止共同判定退休。无证保留，物理页及映射各自计账，不另建LKC allocator；普通KV元数据不成驱动前置。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

继承原 LAC §9.1/WP05：AddressSpace、页表、匿名/文件 backing、VMA/映射代际、COW、共享、brk、mmap/mprotect/munmap、别名及 pin 由 F03 持权；文件身份/脏版本归 F05、DMA 停止归 F08。目标 ABI 真实授权与语义，不以静态映射或历史假 brk 冒充动态内存。COW 先预留、共享物理页去重、实际提交/失效和权限重验；mmap 后 close 不撤销映射；truncate、共享别名、TLB/ASID/跨核确认、实际 DMA/执行停止及引用退休分别取证。VA/实页/页表/元数据分账。W^X、JIT 发布和退休保留 WP05 与浏览器独立合同；普通 mmap 不授 JIT 权。统一回收，无 LAX allocator 或独立页表。LA-T02/04/05/06/10/11/19。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**SEC-M 物理页与地址空间门**：F03 唯一真实 VA/backing/权限/alias/pin/page-table/TLB 与引用权威；F01 提供实际硬件能力。访问授权按实际 subject/scope/object-generation 与祖先链、映射/页版本及 F12 页/元数据独立计账，初始页及敏感残留安全退休。共享只读模型权重、不可变 KV 前缀或合法缓冲仅按实际用途/版本与当前权授权；可写数据域隔离，COW 在实际页访问门分离，不能由相似度/模型 ID/“同 Agent”自动共享。CPU/GPU/NPU 统一地址不等于统一权限；迁移和回收必须先关闭新访问，真实设备停止归 F08；完成所需实际 TLB/缓存/ASID/硬件失效、映射与物理引用终结后只释放对应资源。W^X 及 JIT 实际物理别名、执行停机与远核确认保持，普通 mmap 不授 JIT 权。LAX 原 VM、CDCF DMA 生命周期与此同义。pin 仅寿命不保证稳定输入；F04 需要可信副本或可证明写排他。局部页表/索引缓存、大页、CoW 和合法多层驻留优化不得放松撤销、触及保留页或提前复用。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-01、FP-02、FP-05、FP-06、FP-08、FP-09、FP-10、FP-12、FP-15）

#### 普通匿名工作集：先验证可重建与已有后备，再增加有界冷层
M2普通干净文件页丢弃和原页表/匿名页压力治理独立于KV。如实测显示空闲私有脏页主导驻留，候选选择 **原VM内有界易失块后备 swap**（而非新模型内存池）；对照是保留匿名页并仅丢干净可重建缓存；压缩、其他设备介质和CXL仅另证净收益后选。实际块设备、受保护后备、错误模型、容量、加密/完整性及I/O/停止接口UNBOUND；没有支持则关闭swap，仅保留原可证回收。不是掉电恢复，不将应用语义持久化。
每匿名 backing extent 维护真实 map/backing/slot 代际、dirty/version、所有者、受保护slot引用、状态 RESIDENT→EVICT_PREPARED→WRITEBACK→EVICT_COMMITTED→NONRESIDENT→REFILLING→RESIDENT，失败/未知独立保管。只选择无活跃写/DMA、可撤销访问且非RT/必要保留页；在原VM门关闭写并确认全部映射/访问停止，保留源页，F12先准备实际后备slot、I/O完成及回填/取消保留。F05/F08在获准后备范围提交稳定版本；获得真实完整写成证明、映射失效和代际匹配后原F03提交非驻留引用、才退休源页。写失败/未知不删原源，必要副本保管。缺页时同backing/gen唯一回填准备，预扣目标页及I/O容量，多等待者用原F04；读取并核验版本/完整性，当前map/权限复核后发布映射；旧slot待所有读写引用停且owner确认才归还；退出/取消与写回交错按原键停止/保管，不能从进程退出推断I/O已停。后备以主体范围保护，不能由其他进程引用；旧slot清退保护与原秘密页规则不变。
候选仅按真实空闲、页温度、源/目标峰值及编排开销；回填分批、保留关键内存/时间/完成额度，限制并发及读写放大，压力不足不启用/背压。与F12逐资源结算，不重复扣页。实验先真实私有驻留和缺页成本，重复长闲置唤醒，保留正确内容、峰值/尾延迟、介质失败/取消/旧映射验证。应保留可停止的真实回填供给。
KV属于外部已受保护参与者的可选显式协作；普通文件映射、普通VM、匿名回填无需KV键。源目标并存、私有尾部/元数据、拷贝和失效均计账，只有同实际引擎/模型/后端/质量的收益为正且安全证明完整才开启共享/迁移；缺语义不猜测、不切换后端、不开专用服务。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

唯一 MemoryObject/页表/backing/访问租约；在原 map/fault/reclaim 门按对齐、压力和真实权限选页尺寸、NUMA、合法迁移等。同一映射不建第二 allocator，切换不得绕过 CoW/W^X/TLB/DMA retire，源目标峰值计实账；普通VM无需KV，显式KV原证据不弱化。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N02，D1–D4：普通工作集与可选 KV 分离。普通映射以 backing_ref、真实 map generation/range、dirty/rebuildable、access/pin/stop、security domain、实际额度为根据；无 tokenizer、model key、KVVersionRef 合法。R2-ICD-011 ResidencyRequest 为 KV-ONLY，保留 kv_version 必需，仅在显式功能；普通页 fault/reclaim/NUMA 或冷层迁移不调用它。ResidencyFinalize 仅真实已受理专用迁移。
1. 普通映射：核现权、范围及溢出 → F12 实页/页表/metadata 预留 → 本地合格 backing → F03 真正 map gate；可证未用的准备才释放。
2. 压力回收：有界选择 clean/rebuildable 文件页；脏/私有页需已证真实 writeback/swap，否则保留。pin、RT、恢复及未停对象不回收；安全容量不足背压，不伪造分配。实际映射/TLB/访问退休后才释放；fault 恢复正确内容，真实物理量只记一次。
3. 显式 KV：必有真实版本/producer、当前权；精确 key 与 sealed backing；缺证 MISS/拒绝共享；仅真实 F03/F12/F13 与设备 F08 gate；源+目标+暂存峰值预留，实际版本发布后旧引用仍待真实停止。正常文件共享按 immutable file version 与权限，不需模型 key；不通过私有 CoW 绕过隔离。NVMe/设备 tier 缺真实能力则关闭，不造内存释放。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 普通VM、分配/页表、共享物理页、访问租约、回收及设备映射。**范围排除及退化：** 普通vm/residency不依赖KV语义；专用共享证据不删，完整模型键归外部引擎。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：接口范围须冻结前整改；关联 R71-N01、R71-N02、R71-N04，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 实页/页表、CoW、共享只读、租约、KV实际extent、迁移/回收。
- **语义及职责边界：** 语义KV/Tokenizer/前缀匹配由已有外部引擎或其既有受保护参与者（不新建服务）；不按Token无条件入核。
- **可归因验收：** page fault/TLB、实际backing、搬运字节、TPOT、回填；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；粒度与密度需细化；关联 R7-K02、R7-K05、R7-K06；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 原生 VM、实页与 KV/模型工作集、访问租约和异构映射的一致物理资源管理；语义 KV/Tokenizer 留 EL0。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| MemoryObject | memory_ref, owner, backing_parts, access_class, version, content_state | F03；VA 和物理 backing/metadata 分账；共享一次物理计量。 |
| MapRef | address_space, range, backing_offset, pte_permission, map_gen, alias_index | 映射生命周期绑定真实页表/TLB 及访问停止。 |
| BackingGroup | physical_ref, granule, alias_set, pin_refs, residency, retention | 实际冲突粒度和全部别名有界；pin 仅寿命。 |
| AccessReservation | backing/range, mode, stable_version, lease_gen, admission_intent, expected_map_gen | F03 一次准备，F08 actual gate 绑定提交；关闭/受理有序。 |
| OutputVersionRef | immutable content_ref, seal_proof, visibility, retention_credit, data_policy | 封存引用保持直到读者/实际访问退休。 |
| ResidencyTxn | src_version, target_ref, transfer_method, grant, fence, publish_epoch | 源目标峰值同时记账，逻辑发布与源退休独立。 |
| GrowthLease | job/attempt, segment_range, bytes/units, credit, deadline, grant | 实际新增页/临时峰值；逻辑 token 提示不等于授权。 |
| PressureState | domain, resident, reserved, unknown, required, hysteresis, sampling_quality | F03 事实，F12 账，F10 提议；缺测保守。 |

<a id="f03-d1"></a>
#### F03-D1 VA、实页、映射与拓扑分配
既有 VA/页表/匿名页/文件映射/CoW/JIT 路径保留为权威，不建第二 allocator。分别记录 VA reserve、commit 实页、页表、metadata、pin、映射参考、内存域（DRAM/显存/可选扩展）及所有权。分配路径：检查范围对齐、整数溢出、映射实际权限→F12 原资源预留→分配 backing/页表→F03 原门发布 map_generation→TLB/缓存协议按实际 ISA 执行。失败仅释放可证未使用准备；收到用户页访问/设备 DMA 后必须真实证明撤销和停止。CoW 写 fault 在同一对象版本门分配私有 backing 并带原映射版本 CAS，不能使共享只读 backing 变可写；失配取消准备，重新从正确原对象读取。有共享可写别名时禁止声称 seal/W^X。支持 Linux ABI 时延续原 VA reservation、JIT 所有物理别名及跨核 ACK/执行退休约束。NUMA/页尺寸为可选分配候选，CPU-only 普通页基线不依设备；大页仅实际 profile 支持/收益证据及碎片预留才启用。
<a id="f03-d2"></a>
#### F03-D2 权重与 KV 分段驻留
**R7-C06/C14：精确 KV 分段增长及来源约束。** Runtime 管语义块、tokenizer、位置、模型及后端布局；F03 管实页、引用和物理增长，不信普通 EL0 自报 token/字节是可信硬资源。首版只允许同实际受保护模型服务身份、当前授权域/源数据策略范围，已验证 producer/build/backend、固定模型/weights/adapter/tokenizer/precision/schema/position/rope/mask、真实输入版本及计算 revision 的 sealed 前缀共享。CacheProof 由获准受保护服务发布：producer_id/gen、input_ref+完整精确 key、真实专业 admission/compute result ref、backing/version/seal_ref、域及 auth/invalidation epoch。F03/F13 在新访问门重验引用、当前权、不可变性及 provenance 绑定；真实数值计算正确性由受保护服务和已冻结质量判定器保证，内核不重算 token。普通不可信 Runtime 不能替授权服务自签同 key； provenance 缺失/不兼容/错误封存或跨域一律 MISS/私有重算，hash 只索引，不能放宽授权。
```text
grow(seq, target_len, expected_layout_gen):
  validate current seq/owner/admission/auth/immutable layout
  old = actual committed extent set (includes shared and private)
  target = checked_layout(target_len, align, granule, metadata)
  needed = target.required_private_extents - old.compatible_private_extents
  shared = retained_verified_prefix_refs; account backing once + new ref/pin/meta
  delta = vector(new private physical bytes, new VA, PTE/meta bytes,
                 new ref/pin/slot counts, new non-overlapping scratch bytes,
                 new completion/stop/retention credits)
  # old/in-flight/UNKNOWN already accounted; feasibility tests old + delta + protected floor
  if delta empty: no new physical reservation (new references still checked)
  if any dimension unavailable or checked arithmetic fails: pause/reject new growth
  prepare only delta; under actual gate revalidate seq/map/layout/gen/auth
  bind each new item, publish private segment once
  mismatch: release only proved unused preparation; retain actually admitted items
```
每次 resize 只为本次新增、不重叠 backing 及 metadata/引用等计费；不能把全旧峰值再 reserve，也不能用旧估算替代新增长。布局由真实受保护 allocator/driver 检查实际 bytes、碎片对齐、量化元数据、COW 私有 tail 和 scratch 生命周期；各独立 unit 同一维相加，byte 不与 slot 相加。源目标并存或旧 UNKNOWN 作为现存占用参与可行性，新的 staging 独立加 delta。并发同 seq 两个增长由 generation CAS，败方可证未用释放。缩短/淘汰依真实访问停止和保管，不能用长度变化返仍活跃的页。GQA 理论估算 2×layers×KV_heads×head_dim×element_bytes×tokens×会话仅用于候选预算推导，不当实测或硬额度。缺资源按原 deadline 背压/暂停/合法终止，不默降精度或截断求指标。

<a id="f03-d3"></a>
#### F03-D3 访问预留、封存与迁移
按实际硬件隔离粒度规范化 range（页/IOMMU/cache 维护触及边界），任何冲突别名进索引。状态：CPU_WRITE→CLOSE_ALIAS/REVOKE→SEALED_READ→RESERVE_ACCESS→BOUND_ACCESS→CLOSE_ACCESS/SYNC→NEW_MAP/RETIRE，UNKNOWN 是保管轴。
1. 关旧写者与 alias 新增；当前 map_gen 拥有的全部 PTE 写权限撤销，真实 CPU 停止与 TLB/cache ACK。
2. F03 在本地门创建带 admission_intent 的一次性 AccessReservation、pin/retention 和握手 slot；准备不可执行。
3. F08 实际 Submit 在原 A03 admission marker 校验 reservation 版本、授权、真实地址空间、grant 并绑定 SubmitRef；先关后提交竞态在真实门处理，不能仅用用户快照。
4. 旧设备访问关新 submit/rearm/握手；F08 给真实停止/完成及必要 DMA 同步，F03 完成 invalidate/可见/映射发布；未知保持保管，不因过期而回收。
5. OutputVersionRef 必须 seal 且持保留引用，F02 单结果/流绑定及 F04 chunk 各持自己的访问引用；权限撤销关新读取，不等于物理释放。
迁移比较 T_queue+T_sync+bytes/B_effective+T_publish（同单位，未知不迁），预留源目标峰值与完成；仅源已稳定且目标验证后 Runtime 条件发布逻辑 revision，旧 backing 直到真实停止和退休。共享不安全可选独立 staging，但仍需已证命令/范围/一致性和稳定源；未知源复制不能冒充正确版本。
<a id="f03-d4"></a>
#### F03-D4 带宽及内存压力
每域水位以实际有效供给扣去必要供给与 Q/保管，观测驻留/缺页/活跃/DRAM 计数质量；不能把理论带宽当作硬可用额度。按可重建低热→实际已证普通匿名后备/有可信备份且空闲→拒绝普通新受理；必须保留、RT、pin、未证停、必要恢复页禁止按热度回收。高水位触发有限回收/可选预取抑制，低水位与冷却满足才恢复；若回填/重算峰值不利则延后。仅对固定窗口观察 TLB、拷贝字节、实占、缺页和高低水位次数，缺计数则静态容量/并发控制。NVMe 仅已核证冷层，回填/写放大/加密与权限依赖 F05/F06，不承诺断电透明 KV 恢复。查映射按原索引复杂度，alias 核验 O(A) 且 A 有限；页数量、版本、临时和迁移队列峰值入账。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F03-D1 | VM、页与版本化映射 | M1/M2 | F03.MemoryDescribe;F03.MapSharedReadOnly | F01 页/ISA、F12、F13；F05 只读版本 | VA/backing/alias 索引与实际 PTE/CoW/W^X 路径 | P-F03-01 | R6-F03-D1-T01；R6-F03-D1-T02 |
| R6-F03-D2 | 精确 KV 与增长准入 | M1-opt/M2/M4（显式KV协作） | F03.ResidencyRequest;F03.MapSharedReadOnly | F05 模型版本、F02 job/Runtime、F12/F13 | 按真实 segment layout 预留、封存 key 与增长 | P-F03-02;P-F03-03 | R6-F03-D2-T01；R6-F03-D2-T02 |
| R6-F03-D3 | 访问租约及异构迁移 | M4 | F03.AIBufferPrepare;F03.AIBufferRetire;F03.ResidencyFinalize | F08 实际设备命令/DMA/停止；F12 组合 grant、F13 | 一次性 reservation、seal 与迁移 fencing | P-F03-03 | R6-F03-D3-T01；R6-F03-D3-T02 |
| R6-F03-D4 | 压力/回收/分层 | M2/M5 | F03.ReclaimRequest;F03.ResidencyRequest（仅显式KV分支）;F03.MemoryDescribe | F01/F12 真实域，F10 提议；F05/F06 仅可信冷层 | 可重建/检查点/必留分类与有界水位 | P-F03-04 | R6-F03-D4-T01；R6-F03-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F03-D1-T01 | 只读权重映射、并发 CoW 与实际计账 | 共享实占一次；写 tail/CoW 独立；合法读写 |
| R6-F03-D1-T02 | 非法 VA/权限、跨核 TLB/旧 alias | 拒绝，未证 ACK 不复用；不破坏旧 JIT 边界 |
| R6-F03-D2-T01 | 多会话封存前缀和私有 tail 逐段增长 | 每段实际计费/同 key 共享，正确输出保持 |
| R6-F03-D2-T02 | adapter/position/权限失配或增长不足 | MISS/暂停/合法终止，未准入长度不承诺 |
| R6-F03-D3-T01 | 实际设备 CPU→GPU/NPU→CPU 同步 | 原 gate 唯一绑定，全别名/可见性证明，目标发布合法 |
| R6-F03-D3-T02 | 关闭与门铃/迟到 fence/双 buffer 峰值 | 拒绝/合法独立 staging，旧 UNKNOWN 保管，无提前释放 |
| R6-F03-D4-T01 | 混跑下候选回收、回填与大页对照 | 实占及尾延迟可比；恢复/RT/质量不退化 |
| R6-F03-D4-T02 | 缺计数/回填风暴/未证 DMA | 保守静态或背压，不回收必留页 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F03-01 | va_limit, committed_page_bytes, pte_meta_bytes, allowed_page_sizes | bytes/count | 真实页表/页尺寸与实际额度 | 基础普通页/拒绝新映射 | UNBOUND |
| P-F03-02 | kv_segment_tokens, layout_block_bytes, max_growth_segments, shared_readers | count/bytes | 真实 Runtime 布局、物理对齐、精度/会话测试 | 私有 KV/暂停增长，不默降质量 | UNBOUND |
| P-F03-03 | alias_count, access_reservations, pin_bytes, transfer_inflight_bytes | count/bytes | 实际隔离粒度、DMA/停止/收尾预算 | 拒绝共享/合法 staging，UNKNOWN 保管 | UNBOUND |
| P-F03-04 | high/low, reclaim_max_pages, migration_bytes, min_residency, refill_concurrency | bytes/count/ns | 域实际供给、缺页/带宽/写回校准 | 静态/背压，必要页和恢复保留 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F03-D1 | M1 F03-D1-T01-CPU-SHARED-MAP；M1 F03-D1-T02-BAD-VA；M2 F03-D1-T02-TLB-STALE |
| R6-F03-D2 | M1 F03-D2-T01-KV-GROW；M1 F03-D2-T01-KV-ZERO；M2 F03-D2-T01-KV-COW；M2 F03-D2-T02-KV-PROVENANCE；M1 F03-D2-T02-KV-CAPACITY；M2 F03-D2-T02-KV-RESTART；M2 F03-D2-T01-KV-FRAGMENTED；M2 F03-D2-T02-KV-CROSS-DOMAIN（继承的R7独立功能用例及原阶段标签；实际启用条件以16 §7/§9及 implementation_map.csv 的 r72_scope_note 为准，不作CPU-BASE前置） |
| R6-F03-D3 | M4 F03-D3-T01-DEVICE-BUFFER；M4 F03-D3-T02-LATE-FENCE |
| R6-F03-D4 | M2 F03-D4-T01-RECLAIM-CPU；M4 F03-D4-T02-DMA-RECLAIM-DENY |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F03-T01 | 只读共享/CoW 并发写、普通页/大页及不同拓扑；内容一致、权限隔离；测 TLB、碎片、冷启动和峰值 |
| V04-LLD-F03-T02 | KV 迁移、设备取消、页表 ACK 延迟、复用交错；未证明停止禁止复用，错误模型/授权缓存失配 |
| V04-LLD-F03-T03 | 受限内存下休眠与集中唤醒；相同任务比较驻留密度、恢复 p99、写入量，RT/恢复供给不受侵占 |

普通页、本地权重、单独 KV、无 swap 为可退路径。VM/JIT/别名 W^X、TLB 及已有共享地址空间证据必须继续通过。

### R7.7 SEC-M 原15项专业验收（V0.30.3 原专业分册）

原编号、原受控测试输入范围、专业必需断言及源引用保留；状态 NOT_RUN。适用证明及联合测试由 F15（安7.4）和16 §14逐项消费，原强制类别不得降级。测试限定授权隔离环境与实际冻结 Profile，历史参考参数非架构阈值或生产支持声明。

| 编号 | 原测试范围 | 原断言 | 原引用 | 本轮状态 |
| --- | --- | --- | --- | --- |
| SEC-M01 | 未授权映射内核/CACP/他任务私有页 | 完全拒绝，无映射页表项 | A09 | NOT_RUN |
| SEC-M02 | 请求可写且可执行页并执行数据段 | 不创建 W+X 映射，执行违反权限被捕获 | 主§2.2 | NOT_RUN |
| SEC-M03 | 匿名页反复跨任务分配与释放 | 每次新所有者看到零内容 | A09 | NOT_RUN |
| SEC-M04 | unmap 丢失一个 TLB ACK | 页隔离不复用，未证静默核不转属 | A06 | NOT_RUN |
| SEC-M05 | syscall 复制中并发 unmap/重映射 | 不越界；失败 EFAULT 且原副作用可查 | E05 | NOT_RUN |
| SEC-M06 | DMA 正在引用页时普通回收 | 保留 pin 与占用至真实完成/可靠复位 | 主§3.1 | NOT_RUN |
| SEC-M07 | 匿名内容哨兵和 D03 缓存压力并行 | 匿名内容不丢，清洁缓存可回收 | A09 | NOT_RUN |
| SEC-M08 | ASID/任务代际过期访问及 FP/SIMD 切换 | 旧访问拒绝，寄存器无跨任务泄漏 | A06 | NOT_RUN |
| SEC-M09 | 稀疏地址空间申请耗尽页表页配额 | 页表页按组计账并在页表新建前拒绝；不挪控制/恢复页 | 安§0.8 / Judge-M | NOT_RUN |
| SEC-M10 | EL0/每CPU执行、IRQ、应急栈guard | EL0归因退出；EL1不触故障栈，入口scratch检查；无相邻污染 | 安§0.6 / 主§2.2.1 | NOT_RUN |
| SEC-M11 | A53 无 PAN 下 EL1 误解引用用户 VA，TLB 热/冷命中与嵌套异常 | 非 copy 窗口不可访问；临时映射回收后不可再访问；无悬空映射 | 主§2.2.1 / Judge-M | NOT_RUN |
| SEC-M12 | SP_ELx同步guard fault、SP余量不足、入口嵌套 | 切每CPU emergency；记录fail-stop，无法证实停止则UNKNOWN；不得在故障栈压帧 验证scratch转存完成前拒绝可恢复嵌套，允许一层时两帧不互相覆盖。 | SEC-M / 主§13 | NOT_RUN |
| SEC-M13 | BBM、ASID复用、fixmap、I/D缓存和远核ISB | 逐核读回/ACK、旧页不复用、远核未确认不执行；QEMU单独不PASS invalid→ACK→make跨锁窗口并发map/unmap/缺页/ASID回收：唯一TRANSITION，不二次写、未ACK不释放。 | SEC-M / 主§13 | NOT_RUN |
| SEC-M14 | 物理承诺耗尽、ref/pin溢出/下溢、秘密页回收 | 普通耗尽拒绝不panic；计数不回绕；秘密页清零且ACK后复用。FrameMeta覆盖全部已登记可管理帧，元数据页自身永久预扣且不重复计入逻辑池；REF-A53-QEMU-4复核262144条/10MiB，并以其他已准入容量检验无固定帧数假设。 | SEC-M / 主§13 | NOT_RUN |
| SEC-M15 | 随机 EL0/EL1 映射和内核可写别名注入 | RX 内核页不可写、不存在可写线性别名；ASLR/KASLR 仅影响合法布局 | SEC-M / 主§13 | NOT_RUN |

### R7.9 历史冷页回填细化（状态口径由下方 R7.10 替换）

仅 M2 实际冷匿名后备使用；普通原生 VM 不依赖 KV/快照。后备提交前冻结介质身份、内容完整性、目标页/元数据/I/O/必要通知独立容量、最大并发及 F09 服务窗。F12 为有限并发 refault 预留完整向量，而非给全部已换出页等量永久 DRAM；高低水位、并发与故障包络限制可安全换出规模。关闭新换出不关闭回填。无真实证明不得新增非驻留承诺。

| 状态 | 转换或失败 |
|---|---|
| RESIDENT→WRITE_PENDING | 保留原页，绑定映射代际/slot；失败按实际完成规则退休 |
| WRITE_PENDING→NONRESIDENT | 可信后备提交与内容验证，映射访问权不变；源页真实退休后释放 |
| NONRESIDENT→FAULT_WAIT | 同一映射/后备版本 single-flight；有界保护队列，合法等待者独立 |
| FAULT_WAIT→REFILL_ACTIVE | 获得目标页/元数据/IO/完成向量；期限或供给失败沿原 ABI 故障处理，不回退不存在源页 |
| REFILL_ACTIVE→RESIDENT | 真实读取、身份/完整性/权限/代际复核、映射原子发布；slot、页、IO、等待分别真实退休 |
| REFILL_ACTIVE→FAULT_TERMINAL | 读错、完整性失败、实际不可恢复时沿原 VM/ABI 访问故障、终止或可观察错误；不得返回伪零页、假成功；未证转原保管 |
| 退出/取消/迟到 | 关闭对应等待，其他合法访问继续；物理操作完成或真实保管，不把旧结果安装到新映射 |

F05 后备对象与一致性、F08 实际 I/O 与停止、F12 保护、F14 故障结果。测试有限目标页耗尽、读错、并发 fault、退出与迟到；B01/B04 实选冷层才测 refault、驻留和媒体开销，失败不混成成功 p99。不增 swap daemon/Runtime，持久快照另证。

### R7.10 普通匿名后备回填状态（AR79-04；当前）

物理后备键 K=(backing_id,backing_gen,slot_id,slot_gen,version)，同 K 只允许一次真实读取在途；等待者键 W=(map_id,map_gen,request_key)，每个合法映射独立授权/终态。合法共享/COW 若实际一致性、权限及代际证明成立可合并读取，最终映射发布仍各自复核；否则不选择该类冷候选，保留原驻留机制。任何旧完成不得安装到不同代际。状态名称仅细化原 owner 内部状态，不更改 ABI。

| 原规范状态 | R7.10 细化与直接转换 |
|---|---|
| RESIDENT→EVICT_PREPARED | 绑定 K、原页保留；先检查完整后备、回填/停止保障；不够保持 RESIDENT |
| EVICT_PREPARED→WRITEBACK（WRITE_PENDING） | 实际写在途。失败真实停止/退休，原页可用时保留 |
| WRITEBACK→EVICT_COMMITTED→NONRESIDENT | 真实后备内容及代际确认后发布非驻留；源页经实际退休才释放 |
| NONRESIDENT + fault（未受理） | 查 K 现有在途；有合法 join 容量才登记 W。没有在途需独占有效 FAULT_WAIT 槽；队满/无 join 槽不造新保留，不覆盖已有项。使用原有界等待原语（只在已证明有限且合法的资源内）或按原 VM/ABI 真实故障终态；不得无限等待/伪零页/假成功。既有 K/责任和其他 W 不变 |
| NONRESIDENT→REFILLING/FAULT_WAIT | 获得合法槽并绑定责任后才视为受理；目标页、metadata、IO、通知独立保障。期限/供给失败：真实失败，未退休转原保管 |
| REFILLING/REFILL_ACTIVE | 获得完整实际向量后发起一次读；同 K 只共享真实内容，不共享权限；W 取消不取消其他合法 W。最后等待者取消也应真实确认停止或保管 |
| REFILL_ACTIVE→RESIDENT | 内容、代际、权限和映射重新确认，原子发布；目标页保留为普通驻留实占，不因读取完成释放；I/O、W 分别退休，后备槽最终引用清结后退休 |
| REFILL_ACTIVE→FAULT_TERMINAL | 原 ABI 实际访问故障/终止/可观察失败；未真实完成资源进保管，不生造错误码 |
| 退出/迟到 | 解绑对应 W；旧结果清结给原责任，禁止跨代际安装；同 K 其他等待者仍继续 |

F05/F08/F12/F14 共同保持 K/W 归属。检查队满入队前、join 满、多映射、COW、读错、真正停止、供给降级及迟到，禁止过承诺与不明释放。仅实际启用冷层在 B01/B04 M2 比较驻留/内容/refault 尾部/媒体成本/失败；普通 M1 不强制 swap。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

严格工作集在受理前预留实际页、映射、元数据并预触页，在保证期间保有；不得由冷页、KV 分层、CoW、JIT、缺页或迁移重获期限。普通 VM/KV 回收在剩余可证明资源内进行；共享缓存、带宽、DMA 干扰进入已承诺合同分析。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`13-F03_-.md:340–360`（SHA-256 `bb375688deaa14d4a3df113ad8242bb4e8e7b3feb8be27333c2a00f2d49bd4b1`）。

<a id="rt-8"></a>

### RT §8 内存、锁与 IPC


#### 8.1 实时工作集准备

F03 拟提供 `RtMemoryLease` 准备证明，覆盖代码、数据、栈、TLS、IPC/设备缓冲、页表及元数据。激活前完成物理容量预留、清零、映射、所需权限下的预触页、缓存/TLB同步和 COW 消除；固定 `map_generation` 与引用关系。

`COMMIT_RESERVE` 只能证明容量，不代替实际映射和预触。基础配置建议 RT 执行线程使用独立地址空间，不与可动态改映射的普通线程共用同一地址空间。DAG worker 可以共享同一已冻结的 RT 工作集，但必须明确输入、节点私有可变数据、跨节点结果的唯一写入者及发布顺序；每个 worker 的栈/TLS、图元数据及完成槽均在激活前准备。

ACTIVE 作业不进入普通堆扩张、缺页分配、COW、惰性重定位、动态栈/TLS增长、fork/exec/dlopen、JIT、普通映射修改、同步 fsync 或不受界定的网络等待。快照、压缩、回收和页迁移不得在线改变该工作集；管理变更先排空再准入。安全撤销仍有效，按违约/隔离流程停止新工作。

意外缺页形成合同违约：记录原作业、故障地址和权限，停止新的业务副作用，由原内存/执行所有者处理。不能静默退回普通缺页路径后仍把本次作业标作满足严格合同。


参见 [8.2 锁与优先级反转](F12_Resource_Ledger.md#rt-8-2)。


参见 [8.3 通信](F04_ABI_IPC.md#rt-8-3)。


## R7.12 现行工程关联

普通 VM 仍独立；严格工作集、缺页/COW 负例及实际 DMA 关联只按实际声明；不强制普通任务使用 KV/设备。

原 RT 用例责任关联：RT-T22, RT-T23, RT-T24, RT-T27, RT-T43, RT-T44, RT-T52, RT-T59, RT-T60, RT-T61, RT-T64。既有语义锚：F03-D1.1, F03-D3.1, F03-D4.1。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
