## F05 文件系统、版本化工作区与大输出对象

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §§5、9、10；F05 §9.3–9.7、§9.14 持久受理；AO-03/07/08。  
**直接依赖** F03、F04、F12、F13；F08 仅实际设备 I/O/制品装载路径，F06 消费快照版本。M1 基础加载，M2 优化。

### 内部模块

| 子模块 | 职责与对象 |
|---|---|
| 工作区根 | WorkspaceRef、只读基础映像身份、私有版本根、属主 |
| CoW 与文件缓存 | 文件/OFD/块引用、私有脏数据、缓存与写回 |
| 大输出数据对象 | 版本、长度、内容摘要、范围读取引用、来源请求键、保留期 |
| 事务与持久提交 | 原 effect key、prepare/commit、日志空间、持久收据 |
| 回收与版本退休 | ReaderRef、保护保留、日志水位、引用和稳定性证明 |

### 接口族

| 接口 | 语义 | 提交边界 |
|---|---|---|
| F05.WorkspaceFork | 获准基础版本、子身份、额度 → 新私有根 | 只读共享；独立目录与权限在正式发布前建立 |
| F05.OutputSeal | 受限写入流、来源原键 → 不可变对象版本与长度 | 写完并提交版本才返回完整对象；部分结果明确标记 |
| F05.OutputReadRange | 版本引用、offset/length、当前授权 → 有界数据 | 逐次验证版本、范围及可访问性 |
| F05.WorkspaceCommit | 已准备差异、期望根版本、授权与原键 → 持久提交结果 | 重新核验根版本、权限及持久空间，冲突不部分发布 |
| F05.ReceiptQuery | 原 effect key、授权 → 已知结果或 UNKNOWN | 同键同摘要复用；不同摘要拒绝 |

### 性能机制和持久化

基础映像用内容版本标识，只读共享，派生工作区拥有独立根；修改首次写入才分配私有数据和元数据。创建/克隆按根引用而非递归复制所有数据，惰性生成独立文件状态，但目录/OFD 和映射仍有独立检验。并发分支合并基于明确的期望版本，冲突交用户态策略处理。不得隐式覆盖目标版本。介质未支持 CoW 时允许用有界复制或拒绝，新增 media 格式须独立迁移与读写保护。

工具大输出按阈值写入版本对象；返回句柄、有效长度、截断/完整标识与来源键。摘要、向量索引、Embedding 留在受限用户态服务。读取由 F13 按实际对象权限验证。异步追加与批次刷盘可降低小文件开销，但明确区分易失接收与持久确认。对依赖掉电去重的外部写操作，在发送前确认持久 BOUND 与原键记录；设备完成不等于文件事务持久。保留的事务日志与快照都受配额和写回供给约束。

空间紧张时先背压新工作；完成、收据、关键日志与必要回收保留专用容量。快照保护版本、仍有读引用或未决事务不得回收。回退到旧工作区版本必须是当前权限下新单调事务，外部副作用仍处理原键。

### 跨 owner 实施契约（继承）（A04/A05/A11）

提供不可变根和持久 BOUND 凭证，参与 CutCollect，保留切点引用及切点后原义务；EffectReceiptBind 仅记录真实来源证据，ACK 不抹去 UNKNOWN。复用只读基础版本，私有根及引用有独立授权和额度。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。

| 新增候选语义接口 | 输入及输出 | 实施/验收 |
|---|---|---|
| F05.EffectReceiptBind | `effect_key:Key;transport_ref:Ref;digest:Digest;service:Ref;proof:Optional<EvidenceRef>` → `receipt:Ref;knowledge:Enum` | R2-ICD-072；原 owner 门；UNBOUND |



### 模型制品与版本存储

版本化模型及缓存制品通过既有持久事务发布，精确 key、校验、保护与退休；缓存过期或损坏安全 MISS/拒绝，不能复活旧执行权。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F05.ModelCacheLookup | 精确版本/编译后端/授权域绑定，失配 MISS，不恢复已撤销执行权 | R3-ICD-006 |
| F05.ModelCachePublish | 受信制品校验、事务完成后发布；并发冲突/损坏不发布，持久承诺依原门 | R3-ICD-007 |

#### 模型文件、加载与编译缓存（EA06）

F05 持权重/Tokenizer/配置/摘要的版本化文件，F03 mmap 只读实页、页缓存/预取，F13 当前权限。EL0 Runtime 负责图解析、量化/编译、算子语义。ModelCacheKey 绑定模型/图/精度/量化/形状/编译选项摘要、后端/编译器/设备 ISA/微架构、驱动/固件兼容身份、Schema/授权域；不能只按文件路径/模型名命中。状态 DISCOVER→VERIFY→PREPARE→COMPILE/LOAD→SEAL→PUBLISH；候选未提交不可用，持久缓存走 F05 原事务与真实持久证明。版本/固件/驱动变更关闭旧缓存新消费；旧引用有界保留。损坏、过期、权限不足则 MISS/拒绝并按预算安全重编译或已有后端。模型/编译输入输出不可信，受限 EL0 解析，加载前验证格式/边界和权限；CPU JIT 继承原 W^X、物理别名、跨核 ACK 与退休。缓存文件不自动获得执行权。预热受 F12/F10 限制，不能挤占前台/恢复。测冷/热实际缺页、读字节、编译、可用时间及 TTFT，先证正确版本/质量。

- 电源转换和设备故障恢复（EA09）：本域消费 [F06 主责条款](./F06_Checkpoint_Recovery.md)，本模块只持本域真实事实与执行门。

#### 版本来源、并发制品发布与失效（R3-B03/B10）

ModelCacheKey 之外使用 ModelManifest（可信输入版本/摘要、来源声明及其验证状态）与 ArtifactManifest（输出制品摘要、构建输入集合、编译器/后端真实身份、实际目标设备与兼容范围、构建 provenance、授权域及版本），两者不可互换。以受保护键登记 single-flight 槽：EMPTY→BUILDING(owner_gen)→VERIFYING→SEALED→PUBLISHED；F12 限编译/磁盘/temp、等待者与恢复。原 F05 提交事务 CAS 发布同键不可变制品；同键异 digest 不静默覆盖，冲突拒绝或显式新 revision，崩溃后查询已提交根/清理可证未用准备；旧读者保留有限引用，失效水位禁止新读。F05 证明来源/完整性与持久化，F08/F13 才判断设备加载合法性；不可验证来源/兼容时 MISS 或拒绝，不把已缓存视为可执行。记录实际 cold/warm 和失效路径，缓存授权标签依 F13，撤销后禁止新可控读取。

#### 模型制品构建接管、失效与执行闭包（R4-C09/C04/C11）

CacheBuildIntent 绑定精确 key、build_generation、实际 builder principal/domain、immutable input refs、staging 根及 grants。BUILDING→VERIFYING→SEALED→PUBLISHED；BUILD_FAILED（可证无发布）、BUILD_UNKNOWN（查真实事务）、ABORTED 独立结束。实际 F05 单一 CAS 以当前 build_generation、期望根/失效水位、真实持久标记及权限检查原子发布；旧 builder 被撤销/接管后无发布权，即使后来完成也只归旧工作/资源。接管须证旧发布能力被 fencing，若旧计算/写入不停止，则新的 builder 使用独立 staging、峰值和完成/恢复额度；未知持久提交先按原事务查询，不覆盖同键。等待者有固定 deadline/容量，取消独立，超时不令构建停止；编译并发与负缓存时限有界，禁止重编译风暴。校验 manifest 来源和 artifact 内容只证明完整性及身份，不表示模型语义可信或可执行；EL0 CPU 装载/ELF/JIT 依原 ABI、W^X 及 F03/F13，设备程序由 F08 实际门验证，而非缓存签名赋权。

普通文件、输出对象、日志、共享映射及派生缓存均消费 F13 源保护域约束；受限域不得借普通文件写入自由外发域；撤销关新受控引用，不保证已复制数据擦除。最小 CPU-only 文件加载依已有获准原生文件或受保护不可变模型映像，F08 加速器只在实际异构/设备存储路径需要，M2 设计优化不构成 M1 先决。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

块设备/文件 cache 和持久事务沿真实 owner；CDCF 设备操作完成或复位不等于 FLUSH/业务持久成功；原键及收据继续管理。LKC 不拥有独立VFS；普通文件不依GPU/NPU。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

原 LAC §9.2/§9.3/WP04：VFS 受保护根视图，路径/链接/rename/锁/权限、类型化查找与 Linux errno；不泄露视图外信息。F02 FDTable 引用 F05 文件型 OFD（共享偏移/状态），F04 IPC/F07 socket 分持对象；open/dup/fork/CLONE_FILES、close 与 mmap/在途引用分开。动态 loader/文件映射及数据按批准不可变包/依赖绑定，F03 持 VM。运行时、应用只读与可写数据视图独立；包提取不自动执行安装脚本或授管理权限。持久原键、BOUND、业务事务、实际 FLUSH 与终态分别证明；文件 fsync 非目录持久。程序与数据回退独立，失效旧 writer 不写新格式。LA-T02/06/07/08/09/16/17/19。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**SEC-F 文件与持久门**：F05 权威文件/目录/ACL/inode/OFD、内容/脏版本与持久结果；F06 权威不可变切点和恢复协调；F03 负责真实映射/backing，F08 负责真实设备完成与FLUSH。Agent 工具工作区隔离视图、模型/制品只读根、scratch、版本化提交及明确授权目标；LAX VFS/路径/errno 仅在授权视图内报告真实语义，包/脚本不授额外权限。外发文件与落盘/共享用途各消费相应当前能力，不以文件名或摘要充当授权。已完成持久事务按原键/收据、真实 COMMIT/FLUSH 与版本判断，未知结果只查证，不能因超时、复位、进程退出或回执失效重做。文件型 OFD 引用与映射/在途 I/O 真正独立；关闭 FD 不回收活引用。快照/缓存优化维护不可变历史、保护写门、同步持久区别及原介质布局，无新格式或快路径绕门。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-02、FP-05、FP-06、FP-07、FP-08、FP-09、FP-15）

#### 普通文件、冷层后备及明确的增量功能
M1只要求现有文件/OFD读写、模型文件只读映射（实际使用条件）及原持久语义；M2 CoW工作根、现有builder公开制品是独立显式功能，不把旧WORKSPACE-COW案例当M1普通程序必需。F03匿名冷层若启用，F05仅提供获准易失后备范围/slot所属主体、实际媒体结果与读写有效版本，预留存储/IO/恢复供给；F03仍持映射及页权威，F08真实I/O停止，slot未知不返，未实际写成不能反推源可丢。候选不承诺使用后备使程序断电可恢复。现有持久数据与快照保护不可降低。以真实读/写字节、缓存实页、预读过量、写放大、合法冷/热准备成本为效益；普通模型加载不依编译服务，外部已有builder才允许缓存发布。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

在原文件读写、mmap、CoW及提交内选择缓存/预读/批处理；不可另建普通/AI文件缓存权威。任何预读失败不误报数据、根发布及receipt仍由原门；外部已有builder模型制品协作仍属实际显式功能，不启动编译服务。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N03，D1/D3/D4：先优化已有 open/read/mmap、文件页缓存/一致版本、合法预读、淘汰和实际I/O队列。既有引擎自身缓存设置不变，OS 不解析模型制品格式。ModelCacheLookup/Publish 仅外部已有 builder 主动提交不透明 key、稳定制品、受保护来源；single-flight 仅仲裁真实发布租约和 staging。OS 不选择、启动或替代编译器，不建常驻编译服务；MISS 由原调用者决定，普通路径无依赖。撤销/失效先 fence token，未证停 staging/账保留，F05 CAS+真实 durable 及当前授权确认后发布；实际执行仍走 F13/F03/F08。普通加载与旧 builder 迟到用例独立。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 文件/cache/CoW、不可变制品发布、持久收据。**范围排除及退化：** 模型加载、编译、语义缓存由既有外部Runtime；无发布服务仍能普通读写/mmap。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：builder执行位置与依赖待确认；关联 R71-N03，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 版本化文件、真实CoW、封存范围、缓存/持久收据。
- **语义及职责边界：** 编译、摘要、向量索引和语义缓存只在受保护EL0；实际原根证明保留。
- **可归因验收：** 加载冷/热、写放大、页共享、工具输出字节和提交时延；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；编译/缓存归因需细化；关联 R7-K02、R7-K04、R7-K05；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 文件和持久事务、版本化模型/工作区及受限输出；不管理 GPU 命令或模型语义。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| WorkspaceRoot | workspace_id, root_version, parent_ref, principal, retained_refs, expected_gen | F05 单一文件根权威；子根写入隔离。 |
| FileObject/OFD | backing, file_id, open_state, offset, ref_count, rights/view_gen | 保持原 FD/OFD/SCM/exec 语义，F02 FDTable 引用。 |
| OutputObject | key, immutable_version, length, digest, partial_state, data_policy | 大输出句柄；范围读取受当前权限。 |
| PersistentReceipt | effect_key, request_digest, service_ref, admission/knowledge, receipt_gen, durability, protection | 业务结果、持久标记、收据退休不同事实。 |
| ModelManifest | content_digest, origin, versions, approved_scope, layout_ref | 来源/完整性与执行授权分开。 |
| CacheBuildIntent | cache_key, build_gen, builder, staging_root, artifact_manifest, reserved_capacity, invalidation_gen | single-flight、真实持久 CAS，旧 builder 不再发布。 |

<a id="f05-d1"></a>
#### F05-D1 版本根、惰性 CoW 与模型文件加载
创建工作区：读取可信不可变根→核验原根版本/能力→F12 准备 independent root/metadata 与必要 quota→实际 F05 根发布门 CAS→F02/F13 启用受保护主体。读者保留明确 root ref。首次写入以实际文件/块 CoW 分配私有块和元数据；若实际介质没有可证 CoW，允许有界复制或拒绝，不创建第二媒体格式。并发提交以 expected_root CAS；冲突返回冲突不部分覆盖，用户态可以选择合法新事务。保留原 FD/OFD 的共享/继承/锁定，不因为 logical WorkspaceRef 复制所有 FD。模型冷加载优先已有受保护文件/不可变镜像→F03 只读映射→有界预热；基础 CPU M1 不要求设备加速器、完整模型编译或 M2 缓存优化。实际存储设备按原 F08 驱动门，仅加速器装载是条件依赖。
<a id="f05-d2"></a>
#### F05-D2 输出对象与范围访问
工具输出可能很大。按已注册阈值以有限 chunk 追加到受保护 staging，记录来源 key/数据策略/完整或 partial 状态。达到限额停止新追加或允许受控流式分页，绝不假造完整；封存必须写入稳定长度/digest 与 immutable version。F05.OutputReadRange 校验当前实际身份、源策略、offset+length 算术、版本/保留引用；返回有限切片/游标，缺页/IO 等待使用原 F04，不持对象锁跨等待。摘要、向量索引、embedding 为 EL0 派生任务，限制域信息不能借摘要解除授权。日志追加批量、flush 和媒体持久确认分开；只有真实持久证据才返回 durable。
<a id="f05-d3"></a>
#### F05-D3 事务与权重制品并发缓存
真实 effect_key、摘要、服务、受理和持久 BOUND/收据依原 A05，不以连接缓存替代业务持久。制品 single-flight 区分三种互斥角色：
```text
lookup_or_build(exact_key):
  current = verified_retained_lookup(exact_key, current_auth, invalidation_gen)
  if current.valid: return HIT(current.ref)  # retained immutable ref + current access
  claim = actual F05 build_gate(exact_key, expected_root, auth, capacity)
  if claim.WAITER:
      wait_bounded_for_same_build_gen_or_return_PENDING()
      return requery_or_retry_claim_bounded_under_original_deadline() # never fall through compile
  if not claim.BUILDER: return DENIED/CAPACITY/PENDING
  # BUILDER holds unique protected publish_token for build_gen
  existing external caller compiles (not OS) in protected EL0 private staging with actual resource admission
  seal provenance and verify source versions/layout/digest/approved domain
  if current build_gen/token/expected_root/invalidation_gen/auth at F05 publish gate
     and real durable evidence if persistent:
      CAS publish artifact; notify waiters with immutable receipt
  else: retain unknown or release only proved unused staging; no publication
```
接管须先关闭旧 token、fence 发布权，旧 builder 未证停止/写入时保留原 staging 和账，新 builder 独立峰值；等待者只重查当前合法 artifact 或竞争新 fenced gen，不能凭超时直接当 builder。完整 key（模型/输入配置、adapter/tokenizer/精度/图形状、编译器/选项/后端/ISA/驱动/固件、可信 producer、授权域/版本）重验。发布证明仅完整性/来源，不授 CPU ELF/JIT 或设备执行权；实际 F03/F08/F13 门仍审核。

<a id="f05-d4"></a>
#### F05-D4 失败与存储压力
事务知识 PREPARED/COMMITTED/UNKNOWN 与介质 durable、读者引用、外部结果独立；掉电后校验实际保留/防回滚水位，按原 key 查询，不推断未知副作用无效。空间压力优先回收已退休可重建 cache，保护快照/读者/收据/关键日志及完成 recovery credits；禁止普通新事务耗尽独立必要日志与恢复块。分页/索引读取沿真实文件索引复杂度；单根 CAS O(1) 目标仅在现有索引/数据库条件，变更/校验成本按实际 changed entries/bytes O(n)，写放大实测。回退以新单调事务选择原安全根，保留原历史媒体/ABI 与所有外部责任。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F05-D1 | 版本根、文件映射与 CoW | M1/M2 | F05.WorkspaceFork;F05.WorkspaceCommit | F03 实际映射、F12/F13、现有文件 owner | 惰性共享根、独立私有版本、真实加载 | P-F05-01 | R6-F05-D1-T01；R6-F05-D1-T02 |
| R6-F05-D2 | 输出对象及范围 I/O | M2/M3 | F05.OutputSeal;F05.OutputReadRange | F04 异步、F13 数据域、F12 容量 | 不可变输出、范围/partial/读者保留 | P-F05-02 | R6-F05-D2-T01；R6-F05-D2-T02 |
| R6-F05-D3 | 模型制品及 single-flight | M2/M4 | F05.ModelCacheLookup;F05.ModelCachePublish | 真实 Runtime/编译 backend；F03/F12/F13；F08 设备条件 | 构建 generation、精确 key、staging 与持久发布 | P-F05-03;P-F05-04 | R6-F05-D3-T01；R6-F05-D3-T02 |
| R6-F05-D4 | 持久收据与空间保管 | M2/M3/M5 | F05.EffectReceiptBind;F05.ReceiptQuery;F05.WorkspaceCommit | 真实介质、F12/F13、F06/F14 原契约 | BOUND、持久确认及回收水位 | P-F05-04 | R6-F05-D4-T01；R6-F05-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F05-D1-T01 | CPU 模型映射及并发工作区 CoW | 实际同权重只读引用、私有写不互相污染 |
| R6-F05-D1-T02 | CAS 冲突/父撤销/旧 FD 引用 | 拒绝冲突、旧引用/原 FD 语义保持 |
| R6-F05-D2-T01 | 大工具输出逐页读取和 seal | 长度/摘要/完整标志真实，读取计费与权限正确 |
| R6-F05-D2-T02 | 超限/撤销/offset 溢出或并发退休 | 拒绝非法、明确 partial，不提前释放 |
| R6-F05-D3-T01 | 并发同 key、权重/adapter/版本冷热点 | 唯一当前 build 发布，无错误 hit；合法热加载 |
| R6-F05-D3-T02 | 旧 builder 崩溃/迟到、损坏、失效、容量不足 | 旧权不复活；UNKNOWN 查询原事务；不授执行权 |
| R6-F05-D4-T01 | 受控事务实际持久及恢复查询 | 只有真实 durable 标记；原 key 关联不丢 |
| R6-F05-D4-T02 | 掉电/写回失败/日志满/未知外发 | 保护收据，不自动重发，原义务保留 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F05-01 | workspace_roots, readers, private_blocks, file_metadata | count/bytes | 工作区/只读共享和文件索引实际容量 | 拒绝新 clone/事务，旧引用保持 | UNBOUND |
| P-F05-02 | output_object_max, chunk_bytes, range_max, retention_slots | bytes/count | 工具输出分布及校验写/读成本 | partial/背压，不伪造完整 | UNBOUND |
| P-F05-03 | build_slots, waiters, cache_bytes, staging_peak, build_deadline | count/bytes/ns | 实际模型/编译及 persistence | MISS/有界等待、合法重编译或 CPU | UNBOUND |
| P-F05-04 | journal_reserved, receipt_slots, protected_roots, flush_window | bytes/count/ns | 真实介质和原持久契约 | 不接新普通事务，持久与恢复供给保留 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F05-D1 | M1 F05-D1-T01-WORKSPACE-COW；M1 F05-D1-T02-ROOT-CAS-LOSE |
| R6-F05-D2 | M2 F05-D2-T01-OUTPUT-RANGE；M2 F05-D2-T02-RANGE-OVERFLOW |
| R6-F05-D3 | M2 F05-D3-T01-BUILD-OWNER；M2 F05-D3-T01-BUILD-WAITER；M2 F05-D3-T02-WAITER-TIMEOUT；M2 F05-D3-T02-STALE-BUILDER；M2 F05-D3-T02-CACHE-SOURCE-UPDATE |
| R6-F05-D4 | M3 F05-D4-T01-DURABLE-EFFECT；M2 F05-D4-T02-POWER-LOSS |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F05-T01 | 并发克隆、修改、合并冲突与父退出；不同 Agent 工作区隔离，测克隆延迟、实占块和元数据 |
| V04-LLD-F05-T02 | 大输出流/范围读取、尺寸超限、权限变更；无跨域数据，输出状态准确；比较整包拷贝与对象读取 |
| V04-LLD-F05-T03 | 提交前后、回执前后中断供电和日志耗尽；原键收据可对账、无重复提交、旧版本保持 |

普通文件及既有事务格式沿唯一原生文件owner；关闭优化必须先停止新克隆/持久模式，保留旧根及收据直到真实退休。

### R7.7 SEC-F 原13项专业验收（V0.30.3 原专业分册）

原编号、原受控测试输入范围、专业必需断言及源引用保留；状态 NOT_RUN。适用证明及联合测试由 F15（安7.4）和16 §14逐项消费，原强制类别不得降级。测试限定授权隔离环境与实际冻结 Profile，历史参考参数非架构阈值或生产支持声明。

| 编号 | 原测试范围 | 原断言 | 原引用 | 本轮状态 |
| --- | --- | --- | --- | --- |
| SEC-F01 | 目录 cap 外路径、非法组件、超长路径 | 副作用前拒绝且未新建 inode 或块 | 主§9.1 | NOT_RUN |
| SEC-F02 | 跨文件/组访问、伪造cap、ADMIT与撤销交错 | 重验/预留/受理同门；撤销前后线性化；无越权或cap槽泄漏 | H01 | NOT_RUN |
| SEC-F03 | 已打开文件 unlink 和关闭后 inode 复用 | 前者 EBUSY；旧代际 handle 永不访问新 inode | A06 | NOT_RUN |
| SEC-F04 | 新扩展块跨目录复用、缓存驱逐后读取 | 新块清零，无旧文件尾数据 | A10/主§9.2.1 | NOT_RUN |
| SEC-F05 | BEGIN/REDO/COMMIT/超级块每 FLUSH 边界断电 | 按A10的A/B子场景分别判定：双份有效且提交链可证时恢复已确认fsync；最新代不可证明时RECOVERY_REQUIRED/EIO，禁止正常挂载及成功回复；未确认不虚报。 | A10 | NOT_RUN |
| SEC-F06 | COMMIT/分段FSYNC与ACK丢失、同键重试 | 每段前缀与收据同事务，最终DONE才承诺目标；UNKNOWN查询不重做 | E15 | NOT_RUN |
| SEC-F07 | D04 档位切换与 fsync 并发 | 本事务不可拆；元数据完整闭包 | A05 | NOT_RUN |
| SEC-F08 | 普通业务访问/删除 BootEpochStore | 拒绝；格式、计数和恢复证据保持 | A01 | NOT_RUN |
| SEC-F09 | 新镜像、畸形目录/extent/ACL/索引及跨启动主体 | 新格式化镜像可写；全量扫描拒绝畸形；持久主体配额重建一致 注入已持久新代日志后最新超级块损坏、单份失效、同代异内容及高代有效记录；必须RECOVERY_REQUIRED/EIO，不开放普通文件服务、不宣称旧代fsync恢复。正常双份完整崩溃路径仍验证已确认数据。 | 主§9.5 / Judge-F | NOT_RUN |
| SEC-F10 | REF-A53-QEMU-4与LEGACY-V0301-MEDIA参考回归：8MiB FSYNC分段、配额耗尽、易失WRITE查询 | REF-A53-QEMU-4与LEGACY-V0301-MEDIA参考回归：≤128 home块/段；中间BOUND、最终DONE；易失/持久键分离；UNKNOWN不重做 固定D03档(4096,64)，专用组/主体及8MiB已初始化连续文件，预留2048脏页、冻结WRITE与背景回写，验证分段FSYNC；低档另测前置背压，不假称全部8MiB脏页可驻留。 | 主§9.6.1 / SEC-F06 | NOT_RUN |
| SEC-F11 | REF-A53-QEMU-4与LEGACY-V0301-MEDIA参考回归：8线程多流乱序、alloc_seq跳号、退休后重放、重启/复用 | alloc_seq=issued_hi+1；同键查重；连续退休；旧键不再执行；跨启动仅原principal查询 ADMIT v3提议版本/ACL失配、COMPLETE v1未知枚举、同键异摘要、NO_EFFECT有/无真实证据、UNKNOWN不退休及终态不可回退。 | SEC-F / 主§13 | NOT_RUN |
| SEC-F12 | REF-A53-QEMU-4与LEGACY-V0301-MEDIA参考回归：单组8持久票据满、连续≥9次易失WRITE（逐次ACK） | 只拒本组新持久票据；WRITE不占持久票据，其他组/恢复继续 | SEC-F / 主§13 | NOT_RUN |
| SEC-F13 | 打开者阻止unlink、共享目录耗尽、无权撤销 | EBUSY；仅holder/祖先或静态恢复角色撤销，真实引用终结才复用 | SEC-F / 主§13 | NOT_RUN |

### R7.9 历史直接消费

冷匿名后备和耐久快照不同 scope；真实后备/slot 终态，不冒充断电持久性。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

易失 cold backing 仅用于正常页回填，不得宣称掉电恢复。实际 DURABLE_ROOT 使用真实耐久根、原媒体确认及 F12 后备责任；外部 EffectReceipt 原合同独立。按 backing_id/backing_gen/slot_id/slot_gen/version 真实退役，最后引用解除前保留槽位。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

严格路径不依赖不可界定的文件缺页、日志写回或持久化等待；需要文件制品时在激活前准备。软件入队、持久化确认及实际介质完成明确分开，普通存储优化不能消耗已承诺供给。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`11-F05_-.md:465–470`（SHA-256 `09baebeb87ba44bbc860b6a7ced109aa26a7b9c1df622776228db6cf2d8dd34f`）。


### 实时配置的跨册约束

严格作业的同步路径不等待通用文件系统或持久事务。异步写入先保留有限队列、后端服务和收尾预算。作业超时后，已承诺写入仍由原事务所有者完成或按 UNKNOWN 恢复，不得提前退还占用。

详见[实时需求](../16_Integration.md#rt-4)与[取证计划](../16_Integration.md#rt-matrix)。

## R7.12 现行工程关联

在真实存储路径发生时向 F08、F12 提供持久/停止事实；不新增所有 RT 任务的存储依赖。

原 RT 用例责任关联：无独立原 RT case owner；仅原实际专业路径按消费事实协作。既有语义锚：不新增强制 RT 实施切片。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
