## F15 Agent 性能基准、正确性验证和工程验收

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §16；V0.30.3 F15 §11–12、现有证据分层和判定器；03/04；全部 AO。  
**依赖** 各模块提供契约及真实证据。F15 自 M0 建立基准，全部阶段独立判定。

### 内部模块

| 子模块 | 职责 |
|---|---|
| 追溯目录 | 需求、LLD、接口、候选 ID、语义修订、生产者与消费阶段 |
| 工作负载生成 | 固定模型/输入、到达序列、生产与 synthetic 分列、资源/安全语义 |
| 正确性判定器 | 请求唯一性、资源守恒、授权隔离、真实停止、时间合同 |
| 故障与边界测试 | 受控候选路径内的耗尽、取消、停机、迟到、重启、失联和回退 |
| 性能采集及统计 | 原始数据、分位数、负载/正确完成分母、峰值、置信度 |
| 运行证据及门禁 | 当前代码/构建/Profile/平台及原日志绑定，正式与诊断分开 |

### 接口族

| 接口 | 输入 → 输出 | 边界 |
|---|---|---|
| F15.CandidateRegister | 条款、接口、用例语义及来源 → 新候选记录 | 独立于旧 TestRegistry；正式编号待批准 |
| F15.BenchmarkManifest | 工作量、控制/实验、样本与阈值 → 冻结测量计划 | 先登记再运行，未绑门限只报告观察 |
| F15.EvidenceEvaluate | 已绑定原件、判定器及证明类 → PASS/FAIL/NOT_RUN（按适用既有正式规则） | 无实际证据不得生成 PASS；工具摘要不是原件 |

### 基准场景

| 场景 | 对照组与实验组 | 主指标及正确性 |
|---|---|---|
| B01 等待突发 | 常驻线程/现有等待 vs M:N + 批量唤醒 | P99 创建、等待驻留内存、切换/完成；无丢唤醒 |
| B02 交互与后台混跑 | 现有规则 vs 状态感知/局部性；固定组 vs 弹性组（支持时） | 交互尾延迟、后台最低进度、RT 合同 |
| B03 长上下文 | 私有 KV、普通页 vs 受准入共享及分层 | TTFT、TPOT、带宽、缓存命中和迁移峰值；输出正确 |
| B04 内存压力与恢复 | 不休眠 vs 可重建回收；基础克隆 vs CoW | 活跃/空闲密度、唤醒峰值、持久写入；无提前复用 |
| B05 工具扇出 | 基础连接/整包 vs 复用/流式/范围读取 | 首响应、网络与 IPC 字节、p99、正确完成 |
| B06 设备提交 | 单条/普通 IRQ vs 有界批量及中断策略 | 设备利用率、DMA 字节、CPU/完成；真实停止 |
| B07 长时浸泡与故障 | 同一原生owner的参考/组合优化策略、固定故障序列 | 峰值及趋势、在途/UNKNOWN 守恒、恢复耗时 |
| B08 控制面与诊断成本 | ON/冷 OFF、采样开关、相同工作量 | 正确吞吐、额外 CPU/完成、尾延迟、审计及恢复 |

每组固定源码/树、构建、镜像、ISA、硬件/固件、Profile、模型/Tokenizer/量化、请求长度、输入、到达序列、随机种子、安全和正确性判据。基准包含单项 A/B 与组合优化，冷启动和预热分列，多重复及顺序随机化或交叉验证。吞吐以正确完成数/有效窗口为分母，失败/拒绝/超时/UNKNOWN 分列，零完成的单位成本不定义。可设置原 V0.30.3 与同安全同功能的 Linux 参考基线，但仅在实际负载/配置可比时作比较，不能用不同实现目标的数字当系统结论。

admitted TTFT 定义为真实受理至首有效 token 交付；arrival TTFT 另计可信到达时间至同一交付；TPOT_request_mean_ns 为同一请求首至最后有效 token 交付的增量用时除后续 token 数（少于两个 token 不定义）；ITL_ns 为逐相邻有效 token 交付间隔，单列分布及样本权重；禁止混合两者；另报告工具首响应、完成至可运行、可运行至派发、请求全程的 p50/p95/p99/max，p99.9 需有足够独立样本。观察设备/时间计数器不可用时报告不可测。性能收益门限与允许退化在对应平台实际校准后另行冻结，不在本文件编造数字；禁止靠拒绝请求或缩减安全语义改善均值。

正式验证保持现有 STATIC_EL1/MODEL_CHECK/RUNTIME_QEMU/ARCH_A53 等 proof_class 原义及 G 门聚合规则；host 模型、QEMU、实体时序、其它 ISA 不混用。保持历史分母和原有用例；新增 V04-LLD-* 候选在 F15 登记后才成为正式目录。每次执行绑定 semantic_revision、原件摘要、源码/构建/镜像、平台、配置、命令与退出码、证据生产/消费关系、判定器、实际产品 run_id。未运行保留 NOT_RUN；已有可靠 FAIL 不能被后续重跑篡改，重跑用新 run_id。

### 跨 owner 实施契约（继承）（A13/A14/A15）

保存 51 组旧候选，新增 R2 子场景与接口级独立断言；校准与确认独立，按实际参考四核参与、方向对和真实原件核对；每项 NOT_RUN，不替换旧目录。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。


### 综合性能、质量和证据验收

独立验证统一候选矩阵与物理机 benchmark，旧 51/77/219 与正式分母不变；对照指标只在校准冻结后验收。

#### 联合性能与品质基准（EA11）

保留 R2 的 B01–B08、51 组、77 子场景、219 接口检查的原义及正式分母。本地/异构计算候选基准先校准，再用独立确认集和已冻结门；同硬件/模型/质量/功能/安全语义/并发与到达序列对照。后端数值差异用预登记质量判据，而非默认逐 bit 一致或以降质换吞吐。冷/热启动、持续热稳态、电池/插电、显示/输入、后台任务分别报告；固定环境温度、屏幕/背景、硬件/驱动/固件、种子、实际频点及电源策略（热策略对照仅改变登记变量）。QEMU/host 证明功能状态机，不证明物理设备吞吐/热/带宽/能效。

| 指标 | 候选相对目标，非正式门 | 口径 |
|---|---|---|
| 热模型启动 | 耗时降低 50% | session 请求→合法可用，冷启动独立 |
| 首 Token | 降低 20%–40% | arrival/admitted TTFT 分列 |
| 持续推理 | 正确吞吐提升 10%–30% | 热稳态 token/s，质量与错误门 |
| Tensor copy | 字节降低 50%–80% | 实际 copy/staging/DMA 分类 |
| 单位正确任务能耗 | 降低 20%–30% | 同测量边界；零正确不造比值 |
| 多会话内存 | 实占峰值降低 30%–50% | 唯一 backing、私有、临时、元数据；VA 独立 |
| AI/桌面混跑 | 交互 P99 降低 30%–50% | 同输入/显示/背景；不得提高拒绝/丢帧获益 |

门限、样本量、时窗、允许退化和故障条件均 UNBOUND，校准后固定再验证。不将候选数字、论文或模拟当实测。记录 offered/admitted/correct/rejected/error/timeout/UNKNOWN，各事实轴独立；观测成本、温度曲线、实际核心/设备、功率质量。R2 A13 CPU0–3 的 32 场景完整保留，EA-CPU-REF 覆盖实际 CPU0–3；其他规模/拓扑独立，CPU0 无固定角色。真实源提交/树、构建、平台/Profile、配置、判定器、原始日志摘要、run_id 均需匹配；旧失败保留，未运行 NOT_RUN；F15 不自动提升正式 G 门。


#### 逐能力消费条件与端到端性能验收（R3-B07/B11/B13/B14）

统一 cross_module_cases.csv 中每行写明适用 Profile、required/conditional interface、前置事实、生产阶段、消费门、证据计划及判定器；条件不满足记录 N/A 依据（未实现/缺输入则 NOT_RUN，并非 PASS），CPU-only 不消费 GPU/NPU Submit/驱动/停止，实际探测可选。旧 ID 和原断言保留，修订新增断言使用 R4 候选 ID 和独立语义修订，不改历史证据。test_id、semantic_revision、run_id、proof_class 按既有 F15 规则，静态/宿主/原生 QEMU/实体分列。真实 CPU0–3 各核、跨核 SIMD/异常、冷 OFF、load→infer→wait→resume→exit；设备逐路径硬件证明。测试执行和正式门维持 NOT_RUN/原状态。

基准在统一 benchmark_profiles.csv：冻结实际模型/精度/质量判据、输入长度/生成长度、并发/arrival seed、预热、完整系统能耗边界、观察开销、各硬件/频点/驱动/固件、屏幕/后台/环境温度/插电电池。arrival TTFT=可信请求到达→首个有效输出 token 被交付；admitted TTFT=真实受理→同首 token；TPOT=(最后有效 token 交付−首 token 交付)/(有效 token 数−1)，不足 2 个标 N/A；分别保留逐间隔分布、流式背压及正确完成率。用户输入到实际显示需可信输入/呈现时间戳，未可用仅报受控端点。CPU copy/staging/DMA bytes 分计，不将映射称作复制或零拷贝自动等于无 DMA；unique backing 实占与 VA 分账。J/正确完成在固定完整系统同测量边界积分，空载基线/误差分列，零正确时未定义；禁止只报局部设备功耗作整机收益。

持续运行 EB04 候选最短 30min（仅候选），冻结 W/H、温度和有效吞吐/频率变化的稳态谓词：连续 H 个 W 窗口温度趋势与正确吞吐变化均在独立校准界内，且无未解释模式变化；热稳态窗不含热启动段。预登记最大时长、保护/失败停止及达不到稳态的 NOT_RUN 或已可靠 FAIL 原因，不挑选有利短段；具体数值 UNBOUND。预登记校准集及独立确认集、交错配对次数、样本量和允许退化、置信区间/原始分布；正确性、质量、安全与保障不降级，拒绝、丢帧、错误及超时分列。候选百分比只是研发目标，不写为正式阈值或已测成果。

#### 直接依赖、基准准入与完整分母（R4-C11/C12）

M0/M1 首次运行路径分为「已有原生最小闭包是否可运行」和「优化前后实测比较」：真实 CPU/ISA/boot、已持权的最小文件/内存/ABI/线程同步、固定 Runtime/模型/输入与合法质量断言是原型直接输入；获得真实 load→infer→wait→resume→exit、CPU0–3、冷 OFF 运行原件是 M1 退出而非开工前置；F08/GPU/NPU、动态 DVFS、M2 优化缓存、休眠、远端及 CXL 非 CPU-only 必需。尚无真实源码/硬件时登记 UNBOUND，不推断能力。按 profile/case 逐条核对真实实际路径与条件项：条件接口仅当对应能力被选择并实际可调用且场景会消费时纳入；对于功能缺失本身的负例，以实际能力证明及“没有非法调用/提交”作为断言，不要求缺失接口执行；声明支持而未实现/缺原件 NOT_RUN，不作 N/A。复用真实源码/构建/Profile/判定器/证据身份，stage 列为生产/消费，不把后续实验设为原型开工门。

流式 TTFT 严格使用 F04 已合法发布并实际交付的首有效 token（不能算内部生成），arrival/admitted 两者分别报告；工具和桌面输入到真实响应另定义。每次请求在固定到达/观测窗口记录 offered、admitted、有效首 Token、最终 success/error/partial/cancel/timeout/UNKNOWN（事实轴独立）。首 Token 缺失、失败/拒绝、窗口截尾分别统计并给出分母，成功样本条件分位数与全请求成功率共同判定，禁止隐藏未产生首 token 的请求；TPOT 只在有效连续输出≥2 时定义，逐 token 间隔与 partial/error 另报，UI 交付与模型内部生成不混算。预登记语义质量（相同模型版本/任务/Tokenizer/输入和质量判据，后端数值误差有独立门）、每序列长度/并发/到达、固定 max length 和终止原因；拒绝率、漏生成/截断、后台进度、RT 合同、观测成本及资源峰值不允许暗中退化。若能耗/延迟无法匹配实际时间域或传感窗口，标不可测；旧失败保留。

基准 B03+EB01 对比 KV 增长/峰值、冷热前缀及多会话容量，B02+EB03+EB09 对比 prefill/decode 与交互/后台混跑，EB04 测持续热稳态；用相同输出长度/正确性时方谈收益。新的 case 使用 R5 独立 ID（非正式 TestRegistry），每个审计发现分至少两个可执行子场景，旧历史断言与语义保留。实际原生/物理设备、模型/host/静态检查及正式证明分开，不把文档测试表当运行 PASS。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

原 CDCF-T01–20 独立继承目录，保持 F08 §8.11A.10 原断言及候选证明、实际适用 proof_class/测试身份；71行验证索引=51原组+20继承项而非新增正式ID。驱动来源 NATIVE/PORT_RUST/LKC_SOURCE 与应用 compatibility 分类以及 OS-only A/B 分开；实体设备、DMA、IOMMU、IRQ/持久实际能力独立证明。实际 DPT/构建、UAPI、平台、阈值及 judge 未绑定时 NOT_RUN，不以构建/静态证明性能或支持。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

继承原 LAC §15–17、LA-R01–10、LA-T01–19、LA-A01–14、L0–L6、五 Profile、LA-ADR 历史状态，独立分母和条件见16 §13、requirements_traceability.csv/verification_matrix.csv。CI-0 文档、CI-1 宿主/有限模型、CI-2 Linux 参考、CI-3 CyxiaOS 原生 QEMU、CI-4 故障压力、CI-5 实体分开；绑定真实应用字节/source kind、loader/libc/依赖、平台/配置/权限、工作流、判定器和全部失败/未决。未冻结或未执行 NOT_RUN；实际原生回归、静态/动态切片、性能和适用实体证明独立。V01–05 待验证，未新增正式 ID 或 PASS。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**安全专项原稳定目录与证明消费**：84 单域 SEC 与13 J 联合为原127稳定ID子集，其他30 A/E/H保持原目录与适用义务。16 §14 与 verification_matrix.csv 逐项继承原 owner、输入范围/断言、原强制 RUNTIME_QEMU/STATIC_EL1/ARCH_A53/MODEL_CHECK 与原 G 门，不分配新机器ID。设计/代码/运行/正式裁决分开；源、平台、Profile、实际判定器/命令、原始证据、配置、权限、资源和原始失败不可混用。原 legacy Verdict v4 对应原127，新增 LA/CDCF 独立目录仍不塞入旧字段；未执行 NOT_RUN、不得以不支持/拒绝证明正向能力、不得以 QEMU 或模型证明实体硬件。KOP-01 性能同语义对照，安全断言不允许以均值掩盖错误。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-01、FP-02、FP-03、FP-04、FP-05、FP-06、FP-07、FP-08、FP-09、FP-10、FP-11、FP-12、FP-13、FP-14、FP-15、FP-16）

#### 性能假设登记、可执行度量与现行索引
M0先冻结三个真实负载切片（已有外部CPU推理、现有普通程序、实际工具型工作负载），实际source/build/ABI/硬件和模型/后端/来源分类、正确性/安全/容量、输入到达、参考策略、观测开销，尚未选定/绑定值UNBOUND。以同语义的关键路径上实际OS可消除时间为假设；在其他项不变且无新增开销时理想上界1/(1-f)，f为已核实可删除的关键路径比例（仅分析示例，不是测量）。并行CPU服务量和设备/外部等待分轴，不能把各线程时间加成墙钟。实际同owner单因素A/B，新增同步/复制/缓存污染、控制面、采样、迁移/收尾等成本和副作用全记；先校准冻结最小净收益/允许回归、样本、种子、统计方法和停止条件，再独立确认。未知不得伪造加速百分比；无净收益则维持同owner原合法策略，不新增生产模式。
统一测点：arrival_TTFT_ns = 真实首有效token交付−可信到达；admitted_TTFT_ns = 同一交付−真实受理；TPOT_request_mean_ns = (last_valid−first_valid)/(n_valid−1)，仅n_valid>=2，跨请求分布按请求权重；ITL_ns = 相邻有效token交付间隔，样本按间隔权重另报告；首次有效字节/帧分别记录不冒充token；最终正确完成latency从可信到达至实际结果合同终点。客户端已有输出或测试harness非生产依赖；语义或时钟缺证不可测，单输出不计TPOT/ITL，部分失败单列并保留已产生有效输出和失败记录不归成功。所有offered/admitted/first-valid/correct/denied/timeout/cancel/fail/UNKNOWN以及观察丢失分母对应实际事实；热稳态按真实环境/温度/吞吐趋势与计数质量，不以短峰值报告。J/正确完成同整机边界；零完成不定义。
既有17个基准和原正式门保持，跨模块新增16条候选是 FP 复审断言非正式测试号。R7.8当时WP/ICD/场景 r78_*合并视图、验证表527行含207原主目录及各独立分母，原RT 278项义务的逐项JSON未提供，不补造证明标识；实际直接消费者必须取得冻结原件后再生成正式原子集合，严禁将66案例或统计计数当278证明通过。对每一源行保留来源SHA、原文字段/原阶段、适用证明要求，原Judge/机器Registry/证据身份UNBOUND、NOT_RUN，未绑定不冒充NA。对应case的可靠FAIL仍优先，原Gate/ABI/Legacy Verdict及历史74项不修改。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

验证同一真实入口、owner、原键、状态、F12/F13及终态；单机制参考与优化参数对照只存在测试配置，不恢复独立运行模式；保持模型/Runtime/实际硬件和质量。CPU0–3、冷OFF、RT/ABI/旧门独立取证；真实实现、阈值与运行结果待绑定。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N07/N08，D1–D4：M0 固定外部引擎源码/tag/hash、二进制/构建、ABI、loader/libc、模型与后端、真实依赖/进程/库/设备。UNMODIFIED_BINARY、LINUX_REBUILD、SOURCE_PORT 分列；移植 diff 仅 OS 接入，算法/量化/batch 变化不计 OS-only。禁止 synthetic 或新写 runner 代替真实程序。M1 真实执行与无专用 API/新组件闭包，CPU0–3、冷 OFF，保留实际进程、映射依赖/调用追踪及退出；M5 严格执行16 §10.3 配对。89 行实际映射逐项冻；新增候选不修改正式门。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 真实现有ABI/源码/平台/依赖及OS独立性能验证。**范围排除及退化：** 不研发新Runtime作基准，不把测试harness当生产组件，重编/适配/外部引擎变化分列。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：基础/可选验证定义已加强，实测未做；关联 R71-N01、R71-N08，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 独立真实运行与性能证据、原门保留。
- **语义及职责边界：** 不以模型分数、Runtime优化或外部网络冒充OS改进。
- **可归因验收：** 单因素/2×2、全分母正确性、置信区间、用户可见时延与成本；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 部分符合；具体因果对照缺口需整改；关联 R7-K01、R7-K10；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 建立从设计契约到实际构建、原生运行、实体及性能证据的统一验证闭环，原 G/RT/L/B 门和源版本身份不降低。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| CandidateManifest | tree/commit; source_digest; profile; actual_symbols; capability_facts; config; suite_hash | 输入身份冻结，candidate 不等于实现证据 |
| CaseBinding | case_id; interface/owner; predicate; judge_id; proof_class; environment | 实际符号、判定器、适用性必须绑定 |
| RunEvidence | run_id; candidate_manifest; toolchain; artifact; raw_logs; outcomes; failures; time | 实际运行证据与唯一源码身份关联 |
| BenchmarkPair | baseline_id; candidate_id; workload/seed; quality_gate; calibrated_threshold; measurements | 同语义、独立校准与确认 |
| DecisionRecord | gate; evidence_refs; unmet; status; reviewer; timestamp | 缺证 NOT_RUN；不由设计状态推导 PASS |

<a id="f15-d1"></a>
#### F15-D1 候选、源码及能力冻结
CandidateRegister 绑定确切 Git tree/commit、原 19 分册来源摘要、toolchain/config、目标 ISA、运行环境、规格 Profile、实际符号和历史验收身份；不同 tree 的证据不能拼接成同一候选。CPU-first 与硬件可选 profile 分开。原生 AArch64/x86、CPU0–3 等实际适用执行路径须按原门要求测试，模拟器不证明实体设备/温控/DMA；不以文档断言代替代码入口。测试前冻结 case applicability、判定器、基准输入和故障注入方式，确认不是未执行阶段证据作为自身开工条件。
<a id="f15-d2"></a>
#### F15-D2 验收判定与原契约继承
**R7-C04：原子证明判定与聚合分开，可靠 FAIL 优先。** 原有 requirement、G/RT/L/B、267 interface case、275 R6 及以前候选行原义保留；R7 用例实例通过 parent_case 关联，不能替代原独立验收或覆盖历史结果。
```text
evaluate_atomic(proof_slot, evidence):
  if frozen applicability proves not applicable: NOT_RUN(reason=NA); preserve predicate proof
  if evidence cannot be bound to this identity: NOT_RUN(reason=unbound)
  if known belonging evidence contradicts frozen identity or is parsed illegal: FAIL
  if reliable actual applicable assertion violates: FAIL; persist immutable original
  if missing prerequisite/evidence or checker cannot reliably decide: NOT_RUN
  if complete required evidence and assertion true: PASS
  otherwise: NOT_RUN
aggregate(applicable mandatory atomic results):
  if any reliable FAIL: FAIL
  if any missing/NOT_RUN or required applicability unresolved or empty mandatory set: NOT_RUN
  if all required PASS: PASS
  else: NOT_RUN
```
单 slot 缺输入与已被可靠证明的断言违反分开；真正未绑定/不适用的证据不得虚报 FAIL，已核验应属本次而配置/hash 矛盾则按原规则 FAIL。缺另一个 proof 不得降级已可靠 FAIL；checker 错误不能覆盖可靠历史结果。重跑另 run_id，原 FAIL 不可变；适用性、proof_class、实际符号/Judge、原始证据及原 G 门按真实冻结。原候选 NOT_RUN，静态模型不能升格运行。CI/runner/工具超时与实际产品超时分开，不更改用户原有规则。

<a id="f15-d3"></a>
#### F15-D3 性能和用户体验基准
使用 17 既有 benchmark profile，保留 workload、同安全/质量/接口语义基线与 offered/admitted/首有效/终局分母。校准和确认数据分离，在确认前冻结阈值、seed、到达率、样本数、预热、时钟质量、交错配对和统计方法；不满足 p99/p99.9 样本/置信要求则只报告可支持的量。记录 CPU 驻留、内存峰值、page fault/迁移、KV hit、能耗、温度与稳定吞吐，比较冷 OFF/SHADOW/ON；无设备能力就不宣称 NPU/GPU 收益，禁止将远端模型网络延迟改善算作 OS 计算加速。
<a id="f15-d4"></a>
#### F15-D4 CI、故障与工程交付
设计新增 work package 逐个绑定正常/故障 case；执行实际原生/模型/实体验证证据按原等级归档。构建验证至少保留源码身份、日志、产物、配置、失败与适用性记录；正式通过以原门及实际证据为准。CI 优先在确切源码身份并行独立测试、汇总必须满足 required checks，不允许直推绕过既有 PR 规则；本设计没有授权修改代码或 CI。硬件未冻结、实际接口未映射和指标门未定列 UNBOUND；不声称可量化性能收益已实现。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F15-D1 | 候选与证据身份 | M0–M5 | F15.CandidateRegister | 实际 tree/toolchain/Profile/F01 | 唯一候选 manifest | P-F15-01 | R6-F15-D1-T01；R6-F15-D1-T02 |
| R6-F15-D2 | 条件、判定与原门 | M0–M5 | F15.EvidenceEvaluate | 既有 interface/cross/requirement cases、原 G/RT/L/B | 独立判定及状态 | P-F15-02 | R6-F15-D2-T01；R6-F15-D2-T02 |
| R6-F15-D3 | 性能基准与体感验证 | M1–M5 | F15.BenchmarkManifest;F15.EvidenceEvaluate | 17 profile、F14/F09/F10 真实原件 | 配对校准/确认记录 | P-F15-03 | R6-F15-D3-T01；R6-F15-D3-T02 |
| R6-F15-D4 | CI 与失败证据归档 | M0–M5 | F15.CandidateRegister;F15.EvidenceEvaluate | 既有 required checks、实际运行原件 | 身份绑定证据包及未完成列表 | P-F15-01;P-F15-04 | R6-F15-D4-T01；R6-F15-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F15-D1-T01 | 原生候选准确登记 | 源码、配置、符号与证据关联 |
| R6-F15-D1-T02 | 不同树/缺能力或未绑定符号 | 拒证据拼接，NOT_RUN |
| R6-F15-D2-T01 | 实际适用 case 满足完整证据 | 逐条判定、原门不变 |
| R6-F15-D2-T02 | 缺原件/阈值或执行失败 | NOT_RUN 或 FAIL；不虚报 |
| R6-F15-D3-T01 | 同语义基线/候选及真实热稳定 | 分母、质量、实际指标及统计有效 |
| R6-F15-D3-T02 | 样本不足/不同语义/缺硬件 | 不宣称性能改善 |
| R6-F15-D4-T01 | 独立测试和真实 required 汇总 | 源码一致、门槛证据完整 |
| R6-F15-D4-T02 | runner 超时/产物丢失/混树 | 不绕过、不置 PASS |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F15-01 | candidate_profiles, symbol_bindings, environment_identity | count/identity | 实际源码与 Profile | 不登记模糊候选为验证 | UNBOUND |
| P-F15-02 | case_judges, proof_requirements, required_gates | count/identity | 原验收及实际判定器 | 缺证 NOT_RUN | UNBOUND |
| P-F15-03 | warmup, repetitions, sample_floor, quality_thresholds | count/ns/native units | 独立校准后冻结 | 不支持的分位/收益不报告 | UNBOUND |
| P-F15-04 | ci_artifact_retention, run_timeout, evidence_limit | ns/bytes/count | 原 CI/证据规则 | 记录 runner/工具失败；不伪 PASS | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F15-D1 | M0 F15-D1-T01-CANDIDATE-ID；M0 F15-D1-T02-MIXED-TREE |
| R6-F15-D2 | M0 F15-D2-T01-ALL-PROOFS；M0 F15-D2-T02-FAIL-PLUS-MISSING；M0 F15-D2-T02-MISMATCH；M0 F15-D2-T02-INVALID-PROOF；M0 F15-D2-T02-MISSING-ALL；M0 F15-D2-T02-CHECKER-CRASH；M0 F15-D2-T02-RETRY-HISTORY |
| R6-F15-D3 | M1 F15-D3-T01-CPU-BENCH；M1 F15-D3-T02-BENCH-MISSING |
| R6-F15-D4 | M0 F15-D4-T01-CI-REQUIRED；M0 F15-D4-T02-RUNNER-LOST |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F15-T01 | 缺日志、错构建、错平台、空结果、证明类别不匹配；不能生成虚假正式 PASS |
| V04-LLD-F15-T02 | 基线与实验工作量/权限语义不同，样本不足/零完成；性能门无效或保留未验证 |
| V04-LLD-F15-T03 | 双向切换及故障恢复、重跑与旧失败并存；保留原请求义务、原始证据与既有回归分母 |

交付工程状态独立报告。本文全部新候选仅在文档中定义，未运行。现有 G 门状态需依据真实代码和证据更新；任何设计审阅、基准估计和 CI 通过均不能自行代替正式验证。

### R7.5 CDCF 验证消费与归因

20项原目录引用 F08 R7.5 原断言和 verification_matrix.csv；16 §12 提供工作包/阶段映射。source provenance、实际配置、实体后端及其真实能力、UAPI 参数、语义/生命周期、适用 proof、失败与未决、实际物理资源及正确完成分母，须绑定到同一证据。DPT 的构建或差分只证明相应源码范围，不证明实际硬件、安全或性能。T20 与 B06 等基准按实际适用性关联，不改变原17基准和 OS-only 配对要求，不重复计数。全部继承项 NOT_RUN。

### R7.6 LAX 原需求/应用/阶段消费

16 §13 原表保留 LA-R、LA-T、LA-A、L0–L6、Profile 和历史 LA-ADR；verification_matrix.csv 中原51+继承20 CDCF+继承19 LAC=90行，requirements_traceability.csv 原27+10 LA-R=37行，均是索引和异类分母，不变更原正式注册数量。LA-A14 范围与后续 Browser 独立；实际 glibc 首次启动/线程、原生回归、源身份和真实退出、故障及资源证据均为独立必要输入。缺运行结果或判定器不生成正式 verdict；阈值、源及配置以实际冻结为准。

### R7.7 J01–J13 原联合验收（F15 安7.3）

原13联合验证的输入范围、参与组、通过条件及原编号保持；与原 SEC 单域测试、LAX/CDCF、原有469跨模块候选的关联不计为新执行，也不覆盖原30 A/E/H。全部 NOT_RUN。

| 原ID | 原受控输入 | 原参与组 | 原通过条件 | 本轮状态 |
| --- | --- | --- | --- | --- |
| J01 | spawn 与 DRAIN、旧CPU ACK滞后 | P+M+S | 新派发不进入不合格/suspect/draining/offline CPU；任务 owner 唯一，预算跨核不双记；CPU0 无业务禁区。 | NOT_RUN |
| J02 | 任务退出与 syscall copyin/unmap | P+M+S | 无UAF；EFAULT结果可查 | NOT_RUN |
| J03 | 任务退出与FSYNC分段COMMIT、ACK丢失、撤销交错 | P+F+S PREPARED本地提议与EL1 ADMIT线性化；NO_EFFECT须权威无效果证明，UNKNOWN保持引用。 | 原票据不重做；已证前缀保留，最终DONE才承诺目标；门后义务收尾 | NOT_RUN |
| J04 | 内存压迫与脏页回写/普通完成槽满 | F+M+D | 不丢匿名/脏数据；保留完成credit | NOT_RUN |
| J05 | 日志检查点/掉电与 block reset | F+D | 按A10的A/B子场景分别判定：可证提交链恢复已确认fsync且UNKNOWN正确；最新代不可证明时RECOVERY_REQUIRED/EIO，不开放普通文件、不分配BootEpoch、不修改磁盘。 | NOT_RUN |
| J06 | 连接洪泛与 net设备DMA及AI停机 | N+D+M | TLS完成仍推进；无超量分配 | NOT_RUN |
| J07 | D06 在当前合格 CPU 集路由（包含 CPU0），交错拓扑变化、角色/业务并行与稀疏 CPU ID。 | D+P+M | 新 IRQ 目标资格正确；迟到旧中断按真实设备/CPU 代际核验，不伪造完成或进入已隔离执行路径；不以控制/业务 CPU 类型判断。 | NOT_RUN |
| J08 | D11 batch变档与D10发包积压 | N+D | 无无限凑批等待；只改下批 D10批量和回执仅EL1；TLS Verifier、Signer及解析器伪造FETCH/REPORT拒绝；真实发送/完成仍计账。 | NOT_RUN |
| J09 | svc_submitv混合法项+旧代际+非法op | S+P+F | 非法op整批拒绝；合法项按项隔离 | NOT_RUN |
| J10 | RuleProfile/config/authority 与模型代际切换、影响集对象创建/销毁、错误 AI 建议和在途配置 APPLY 交错。 | S+全部 覆盖ControlRPC晋升/回退/许可/验证/候选、旧代际与副作用前审计门；AI无授权。 | 当前有效规则批准配置变化，目标规则不能自授权；登记/PUBLISH/APPLY 重验相关依赖，跨 scope 不部分发布；已受理义务和旧解码/去重保留，不因 commit 宣称 APPLY。 | NOT_RUN |
| J11 | D14网络服务重启与旧回声结果回传 | P+N+S+D | 旧服务不接新请求；不丢终态 | NOT_RUN |
| J12 | BootEpoch持久失败与新计划提交 | F+S+P | 不发布未经持久身份的新计划 | NOT_RUN |
| J13 | 双脑跨核真实并行，尝试篡改对方模型/工作区/端点、旧代际/跨 scope/配置混用和伪造 Finding；高 severity 被外部流量操纵，独立关停任一/两脑。 | SEC-P+SEC-S+SEC-N+控制器 | 两个脑无法读写对方私有模型/端点/工作区；高严重度Finding不能生成cap/RuleProfile变更或D12新授权，Controller规则路径和已受理操作继续；检测真实source_role/epoch、snapshot/hash，记录独立FindingDisposition，任一越权为FAIL 安全脑kind/target来自登记快照；score与severity边界及hint1仅复核。伪造高分不触发独立授权，真实权威异常可在有无安全脑时分别由同一规则收紧；SHADOW/无证据不得改参数，记录FindingDisposition而非APPLIED。 | NOT_RUN |

### R7.7 原强制 proof_class 与证据索引消费

16 §14 原 F15 安7.4 的完整127类别矩阵保持；逐项 97 个 SEC/J 的 r77_required_proof_classes 从原表推导（全体 RUNTIME_QEMU 另加表列明的 STATIC_EL1、MODEL_CHECK、ARCH_A53）。保留其余 A/E/H 及实际适用后续编号；本索引不是机器 TestRegistry，也不重映射旧 Verdict。兼容目录 LA-T/CDCF 有关联而各原证明独立。本轮 NOT_RUN，不将设计合并记录作为正式关闭。

### R7.9 继承证据与测量
16 §17 与 r710_proof_graph 是 R7.10 历史证据索引，现行非 RT 部分由 R7.12 §19 保持。原127各 proof 独立，G4-QEMU 只取适用 QEMU/static/model 类，G5 需匹配 G4 与实体义务，其他 ISA 不冒用 ARCH_A53；原 G2/G3/G4/G5 适用门和 Verdict 不变。候选未经实际 Registry 不升级为稳定 ID；source digest 非 revision。LAX 组与应用 workflow、Browser 子case、RF 回退分别取证；R7.10 当时 66 RT /278 原子义务机器计划缺件；R7.11 已恢复原件，R7.12 由 §19 按实际 scope 消费。按 r710_metric_contract 独立报告 TTFT arrival/admitted、逐请求 TPOT、ITL 与真实分母，单token无TPOT；无token观测使用首有效字节/帧或不可测。所有 offered、admitted、first-valid、correct/终态分类、截尾分别保留。时钟质量、冷匿名 B01/B04 实际测点和采样成本纳入，普通域不虚构 Agent 身份。无实际绑定及独立确认数据不承诺收益。

### R7.10 独立设计复审修复的验收口径

16 §17、r710_schema、r710_selection、r710_proof_graph、r710_field_contract 与 r710_metric_contract 为 R7.10 当时离线索引（现行入口 §19）。原 formal ID、proof 独立性保留，RT 66/278 原计划在 R7.11 已恢复，真实 Registry/Judge 未绑定；新增 6 个 design review case 非正式 ID。Browser prior C07/C10/C13 与 exit C06/C09/C12/C14 区别，真实依赖不满足则阻原正式消费者。RF-T16 计划双向能力的证据先于启用或受影响出口。

测量锚点（同一请求/等待/时钟与代际）：B01.wait=successful enroll→真实 wait terminal（含快速完成，分类超时/取消/失败）；B01.off_cpu=实际 park/deschedule→resume 的真实 off-CPU 时段（未 park 独立分类）；B01.wake_to_runnable=实际 wake commit→runnable publication；B01.wake=runnable publication→首次实际 run。不得替换起点或用无 token 的字节/帧冒充 token。TTFT arrival/admitted、TPOT_request_mean、逐 ITL 保留原公式，单 token 不产生 TPOT/ITL；真实首有效字节/帧按各自业务合同，零有效输出保留结果与失败，不伪造首时刻。total 用真实 arrival 到真实 terminal，correct 单列；所有 offered/admitted/first-valid 及终态分类、未完成截尾、丢失和拒绝保留。每个 latency 分布用 nearest-rank p50/p95/p99/max：排序后索引 ceil(p*n)，n>0；样本最小门、误差界、阈值与同负载 A/B 窗口由实际校准冻结（当前null）。比率分子/分母单列，零成功分母 undefined。不同时钟没有实际相关及误差界时不可测。选定范围 true 而任何必测 probe 缺失则 NOT_MEASURABLE、主张待证，非 N/A；scope false 需来源依据，scope unknown NOT_RUN。B01 冷匿名 refault/cold_bytes/media_bytes 明确 M2 子场景。每个基准实际功能、阶段、质量、安全及计量开销都应匹配，未通过独立真实确认不得宣称收益。

B02 已选混跑须真实后台与 RT 范围；B03 长上下文 token/KV、EB01 本地 LLM token、EB03 后台争抢、EB04 能耗与热、EB06 能耗均是命名基准必测业务范围，不得通过置 scope=false 隐去；缺传感器或 token probe 为不可测。其他真实功能可按所选子场景独立范围冻结。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

原 66 个测试与 278 条独立义务完整恢复；静态/Host、QEMU、硬件计时、分析界相互不替代，串行证据不能外推并行。逐项绑定真实配置、Registry、Judge、证据和原门；所有状态 NOT_RUN。混合负载候选只验证同原生路径，不能替代正式义务。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`01-F15_-.md:1605–1624`（SHA-256 `b0d77d314ab9e2ff37840314bd7a5ead396f7e7e2bf4a042d0af0847b3eaef8f`）。

<a id="rt-17"></a>

### RT §17 验证计划与证据规则


附件 验证矩阵（原引用：`../verification/rt/CyxiaOS_RT_Verification_Matrix_R1_2.csv`） 含 66 个独立设计级 case，覆盖 RT-R01–28。RT-T01–50 保留其既有语义与模型适用范围；新增 RT-T51–66 验证执行模型选择、静态图、并行准入、跨核预算、分支生命周期、共享域、冷OFF及独立验收。所有产品用例结果仍为 NOT_RUN。CSV 只作设计索引及派生状态快照；独立证据计划（原引用：`../verification/rt/CyxiaOS_RT_Evidence_Plan_R1_2.json`）按独立义务保存类别、产证阶段、消费门、适用范围、身份及结果，准确义务数以该计划的实际枚举为准。方法按以下类别记录：

- `STATIC_MODEL_HOST`：静态约束、有限抽象模型、宿主语义和准入判定器；不替代真实IRQ/CPU运行。
- `QEMU_NATIVE`：真实guest启动、IRQ、调度、IPC、多核和故障路径；继续作为开发和集成的功能验证环境。
- `HARDWARE_TIMING`：冻结实体平台上的测量与干扰实验；只对该配置和工作流有效。
- `ANALYTIC_BOUND`：WCET、阻塞、到达与供给界以及可调度性分析；未知项不以平均值代替。

每项结果绑定源码/构建、内核/应用字节、配置/合同修订、平台/固件/设备、时钟、测量程序、工作负载/种子、预登记阈值和原始轨迹。统计分母保留全部事件和超期；观测丢失、时钟不可信或漏终点使相关验收不能通过。

结果最小单位包含 `case_id + evidence_kind + producer_stage + consumer_gate + build/profile/platform identity`。同一 case 的模型、QEMU、分析与硬件记录分别判定；多种证据不能共用一个可手写 PASS。阶段聚合只消费该阶段直接需要且身份匹配的义务，任一必需项未运行/受阻/失败都不能由其他类别代替。RT-P1 功能记录通过不要求未来 RT-P3 已产证，也不使 RT-P3 实体期限通过；选用实体运行的 RT-P2 统计仅证明统计范围，不自动成为严格上界证据。不适用须有显式范围依据和判定，空值不是 N/A。配置变化产生新身份及独立结果，不覆盖旧记录或抬宽旧阈值。

时间观测至少包含 `event_time、ready、first_run、preempt/resume、cpu_charged、budget_exhausted、job_complete、output_submit、device_complete、deadline、stop_confirmed`，以受保护作业/请求键关联。DAG另含图/节点/worker/派发票据和租约键、前驱发布、逐核实际执行区间、生产关闭代际、待入核与运行集合、全体确认及汇合终点；相同JobKey下两个核轨迹重叠才能证明实际内部并行，创建多个线程或顺序运行不能替代。完成记录另含事实发生/线性化时间、通知到达、回调处理、时间误差区间、时域/代际及截止裁决。事件字段语义先于编码冻结，CPU时间与墙钟时间分列。

需要覆盖全部任务按最大可消耗额度运行、最大允许释放抖动、IRQ突发、最坏锁持有、周期边界、服务队列、正常JIT发布、网络/存储/内存负载、控制面OFF、取消/迁移/恢复并发等实际适用组合。长期未观察到超期只是测量结果；严格声明仍消费分析和假设证据。


> 原 V0.30.3 条款：`01-F15_-.md:1625–1642`（SHA-256 `b0d77d314ab9e2ff37840314bd7a5ead396f7e7e2bf4a042d0af0847b3eaef8f`）。

<a id="par-8"></a>

### PAR §8 实施阶段与独立证据


| 阶段 | 可启动的条件 | 主要产物与退出判据 |
|---|---|---|
| RT-PAR0 | 当前切片的有限图、权限/身份、预算、完成/失败语义和分析器输入已冻结 | 模型选择、图非法输入、固定映射和供给反例；后续平台上界保持待产证 |
| RT-PAR1 | 所用 F02 派发、真实 CPU 计量、工作集和可靠停止机制具备可运行切片 | 同一 JobKey 的至少两个分支在不同核真实重叠；父预算不复制；晚派发、部分 ACK、失败与冷 OFF 分别有证据 |
| RT-PAR2 | 已绑定负载、平台、构建、阈值及相关串行/服务组合 | 节点成本、释放窗口、逐核供给、共享干扰、停止和持续容量证据分别产出 |
| RT-PAR3 | 匹配充分分析及该 Profile 的全部直接消费证据成立 | 仅对该图/任务集、平台、代码及配置声明严格支持，未知必要参数不被零或平均值替代 |

RT-PAR0 可与通用实时机制共同推进；RT-PAR1 依赖所用机制，不以全部 Linux、浏览器、其他 ISA 或实体时间项目完成为前置。未来阶段证据在其出口消费，不能循环阻止产生证据所需的有界原型。RT-PAR 阶段不替代原 RT-P0–4 或项目正式 G 门。

验证索引为 RT-T51–66，分别对应执行模型、有限图、并发/在途边界、匹配分析、供给相位、预算、未决租约、停止竞态、依赖和完成发布、失败收尾、共享域、过渡期、冷 OFF、混合负载、比较指标及证据身份。完整 case 和独立义务见 矩阵（原引用：`../verification/rt/CyxiaOS_RT_Verification_Matrix_R1_2.csv`）与证据计划（原引用：`../verification/rt/CyxiaOS_RT_Evidence_Plan_R1_2.json`）。

每项结果包含执行模型、图/映射/供给修订、JobKey/节点/worker/租约代际、源码/构建、平台/时钟、类别、产证阶段、消费门及原始轨迹。STATIC_MODEL_HOST、QEMU_NATIVE、ANALYTIC_BOUND 和 HARDWARE_TIMING 分开判定；SERIAL 或另一图的 PASS 不继承。所有当前产品运行项为 NOT_RUN，本文件中的例子只说明模型边界。


## R7.12 现行工程关联

按 §19 读取 527 目录及 502 跨模块记录，原 66 RT 与 278 原义务精确匹配；混跑候选不升级原正式门。

原 RT 用例责任关联：RT-T15, RT-T16, RT-T28, RT-T33, RT-T36, RT-T37, RT-T38, RT-T40, RT-T41, RT-T45, RT-T47, RT-T48, RT-T49, RT-T50, RT-T54, RT-T65, RT-T66。既有语义锚：F15-D2.1, F15-D3.2, F15-D3.3。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
