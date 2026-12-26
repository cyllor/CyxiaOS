## F09 单调时间、截止期、定时器与异步唤醒

**R7.12 唯一实施入口（2026-12-26）**：以 16 §19、r712_schema.json 及各表 r712_consumer 为现行离线入口；非 RT 按原合同继承 r710_*，原 RT 66 行消费 r711_proof_graph 与 R7.12 原义务桥。R7.10/11 字段经当前分域入口选用；不被选中的旧字段、历史说明和旧图仅追溯。真实运行授权与测试意图分离；所有实际符号、Profile、Registry/Judge 和阈值仍 UNBOUND，运行 NOT_RUN。KOP-01、唯一 U-NATIVE、原 ABI、正式门及安全/恢复权威不变。


**上游** R1 §§3、4、10、13、16；V0.30.3 F09 定时器关闭、RT 三种时间分离；AO-01/02/06/08。  
**依赖** F01 时钟事实；F02/F04/F08/F12 消费定时事件。M1。

### 内部模块

| 子模块 | 职责与状态 |
|---|---|
| 时间源与域 | 可信单调时钟、时钟域、误差、跨核一致性 |
| 截止对象 | 原绝对 deadline、剩余阶段界、租约与停止期限 |
| 定时器队列 | TimerRef、arm_generation、期限索引与引用 |
| 到期投递 | 有界批次及 callback 的受保护引用；F04 仲裁等待 |
| 关闭同步 | rearm 关闭、在途回调和真实终结确认 |

### 接口族

| 接口 | 输入 → 输出 | 边界 |
|---|---|---|
| F09.TimeRead | 合法时钟域 → 时间值及可用误差信息 | 异常显式报告；不用 wall-clock 代替 |
| F09.TimerArm | 原期限、对象/arm 代际、预留 → 定时器引用 | 不得超原有效期限，匹配对象代际 |
| F09.TimerCancelClose | 真实 timer 引用、代际 → 取消/回调状态 | 已排队和运行回调分开，关闭生产者后才同步退休 |

### 优化机制

Agent 端到端 deadline 只在受理时确定，工具连接超时、首包/首 Token、执行超时和等待窗口均为其有界子期限，不能因重试、迁核、模型或控制面重启延长。CPU 实际执行时间、工作流单调时间和停止/租约期限独立计量。时间读数及硬件 tick 不解释为 CPU 使用量。

采用平台支持的局部有序定时器结构，减少跨核全局争用。近期限按既有高精度机制，远期普通计时可合并唤醒；严格 realtime 的到期精度按既有合同，不受普通合并策略调整。到期批处理同时限制数量与处理时间，过载时保障已准入 RT 及独立完成路径，普通新定时器背压。配置迁移只修改绑定位置，保持原绝对截止和 arm 责任。

取消与回调进入须使用有界一致的生命周期门。注销先关闭 rearm，确认排队、正在运行和引用退休，再回收对象。旧 arm 迟到事件不作用于新对象。时钟源异常则受影响严格路径停止新准入，保留已承诺责任；无可靠跨 boot 期限映射时仅执行对账和保护，不能重新计时得出有效旧 deadline。

### 跨 owner 实施契约（继承）（A02/A07/A10/A12/A13）

timer arm_generation 只产生匹配到期事件；原绝对截止贯穿 park、完成、批处理。跨域时间误差标记；逐核计时及唤醒验证，严格实时保留原证明。

规范细节以 17_Common_Contracts.md 对应 A 条款为准；接口类型、调用者和独立断言查 18_ICD.md、interface_catalog.csv / interface_cases.csv。


### 电源转换、跨域时间与唤醒

原绝对 deadline/arm 代际不刷新；跨时钟域仅在实际校准误差内关联，未知不报精确 A/V 延迟。


| 逻辑接口（候选） | 主要边界 | ICD ID |
|---|---|---|
| F09.TimestampCorrelate | 缺有效时钟误差模型时不可测，不能伪造精确时序 | R3-ICD-011 |

- 统一计算作业与放置（EA02）：本域消费 [F02 主责条款](./F02_Execution_Scheduler.md)，本模块只持本域真实事实与执行门。
- 物理电源域与热功耗闭环（EA05）：本域消费 [F10 主责条款](./F10_Energy_Background.md)，本模块只持本域真实事实与执行门。
- 多模态采集与低复制数据通路（EA07）：本域消费 [F08 主责条款](./F08_Device_Inference_IO.md)，本模块只持本域真实事实与执行门。
- 联合性能与品质基准（EA11）：本域消费 [F15 主责条款](./F15_Validation.md)，本模块只持本域真实事实与执行门。

#### 低功耗转换与时间连续性

F01 发布真实 clock domain/epoch/精度及停走事实；F09 绑定原绝对 deadline 对相应时钟的休眠计时语义（包含/排除休眠须明示），timer arm generation 与 power transition 独立。resume 先校准连续性和误差再恢复派发；无可靠映射不延长原期限，普通新工作可用新时基，旧请求只查询/保护/对账。关 rearm、同步回调、已过期判一次；实际保留/退休按 owner。多媒体时间戳跨域无校准则 UNKNOWN。

#### 原截止与流式/转换时间证据（R4-C01/C06/C12）

F09 为 arrival/admitted/首有效 chunk 交付/最后有效 token 分别提供真实时基与质量，按同一 clock domain 或可信误差映射计算差值；预留 completion slot 与 timer arm_generation 绑定独立超时，不因流式 chunk 刷新原绝对 deadline。resume 未证明时钟连续性时保留旧 deadline 不确定与恢复查询，不能用新 boot 单调时间直接相减。真实超时/取消走原等待与设备状态机，不能推断最终业务失败。

### R7.5 CDCF 融合职责（继承 F08 §8.11A）

CDCF timer/取消/ARM/REARM/worker 使用原F09真实时钟与代际；关重挂/生产者后排空同步，不等待自身/持所需锁；原绝对截止不刷新。 本分册只持本专业权威，原 F08 主契约、17/18 R7.5 与16 §12 验收同义。

### R7.6 LAX（原 LAC）融合职责与详细契约

按真实时钟质量和原绝对 deadline 支持 Linux 时间、timerfd、等待/信号/超时及合法 vDSO 时间快路径（未实装则真实 syscall 回退）。F09 唯一时基与取消状态，迁核/阻塞不刷新期限；F07/TLS 消费实际时间/熵证据。LA-T04/05/09/13/14/19。

本分册沿原专业 owner，不另建 LAX 运行时或账本。实际实现/机器契约与量未核验，UNBOUND/NOT_RUN；16 §13、17/18 R7.6 同义，原 R7.5 CDCF 契约继续有效。

### R7.7 安全六专项融合职责

**安全时间基础**：F09 管单调时基、实际质量和原绝对截止；处置安全超时关等待或新受理，不证明副作用未发生、DMA/TLB/持久/执行已停止或回执可退休。跨核/设备时间关联有明确质量和误差，身份变化不刷新原期限和信用。LAX 时钟/信号/timerfd 与真实权限、等待语义一致；CDCF IRQ、timer 和卸载按实际生产者关闭、执行/回调同步及实际停止。既有保护和恢复不依赖普通 timer 资源耗尽后的模型推断。

各专业沿原真实 owner；F13 共享安全基础设施（非中央代理），F12 唯一账本。R7.7 设计融合不新增公共安全 API/权限位/运行时，机器契约 UNBOUND、运行 NOT_RUN；16 §14、17/18 R7.7 与原安全附编同义。

### R7.8 第一性原理工程规范（历史修订，原则继续有效：FP-02、FP-04、FP-05、FP-09、FP-12、FP-14、FP-15）

#### 测点与期限服务预算
对同一时基的时间值区分绝对 timestamp、年龄/等待 duration、执行 CPU service intervals、跨域关联误差；不能用ready绝对值当成本。每队列最早到期与有界批的实际继续供给、等待唤醒与应用首有效时间均注明clock_id/epoch/质量，轨迹丢失或转换区间不可靠时标不可测。F15 TTFT/TPOT/ITL命名和分母为现行规范；F09仅时间事实，不识别token。真实CPU0–3时钟质量和过期积压、原RT外部干扰/解析证据仍分别验收；禁止重新起算deadline制造性能。

**现行实施索引**：本册四个原WP及原接口、候选和历史证据保留；阶段/必需/可选以 implementation_map.csv r710_effective_slices 与 interface_catalog.csv r710_selection_contract 为准，旧表仅历史追溯。实际功能未绑定不启用；无新系统调用、运行时、正式测试或正式关闭。

### R7.4 统一路径与内部策略（当前执行形态）

沿原单调时钟与 timer/wait generation，批唤醒仅在已证deadline允许时；原deadline不随队列、频率或策略变化刷新，误差不确定保守，不能双arm/双wake。

原R7.3功能条件、专业安全及物理生命周期契约继续有效；以下历史分册中的CPU-BASE/基础路径等措辞只描述测试覆盖或等价保守策略，不是运行模式。

### R7.3 审核整改：实际底层执行契约

N06，D1–D3：deadline 及到期事件来自原单调时钟、实际 arm/wait generation 和窗口；无 LLM phase、token 事件不影响计时。原绝对期限不因跨 ABI 或退化重置；外部 timestamp 只作有质量关联，缺校准不作硬界。

### KOP-01 的外部 Runtime 独立性（R7.2）

**OS责任：** 统一时间、定时器、真实截止及唤醒。**范围排除及退化：** 不实现业务重试或语义推理步骤定时器调度器。调用者声称 Runtime 仅为既有外部软件或既有专业角色，不能推导新应用层组件；实际支持与必要适配须另据真实版本验证。定向复核：符合方向，真实开销待证；关联 R71-N06，见16 §9。旧协议与原门保持，新增判断均为设计候选或开放项。

### KOP-01 在本分册的约束（R7.1）

- **实际 OS 优化主路径：** 单调时间、单次截止、真实定时器与continuation。
- **语义及职责边界：** 不因Agent语义步骤重置截止；不承担上层任务重试。
- **可归因验收：** timer到wake、实际误差和过期批成本；同 Runtime/实际负载、同安全及正确性语义，按 00 §0.1、16 §8 与 F15 原基准消费。具体开销/优化阈值待实测冻结，不能以新增接口数证明性能。
- **本轮复核：** 基本符合；组合唤醒成本需量化；关联 R7-K03、R7-K07；为开放设计复核项，既有协议、接口身份及运行 NOT_RUN 不变。

### R7 工程级细化设计（继承 R6 工作包 ID）

**设计目标与边界：** 为推理首输出、异步工具、实时服务与跨设备跟踪提供统一单调时间和有界定时器，不用墙钟重置既有预算。

以下为逻辑内部对象和候选算法，非新增 ABI/数据库格式。精确实现符号、布局、内存序、容量、适用 Profile 和判定器需按 18 冻结；共同契约及旧正式门不变。

#### 内部对象与责任

| 对象 | 逻辑字段（非机器布局） | 权威/不变量 |
|---|---|---|
| ClockSnapshot | clock_id; epoch; monotonic; frequency; quality; error_bound | F09 读取质量，F01 提供真实 counter |
| TimerNode | timer_id; object_gen; absolute_deadline; cpu_shard; state; callback_ref | 定时器不是实际业务终局 |
| BudgetWindow | origin; absolute_end; parent_end; mode_epoch | 子期限不超父期限；不得因迁移延长 |
| Correlation | source_clock; target_clock; sample_pair; error; valid_interval | 只有有效且具误差界才可跨域比较 |

<a id="f09-d1"></a>
#### F09-D1 单调时间及转换
根据真实平台 counter 稳定性、频率、跨核同步与 rollover 选择实现，硬件采样使用架构规定屏障；用整数 checked multiply/divide 转换单位，记录 offset 和有效 epoch。墙钟调整不用于运行 deadline。机器 suspend 或 counter reset 使旧 correlation 失效；选择冻结的 elapsed/suspend 语义，恢复计算需有真实来源，否则时间 UNKNOWN，实时门不得放宽。
<a id="f09-d2"></a>
#### F09-D2 定时器管理
每实际 timer shard 维护有界 min-heap（插入/删除 O(log N)，删除需真实 node 索引）或经证 wheel；IRQ top half 至多处理已冻结 max_batch/time。Arm 先准备 timer_id、arm_gen、持有 callback/notify_ref、独立续处理 credit，在 timer owner gate 检查 live/deadline/rearm_open。状态 ARMED→FIRING→TERMINAL→RETIRED；cancel ARMED→CANCELLED，FIRING 则 PENDING，不能把取消当物理停止。close 先同 gate 关闭 rearm；同步当前 arm/gen、callback/通知原引用退休才释放。迁核先关闭旧 timer 调度权和实际同步后安全重新编程最早 deadline、旧通知仍归原 gen；不得双触发。
```text
on_tick(now):
  drain due entries within fixed batch/time; CAS ARMED->FIRING once
  dispatch due callbacks via reserved continuation (no blocking in IRQ)
  under timer gate:
     if still due: ensure reserved continuation pending OR reprogram actual earliest expiry now
     else: program actual earliest future deadline if any
  # concurrent arm/rearm/close ordered with earliest update; no due node left unserviceable
```
残余到期队列按真实容量预留推进；若 continuation 不可用则按平台可证最早定时重新触发，不能无限自旋；无法保证进展仅关闭新 arm，保护既有 deadline/到期事实，记录违约。IRQ/软回调重复只消费同 gen 一次，cancel/close 竞争需同步。测试超过 batch、处理期间插入更早 timer、close 竞态、迁核、重用 gen、callback 正在执行；证明所有既有到期记录最终可通知或监督保管。

<a id="f09-d3"></a>
#### F09-D3 时限与实时窗口
原绝对截止 D_original 绑定可信单调 clock_id/epoch。阶段策略若声明 duration L_ns（非负、同单位），且具可靠 now，则 D_phase=min(D_parent_abs,checked_add(now,L_ns),D_original)；若策略本身是 absolute deadline，先确认同一时间域/epoch，再 min 同类绝对时刻。不得把 duration 与 timestamp 直接比较，checked 溢出/缺时基拒新时限承诺。重复/迁核/重试只能缩短现阶段已承诺 D_phase，不重新计算延长；新阶段从同一父/原截止约束产生。F09 发到期事实，F04/实际 owner 选终态，F12 结唯一预算，真实 RT 准入原合同与证据保持。时间误差跨界 UNKNOWN，不声称达标；系统恢复必须有可信时间比例/elapsed 及 epoch，否则不刷新旧截止。

<a id="f09-d4"></a>
#### F09-D4 跨域时间关联及长尾
用 CPU/device/网络真实配对样本估计 offset、漂移和误差区间，区间不相交才可断言跨域先后；因果先后优先依赖 request/sequence。对首有效输出、设备执行、排队、恢复等分段报告，缺钟/失样不得作为短延迟样本。记录 IRQ 延迟及 timer overrun，正式 p99 等由 F15 样本门确定。

#### 细化实现工作包与验收

| 工作包 | 实现内容 | 阶段 | 逻辑接口族 | 直接输入 | 交付对象 | 参数组 | 正常/故障用例 |
|---|---|---|---|---|---|---|---|
| R6-F09-D1 | 单调时钟与时间质量 | M0/M1 | F09.TimeRead | F01 counter/boot epoch、原计时器 | 单调快照/checked 转换 | P-F09-01 | R6-F09-D1-T01；R6-F09-D1-T02 |
| R6-F09-D2 | 定时器状态机 | M1 | F09.TimerArm;F09.TimerCancelClose | 实际 timer IRQ/F02/F04/F12 | 有界 timer、唯一 callback | P-F09-02 | R6-F09-D2-T01；R6-F09-D2-T02 |
| R6-F09-D3 | 时限与预算窗对齐 | M1/M4 | F09.TimeRead;F09.TimerArm | F02/F12 真实期限和原 RT | 绝对期限及到期证据 | P-F09-01;P-F09-03 | R6-F09-D3-T01；R6-F09-D3-T02 |
| R6-F09-D4 | 跨设备时间关联 | M4/M5 | F09.TimestampCorrelate | 实际时钟配对/F14/F15 | 误差区间与测量质量 | P-F09-04 | R6-F09-D4-T01；R6-F09-D4-T02 |

| 用例 | 场景 | 独立断言 |
|---|---|---|
| R6-F09-D1-T01 | 跨 CPU 读取及墙钟调整 | 单调域无倒退、质量真实 |
| R6-F09-D1-T02 | wrap/频率变更/恢复不确定 | 拒不可信换算及新硬时限 |
| R6-F09-D2-T01 | 并行 arm/cancel/fire/迁移 | 每 generation 至多一次到期 |
| R6-F09-D2-T02 | IRQ 批量满/旧回调 | 不复活、不提前释放引用 |
| R6-F09-D3-T01 | 重试/迁移保持父期限 | 不延长期限，实际 owner 终局 |
| R6-F09-D3-T02 | 溢出/time UNKNOWN/同时完成 | 不放宽承诺，保持正确终局 |
| R6-F09-D4-T01 | 真实域间配对及分段 | 只在有效误差界报告先后 |
| R6-F09-D4-T02 | 设备 clock reset/缺样 | UNKNOWN，不造尾延迟收益 |

#### 容量、时限和调优冻结表

| 参数组 | 参数集合（逻辑名） | 单位 | 冻结证据 | 未冻结/超限行为 | 状态 |
|---|---|---|---|---|---|
| P-F09-01 | counter_width, frequency, conversion_error, suspend_rule | bits/Hz/ns/enum | 真实平台 counter 测量 | UNKNOWN，拒新硬时限 | UNBOUND |
| P-F09-02 | timer_slots, irq_expiry_batch, callback_queue | count | 实际 timer/IRQ 延迟 | 拒 arm；保留既有 timer | UNBOUND |
| P-F09-03 | deadline_horizon, window_capacity, jitter_envelope | ns/count | 原 RT 契约和实体测试 | 拒不可证准入 | UNBOUND |
| P-F09-04 | correlation_samples, validity_span, max_error | count/ns | 真实跨钟配对 | 不比较无质量时间 | UNBOUND |

实际慢路径不能突破真实权限、保留容量、实时和停止约束。所有新 case NOT_RUN；原验收继续适用。跨分册依赖、工作包与判定入口见 [16 综合验证](../16_Integration.md)、[实现索引](../implementation_map.csv)；性能结果按 [F15](./F15_Validation.md) 单独证明。


#### R7 直接子切片、实际出口与验收绑定

保留 R6 T01/T02 父族；下列子ID独立执行。具体必要gate、禁止调用、proof、predicate 见统一 cross_module_cases.csv。opt 为可选路径，不阻 CPU 基线；实际阶段以此表及16为准。

| 工作包 | 实际阶段与R7子场景（下列ID均带R7前缀） |
|---|---|
| R6-F09-D1 | M0 F09-D1-T01-MONOTONIC-CPU；M0 F09-D1-T02-CLOCK-UNKNOWN |
| R6-F09-D2 | M1 F09-D2-T01-TIMER-FIRE；M1 F09-D2-T02-EXPIRY-BATCH；M1 F09-D2-T02-REARM-CLOSE；M1 F09-D2-T02-TIMER-WRAP |
| R6-F09-D3 | M1 F09-D3-T01-PARENT-DEADLINE；M1 F09-D3-T02-DEADLINE-OVERFLOW |
| R6-F09-D4 | M4 F09-D4-T01-DEVICE-CLOCK；M4 F09-D4-T02-DEVICE-RESET |

### 验收与回退

| 候选 ID | 场景与判据 |
|---|---|
| V04-LLD-F09-T01 | 超时与完成、取消竞争、截止边界；单一等待终态，误差跨界按既有 UNKNOWN 规则 |
| V04-LLD-F09-T02 | 回调运行中关闭、迁核、重复 arm、时钟异常与重启；旧回调不污染新对象，期限不刷新 |
| V04-LLD-F09-T03 | 普通定时器风暴与 RT 混跑，比对有界合并前后 IRQ/完成、到期和调度尾延迟 |

回到原定时器队列和分离式唤醒，保留同一 timer/arm 义务和原时间域。实体时序须在目标平台取证。

### R7.9 历史直接消费

绝对时刻与 duration 分开，窗口锚钟误差明确，不为优化重置。 详见 16 §16；既有 owner 与 ABI 不变，实际未绑定。

### R7.10 当前细化（AR79；16 §17）

频率为正有理数 Hz、位宽正整数且≤实际寄存器宽；suspend_rule 按原 owner 已知枚举。窗口起止为同 F09 单调时钟域的绝对时刻，end>start；时钟/代际/不确定度不满足则相应测量或新承诺不可成立。


## R7.11 实时执行约束（原有效合同；工程消费见 R7.12）

名义绝对释放、墙钟截止、CPU 消费与单次派发租约分离；重试/迁移不重置相位。以实际单调可信时钟、误差和定时器供给为证；虚拟机计时不可替代实体界。

适用选择、原义务和逐配置消费见 [16 §18](../16_Integration.md#r711-integration)；本文继承条款中的历史参数和实现证据不构成当前配置。

## R7.11 原生实时合同的继承条款

> 原 V0.30.3 条款：`07-F09_-.md:110–121`（SHA-256 `1bda3ed4aaa948932262a5c75c0d056489bcdb2fd42cc20da3638237b1f7a20e`）。

<a id="rt-5-2"></a>

### RT R1.2 · 5.2 三种时间必须分开

1. **作业绝对截止期**：业务的墙钟期限，抢占和等待期间继续流逝。
2. **剩余 CPU 预算**：只扣属于该作业的实际执行区间。
3. **派发租约和停止期限**：约束一次连续运行及可靠收回执行权。

F12 拟引入显式版本化 `RtJobGrant` 及连续派发适配，作为同一账本的对象和子预留。旧 `Turn` 保持原义；只有在适配能证明连续执行与其租约一致时才复用，否则扩展独立的派发租约字段与结算接口。不得把预算对象另交兼容层成为第二权威。

在调度切入、切出、抢占、异常和 IRQ 进入/退出等冻结的边界封存计量片段。IRQ、调度及不可归因维护有自己的账；暂停、就绪等待和 Guest steal 不算用户执行。时间源断档、倒退、频率或 CPU 代际不匹配时标 UNKNOWN：封闭新严格准入，受影响 ACTIVE 合同立即退出严格时间资格，停止新的作业释放、继续派发及新业务副作用。由仍可信的独立停止与恢复机制处理在途执行；没有可靠停止证明时保持 UNKNOWN 和原执行、页、设备义务。根据故障作用域区分单 CPU、计数器或整个时基，重新验证时间源、代际和准入后才可恢复未来作业。失去严格资格不等于物理执行已停止。


> 原 V0.30.3 条款：`07-F09_-.md:122–133`（SHA-256 `1bda3ed4aaa948932262a5c75c0d056489bcdb2fd42cc20da3638237b1f7a20e`）。

<a id="rt-12"></a>

### RT §12 平台时间配置


`HardwareCapabilities`、`ImplementationLimits`、`DeploymentProfile` 和 `TimeSafetyProfile` 保持分层。首版实体时间证明应选一个已有可工作的后端及明确硬件配置；具体 ISA、板卡、CPU 频率、定时器和设备仍需绑定，不能仅凭参考 QEMU 配置指定实体支持。

严格 Profile 至少冻结：时基和精度/误差、最大 IRQ-off及不可抢占界、抢占停止界、IRQ/IPI到达包络、缓存/TLB维护界、内存/DMA干扰、服务最低供给、允许的频率/温度/电源/SMT状态、固件停顿与虚拟化条件。

普通 Guest vCPU 数量和亲和性不构成物理 CPU 时间供给证明。QEMU用于原生功能验证；实体硬实时声明需要与实际平台匹配的界。对未知的 SMI、固件停顿、宿主超卖或暂停不能以零填入，缺少必要条件时不声明该平台严格支持。

本文不预填 1ms、10ms、50μs 等性能承诺。原 F12 的参考门槛仍只对其原配置及语义有效；真正阈值在试验前登记，校准形成新 Profile 修订，不追改旧结果的阈值。[S04](../16_Integration.md#rt-source-s04)

## R7.12 现行工程关联

实际时钟、误差和 release/ready/run/completion 区分；无可信时基仍保留失败，不能造数。

原 RT 用例责任关联：RT-T04, RT-T05, RT-T13, RT-T14, RT-T26, RT-T28, RT-T42, RT-T47, RT-T48, RT-T49, RT-T55, RT-T56, RT-T57, RT-T59, RT-T65。既有语义锚：F09-D1.1, F09-D2.1, F09-D3.1, F09-D4.1。见 [16 §19](../16_Integration.md#r712-integration)、[机器索引](../r712_schema.json)。关联不是新增 scope 选择或 ABI；实际入口/参数/出证仍 UNBOUND/NOT_RUN。
