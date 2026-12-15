# V0.30.3 融合设计复核与归档记录

2026-12-14 · CyxAudit · 设计完整性、验收追踪与归档复现

**在本次范围内未发现阻断归档的特性遗漏。** 后续开发从[融合设计](../design/v0.30.3/README.md)进入。原分册、专项、审核稿及准备包可以从[历史归档](../archive/design/README.md)按原路径还原。生产准入仍受阻，完整 R1 未退出。

复核对象为 `consolidated-r1` 工作树。只有 ADR-303-001 确认的统一 CPU 调度与可选控制面方向生效。其他新增技术选择维持 Proposed。G0 为 REVIEW_PENDING，G1 为 NOT_READY，G2、G3、G4-QEMU、G5-ARCH 和正式 MODEL_CHECK 均为 NOT_RUN。以下检查不签发工程门、发布或风险接受结论。

## 1 对照范围和证据

| 证据 | 复核对象 | 检查方法与适用边界 |
| --- | --- | --- |
| E1 | [来源清单](../design/v0.30.3/verification/sources.json)及[归档逐项摘要](../archive/design/manifest.json) | CyxAudit 1.3.0 自带参考停在 `ab662524` 的 browser-port-integration-r1。以 `f7b84210` 的 browser-lac-candidate-integration-r2 为融合前主包，另核对 `9277fc98` 实时专项。插件只提供审核规则 |
| E2 | [总纲](../design/v0.30.3/01_总体架构设计.md)、[接口与决策](../design/v0.30.3/02_架构决策与接口契约.md)、[追溯矩阵](../design/v0.30.3/03_需求与验收追溯矩阵.md)、[实施与开放项](../design/v0.30.3/04_实施阶段与开放事项.md) | 按职责、约束、条件、生产和消费阶段核对。F01–F15 原文去除链接目标、强调、空白并统一追溯入口名称后，2,987 个非空行均能在对应分册按序找到。行覆盖只检出遗漏，语义按下表抽查 |
| E3 | [G1 冻结登记](../design/v0.30.3/contracts/g1/freeze_register.json)、[Linux 计划](../design/v0.30.3/verification/lac/verification_plan.json)、[浏览器计划](../design/v0.30.3/verification/browser/verification_plan.json)、[RT 证据计划](../design/v0.30.3/verification/rt/CyxiaOS_RT_Evidence_Plan_R1_2.json) | 核对双向映射、必需与条件路径、负例和未运行状态。专项各自计数，不能累加成验收通过数 |
| E4 | [R1 实施台账](refactoring-r1-map.json)、[12 月 14 日续补](v0303-refactoring-r1-continuation-20261214.md)、[生产测量](../handoffs/2026-12-14-chromium-production/measurements.json)、[Wayland 冷启动](../handoffs/2026-12-13-chromium158-cosmic-wayland/cold-starts.json) | 分开核对实现、历史试验和正式验收。未重新启动来宾，未进行目标硬件、完整浏览器或全系统实现认证 |

## 2 需求和专业覆盖

| 已检查范围 | 保留的设计与反例 | 验证缺口 |
| --- | --- | --- |
| SAD-00、REQ-303-01–13、ADR-303-001–007 | 15 个领域平级。统一 CPU 资格与任务可运行集合分开，CPU0 引导后无特权。双脑隔离、仅建议，本地唯一裁决与发布。正式成员须原生运行，单机范围和后续集群能力分开 | 控制面冷 OFF 仍须受理新业务和完成旧义务。既有任务继续运行不足以证明完整脱离 |
| F01–F04、F09、F12 | 平台能力、调度与退出、VA 和物理页分账、IPC 在途引用、时钟、资源准入。超时不证明物理停止，UNKNOWN 不能直接触发回收 | 迁核、回调、预算耗尽和回收仍须相同版本的并发证据 |
| F05–F08 | 持久受理、快照保护、应用网络、设备完成、CDCF、Wayland。源码复用不授予独立设备权威 | 后端切换、不可逆副作用和旧承诺的回退分别取证 |
| F10–F11、F13–F15 | 后台成本、建议生命周期、本地保护、诊断、恢复、收据退休与验收。控制面接入态和 AI 模式独立 | 故障降级与恢复、完整 ON/OFF 对照、目标平台回归待验证 |
| G1 与验收目录 | 9 个接口族各 8 个冻结缺口，72 个 OPEN。14 个部署参数仍为 null/UNBOUND。171 个继承项和 28 个 R3 项组成 199 项，另列 8 个 V303-ARCH 候选 | 207 是设计条目数。G1 版本化规范、判定器与批准记录仍缺，候选编号不替代正式登记 |
| LAC 0.3 | LA-R01–10、LA-T01–19、LA-C01–31 及 L0–L6。L5 以 L3 为前置，按场景消费 L4。L6 同理按需消费 L4、L5。原始 Linux 二进制与 Chromium 源码移植分开 | LAC-AUD-001 保留 STATIC_CLOSURE_CANDIDATE/PENDING。V01–V05 仍为验证建议，所映射的 exec、等待等场景需真实运行证据 |
| 实时及并行 R1.2 | RT-R01–28、10 项 RT ADR、66 个用例对应 278 项义务，分为静态或宿主 75、QEMU 原生 94、硬件时序 43、分析上界 66 | 两份配置分别有 77 和 118 个未绑定字段，均未激活。串行结果不能证明并行 DAG 的核间重叠、父预算、终止及上界 |
| 重构 R1 与构建选择 | WP00–10、RF-T01–18。RFA-S01–04 在实施册第 2 节分别对应阶段、双向回退、浏览器契约、遥测与保留。内核和 kernel-core 的 40 加 11 条构建依赖逐行对照 Cargo | 原建议的历史状态保留。针对受影响切片分别复核实际行为和回退。禁止用完整工作包名代替单项结果 |

## 3 本轮发现和整改复审

| 编号、影响与依据 | 证实的差异及影响 | 整改与复审结论 |
| --- | --- | --- |
| DOC-01 · 控制面语义 · P2 | E2 总纲第 2 节与 F11 摘要只写默认开启。只读摘要可能把损坏配置当作重新接入许可，与第 20 节的接入意图约束冲突 | 已补可信初始化、显式 false 持久保存和异常时禁止自动接入。与详细条款一致，文档问题已关闭。运行行为仍待验证 |
| DOC-02 · 追溯 · P2 | E2 原 B0–B5 表仅列标题。单看表格无法判断哪项结果用于本阶段退出，可能错误地要求开工前提供本阶段新证据 | 追溯矩阵 §2.3 已逐段列出准入、退出和用例数。校验器按 E3 核对条件方向、用例归属、BA、LAC 后续项、G1 及构建表。反向测试拒绝遗漏，已关闭 |
| DOC-03 · 生产边界 · P2 | E2 原实施册 §3 只列四项 V4 包限制。只修包上限仍不能满足 E4 中四个原生运行前提，容易误判生产准入 | [实施册 V4 节](../design/v0.30.3/04_实施阶段与开放事项.md#v4)已分列两组条件。新增检查逐项对照 `linked_blockers`，删去 JIT 项即拒绝。文档问题已关闭，运行准入仍阻塞 |
| DOC-04 · 来源与复现 · P2 | E1 的旧路径被分册、验收工具和 CI 直接读取。移除散文件会造成历史输入丢失或错误地用现版替代 | 归档整包固定摘要、成员清单、原路径还原及独立校验已接入。移出旧目录后复跑，历史清单 Git blob 仍为 `4af343225e6174daeebd22ea4327a6ec8458a402`，已关闭 |
| DOC-05 · 代码定位 · P3 | E2 的 F02 实时调度表中，部分旧行号已指向其他代码块。例如 `prepare` 指向注释，`open` 指向函数末尾。文件仍在，普通链接检查无法识别偏移 | 已按 `f7b84210` 校正 [F02](../design/v0.30.3/分册/F02_CPU调度与进程管理.md) 的 13 个源码定位并逐一核验，已关闭。后续代码移动时需重查 |

## 4 浏览器专项与原问题复审

[原审核和 0.2 响应](../design/v0.30.3/verification/browser/audit_response.json)按两份原件的 SHA-256 绑定。对象摘要以 `e7fb63745ba9` 开头，报告以 `739e80b7e71e` 开头。设计响应保留 STATIC_CLOSURE_CANDIDATE/PENDING。BA-01–05 为 OPEN，BA-06–07 为 PENDING_DESIGN_RECHECK。均有设计响应，执行状态均为 NOT_RUN。以下为原编号的复审条件，不作新缺陷定级。

| 编号和条款 | 机制、反例及关闭条件 |
| --- | --- |
| BA-01 · §5.3.1 · BR-22 / BP-T22 | 对照完整 VA 图、guard、对齐、提交与元数据。仅预留成功不能证明工作集可承载。RFA-R01 在指定构建的 [32, 384) GiB VM 中只有 [64, 320) GiB 一个合法外层位置。应明确固定布局适用条件或提交多个合法位置及失败路径的证据 |
| BA-02 · §5.3.2 · BR-17 / BP-T17 | 正常 JIT 必需，JIT-less 仅供诊断。检查所有真实写入路径、物理别名 W^X、跨核确认及旧栈和回调退休。缺 ACK 不得发布，旧栈未退出不得回收。启用 Wasm 时另验 BP-T17-06 |
| BA-03 · §6.1 · BR-18/21 | F04/F13 以受保护的 ABI 及入口分派。必须证明 0x40/0x50 撞号、直接调用和撤权不能跨越原生权限，安装失败时拒绝扩权 |
| BA-04 · §5.1.1 · BR-19/21 | zygote 的 fork 无 exec 路径按白名单净化，在首条不可信指令前提交缩权。CLOEXEC 不能覆盖此路径。需实际继承清单、提交失败及撤权交错证据 |
| BA-05 · §6.2 · BP-T15/16/20/21/23 | 绑定 frame、worker、origin、partition 和授权代际。导航或 worker 终止后旧端点必须失效。Browser/broker 不能成为独立授权者，需越权、旧端点和可变输入负例 |
| BA-06 · §7.1、§8.1 | 28 个 BR、28 个 BP-T、15 个 BP-C、124 个子场景可追溯。123 项必需，1 项有条件。B1–B4 分别为 21、34、36、33。BP-T28 不能补其他组，仍需绑定实际构建、判定器、负载、阈值及原始结果 |
| BA-07 · §5.1 | BP-C04 消费对应版本和范围的 LAC 出口。接入 zygote 前需 fork/COW 真实证据。已有原型或其他版本执行记录不能替代 |

B0 只要求当前切片的输入。禁用沙箱、单进程或安全桩假成功不能支持正式结论。冷 OFF 需覆盖新启动、标签、联网、保存和旧义务完成。[设计配置](../design/v0.30.3/contracts/browser/profile_candidate.json)38 项均未绑定。[移植候选](../design/v0.30.3/verification/browser/profile_binding_candidates.json)为 9 项候选、29 项未绑定，未写回设计冻结状态。

## 5 待验证和已知限制

| 对象 | 证据状态及影响 | 接收方与复审判据 |
| --- | --- | --- |
| Chromium 158 | 已证实生产受阻。非 ELF 资源 5,239/0，可达 ELF 61/8，字节 532,155,528/268,435,456，页跨度 77,290/3,584。原生运行另缺内存预算、Linux VM、进程沙箱和 JIT 发布四项绑定 | F01–F04、F12、F13 和移植负责人分别提交包兼容及四项运行证据，重跑同构建的准入与相应 BP 用例 |
| 局部浏览器试验 | 复核了四条 Wayland 离线会话记录和[输入检查](../handoffs/2026-12-13-chromium158-cosmic-wayland/browser-result.json)。另用与夹具摘要匹配的 `79238881` 工具重验 profile5、integratedipc 各三份 QEMU 回执。仅证明对应试验，production_acceptance 为 false | 当前工具的夹具源摘要与历史试验不同。已对照历史 `linked.json` 摘要及测量记录。原 `guest158` 卷未挂载，本轮未重读 5,334 个文件或重算安装闭包，后续以同版完整包复验 |
| R1 动态进程 | 续补记录第 80 行的 dynamic-sdk 和 dynamic-epoll 均为 FAIL。截止前进程未退休，延长时限的诊断无最终回执 | F02/F04/F12 按相同输入提交进程退休和资源回收轨迹，分别复跑两步，再按 WP 验收 |
| 历史冻结 | 旧版 V0.20 G0 锁与 `tools/v0199-required-proof-inventory.json` 摘要不同。锁内为 `2fec97c1575c…`，工作树为 `78d79b0933f2…`。迁移前后同一组 91 项检查中，`tools.test_v0199_formal_run` 的 13 个测试均未通过。按子用例计，两次均为相同的 5 条断言失败和 10 条错误 | F15 按[历史证明核对工具](../../tools/reconcile_v0302_proof_review.py)留存 M14 的证明变化。需按对应提交解释和复核历史冻结，未改变原锁、证明或验收判据 |

## 6 复跑与还原

1. 按[归档说明](../archive/design/README.md)核验并解到全新目录。比对两次提交的 449 和 43 个原始 Git 对象、19 份初稿、4 份支持文件及 6 份迁移变体。所有 521 个成员通过解包后逐项校验。
2. 按[实施册复核步骤](../design/v0.30.3/04_实施阶段与开放事项.md#verify)校验现行包与历史包。G1 辅助检查复现 6 个有限模型、23,376 个状态、335,019 条边、16 个变异和 28 个校验夹具。有限模型不能替代正式 MODEL_CHECK、QEMU 或实机时序证据。
3. 现行包 20 份 Markdown、25 个机器输入及 784 处本地链接通过检查，16 个反向测试均拒绝了预期错误。同步检查同时复核 6 个插件的 80 项技能引用。主机设计与 Chromium 测试 92 项、归档及相关工具回归 102 项通过，旧冻结测试的既有失败独立记录。
4. 从仓库根目录复跑下列检查。Chromium JIT 追踪需要 `CYXIA_JIT_SOURCE_ROOT` 指向与构建对应的 Chromium 和 V8 源码目录。本机使用 MacData 的 `chromium-production-20261214/source-slice`。

```sh
git cyx-run python3 -B -m unittest tests.host.test_v0303_design_snapshots tests.host.test_chromium_b1_judges tests.host.test_chromium_profile_bindings tests.host.test_chromium_binding_freshness tests.host.test_chromium_jit_inventory
git cyx-run python3 -B -m unittest tools.test_design_archive tools.test_v0303_ci_efficiency tests.host.test_realtime_parallel_ci
git cyx-run python3 -B tools/verify_v0303_browser_integration.py --self-test
git cyx-run python3 -B -m unittest tools.test_verify_v0302_design_custody tools.test_verify_v0302_test_registry_candidate tools.test_reconcile_v0302_proof_review tools.test_verify_v0302_g0_review tools.test_summarize_control_plane_runtime tools.test_v020_g1_parameter_use
git cyx-run python3 -B -m unittest tools.test_v0199_formal_run
```
