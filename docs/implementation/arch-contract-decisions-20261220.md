# 架构合同裁决记录：CPU 默认路径与跨册冲突

日期：2026-12-20（Asia/Shanghai）  
性质：owner 裁决输入；只固定规范口径，不提升 G0–G5、`formal_MODEL_CHECK` 或运行证据状态。  
关联复核：`CyxiaOS_V0.30.3_架构与代码瓶颈复核_20261220.md`（D01–D07、P1–P9）。

## D01 原生 ABI 与 app-net

**裁决**：不把 `SVC 0x46` 登记为第 20 个原生 syscall。F04 的 19 项通用原生入口闭包保持不变。`v0303-app-net` 当前的 `0x46` 只属于独立封存诊断 guest 的私有 trap，不属于通用原生 EL0 ABI，也不得计入 SEC-S01 或生产证据。正式 app-net 配置接口走受保护发现 + `0x50 service_call` 的独立版本化子协议；其 magic/version/opcode/长度/权限矩阵在 G1 冻结前保持 Proposed/关闭。

对应规范：F04 19 项表/0x50 扩展、F07 app-net 说明、F15/03 的 SEC-S01 分母与负例。

## D02 CPU 预算唯一账本

**裁决**：一个 `BudgetGrant`/父域只有一份可消费 `Q`。实际 CPU 消耗按全部执行 CPU 区间相加，并在 F12 唯一账本中按 `S + U + F = Q` 守恒；CPU、分片、线程、业务掩码或是否执行 CPU0 都不产生第二份可消费额度，不产生免费控制/维护容量。F02 旧“每核每 100ms 最多 90ms 继续生效”仅适用于明确绑定旧目录的兼容/复现配置，不再是当前默认或每核额度。当前周期、额度、并行度和时间单位必须由已冻结的 DeploymentProfile/Budget 给出；在具体 Profile 冻结前不得从核数推导 `3×90ms` 等数值。

对应规范：F02 预算段、F12 唯一账本条款、F13 旧业务核说明、F15。

## D03 BrowserProfile aperture

**裁决**：`BrowserProfile` 的 VM/aperture 为 `[32 GiB, 384 GiB)`＝**352 GiB / 92,274,688 个 4 KiB 页**。其中 `[64 GiB, 320 GiB)` 的 256 GiB / 67,108,864 页是完整 V8 预留，不是整个 aperture。`BrowserTrial256GiBV1` 仅是 opt-in trial 几何；生产目标几何为 `BrowserProcess352GiBV2`。该裁决只统一窗口容量口径，不解决 352 GiB 窗内单基址的 ASLR 问题，也不提升 B1/B2。

对应规范：F03 容量决策、F01 VA 后端输入、F15/B2 绑定。

## D04 D13 单位与窗口

**裁决**：D13 的字段为 `background_budget_milli_core`，单位为 milli-core/预算窗口 T，只调整同一已授权 OPTIONAL 账户的未承诺上限；REF-A53-QEMU-4 取 T=100 ms，候选值为 `{50,100,200,400}` milli-core per T。不得再表达为 `background_budget_permille`；任何历史 permille 输入只能另开版本，并按 `v_milli_core = floor(Q_milli_core × p / 1000)` 映射，本版不保留双单位。不得把该值当每核额度。

对应规范：F10 D13 行、F13 ActionSchema 注册行；G1 冻结该字段时按此执行。

## D05 snapshot capability 命名

**裁决**：F06 快照管理端点的 u32 位表是 EL1 保存在 `SnapshotGrant` 中的 `capability_word`（bit0..6），由 x0 endpoint_cap 与 x3 selector 绑定同一 endpoint/selector/holder/fs_uuid 的 grant，不是用户可写字段。F13/0x40 的 `snapshot_cap` 仅指 kind12/bit28 的只读 `SnapshotView` capability。两者不合并、不同名复用。

对应规范：F06 端点权限表、F04 `snapshot_cap` 输入、F13 CapRecord v3 说明。

## D06 E02 预算输入

**裁决**：E02 不再用孤立常数 600milli。输入为同一 CPU 亲和的两个线程各 `B` milli-core，`B = DeploymentProfile.resource.thread_hard_budget_milli`（REF-A53-QEMU-4 参考 `B=900`），条件为 `2B > C`，其中 `C` 是该 CPU 已准入的总额度。即使其他 CPU 空闲也拒绝不可放置的总预算，且迁移不得重复执行。

对应规范：F15 §11.3 E02、03 追溯矩阵 E02。

## D07 显示路线

**裁决**：V0.30.3 的规范窗口后端仍是 Ozone/X11 软件呈现；`v0303-browser-wayland-selftest`/COSMIC 记录标为 `OBSERVED_AT_COMMIT`（离线、局部），不是 NORMATIVE 路线，不替代 X11，也不关闭 B2 的 `graphics.backend_and_surface`。

对应规范：01 显示段落、F08 的 COSMIC/Wayland 节、04 的观察记录、F15/B2 绑定。

## C1 CPU 容量与资格边界

**裁决**：将当前实现的共享存储容量冻结为 **8 个 CPU 槽位**（与 `BOOT_CPUS` 的启动描述槽位一致）；该容量只是一个统一的存储/索引域，不是运行时资格集合，也不等于 `ONLINE`/`BUSINESS_MASK`/`BUSINESS_CORES`。运行时仍按 `A = online ∩ healthy ∩ admitted` 与任务 affine/feature 约束判定，CPU0 在完成引导后是普通可准入 CPU；不得再把控制/业务写成互斥的 CPU ID 集合，也不得让 CPU ID 授予权限。`BUSINESS_CORES` 只可保留为“固定 worker 数量”的历史概念，不能再充当容量或 record 数；CPU0 必须有普通 GENERAL record。所有 `MAX_CPUS`、audit `[Sample;N]`、panic_stop CPU_CAPACITY、VM ExecutionSet、settlement mailbox、TransitionPage CPU_COUNT 必须引用同一 `CpuCapacity` 来源，超过容量必须显式拒绝而非截断或回绕。

## C2 TransitionPage 与账本

**裁决**：采用保留每 CPU 16 条记录、16 个 target set 的 8 槽布局：`BBM_TRANSITION_SLOTS=128`，`CPU_COUNT=8`，记录仍 56 B；`128×56 + 16×8×8 = 7168 + 1024 = 8192 B`（恰好一页 8 KiB）。`Contract::Bbm` 由 4 KiB 调整为 8 KiB，故 protected/new-contract 账本总额相应增加 4 KiB，必须从 Uncommitted/未承诺额度扣减，不得挤占其他硬合同上限。实现前需同步资源行、const assert、验证器版本与 8-vCPU 原生证据；G1 前不得用旧 4096 B 验证器冒充。

**约束**：RecoveryProof v2 的 4-CPU accumulator/4 KiB 页几何尚未升级；在完成 v3/新 Schema 与资源证明前，不得宣称 CPU4–7 的完整恢复/审计能力，也不得静默截断 CPU ID。CPU0 普通业务、容量 8 与 RecoveryProof v3 分片验收，门保持未提升。


## C3 CPU0 默认 GENERAL record 与 resident turn

授权默认 AArch64 signed 路径实现一条 `home=CPU0`、`allowed_mask=1<<0` 的 GENERAL 余量记录；记录存在不等于资格。`BUSINESS_RECORDS=4`、`RECORD_SLOTS=[1,2,3,0]`；`BUSINESS_CORES=3` 仅作 RT worker 数，不得作容量/record 数；record 0..2 对应 CPU1..3，record 3 对应 CPU0。record i 的 TID 为 `0x100+i+1`（CPU0=0x104），ASID 按 CPU 槽位为 CPU0=0xB0、CPU1..3=0xB1..0xB3，子线程 0xB4、file 0xB5 不变；record 表、fixed_tables、settlement_finish、TURNS、捕获与 retire 都必须走显式映射。CPU0 只持 GENERAL，不取得 RT/迁核/CPU4–7；`allowed_mask=1<<0` 只是亲和定位。`PREPARED` 是记录成员状态位，不是调度资格。

CPU0 GENERAL 只由 signed_resident 在同一 Scheduler 的常驻循环内执行有界轮次，与角色/控制台/恢复/结算互斥；只有 online、healthy、generation 有效且受保护工作到达整轮静止边界、无在途/未结预留时 bit0 才进入动态 admitted 集。进入受保护工作前关闭新派发并以不依赖任务自愿让出的强制有界返回/停止路径回收在途执行；清除 bit0 不是停止证明。kind 8/9 必须走 business capture 路径；retire 清理后返回 resident 循环而非 park。默认 Scheduler 逐线程/逐 CPU 账只记一次，不得再记 Cpu0BudgetLedger 或第二业务账；本过渡不接 DomainBudget、不启用 unified-cpu-pool，不把 LEGACY 窗口值升为规范默认，也不证明 F12 单一父域 Q。旧 `BUSINESS_MASK=0b1110` 等固定角色判断只可作历史复现，不得作为默认授权依据，且不得用翻转该常量取得 CPU0 授权。该限制是待撤销的实现边界，不是永久 CPU0 类型。

## C4 RecoveryProof v3

`RecoveryProof v3` 采用新承载/容量，**不改变 256B v2 proof 记录载荷语义**：8 个 accumulator = `8192 + 8×256 = 10240 B = 10 KiB`；8 KiB 页，两个交替页，4×4 KiB 块载体；新页/域/定位器：`CYXRPR03`/`CYXRPR04`、`CYX/RECOVERY-PROOF-PAGE/v3`、`CYX/RECOVERY-CARRIER/v3`、`CYXRPF03`、`CYX/RECOVERY-STORE/v3`。旧 4-CPU/4 KiB/2-block 页只读 LEGACY，禁止原位重解释或双写；迁移封存新载体后单点切换，旧写者停止与水位允许才回收。8 个槽只是容量，CPU0 无特殊地位；`(boot_epoch,cpu_id,cpu_generation)` 段身份、单写者、旧段保留与 UNKNOWN 规则不变。资源目标：AuditAndRecovery 9→10 KiB、Uncommitted 1331→1330、可见 1023→1022、已承诺 6861→6862 KiB，总 8 MiB 不变；具体页偏移/封存算法/黄金向量/独立解码器仍需 G1 冻结。v3 实现和证据前不得宣称 CPU4–7 完整恢复，门不变。

## C5 证据与门

不授权任何正式门提升。x86 8-vCPU SMP selftest 仅可作候选证据（新 run_id、240 words、cpus=8），解码器输出仅 `SMP_STRUCTURE_VALID`/`native_acceptance_status=NOT_RUN`，不代表 CPU0 GENERAL、A02/V302-IT02 或 G4/G5。AArch64 v2 验证器冻结在 4-vCPU，不得改宽；8-vCPU AArch64 需另立 v3 契约/验证器。候选记录用 `schema_kind=candidate_validation_not_verdict`、`formal_status=NOT_RUN`、独立 candidate 状态，严禁写成 PASS。正式门状态保持 G0 REVIEW_PENDING、G1 NOT_READY、G2/G3/G4-QEMU/G5-ARCH NOT_RUN、formal_MODEL_CHECK NOT_RUN、runtime_tests_executed=false。