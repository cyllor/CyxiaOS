# CyxiaOS V0.30.1 全项目代码 ↔ 设计符合性核对 · 总报告

日期：2026-12-02 · 协调者合成（10 路并行复核全部完成并逐项抽查核实）

## 0. 基线、范围与方法

- **代码基线**：分支 `work/v0301-refactor-r01`，commit `481ad300`（与 github 远端一致，工作区干净）。
- **设计基线**：`docs/design/v0.30.1/`（SAD-00 + F01–F15，16 分册；合订原件 SHA-256 `5ca7e3ae…`）。
- **设计状态**：全套 **DRAFT；G0 待复审；G1 NOT_READY；G4-QEMU / G5-ARCH NOT_RUN**。
- **方法**：静态符合性核对。16 分册 docx 提取为纯文本（含原表格），10 路并行通道逐条款对照代码；协调者对每路头号发现做 file:line 级抽查核实。**未运行 cargo build / QEMU / 真机 / 重型测试**；运行依赖项一律登记验证义务，不判 PASS。
- **范围**：19 crate + kernel（291 个 .rs，26 个 production 模块）+ tools/tests/CI/台账。与既有 `docs/architecture-review/`（R01–R04 设计文档审核，已结）隔离，不覆盖历史结论。
- **通道清单**：见 `gaps/L01…L10-*.md`（每路含完整证据、CONFORMING、验证义务、NOT_REVIEWED）。

## 1. 执行摘要

**总体判定**：代码在**契约/库层与冻结字节/数值/次序契约高度符合**（各通道 CONFORMING 合计约 150 项关键机制，含 ABI v3 全结构、文件超级块/redo/ADMIT/COMPLETE、Verdict v4、CapRecord v3、SecurityProfile v3、RecoveryProof v2、软件 PAN 拷贝窗口、16 异常向量、SMP 停机等）。**无 Critical / High 级活跃偏差**——在锁定 QEMU cortex-a53 原型与当前固定拓扑下，未见隔离突破、任意提权、启动失败、死锁或永久丢唤醒的实证触发。

实质问题分三类：
1. **GAP（活跃偏差）36 项**（Medium 19 / Low 17）：已实现路径违反冻结契约（数值/不变量/构建门禁/协议），需修复或经冻结修订登记等价证明。
2. **PENDING_DELIVERY（G1 待交接线）15 项**：设计明列 G1 必交"尚缺"产物，机制在库/夹具/opt-in 完整，生产 fail-closed 子集或缺失；**G1 冻结为生产必交后仍未接 → 升 GAP**。这是实施 backlog，非当前安全弱化。
3. **OPEN_BY_DESIGN（候选/不宣称/profile）27 项** + **EXTRA（未授权机制）3 项**：设计自标候选/opt-in/不宣称，或代码超出冻结边界待治理裁定。

**最需优先处理的活跃偏差**（Medium，详见 §4）：
- 证据链完整性：L10-001 强制证明矩阵 unauthorized 追加 M14 ARCH_A53 + 虚假设计引用 + 台账 288/289 矛盾。
- 冻结寄存器/构建门禁：L01-002 GIC 优先级序、L01-003 release overflow-checks、L01-004 A53 勘误规避、L01-001 EL1 AdvSIMD/SHA2 计算指令。
- 安全不变量弱化：L09-001 审计 64 槽缺失（SEC-I09）、L07-002 运行期熵块侦测、L07-003 D06 CPU0 硬拒、L06-001/002/003 网络密钥用量/指纹门/缓冲容量。
- 内存保护协议特化簇：L01-008 / L03-001 / L09-003（CPU0 独占+广播 TLBI 替代 fixmap/TransitionRecord/IPI-ticket）。

## 2. 判定框架（协调者统一口径，全通道一致执行）

| 类别 | 判据 | 处置 |
|---|---|---|
| **GAP（活跃偏差）** | 代码**已实现**某路径但**违反冻结契约**（数值/安全不变量/构建门禁/协议/绑定面）。opt-in 不豁免冻结不变量。 | 修复，或经 G0/G1 冻结修订登记替代值+等价证明 |
| **PENDING_DELIVERY（G1 待交）** | 设计明列 G1 必交"尚缺"产物（SAD-00 §13.14），机制在库/夹具/opt-in 完整，生产 fail-closed 子集/缺失，profile 诚实声明有界范围 | 登记 backlog + 升格条件；G1 冻结为生产必交后仍未接 → GAP |
| **OPEN_BY_DESIGN** | 设计自标候选/opt-in/不宣称/NOT_RUN，或构建 profile 差异（业务路径已实现） | 登记状态，不判 GAP，不反向要求 |
| **EXTRA** | 代码实现设计未授权的新机制/ABI/设备/状态（SAD-00 §13.6/§13.14） | 治理裁定：版本化变更或显式排除声明 |

严重级（沿用既有审核计划 §6.1）：Critical=隔离突破/提权/数据破坏/多核同任务；High=启动失败/死锁/永久丢唤醒/失控资源/恢复失效；Medium=重要接口不闭合/容量时序矛盾/指标失真/约束泄漏；Low=局部歧义/版本文档不一致/验收缺口。

**关键区分**：G1 NOT_READY 适用于全套设计，但**不**把每条未接线冻结要求自动降为 OPEN_BY_DESIGN。保留的冻结不变量（"仍/固定"措辞，如审计 64 槽、GIC 基线、无稀疏写）缺失/违反 = GAP；明列"本版新增强制产物…G1 尚缺"的待交产物（SafeOverrideRecord/ExecutorBinding/SecurityBrainConfig/ControlRPC 全 op）= PENDING_DELIVERY。

## 3. 汇总计数（harmonized，跨域去重前）

| 通道 | 分册 | GAP(M/L) | EXTRA | PENDING | OPEN | CONFORMING |
|---|---|---|---|---|---|---|
| L01 | SAD-00+F01 | 8/6 | 0* | 0 | 5 | 14 组 |
| L02 | F02+F09+F10 | 0/0 | 0 | 2 | 3 | 8 组 |
| L03 | F03+F12 | 1/0 | 0 | 1 | 2 | 15 |
| L04 | F04 | 0/2 | 0 | 1 | 3 | 17 |
| L05 | F05+F06 | 0/1 | 0 | 0 | 3 | 18 |
| L06 | F07 | 3/2 | 0 | 4 | 0 | 10 |
| L07 | F08 | 4/4 | 1 | 1 | 1 | ~20 |
| L08 | F11 | 0/1 | 0 | 4 | 2 | ~24 |
| L09 | F13+F14 | 2/1 | 0 | 2 | 3 | ~14 |
| L10 | F15 | 1/0 | 2 | 0 | 5 | 11 |
| **合计** | | **19/17=36** | **3** | **15** | **27** | **~150** |

\* L01-001 含 EXTRA 面向（未授权加速后端），计入 GAP。
跨域去重后有效独立问题数略低于原始计数（见 §4/§6 簇）；CONFORMING 为各通道关键机制抽样，非穷尽。

## 4. GAP 活跃偏差清单（36 项，按簇/严重度）

> 完整证据见各通道 gaps 文件；下列为协调者核实后的合并视图。

### 4.1 Medium（19 项）

**簇 A · 证据链与验收契约完整性**
- **L10-001**（F15 安§7.4/§11.5）：`v0199-required-proof-inventory.json:377` M14 `g5_additional:[ARCH_A53]` + `verify_v0199_verdicts.py:132` 强制 27 项、`:43` 注释谎称"mandatory in the fixed design"；设计表14 M 行 ARCH_A53 实为 8 项（无 M14）、全表 26 项；`v0301-r11.md:5`"27/289 精确成员匹配"与 `r10.md:5`"26/288"矛盾。**核实属实**。方向 fail-closed 但污染 hash 绑定溯源链、强加未授权 G5 阻断。→ 回退 26/288 或先在设计增列，撤销虚假表述。

**簇 B · 冻结寄存器/构建门禁（F01 §1.2/§2.2.1/§13.2）**
- **L01-001**：`sha256.S` `.arch armv8-a+crypto` + `sha256h/sha256su0/ld1 v/add v` EL1 计算指令，违反"最终 ELF 禁止 FP/AdvSIMD 运算"（白名单仅覆盖保存/恢复）。运行时 ID 门控（A53 SHA2=0 不执行），但阻断 STATIC_EL1 指令审计 + §13.13 加速后端 placement。**核实属实**。→ 移除 EL1 路径（软件 SHA 回退已存在）或走版本化白名单冻结。
- **L01-002**：`driver-gicv2/lib.rs:93` PMR=0xFF（设计 0xF0）、`:139` 优先级统一 0xA0（设计 stop=0x20/timer=0x40/SPI=0x80），冻结优先级序未建立。**核实属实**。停机仍可在 100ms 预算内完成（有界路径），故 Medium。→ 按基线写值+读回有效位验证序可区分。
- **L01-003**：根 `Cargo.toml [profile.release]` 无 `overflow-checks=true`（设计 §1.2 冻结）。关键路径多处已 checked_*，未见具体回绕 bug。→ 增 overflow-checks=true。
- **L01-004**：A53 勘误 `--fix-cortex-a53-843419` 链接选项与 `+fix-cortex-a53-835769` 代码生成 feature **全仓构建侧零命中**（设计 §1.2 冻结）。**核实属实**。QEMU 不建模、G5 NOT_RUN，真机有静默数据损坏风险。→ 锁定两项规避+MIDR 适用性+反汇编审计。
- **L01-005**：KASLR 实现齐全（opt-in `v020-el1-kaslr`）但**无任何默认/验收构建启用**；签名 resident 验收路径固定 HIGH VA，违反 §13.3/§13.9"随机化先于普通 EL0"。设计自述 8-bit 原型缓解。→ 验收路径启用并产熵降级证据，或冻结豁免（不得计安全 PASS）。
- **L01-007**：签名清单/诊断路径次核执行栈 64KiB、CPU0 boot 栈 256KiB，超冻结"每核 16KiB 执行栈"（§13.2）；默认 release resident 16KiB 符合。→ 收敛 16KiB+静态栈深证明，或冻结独立 boot 栈预算。

**簇 C · 安全不变量弱化（F13/F08/F07）**
- **L09-001**（SEC-I09/安0.9）：SecurityAudit v2 关键授权 **64 槽（16组×3+管理8+恢复8）+"先预留满则拒"全缺**；生产仅 3 条 RECONCILE 槽（`observations.rs:1-10`、`audit_record.rs:6-7 WORKERS=3`）+ RecoveryProof 降级。设计"仍64×128B"为保留冻结不变量。**核实属实**。SEC-I09 其余两子断言已实现。→ 实现 64 槽存储+授权前预留/满拒门，接入 CAP_GRANT/PROFILE_UPDATE 等事件。**建议优先排期**。
- **L07-002**（SEC-D11）：运行期熵路径 `net_entropy.rs:84` 仅字节级 RawHealth（repetition 需 8 连相同字节 + proportion），**无"相邻重复 32B 块"侦测**；启动 `kaslr.rs:113-118` 有块级检查。故障 rng 返回内部多样但整块相同的相邻 32B 块时运行期漏检。**核实属实**。→ 复用 kaslr 块级检查到 RawSource 健康门。
- **L07-003**（D06/SAD-00 §4）：`domain_platform.rs:291-330 commit_route` 无 `target_cpu!=0` 硬拒绝（契约模型 `device.rs validate_irq_route` 有但原生未调用）；opt-in 启动基线 `business=13(0b1101)` 含 CPU0，启动窗口可路由普通 SPI 到 CPU0，违反"固定 CPU0 不接受普通路由"。**核实属实**。→ 执行器临界区调 validate_irq_route_v0199 + 修正基线掩码。
- **L06-001**（SEC-N12）：`tls_handshake_bound.rs:99` 沿用 ring `confidentiality_limit=2^24` 条，缺冻结 **2^20 条+2^34 字节双计数** + KeyUpdate 间隔≥1s/≤32次/预留1条16385B 本地方案。**核实属实**。2^24 仍在 RFC AES-GCM 安全范围（非隔离突破）。→ 外包发送方向双计数+KeyUpdate 调度，或冻结本地限额候选。
- **L06-002**（§2.4.1）：`admission.rs:290-333 authenticate` 仅查重会话+全局16，**无"每已认证客户端公钥指纹≤4 活动"门**（`s.active.checked_add` 无上限）。**核实属实**。单 peer 部署下当前不可利用。→ 增按 proof.peer 活动计数门≤4。
- **L06-003**（§2.4.1/SEC-N11）：`tcp.rs:22 BUFFER_SIZE=32768`、`tls.rs:32 RECORD_BUFFER=32768`（均 32KiB），超冻结 TCP Rx/Tx≤16KiB / 记录重组 16645B；`PLAINTEXT_BUFFER=16384` 符合。**核实属实**。→ 对齐冻结值+核对 .bss.sec_n 静态账与 400KiB 预算。
- **L07-001**（SEC-D10）：IRQ 风暴门（1000/100ms 屏蔽+1000ms 安静恢复）`device.rs SpiStormGate` 仅契约模型+测试，原生 `smp.rs:645-691` 逐 IRQ 自屏蔽无窗口计账/退化/安静恢复；默认路径非预期 SPI 走 fatal。→ 接入 SpiStormGate 到 irq_enter/complete，恢复前监督者核验代际。
- **L07-004**（SEC-D12）：opt-in 网络路径（cluster/unified/net-selftest/sec-n CustodyNet）协商白名单外 `MRG_RXBUF(bit15)`；原生生产 net 路径 strict MAC+VERSION_1 符合。→ 非原生路径收敛白名单或版本化登记。

**簇 D · 内存保护协议特化（F01 §13.2 / F03 安3 / F13 §13，跨 L01/L03/L09 根因重叠）**
- **L09-003**：页表页为长期 RW 内核静态（`role_loader.rs:100 static mut TABLES`、`kaslr.rs:276 NORMAL_RW_XN`），**无每 CPU fixmap 临时 RW 窗**（全仓 fixmap 仅 1 处注释）；违反 §13 总则"页表页无长期 RW 直映"。代码/向量页无写别名已符合。**核实属实**。
- **L03-001**：跨核 TLB 撤销用广播 `tlbi aside1is/vaae1is + dsb ish` + 单核独占 ASID（`signed_business.rs:782`、`transitions.rs:160 pending_mask=1<<cpu`），设计冻结的独立 IPI 邮箱 ShootdownTicket/粘滞 ACK/suspect-CPU 隔离（SEC-M04）/跨地址空间共享撤销**无生产实现**。当前拓扑（任务钉死单核、无跨核共享/迁移）潜伏不可利用，架构屏障保住不变量；但远核卡死会挂起 DSB 而非隔离页。**核实属实**。
- **L01-008**：角色加载器 `role_loader.rs:174-186 seal_page`/`recover_backing` 对全局直映别名做 RW→RO/失效变更走 invalid→广播 TLBI→新 PTE，**绕过 TransitionRecord BBM 协议**（TransitionPage 已实现但仅业务 task_vm 用）。CPU0 独占 staging+广播 TLBI/DSB 提供架构安全，冻结协议/审计轨迹缺失。
- **簇根因**：生产内存管理以"CPU0 独占 + 广播 TLBI/DSB + 长期 RW 页表"特化替代设计的"每 CPU fixmap 临时窗 + TransitionRecord BBM + IPI-mailbox shootdown ticket"。现拓扑下安全不变量由架构屏障+独占保住，但冻结协议/审计/隔离机制缺位，未来引入跨核共享/迁移即成风险。→ 统一整改：要么补齐 fixmap/TransitionRecord/IPI-ticket，要么经冻结显式登记本版特化+等价证明并改写 SEC-M04/§13 判据。**三项按根因合并为一个整改簇**。

**簇 E · 网络密钥域（F01 §13.3 / F07，跨 L01/L06）**
- **L01-006**：CSPRNG `entropy.rs:150-153 Domain` 仅 Tls/TcpIsn/Aslr（+SYN 标签），**缺冻结 CYX/ACK/v1 域**；`ChallengeAckBudget::from_native_ack_domain` dead_code 仅测试调用。与 L06-007（challenge-ACK 契约层未接数据路径）同根因。→ 增 ACK 域 HKDF 派生 + 原生权威构造 ChallengeAckBudget 接入 SEC-N。**与 L06-007 合并**。

### 4.2 Low（17 项，简列）

| ID | 条款 | 偏差 | 核实 |
|---|---|---|---|
| L01-009 | F01 §13.3 | CPU0 控制角色 PIE 固定基址 0x10000，未用随机候选窗（业务已用）；范围待裁定 | 证据一致 |
| L01-010 | F01 §1.2 | 在树 EL0 镜像用 softfloat 目标，设计要 hardfloat cortex-a53 | 证据一致 |
| L01-011 | F01 §2.2.1 | CNTKCTL/MDSCR/OS Lock/CNTFRQ/IMASK 未显式写+读回（依赖复位值，UCT=0/PMUSERENR=0 已覆盖） | 证据一致 |
| L01-012 | F01 §13.2 | 应急栈下 guard 仅 1 页未映射（[20KiB,21KiB)），[21KiB,24KiB) 仍 RW+PXN，非完整 4KiB | 证据一致 |
| L01-013 | F01 §13.2 | 入口 scratch 路由用 CONTEXTIDR_EL1 非设计 MPIDR_EL1；TPIDR 存 slot 索引非 per-CPU 指针（功能等价） | 证据一致 |
| L01-014 | F01 §1.2/§2.1.1 | rust-toolchain=stable 浮动 vs CI 1.95.0；角色暂存 128KiB vs 8MiB 上限、超限 Denied 非 EAGAIN/ENOMEM | 证据一致 |
| L04-002 | F04 §2.2.2/SEC-S | signed 生产 IPC 仅非阻塞（flags≠1→E_UNSUPPORTED），阻塞入口+≤1000ms 上限无落点；D05 允许非阻塞选项 | 已核实 :269/307 |
| L04-003 | F04 SEC-S 错误码表 | D05 selftest fixture EAGAIN=-11/EBUSY=-16 偏离冻结 -13/-10（门控 selftest 非生产） | 已核实 :72-73 |
| L05-001 | F05 §9.2.1 | 原生签名文件客户端 WRITE 受理无 offset≤size 校验，允许零填充稀疏写（兄弟服务 file_read_v4:462 已强制）；效果良性 | 已核实 :1608-1612 |
| L06-004 | F07 §13.3 | SignerReply v2 result:i32@40 恒 0，失败语义带外表达（签名全0+SVC门） | 证据一致 |
| L06-005 | F07 §2.4.1 | IDLE_TIMEOUT_SECS=60 vs 冻结 30s（TlsWindow 30s 权威，功能不延长） | 已核实 tcp.rs:26 |
| L07-005 | F08 SEC-D | PL011 启用 RXE + resident "status" RX 命令，超 TX-only 冻结边界（有界16B/turn、只读、无危险解析） | 证据一致 |
| L07-006 | F08 SEC-D | GICC_CTLR/GICD_CTLR 写后无实测读回（secure=off IRQ-only 证据缺失，功能写入正确） | 证据一致 |
| L07-007 | F08 SEC-D | block 协商 READ_ONLY(bit5) 超白名单{VERSION_1,FLUSH}（只读归档 profile，可写生产不触发） | 证据一致 |
| L07-008 | F08 SEC-D03 | QueueLease 设备/队列代际生命期仅契约模型；native 一次性模型无跨复位代际对账（永久 pin+环重初始化构造性 fail-closed） | 证据一致 |
| L08-005 | F11 §6.3 | Canary 许可延长（≤30s/≤300窗）未实现；CanaryGate 仅初始 10s/100窗，TrialPermit 解码允许延长但无门消费 | 证据一致 |
| L09-005 | F13 安0.9 | 每分组 DENY 原因码计数未接线（DenialCounters 16组结构正确，record_group 全生产零调用，组行恒0） | 证据一致 |

## 5. EXTRA 未授权机制（3 项，Low，待治理裁定）

- **L07-009**：VirtIO **PCI 传输 + virtio-gpu/input** 超冻结 MMIO block/net/rng 设备集（`transport.rs attach_pci`、`gpu.rs`、`input_buffer.rs`）；仅 opt-in desktop/graphics 与 x86 full-os 编译，默认 aarch64 不编译消费方。→ 按 §13.6/§13.14 登记 opt-in 历史参考+排除声明，或版本化变更。
- **L10-002**：聚合器新造 `INVALID_EVIDENCE/BLOCKED_INVALID_EVIDENCE` 第四态（`verify_v0199_verdicts.py:285/296`），超设计 PASS/FAIL/NOT_RUN 三态与判定顺序（证据非法应 FAIL5/内部错误 NOT_RUN8）；永不 PASS。→ G1 裁定映射回三态或显式扩展入契约。
- **L10-003**：证据归档 `evidence/<stem>.json`+`verdicts/<stem>.bin` 偏离设计名义路径 `evidence/<design_hash>/<run_id>/<test_id>/<proof_class>/manifest.json`；hash 绑定语义保留。→ G1 冻结实际约定或对齐设计。
- （L01-001 的未授权加速后端面向已在簇 B 注明。）

## 6. PENDING_DELIVERY · G1 待交接线 backlog（15 项，带升格条件）

> 共性：设计明列 SAD-00 §13.14"本版新增强制产物…G1 尚缺"，机制在 kernel-core 库层/夹具/opt-in 完整且数值契约符合，aarch64 生产 fail-closed 子集/缺失，profile 诚实声明有界范围。**升格条件：G1 冻结为生产必交后仍未接线 → GAP（Medium，重要接口不闭合）**。

**簇 P1 · 生产 live-control 仅 D01 RULE_ONLY 子集**（跨 L02/L07/L08/L09）
- L02-002：P1 签名 live-control 仅 D01（`native.rs:58 DOMAIN=1`）；D02 `accept()` 在 P1 死代码→恒基线2，D07/D13 执行器仅 fixture/opt-in unified-runtime。
- L07-010：默认诊断骨架（`production.rs:26-38 production_skeleton=true/full_authority=false`）不承载 D06/D09/D11 执行器（opt-in 具备）。
- L08-001：生产签名路径 ASSISTED 496B 登记 + op10 独立处置恒 EAGAIN（`signed_control.rs:578/587`、`native.rs:916` source≠0/mode≠0→E_AUTH）；完整门在库+夹具。
- L09-004：D14 AI 辅助恢复（recipe/白名单/冷却/监督裁决）仅 P3 运行时；P1 签名路径有确定性 RoleRecovery（满足 SEC-I08 AI_DISABLED 基线）。
- **裁定**：默认/签名 profile 为诚实声明的有界原型，全权威控制面 G1 待交。**不升 High**（协调者已确认默认非全权威交付目标）。G1 须明确生产 live-control 域范围与各 profile 验收边界。

**簇 P2 · ControlRPC 全 op / EL0 执行器 / 模型生命周期**（跨 L04/L08）
- L08-002：op3–8（晋升/回退/epoch/试验/验证/候选）无 native 后端→EAGAIN；op11 EXECUTOR_FETCH 在 cap 层 E_AUTH（fixed_rpc_rights 无臂、无 role12 任务）。
- L04-001：0x43 report_result 受理机制（`svc_bridge_v3.rs:490 executor_report`）完整但**调用点全在单测**，kernel/src 零生产调用；设计 §8.0 冻结 D04 为唯一 EL0 role12 执行器域，生产 D01 回执走内核自源（对 D01 正确）。L05 亦记 D04 原生执行器布线为独立验收轨。
- **合并**：EL0 执行器（ExecutorBinding v1 / ApplyWork/Report v1 / 0x43 / op11）G1 待交；文件服务现走契约层内部回执。G1 冻结 D04 EL0 执行器模型后接入或书面裁定 EL1 自源替代边界。

**簇 P3 · SAFE_OVERRIDE 安全执行包络**（跨 L02/L07/L09）
- L09-002 / L02-001：`SafeOverrideRecord v1`(112B, magic 0x43594F56) **全仓零实现**（grep 证实）；控制器故障仅布尔围栏（`native.rs:407-429` epoch 提升+PUBLICATIONS_FENCED+fence_vm_admission），无 gate_mask/override_gen/清除核验/D07 零聚合/D11 立即通知。SafeOverrideRecord v1 明列 §13.14 G1 新增必交。
- **合并**：基础"故障后不再发布"由布尔围栏部分保住（fail-closed）；结构化 override 包络+审计 G1 待交。F09 §8.7"override 期零聚合"验收依赖此。

**簇 P4 · 安全脑配置/模式登记**（L08）
- L08-003：`SecurityBrainConfig v2`(128B)/`SecurityBrainModelManifest v2`(192B) **全仓零实现**（grep 证实）；安全脑 mode/model_hash 由 native 适配器临时传参（FrozenObservation），无受保护登记；运营 kernel-core SchemaBinding 仅 4 哈希（宿主 prototype/learning/manifest.rs 另有 ModelManifest，L08 未逐行审计）。
- L08-004：运营脑 AI_DISABLED/SHADOW/ASSISTED 三态缺受保护模式登记+监督者收紧/恢复自检（`fixed.rs:196 assisted:bool` 调用者传入）；安全脑 FindingMode 三态已实现，运营脑不对称。OfflineConfigEnvelope mode 字段接线待 L09 协查。
- **裁定**：Config/Manifest v2 + 模式登记 G1 待交；现生产 mode=0(DISABLED) fail-closed、夹具硬编码 ASSISTED 演示。冻结治理规则（mode 由离线配置+自检确定、不得在线扩大）需结构承载。

**簇 P5 · 网络原生数据路径接线**（L06）
- L06-006：真实 VirtIO-net custody + 真实 pinned TLS peer + 正向 Echo turn + finish 退役未接线（mock LoopbackPort fixture，代码自认 open device gap；4 个 fail-closed 负向已证）。
- L06-007：无状态 SYN-cookie/challenge-ACK/RFC5961/TCP 细化契约层已写但 dead_code 未接数据路径；部署仍 smoltcp 有状态 listen（SYN 即建半开），仅单 peer 桶令牌门。"三次握手前 0 NetConn"冻结属性当前部分保障。（ACK 域根因见簇 E/L01-006。）
- L06-008：16 活动+4 待认证多连接扇出与 N13/N10 多源验收不可达（单 socket/单固定 peer/顺序连接）。
- L06-009：D10 tx_batch/D12 unauth_accepts 原生执行器未接线（仅宿主 prototype 模型；EL0 guest 固定 rate 16）。
- **裁定**：契约层完整、原生扇出/设备 custody G1/G2 待交；SEC-N 多源/正向运行验收依赖接线。

**簇 P6 · 锁链冻结**（L03）
- L03-004：G1 锁链调用图/WCET/完整秩表（含 family 门、根/片子序）未冻结；`policy_lock_v0199 LockRank` 8 级缺 Family 级、未绑生产实际锁；原生 policy_lock 已计量 45/5/50μs 并 fail-closed（脚手架诚实声明 NOT the freeze itself）。family 门候选库见 L09-006。

## 7. OPEN_BY_DESIGN 候选/不宣称/profile（27 项，摘要）

- **不宣称（不得反向要求）**：安全启动/硬件证明、恶意 DMA/IOMMU 隔离、完全侧信道消除、介质加密、整镜像回滚、任意 DoS 可用性、DVFS/电池/温度/实体能耗（L01×部分、L02-004、L07-011）。
- **V0.30.1 新选型候选（G1 待冻结）**：F12 §7.5 分片资源账本/委托索引/双维额度（L03-002，仅 kernel-core v0301-candidate host，无 kernel 构建链启用）；v0301-sharded-tickets 生产仅绑 CPU2 单分片（L03-003/L02-005）；§2.5.1 family 门/holder 索引候选库（L09-006）；每 CPU 17×32 DENY 布局 G1 候选（L09-007，代码符合冻结安0.9 单表）；安0.11/0.12 候选参数+分片额度/锁预检（L09-008）；控制池 256KiB 分片候选未 carve-out（L08-007，8MiB 守恒）。
- **D7 未冻结/生产封闭**：F06 快照公共 CREATE/端点 payload/保留参数（L05-003、L04-004）；SnapshotReply v4 文件保护专用视图独立候选（L04-005、L08-006）；F06 恢复受限"同身份投影"（L05-002，generation 取 max 非 §9.10.2 max+1，拒绝 ACL/分配变化，fail-closed，登记供设计对齐）。
- **profile 差异（业务路径已实现）**：signed roster 无 spawn/VM 授予但 business 路径完整实现（L04-006）。
- **设计允许缺失/文档化约定**：D01/D02/D07 生产观测投影 §8 指标子集、速率/窗口类 present=0（L02-003，F11 §5.2 允许缺失、刻意不伪造未测速率）；根目录 size=128 文档化约定（L05-004）。
- **验收开放（G1/G2/G4/G5）**：127 稳定 ID 全 NOT_RUN 仅 D08 注册判定器（L10-004）；23 新追溯 ID 无冻结映射（L10-005）；性能矩阵阈值未冻结无配对 harness（L10-006）；8 解析面 fuzz 未建（L10-007）；V0.30.1 单机交付入口未分配（L10-008）；CPUECTLR.SMPEN 仿真缺口、845719 适用性证明、G4/G5 NOT_RUN（L01）。

## 8. CONFORMING 强正面（约 150 项关键机制，按域摘要）

- **F01/SAD-00（L01，14 组）**：16 异常向量处置矩阵、软件 PAN（TCR A1/TTBR0 empty/TTBR1 ASID0 两步 fence）、SCTLR 0x30d8181d（WXN/UWXN）、入口 scratch 模型、SMP 停机 CAS 唯一 owner+100ms ACK+UNKNOWN 不释放+DMA 复位读回+应急 UART、ExecutorBinding v1 64B、8 角色码/固定 CPU0/BUSINESS_MASK=0b1110、PIE 校验器（ET_DYN/W+X拒/RELRO/重定位 sidecar）、CSPRNG v1 HMAC_DRBG（除 ACK 域）、KASLR 实现、业务 ASLR ≥12bit 候选窗、syscall ABI v3、启动链/BootEpoch/QEMU 固定 argv。
- **F02/F09/F10（L02，8 组）**：D01 调度 90ms/核硬预算+100ms 公平恢复计量+权重{1,2,4,8}+超支隔离、D02 准入 64/64/16/8+基线2+同键幂等、TaskInfo 48B/SpawnRequest 32B/args 私有栈放置、D07 ceil-to-grid+slack 封顶+硬/lease/recovery slack=0、D13 milli-core 上限+成本 O 类去重、SEC-P01–07 宿主单测。
- **F03/F12（L03，15 项）**：FrameMeta 40B 逐字段、RAM 总账预扣 10/8/8MiB+守恒、checked 计数+代际不回绕、W^X、无可写线性别名、匿名/秘密页清零、软件 PAN 撤窗序、vm_reserve bit0、BBM 单核 TRANSITION 独占、锁预算常量+原生计量 fail-closed、公平票据页 80×32B/4KiB、集中账本唯一所有权、委托索引/补额数值。
- **F04（L04，17 项）**：19 号逐入口保留位/长度/溢出 preflight、错误码 16 值、各结构字节长度、receive v3 状态机（hi/retired/保留槽/冻结队首/DONE 重拷/ACK 幂等）、**受保护拷贝窗口（软件 PAN+CPU0 帧账本+volatile 回读）**、SEC-S09 寄存器恢复、SEC-S10 holder-first、SEC-S06 整向量先拒、0x41 唯一 Publisher、500/250ms 上限、spawn args 私有栈。
- **F05/F06（L05，18 项）**：超级块 v1 80B、redo 64B 头+BEGIN/REDO/COMMIT+有序 SHA-256、inode 256B/目录 128B/extent≤16/UTF-8 严格、格式化器发布次序、**两次 FLUSH 写入确认+独立读回**、检查点 gen+1/epoch+1、双超级块高代预检、挂载全量扫描失败闭合、ADMIT v3 128B/COMPLETE v1 56B、FileServiceRequest v4/Reply v3、ReceiptKey 56B/FileReceipt v4 192B/索引/SecurityStateStore v2、票据生命期、FSYNC 分段≤128 home、D04 档位、CREATE/UNLINK 事务闭包、F06 统一 8 对象地图、写门默认关闭+OPEN_WRITES 证据。
- **F07（L06，10 项）**：只读回声帧≤4096B、TLS1.3 双向固定指纹/禁 0-RTT/恢复、CSPRNG v1、Signer v2 112B/250ms、TLS 时限 3000/1000/30s/300s、D12 双桶/源表/LRU、**软件校验和（Checksum::Both，禁卸载，已核 smoltcp 源码排除 offload 误判）**、信用退役证据门、EL1 soft-float/EL0 TLS 切分、结构化 ingress 私有 EL0 解析。
- **F08（L07，~20 项）**：MMIO 身份/版本门、原生特性白名单+FEATURES_OK 读回、容量 512MiB 漂移停提交、split ring only、D11 批量/50μs 期限/真实回执、used ring 16 位模边界校验、DMA 永久 pin+精确 token 释放、block 状态字节投毒防伪造、ResetProof v1 64B/DEC-03、SMP fail-stop、DMA 准入 CPU0-only+白名单+FrameMeta claim、架构屏障 DC CIVAC、D06 协议（opt-in）、D09 份额/借用/恢复预留、硬 IRQ 非阻塞 SEC-I07、特殊 ID 无普通 EOI、DTB 有界 fail-closed、PL011 TX 非阻塞、启动熵块级检查。
- **F11（L08，~24 项）**：整数 MLP 64→32→16→1、FeatureSchema v3 归一化、SnapshotReply v3 264B、SecurityBrainSchema v2、AdviceEnvelope 152B/DecisionRecord 256B/AdviceDisposition 240B/Plan v2/RuleProfile v2/TrialPermit 256B/ControlRPC 48B 头/ApplyWork 80B/SecurityFinding 192B、RewardSchema v2、LearningConfig v2 SGD 边界向量、CPU 预算 70ms 分类、控制池 18 行逐项、建议/计划/终态容量、因果标签、双脑隔离固定 CPU0、模型晋升/回退、Canary 基础判定、原生 D01 闭环、审计 read/ack、ASSISTED 因果链（夹具层）。
- **F13/F14（L09，~14 项）**：CapRecord v3 128B 权限位表、SecurityProfile v3 256B 逐偏移、RecoveryProof v2 256B 链/饱和/接管、OfflineConfigEnvelope v1 256B+Ed25519、持久隔离仅离线解除、DENY 结构、70ms/100ms 预算分类、SEC-BUF 有界复制、代码页无写别名、恢复门 RECOVERY_REQUIRED 单调+证据重开、终端停核/设备停止证据、D14（P3）、SEC-I01/02/03/04/05/08/10/12 结构性机制。
- **F15（L10，11 项）**：Verdict v4 320B 双实现逐字段、127 ID 编码+262 G4 成员与设计表14 吻合、fail-closed 聚合、不可变发布+证据保管、G1 前置门槛、Profile 绑定、QEMU 溯源+单机隔离、门槛/台账诚实标注、CI 泳道非验收标注、覆盖表+黄金向量、实体交接结构校验诚实。

## 9. 验证义务（运行依赖，全部 NOT_RUN，未判 PASS）

汇总各通道验证义务（详见 gaps 文件），关键项：
1. **G4-QEMU 运行验收**：127 稳定 ID 的 RUNTIME_QEMU/STATIC_EL1/MODEL_CHECK 证据；六专项 SEC-P/F/M/N/D/S 故障注入；D01–D15 执行器运行时生效；启动链 S0–S4/熵降级/SMP 停机/DMA 复位。
2. **G5-ARCH 真机**：逐核寄存器读回（SCTLR/TCR/CNTKCTL/MDSCR/OS Lock/CPUECTLR.SMPEN/GIC PMR+优先级有效位）；勘误 843419/835769 反汇编+MIDR 适用性；软件 PAN/TLB 完成时序；ARCH_A53 26 项（经 L10-001 治理裁定后）。
3. **STATIC_EL1 指令审计**：最终 ELF FP/AdvSIMD 白名单逐指令（含 sha256.S 处置）；静态栈深证明（各路径执行/IRQ≤16KiB、应急≤8KiB、guard 完整）；BBM/ASID 代际 ACK 协议等价证明。
4. **性能/闭环**：模型推理时延、原生≤70ms 计量、双脑满载/隔离负向（J13）、闭环稳定性因果对照（A05/A16）、同安全语义性能配对（§11.6）、密码测时（Welch |t|>4.5）。
5. **真实设备/网络**：VirtIO-net custody+pinned TLS peer 正向 Echo+finish 退役；真实 FLUSH 次序/掉电撕裂；N13/N10 多源负载；Signer 容量实测。
6. **L10-001 治理后**：库存↔设计↔台账一致性复验（M14 取舍、26/288 vs 27/289 统一）。

## 10. NOT_REVIEWED 与局限

- **静态核对，未运行**：所有运行期行为（并发交错、故障注入、时延、掉电）未判 PASS；QEMU/真机证据 NOT_RUN。
- **私有台账不可达**：§11.8 原始 P1/P2/PERF 审核号与完整 V301 trace 在公共仓库外（L10 N1）；台账自报远端 CI 运行号/计数未联网核实（L10 N5）。
- **汇编级逐指令证明**：入口/栈 guard/secondary 启动汇编的逐指令静态证明属 G1 门槛，本核对仅确认契约常量与基础设施存在（L01/L03/L09）。
- **未逐行穷尽**：`file_mount_v1.rs`(5035行)/`client_read.rs`(2175行)/reconcile 剩余分支（L05）；上游 smoltcp RTO/重传/TIME_WAIT 内部默认（L06）；prototype 学习治理全流程（L08）；x86 PCI/gpu/input 内部（L07）。
- **跨域细则归口**：六专项单域测试定义全量跨册一致性仅抽查（L10）；CONTROL_AUX 12-op 全表/CapabilityRights 位矩阵逐项（L01 留待 L04/L08/L09）。
- **外部签名包目标**：签名清单外部预构建 EL0 包的实际 target/ABI 需构建清单核验，静态无法确认（L01-010）。

## 11. 建议行动优先级

**P0（证据链/治理，先于 G1 冻结）**
1. L10-001：裁定 M14 ARCH_A53 取舍，统一 26/288 或 27/289，撤销虚假设计引用，修正 r11 台账。
2. L10-002/003、L07-009、L01-001 EXTRA 面向：G1 治理裁定（三态映射/归档路径/设备集排除/加速后端白名单）。

**P1（冻结安全不变量/构建门禁修复）**
3. L09-001 审计 64 槽+预留门（SEC-I09）；L07-002 运行期熵块侦测；L07-003 D06 CPU0 硬拒。
4. L01-002 GIC 优先级序、L01-003 overflow-checks、L01-004 勘误规避、L01-005 KASLR 验收启用。
5. L06-001/002/003 网络密钥用量/指纹门/缓冲容量对齐冻结值。
6. 簇 D 内存保护协议（L01-008/L03-001/L09-003）：统一整改或冻结特化+等价证明。
7. 簇 E ACK 域（L01-006/L06-007）。

**P2（G1 冻结后接线，PENDING_DELIVERY backlog）**
8. 簇 P1–P6：明确生产 live-control 域范围与各 profile 验收边界；按 G1 冻结接入 EL0 执行器/SAFE_OVERRIDE/SecurityBrainConfig/网络原生扇出/锁链秩表。每项登记升格条件。

**P3（Low 偏差与文档对齐）**
9. §4.2 各 Low 项修复或冻结登记等价/豁免；L05-002 恢复投影变体设计对齐；L05-004 目录 size 语义澄清。

**贯穿**：所有运行依赖项按 §9 验证义务在 G4-QEMU/G5-ARCH 产出真实证据后方可判 PASS；不得以静态符合、QEMU 覆盖或缩小阈值冒充运行/实体/性能验收。

## 附录 · 通道清单索引

| 通道 | 文件 | 分册 |
|---|---|---|
| L01 | gaps/L01-sad00-f01.md | SAD-00 总体架构 + F01 启动/HAL |
| L02 | gaps/L02-f02-f09-f10.md | F02 调度/进程 + F09 时钟 + F10 能耗 |
| L03 | gaps/L03-f03-f12.md | F03 内存 + F12 并发/分片账本 |
| L04 | gaps/L04-f04.md | F04 系统调用/IPC（含 copy_window 全链路） |
| L05 | gaps/L05-f05-f06.md | F05 文件/事务 + F06 快照 |
| L06 | gaps/L06-f07.md | F07 网络/认证隔离 |
| L07 | gaps/L07-f08.md | F08 设备/中断/IO |
| L08 | gaps/L08-f11.md | F11 AI 控制平面 |
| L09 | gaps/L09-f13-f14.md | F13 安全底座/审计 + F14 恢复 |
| L10 | gaps/L10-f15.md | F15 验证/交付 |

评判规则与分工：`README.md`。设计正文提取：`.qwen/tmp/v0301-design-text/`（原件以 `docs/design/v0.30.1/` 为准）。