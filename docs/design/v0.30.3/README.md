# CyxiaOS V0.30.3 开发设计

本目录是 V0.30.3 的开发设计入口。统一 CPU 调度和控制面可选接入已由 ADR-303-001 确认。其余新增设计保持 Proposed。G0 为 REVIEW_PENDING，G1 为 NOT_READY，G2、G3、G4-QEMU、G5-ARCH 和正式 MODEL_CHECK 均为 NOT_RUN。

| 开发任务 | 从哪里开始 |
| --- | --- |
| 确认系统边界、执行路径和不变量 | [01 总体架构设计](01_总体架构设计.md) |
| 找到条款所有者、ADR、接口族和冻结缺口 | [02 架构决策与接口契约](02_架构决策与接口契约.md) |
| 从需求追到断言、条件、用例和验收目录 | [03 需求与验收追溯矩阵](03_需求与验收追溯矩阵.md) |
| 确认先决条件、最新实施范围、失败和复验方法 | [04 实施阶段与开放事项](04_实施阶段与开放事项.md) |

## 功能分册

- **平台与执行**　[F01 原生启动与平台HAL](分册/F01_原生启动与平台HAL.md) · [F02 CPU调度与进程管理](分册/F02_CPU调度与进程管理.md) · [F03 内存管理与地址空间](分册/F03_内存管理与地址空间.md) · [F04 系统调用与IPC](分册/F04_系统调用与IPC.md)
- **存储与连接**　[F05 文件系统与持久事务](分册/F05_文件系统与持久事务.md) · [F06 不可变快照与可信恢复](分册/F06_不可变快照与可信恢复.md) · [F07 原生网络与认证隔离](分册/F07_原生网络与认证隔离.md) · [F08 设备驱动中断与IO](分册/F08_设备驱动中断与IO.md)
- **时钟、预算与控制**　[F09 时钟与定时器](分册/F09_时钟与定时器.md) · [F10 能耗代理与后台预算](分册/F10_能耗代理与后台预算.md) · [F11 AI控制平面与策略闭环](分册/F11_AI控制平面与策略闭环.md) · [F12 并发机制与分片资源账本](分册/F12_并发机制与分片资源账本.md)
- **安全、恢复与验收**　[F13 统一安全底座与审计](分册/F13_统一安全底座与审计.md) · [F14 诊断故障恢复与安全执行](分册/F14_诊断故障恢复与安全执行.md) · [F15 验证验收与工程交付](分册/F15_验证验收与工程交付.md)

## 专项速查

| 专项 | 设计与实施 | 机器输入 |
| --- | --- | --- |
| G1 与架构验证 | [9 个接口族](02_架构决策与接口契约.md#g1) · [复用 ID 的反例](03_需求与验收追溯矩阵.md#avp) | [199 项继承目录](verification/inherited_199.json) · [8 项新增候选](verification/candidates_8.json) · [72 个缺口](contracts/g1/freeze_register.json) |
| 实时 R1.2 | [保障模式](01_总体架构设计.md#rt-1) · [并行合同](分册/F02_CPU调度与进程管理.md#par-1) · [证据分母](03_需求与验收追溯矩阵.md#rt-matrix) | [串行](verification/rt/CyxiaOS_RT_Profile_Candidate_R1_2.json) · [并行](verification/rt/CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json) · [证据计划](verification/rt/CyxiaOS_RT_Evidence_Plan_R1_2.json) |
| Linux 应用与服务 | [路线](01_总体架构设计.md#lac) · [应用网络与 OpenSSH](分册/F07_原生网络与认证隔离.md#app-net) · [Bash 作业控制](分册/F02_CPU调度与进程管理.md#jobs) | [运行时闭包](contracts/lac/runtime_bundle_candidate.json) · [验证计划](verification/lac/verification_plan.json) |
| Chromium 158 | [浏览器](01_总体架构设计.md#browser) · [Wayland](分册/F08_设备驱动中断与IO.md#cosmic) · [生产限制](04_实施阶段与开放事项.md#v4) | [配置](contracts/browser/profile_candidate.json) · [验证计划](verification/browser/verification_plan.json) · [审计响应](verification/browser/audit_response.json) |
| R1 与控制面 | [重构工作包](03_需求与验收追溯矩阵.md#rf) · [回退与遥测](04_实施阶段与开放事项.md#r1) · [验证边界](分册/F15_验证验收与工程交付.md#scope-cases) | [实施映射](verification/r1/refactoring-r1-map.json) · [构建特性](contracts/build_features.json) |

## 修改与复核

条款由对应分册维护，跨册调整同时更新 02 的接口、03 的验收关系和 04 的未决项。契约、计划、构建特性和取证快照分别标明用途。冻结对象中的历史路径按[来源索引](verification/sources.json)解释，保留原始 ID、值和摘要。实施台账、移植绑定和运行证据仍在各自的工程目录中维护。版本变化须复查影响范围，禁止把旧提交的结果直接转为新版本的通过结论。

按[复核步骤](04_实施阶段与开放事项.md#verify)检查内容。变更完成后运行 `python3 -B tools/verify_v0303_consolidated.py --refresh` 更新 [manifest.json](manifest.json) 与 [SHA256SUMS.txt](SHA256SUMS.txt)，再运行 `--self-test`。静态检查不替代独立架构复核或正式验收。

[CyxAudit 复核记录](../../implementation/v0303-consolidated-audit-20261214.md)列出本轮修订、证据范围和未决项。[历史快照](../../archive/design/README.md)保留旧包、Word、审计与复现实验所需的固定输入，日常需求和设计修改只进入本目录。遇到分歧时保留已确认决策和已冻结的机器语义，把未决变更登记到 04，不能据此激活新权限、改写旧证据或提升工程门。
