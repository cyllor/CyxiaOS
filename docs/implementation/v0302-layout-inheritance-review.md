# V0.30.2 源码目录与版本继承复核

## 范围

2026-12-05 本地复核。V0.30.2 基线为 `work/v0302-unified-cpu-refactor` 的 `eb2ca3cd9d1fe20bcb16e0b3e1f03361211b4264`，V0.30.1 对照为本地保存的 `github/work/v0301-refactor-r01` 的 `457fe3f2ac32dcaa4c194e4d40426284def83d39`，共同祖先为 `78af643ff45624c24ff984471fbea38f41cfed7f`。现行设计依据为本地 Git 对象 `c6c50c6e` 的 SAD-00 与 F01–F15。

CyxReview 的早期架构快照记录集群成员和固定控制核。本次按 V0.30.2 SAD-00 §1 的原生单机及合格 CPU 统一调度判定继承，旧角色接线按兼容范围复核。

路径清点覆盖两个 Git 树的完整文件名。V0.30.2 共 3,302 个跟踪文件，其中源码、测试、构建声明及工作流按扩展名计 2,388 个。V0.30.1 对应为 3,446 和 2,487。两棵树均通过 Unicode 规范化与大小写折叠后的重名检查。仓内五个连字符 Rust 示例对应公开的 Cargo 示例名，内部 Rust 文件名采用下划线约定。

启用 Git 重命名检测后，差异包含 23 个新增、167 个删除、176 个修改和 2 个重命名。比较去掉合并提交及补丁等价项后，V0.30.1 有 35 个独有提交，V0.30.2 有 10 个。实现与验证层的继承结论按下文调用面和测试核对。

## 初审确认的继承差异

| 优先级 | 继承差异 | 证据与待核验范围 |
| --- | --- | --- |
| P1 | 旧卷的导出与重建防护 | V0.30.1 在 `c5358d30`、`5691a4f9`、`39e52bc8`、`845f4250`、`0aad9129` 补齐 redo 托管、检查点谱系和同一源对象绑定，在 `45bed349`、`f907bb93` 补齐按需与周期快照的保留下限。`1c2f6710` 为原工作流补上迁移回归。V0.30.2 仍提供导出、重建入口，当前两端源码缺少这些检查。静态已证实，使用当前候选迁移旧卷前需要按 F05/F06 复验。 [导出](../../tools/v020_g1_export_v2.py) · [重建](../../tools/v020_g1_rebuild_v2.py) |
| P2 | F04 满队列下的撤销进度 | `efbde5f2` 给 `service_waiters` 增加独立的有界扫描。当前实现仍直接走容量驱动的提升路径，AArch64 原型执行循环中的 `ipc_piece` 调用该接口。V0.30.1 原有满队列撤销测试在当前共享实现上失败。 [IPC](../../crates/prototype/src/domains/tasks/ipc.rs) · [执行入口](../../kernel/src/runtime/tasks/domain_tasks/execution.rs) |
| P2 | F09 回调尝试配额和重装边界 | `f5569d12`、`ba99f914` 及格式提交 `30dd9f43`、`b01830f4` 尚未进入这条线。现有 `poll` 按成功次数停止，软定时器重装以饱和加法计算容差。旧版两条对应测试在当前共享实现上失败。现有 Virt 调用使用完整槽位上限，实际尾延迟待单独测量。 [定时器](../../crates/prototype/src/domains/platform/timer.rs) · [Virt 接线](../../kernel/src/platform/virt/domain_platform.rs) |
| P2 | ELF 与 EL1 栈的静态验证 | `1ecc6eb2`、`3430f3a7`、`e842f8a1` 对共享页权限、LOAD 内符号边界和无法计量的 WSP 写入增加拒绝条件。当前宿主工具缺少这些独立检查，影响静态验收强度。 [ELF](../../tools/check_elf.py) · [符号](../../tools/elf64.py) · [栈](../../tools/check_v020_el1_stack.py) |
| P2 | A06 原生寄存器验收 | 本轮补入 `7fc24df8` 的本机 QEMU 证明依赖修正。`3b0f0ef5`、`2cfc90f6`、`4a960ebb`、`52c162e1`、`97c424b3` 的初始化顺序、捕获时间窗、QMP 回复绑定和流水线回放仍有差异。结构测试通过，增强的 A06 原生证据路径待复验。 [生产者](../../tools/run_v15_registers.py) · [判定器](../../tools/verify_v15_registers.py) |
| P2 | 签名启动与本机网络的证据约束 | `17e10b08`、`658c3843`、`1d31d077`、`ae512695` 的拒绝状态、复位见证时序与代际、终止窗口和 Publisher 结算边界检查留在 V0.30.1。差异在判定层，签名运行效果待相应原生回归。 [签名启动](../../tools/verify_v020_signed_resident.py) · [复位证明](../../tools/v020_production_modes.py) · [发布者](../../tools/verify_v0301_d01_startup.py) |
| P2 | 规范来源和义务对账 | `30edefa2`、`bf20cddc`、`d23b46b5`、`477c9b6b`、`2d38a702`、`a523bf9a` 涉及设计包、验收矩阵、历史 G0 和 M14 的对账。设计包在固定 Git 对象中可读，当前实施分支缺少这些完整对账入口。本地 G0 测试草稿仍依赖缺失的校验器。 |

`d2c624cb` 涉及的 CPU 固件 ID 共用实现、MADT 与 FDT 接线在两版对应源码中一致。此次从 V0.30.1 补回三条独立测试，覆盖稀疏 ID、重复与容量拒绝，以及零容量。另两项独有提交 `8ede34ff`、`3b00a37d` 属于任务分派记录。 [CPU ID](../../crates/contracts/src/cpu.rs) · [测试](../../crates/contracts/tests/cpu_ids.rs)

## 已继承与按设计退役

- AArch64 ABI v3 的调用号、签名服务入口、`v0301-sharded-tickets` 和旧介质识别仍存在。V0.30.2 增加 `v0302-candidate` 及驻留终止自测配置，统一 CPU 与作用域权威候选仍受各自的配置范围约束。 [内核特性](../../kernel/Cargo.toml) · [候选入口](../../crates/kernel-core/src/v0302/mod.rs)
- 按 SAD-00 §1 的单机范围，删除 `cluster-transport`、`peer-billing` 和 `prototype-cluster` 三个 Cargo 清单，以及 `unified-runtime`、`tcp-v13-selftest`、`cluster-engine`、`legacy-cluster`、`legacy-d16-decode`。常规工作区成员与本机 `net-transport`、`local-echo` 仍保留。
- 历史日志代理和格式身份仍可由原有宿主回归核对。适用于旧源码树的设计记录、证据路径和任务分派文件继续归属其对应 Git 提交。

## 本地目录与入口修复

1. 将历史本机日志代理及身份子模块归入 `kernel/src/runtime/files/`。三个引用更新到同一位置，Rust 文件字节一致。迁移清单记录从旧 `unified_store` 经 `runtime/local_store` 到当前路径。源码绑定与目录检查共用迁移链解析，拒绝循环、重复直接目标、缺失最终源文件及新旧文件并存。 [迁移清单](../../kernel/layout-migration.json) · [源码绑定](../../tools/build_sources.py)
2. 显式登记 AArch64 的 10 处子模块路径。目录检查将七个已登记的可选 ELF 或签名生成输入记录为生产者和存在状态，常规源码引用依旧逐一验证。初检的 13 项报错已消除，当前检查覆盖 273 个内核 Rust 文件和 166 条迁移记录。 [目录检查](../../tools/check_kernel_layout.py)
3. 用户镜像构建与版本目录一致，按现有五个单机程序打包。学习和治理的静态只读重定位进入各自的只读段。历史 discovery 解码仍由宿主测试验证。 [用户镜像构建](../../user/build_runtime.py) · [用户构建说明](../../user/shared/README.md)
4. A06 采集入口直接引用单机 QEMU 证明模块。文件系统镜像和原始容器保持各自的版本化格式入口。 [A06 入口](../../tools/run_v15_registers.py) · [单机证明](../../tools/verify_qemu_attestation.py)

## 验证与覆盖

| 检查 | 本地结果 |
| --- | --- |
| 路径、格式与源码绑定 | 全库路径盘点与 `check_kernel_layout.py` 通过，`cargo fmt --all -- --check` 与 `git diff --check` 通过。1,663 个编译输入的源码绑定可解析最终路径。 |
| 定向宿主回归 | 156 项 Python 测试通过，包含迁移链、缺失的生成产物和入口检查。三个日志/身份套件 11 项 Rust 测试，以及 CPU ID 3 项测试通过。 |
| 两版差异实测 | 从 `457fe3f2` 取原 IPC 撤销和两项定时器测试，使用各版本的 `cyxia-prototype` 运行。V0.30.1 三项通过，当前 V0.30.2 三项均在断言处失败。 |
| 跨架构常规入口 | x86_64 `os-runtime,v0302-candidate` 检查通过。AArch64 的 DMA 停机、KASLR 及含业务包的签名样例配置均通过目标检查。 |
| 单机用户镜像 | Rust 1.95.0 上 x86_64 和 AArch64 各链接并检查 5 个 ELF，散列与生成清单一致，状态为 `BUILT_NOT_RUN`。 |

正确性、并发和权限域核对了上述实际调用、日志身份及撤销/重装负向断言。性能与实时域覆盖静态预算，实体时延和运行时压力尚待测量。本轮测试类型为宿主、目标检查和 ELF 构建。完整 QEMU、签名文件所有者运行和实体架构验收仍需独立取证。

架构判断按当前 SAD-00 定位。A01 按单机版本检查原生启动和本机依赖。A02 的目标为合格 CPU 统一派发，现有 AArch64 签名控制入口仍保留 CPU0 约束。A03 与 A05 核对候选权限与确定性执行入口。A04 保持设计中的 D01–D15 同等接入。A06 的 ABI、拓扑和硬件能力按已登记的配置判断。 [候选实现记录](v0302-refactor.md)

复核结论为**继承缺口修复后复审**。优先补齐旧卷迁移的来源与保留约束，再联验 F04/F09 回归以及 A06 和签名启动证明。原始日志与完整路径差异随本地证据清单保存。 [验证清单](../../artifacts/v0302-layout-inheritance-20261205/summary.json)

## 后续本地同步

在同一 V0.30.2 基线上移植了 `457fe3f2` 的旧卷导出与重建防护、IPC 撤销进度、定时器回调与溢出约束，以及 ELF/W^X、EL1 栈、签名启动和本机网络证据校验。旧卷回归测试以解析后的路径比较 macOS 临时目录别名。退役的跨机接口继续按 SAD-00 的单机边界处理。

已恢复固定版本的设计包和两项复审工具。37 个清单条目及 16 册设计文档均通过来源核验。M14 物理架构义务及旧清单散列差异保留在复审结果中，G0 为 `REVIEW_PENDING`，G1 为 `NOT_READY`。

F04/F09 的 35 项 Rust 回归通过，包含初审失败的三项。继承约束和兼容性两组 Python 测试共 388 项通过。AArch64 和 x86_64 候选配置的目标检查通过。新构建的 A06 参考镜像在本机采集六个上下文的 48 个架构事件，原始证据归档后独立重放通过。参考寄存器子项为 `PASS`，正式原生验收为 `NOT_RUN`。

V0.30.2 开发工作流已接入继承回归、设计来源检查和固定 stock QEMU 的参考寄存器采集与回放。工作流 YAML 和 Bash 语法已在本地校验，GitHub 运行待触发。 [同步验证清单](../../artifacts/v0302-inheritance-sync-20261205/summary.json)

合入 `attachment-r1` 后，当前 TestRegistry 登记 127 个历史 ID、32 个既有 V0.30.2 ID 和 12 个控制面开关 ID。新版 F15 列出 M14 的 `ARCH_A53` 证明，旧版 F15 的差异及来源义务仍处于复审状态。G0 回归通过现有规范来源与登记表判定器验证这条继承链。 [版本来源复审](../archive/design/README.md#member-f6f785014374) · [当前登记表](../archive/design/README.md#member-fe7d6f91ba9a)
