# V0.30.2 候选实现

实现分支为 `work/v0302-unified-cpu-refactor`。当前规范是 V0.30.2 `attachment-r2`，清单散列 `a18c0151fa63c93e9b0418df5714d9e56f1bafe4aeb6fad8310985b16bb4b42e`；实际源码基线由每轮有效派工单独绑定。当前[设计包](../archive/design/README.md#member-417275733b03)与[架构整改记录](../archive/design/README.md#member-5a0d3865a22b)共同说明目标及未完成范围。

以下“十项开发任务”和首轮记录保留当时基线 `78af643ff45624c24ff984471fbea38f41cfed7f`、初版设计 `c6c50c6ef227f4a54a08c4cc1ed51a524ca38b07` 的历史结果，不作为当前修订的完整实现声明。调度依据 CPU 资格，权限依据逻辑主体。

## 十项开发任务

| 任务 | 设计分册 | 实现与边界 |
| --- | --- | --- |
| 01 启动与拓扑 | F01 | DTB、ACPI 共用稀疏硬件 ID 映射。CPU 实例代际和拓扑代际分别更新，在线前校验保护、时钟和资源。 [HAL CPU ID](../../crates/contracts/src/cpu.rs) · [CPU 拓扑](../../crates/kernel-core/src/v0302/topology.rs) |
| 02 调度与迁移 | F02 | x86 候选将 CPU0 纳入原生用户态派发。所有执行 CPU 返回后才恢复共用服务，跨核迁移候选要求目标预留与源停止凭据。 [x86 派发](../../kernel/src/desktop/user/parallel.rs) · [迁移](../../crates/kernel-core/src/v0302/scheduling.rs) |
| 03 中断与时间 | F08、F09、F10 | GIC 验证逻辑路由集合，定时器候选按 CPU 代际过滤旧通知。墙钟、执行计数和 guest steal 分别表示，缺失项保留为未知。 [GIC](../../crates/driver-gicv2/src/lib.rs) · [时间](../../crates/kernel-core/src/v0302/time.rs) |
| 04 跨核预算 | F03、F10、F12 | 共享授权分别保全消费时间、预留和并发许可。恢复额度独立，跨窗计费核对执行计数样本，未知成本留账。当前候选支持同周期单层分片。 [预算账本](../../crates/kernel-core/src/v0302/budget.rs) |
| 05 系统调用与发现 | F04 | AArch64 的旧 ABI 向量预检与受保护副本解码共用布局。候选发现按持有者、作用域、快照代际和时钟绑定游标，每页重新授权，并分别报告提交与生效配置。 [ABI v3](../../crates/kernel-core/src/security/syscall_v3.rs) · [发现](../../crates/kernel-core/src/v0302/discovery.rs) |
| 06 单机文件、快照与网络 | F05、F06、F07 | 日志和统一卷共用精确版本检查，续写核验快照身份、保留期限及删除证明。本机 Echo 构建隔离集群 TLS 入口，本机回放和历史 broker 共用版本化网络记录。 [介质](../../crates/kernel-core/src/security/file_mount_v1.rs) · [本机 TLS](../../crates/net-transport/Cargo.toml) · [回放记录](../../crates/prototype/src/network_feedback_v4.rs) |
| 07 作用域权威 | F11、F13 | 候选以受保护端点和角色身份分离控制、发布与监督。同一作用域的待发布义务唯一，接管需要封锁凭据，跨作用域原子提交返回不支持。 [权威](../../crates/kernel-core/src/v0302/authority.rs) |
| 08 配置生命周期 | SAD-00 §14、F11、F13 | 按现行规则校验与准备配置，提交后等待受影响对象的 APPLY 证据和旧义务排空，配置未知时关闭新准入。 [配置事务](../../crates/kernel-core/src/v0302/configuration.rs) |
| 09 故障与恢复 | F03、F14 | 按影响集分别核对物理停机、角色封锁、锁、DMA、TLB 和持久提交。CPU 退役须完成清点并排空定时器和 IRQ。 [恢复](../../crates/kernel-core/src/v0302/recovery.rs) |
| 10 构建与验证 | F15 | 原生 x86 构建入口支持候选配置，开发验收脚本绑定源码和启动镜像，记录 1、2、4 vCPU 的用户态执行及本机 IPC。 [构建](../../tools/os_x86.py) · [QEMU 验证](../../tools/verify_v0302_x86.py) |

## 复现开发验证

```sh
cargo test --locked --offline --features cyxia-kernel-core/v0301-candidate,cyxia-kernel-core/v0302-candidate,cyxia-net-transport/tls
cargo build --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat --features v0302-candidate
PYTHONPATH=tools:tests/host:. python3 -B -m unittest tools.test_os_x86 tools.test_v0199_local_link_graph tools.test_v19_native_security_source
python3 -B tools/os_x86.py build --feature v0302-candidate --output artifacts/v0302-x86-build
python3 -B tools/verify_v0302_x86.py --build artifacts/v0302-x86-build --output artifacts/v0302-x86-run
```

## 首轮证据

| 检查 | 结果 |
| --- | --- |
| Rust 1.95.0 工作区回归，启用新旧候选及本机 TLS | 2,774 项通过，1 项沿用基线的忽略状态 |
| Python 构建、源码和依赖图回归 | 81 项通过 |
| 本机依赖闭包 | AArch64、x86-64、AArch64 常驻网络与 EL0 Echo 构建均未引入集群 TLS、成员传输或对等计费 |
| 历史兼容套件 | broker 98 项通过，集群 TLS 11 项通过。修复了三处历史夹具对旧内核布局的引用 |
| x86 QEMU 10.2.2 | 1、2、4 vCPU 均取得 CPU0 用户态系统调用见证，2 与 4 vCPU 同时验证了 AP 执行和本机 IPC |
| AArch64 QEMU 10.2.2 | 常驻诊断启动通过，终止夹具确认 4/4 CPU。签名目录配置已通过目标构建 |

本地证据与散列清单位于 `artifacts/v0302-refactor-20261204/`。

## 第二轮接线

- AArch64 候选常驻诊断路径使用 DTB 中发现的 1 至 4 个 CPU，单核直接使用引导 CPU。终止路径封存本次启动的在线集合，逐个核对已登记 CPU 的停机确认。单核 GIC 的目标寄存器可以读零，内核结合接口数读回确认只需本地停机。 [SMP 启动](../../kernel/src/arch/aarch64/smp.rs) · [终止确认](../../kernel/src/arch/aarch64/panic_stop.rs) · [QEMU 10.2.2 GIC 实现](https://github.com/qemu/qemu/blob/v10.2.2/hw/intc/arm_gic.c#L1001-L1018)
- 预算注册表拒绝重复创建同一逻辑授权。有在途轮次时关闭新准入并保留原账本，排空后由旧所有者向经核验的新代际移交，保留已耗额度、时间窗口及逾期债务。 [预算交接](../../crates/kernel-core/src/v0302/budget.rs)
- 配置检查点由单个受保护持有人恢复，核对当前请求高水位、原事务和预留。未决提交、已提交但尚未生效的配置和已验证 APPLY 收据随交接保留。 [配置恢复](../../crates/kernel-core/src/v0302/configuration/recovery.rs)
- GitHub 开发流水线检测候选工作区、两个原生构建目标及 EL0 Echo 的实际 Cargo 依赖图。EL0 各角色使用公开的测试身份执行链接检查。 [开发流水线](../../.github/workflows/v0302-development.yml)

第二轮在 QEMU 10.2.2 上验证了候选常驻启动和终止确认，覆盖 1、2、3、4 vCPU 以及从 DTB 移除 PSCI 后的单核启动。旧四核终止回归通过，故意延迟的同伴保留为 `UNKNOWN`。发布配置的 AArch64 EL1 栈静态检查通过，Echo、Signer 与 Ingress 三个单机 ELF 通过目标链接。

## 第三轮去集群化

基线为 `6d9bea8add54faeb63e6219aae01e64563421e3f`。按 SAD-00、F05、F06 和 F07 分十项处理，旧双机原生验证从原始 Git 源码版本复现。

| 项目 | 实现与检查 |
| --- | --- |
| 01 启动配置 | 删除集群启动特性和节点凭据构建输入。AArch64 单机诊断继续使用原生运行时。 [启动配置](../../kernel/Cargo.toml) |
| 02 内核运行 | 移除成员发现、配对运行、对等账本和远端任务调度。历史远端系统调用使用既有拒绝路径。 [AArch64 组合入口](../../kernel/src/composition/aarch64.rs) |
| 03 本机 TLS | TLS 1.3 仅协商 `cyxia-echo/1`。有效身份在缺少该协商结果时无法取得 Echo 准入。 [TLS 实现](../../crates/net-transport/src/tls.rs) |
| 04 传输与计费依赖 | 删除集群传输和对等计费 crate，重新解析锁文件。 [Cargo.lock](../../Cargo.lock) |
| 05 原型协议 | 删除双节点引擎、wire codec 和对应编译特性，原型本机记录上限由本机卷定义。 [原型清单](../../crates/prototype/Cargo.toml) · [本机卷](../../crates/prototype/src/local_volume.rs) |
| 06 策略与任务权限 | D16 旧记录可参与历史证据读取，计划编解码拒绝新 D16 请求。移除双机任务的托管与准入 API。 [策略编解码](../../crates/prototype/src/policy_wire.rs) |
| 07 EL0 与本机交接 | 删除旧双机 EL0 程序。复制式本机队列协议校验保留字段位置，拒绝已退役的状态 3，原请求保留在队列。 [本机状态协议](../../kernel/src/runtime/network/domain_network/requests_wire.rs) · [回归](../../crates/prototype/tests/domain_network_requests.rs) |
| 08 工具和工作流 | 退役旧组网构建、双机启动和对应 CI，存量报告仍可按原始源码验签和读档。 [工程入口](../../tools/prototype.py) |
| 09 介质 | 新统一 v1 暂存卷校验八个系统对象、空根目录和完整分配位图。旧 v2 可只读识别，统一卷写入门拒绝旧 v2。 [介质回归](../../crates/kernel-core/tests/media_staging.rs) |
| 10 验证 | CI 解析所有特性对应的 Cargo 元数据，检查已声明和已解析的依赖，再核验 AArch64、x86 和 EL0 Echo 的实际依赖图。 [开发流水线](../../.github/workflows/v0302-development.yml) |

旧 `prototype-runtime` 的 QEMU 启动在本轮基线上复现 CPU1 准入异常。修复后由 CPU0 执行已计费的模型轮次，CPU1 完成探针后等待分派。两次独立快照确认模型及 CPU2、CPU3 业务均持续推进。AArch64 候选常驻路径在 1 至 4 vCPU 上通过启动验证。

旧 v2 离线导出需要原目录名和 inode 布局。新统一卷按八对象地图重建，迁移仍须核对文件系统身份、快照、水位和保留义务的连续性。历史测试镜像与当前原生挂载分别执行各自的格式契约。 [旧卷读取](../../tools/check_v2_filesystem.py) · [迁移验证](../../tools/verify_v020_g1_d4_migration.py)

后续生产切换依赖机器 Schema 与黄金向量、ARM 签名服务的原生统一调度、真实计费和停机证据，以及跨重启的配置与预算保全。容器、VM host 和实体热插拔仍需对应运行时与验收。G0 待复审，G1 为 `NOT_READY`，正式 G2 至 G5，以及当前 127 个稳定 ID 和 44 个 V302 追加 ID 的本版运行验收，按当前设计矩阵保留 `NOT_RUN`。

## attachment-r2 实施与复审范围

当前规范修订已明确本地必要职责、无可选包 OFF、SHADOW/ASSISTED、签名组合统一 CPU、执行所有权、CPU 计量、恢复重试及持久能力边界。AR-01–AR-04 的源码整改与 VG-01–VG-04 的原生接线/证据仍按整改记录开放，不能由文档或宿主模型关闭。

实施顺序为本地底座与可选来源解耦、签名统一调度及状态所有权迁移、真实计费与恢复连续性、按声明能力完成持久与完整恢复、最后取得实际 ON/OFF 配对证据。每次关闭记录准确 source/tree/ELF、真实正常入口、负向交错及证明类别；任务只在有效派工范围内改动。
