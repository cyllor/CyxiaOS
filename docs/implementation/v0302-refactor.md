# V0.30.2 候选实现

实现分支为 `work/v0302-unified-cpu-refactor`，代码基线为 `78af643ff45624c24ff984471fbea38f41cfed7f`。设计包固定于 `c6c50c6ef227f4a54a08c4cc1ed51a524ca38b07`，已核对包内 SHA-256 清单。该版以 CPU 资格和逻辑主体分别控制调度和权限。 [V0.30.2 设计文档](https://github.com/cyllor/CyxiaOS/tree/c6c50c6ef227f4a54a08c4cc1ed51a524ca38b07/docs/design/v0.30.2)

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

## 本轮证据

| 检查 | 结果 |
| --- | --- |
| Rust 1.95.0 工作区回归，启用新旧候选及本机 TLS | 2,774 项通过，1 项沿用基线的忽略状态 |
| Python 构建、源码和依赖图回归 | 81 项通过 |
| 本机依赖闭包 | AArch64、x86-64、AArch64 常驻网络与 EL0 Echo 构建均未引入集群 TLS、成员传输或对等计费 |
| 历史兼容套件 | broker 98 项通过，集群 TLS 11 项通过。修复了三处历史夹具对旧内核布局的引用 |
| x86 QEMU 10.2.2 | 1、2、4 vCPU 均取得 CPU0 用户态系统调用见证，2 与 4 vCPU 同时验证了 AP 执行和本机 IPC |
| AArch64 QEMU 10.2.2 | 常驻诊断启动通过，终止夹具确认 4/4 CPU。签名目录配置已通过目标构建 |

本地证据与散列清单位于 `artifacts/v0302-refactor-20261204/`。

后续生产切换依赖机器 Schema 与黄金向量、ARM 签名服务的原生统一调度、真实计费和停机证据，以及跨重启的配置与预算保全。容器、VM host 和实体热插拔仍需对应运行时与验收。G0 待复审，G1 为 `NOT_READY`，正式 G2 至 G5 与 32 项 `V302-*` 验收沿用设计矩阵的 `NOT_RUN`。
