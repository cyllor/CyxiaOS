# Chromium 手测里程碑实施记录（2026-12-12）

## 验收目标与当前状态

目标是在 AArch64 CyxiaOS QEMU 中，从完整、受保护的运行包启动 `content_shell`，进入真实主程序和 Renderer，保留正常 V8 JIT，显示固定本地页面，接受关闭操作，并完成进程及资源回收。

**当前状态：实施中，尚未达到上述浏览器验收目标。** 本批次解决启动校验、清理路径和大 ELF 读取所需的具体问题，并提供完整目标构建入口。宿主测试、ELF 页面准备、QEMU 启动失败与完整浏览器运行分开记录。

集成基线为 `528f537a1755703708734a7b108d0bd4a7314be3`，分支为 `work/v0303-content-shell-milestone-20261212`。

## 已实施的代码

### 1. FILE 启动校验和权限发布

合入 PR #304 的核心修复。配置签名仍按原启动路径验证；生命周期包、业务包、Linux 包、FILE owner、FILE client 和 task grant 的独立校验分别预付并结算已有 Recovery 预算。

FILE client 校验现在返回未发布的私有 `ApprovedClient`。只有全部包校验和最后一次预算结算成功后，串行启动 owner 才安装它。后续 task grant 拒绝不会留下已经安装的 FILE client grant。8 ms Recovery CPU、50 ms wall 和其他原有判定不变。

`tests/host/test_signed_startup_packages.py` 编译并执行实际 `authorize`、FILE `qualify/install` 源码。启用及关闭 Linux 包的两种配置各有 5 项正向回归；原基线在每种配置中均有 4 项失败，保留为修复前对照。

### 2. 三进程 VM 清理的工作量

managed root 的非零表项扫描改为一次授权后持有同一个 `RootAccess` pin，覆盖整次有界扫描。每个 PTE 的只读物理别名检查仍执行；撤销期间保持根页存活，最后一次读取返回后才释放 pin。

原来的 256 个 root 槽位扫描重复取得访问 pin。新增真实源码回归检查所有槽位、扫描中撤销、错误路径释放及错误权限拒绝，并以旧逐槽扫描作为负向对照。

live Linux `munmap` 每次推进最多完成一张页表的真正回收。数据清理、页表清理和最终 backing/区域发布之间保留同一请求与关闭的执行 fence，并在安全边界让出。只有 unlink、TLBI、引用和额度结算完成后才推进，原有空表、保留页、过期请求及失败保管规则继续生效。Coordination 的 2 ms 上限未改变。

### 3. 大 ELF 元数据与页面准备

新增 `cyxia_posix::executable::paged`，由已授权的 immutable `Source` 提供有界范围读取。解析结果只持有 LOAD、TLS、RELRO、GNU property、入口和解释器路径等元数据，不持有整个 ELF 文件切片，也不扫描 LOAD 数据或 BSS。

每次源读取最多 256 B；`PageRead` 独占同一块 4 KiB staging buffer，每次 `step` 最多执行一次读取。整个页面先清零，只把文件覆盖的字节写入相应位置。读取失败、对象换代及未完成的游标丢弃都会清除 staging。只有完成后才可取得准备好的字节。解析元数据累计读取不超过 64 KiB，NOTE 记录数量也有界。

两种 ELF plan 通过受限的 `DynamicImage` 接口复用现有动态启动栈构造器。按页路径与原路径的 `AT_PHDR`、`AT_ENTRY`、`AT_BASE`、参数及栈字节已比较；错误的解释器基址在写入前拒绝。新增 plan 的元数据字段不可由外部直接修改。

`Source::identity` 是已有 immutable view 的内容和代际标识，并不构成权限。这个组件没有安装新的 Linux personality，没有开放未授权解释器或动态库，也没有把签名验证、FILE 授权和 native VM 映射替换成摘要比较。

**仍待接通：实际受保护 FILE consumer、完整 RuntimeBundle 安装、物理页面额度、主程序及解释器映射发布。** 现有 8 MiB FILE 格式限制和 128 KiB 内嵌试验 ELF 限制没有被擅自扩大。分页解析能处理大对象，不能据此声称 native FILE 已能承载完整 Chromium。

### 4. 完整 `content_shell` 构建和运行库

新增 `.github/workflows/chromium-content-shell.yml`，实际构建固定 Chromium 158 的完整 `content_shell`。使用标准 `ubuntu-24.04`，由当前里程碑分支的相关 push 或显式 dispatch 启动。驱动核对来源提交、编译器、sysroot、GN/Ninja、目标 ELF、GN `runtime_deps` 和运行包摘要。

新增独立完整目标运行库锁，137 个 Debian 库或数据包沿用已经冻结的签名和 Packages 索引。全部包已实际下载，并完成两次独立制备及树摘要比较；候选树包含 2,404 个路径、345,249,428 B。最终运行包仍按目标的真实依赖选择对象，库库存本身不构成安装或运行权限。

本地完整构建入口实际在容量检查阶段拒绝：完整源码归档为 4,246,942,384 B，其 XZ 索引声明展开 tar 为 25,555,456,000 B，而本地卷总容量仅 20 GiB。驱动在下载前记录 `FAIL/capacity`，没有把已恢复 SDK 或小探针当作完整浏览器构建。

构建入口、来源摘要、资源边界和恢复方法见 [完整目标构建说明](v0303-chromium-content-shell-build-ci.md)。完整目标成功时也只记录 `CONTENT_SHELL_PACKAGED_NOT_RUN`，浏览器启动仍需要独立原生证据。

检查点恢复另外核对 GitHub 服务端 run ID、源码提交和 workflow 路径。超时或失败时，只有确认整个构建进程组停止后才归档增量输出；压缩大小上限在每次写入前执行。真实子进程和压缩限额回归已分别重现修复前失败与修复后通过。

### 5. FILE 冷启动的完整零区检查

首轮远端 provider 样本在 FILE 冷启动期间到达原 60 s 捕获期限，尚未进入业务阶段。磁盘及调用路径支持的诊断是完整 empty-redo 尾部扫描较慢；这不是已证明的永久 I/O 死锁，也不是 provider/JIT 的执行失败。第二轮同一 provider 内核已有通过样本，因而不能把首轮超时当作每次必现的故障。

零区检查现在每次最多合并 4 个逻辑块，复用既有的 8 个 2 KiB DMA 槽位和完成缓冲。8..4098 的全部 4,090 块仍需逐字节检查；正向路径的调用批次由 4,090 次变为 1,023 次，底层 8,180 个半块读取不变。小队列继续分批；非零内容必须等当前批次全部完成并 ACK 后再拒绝，任何部分失败都不能证明范围为零。原 Recovery grant、检查点、观察路径及捕获期限保留，G1 共享 I/O 压力配置继续使用原读取路径。

两个新模块及相关窄回归共 13 个 Python 入口通过，内部执行 43 个实际源码 Rust 用例；旧零区调用方在批次断言中失败的对照已保留。它们验证覆盖范围、完成匹配、部分失败和保管，不构成 Guest 时序证明。实现及实际 release 栈帧边界见 [FILE 批量扫描记录](v0303-file-zero-scan-batching-20261212.md)。

## 已取得的验证

| 验证项 | 结果及范围 |
|---|---|
| POSIX `linux-elf` 宿主库回归 | 373 项通过，包含 7 项新的分页、错误、代际、启动栈及取消回归 |
| AArch64 `no_std` 检查 | `aarch64-unknown-none-softfloat` 下 `cyxia-posix --features linux-elf --lib` 通过 |
| 大对象 | 200 MiB 以上逻辑对象与 2 GiB 地址间隔的结构/页面回归通过；没有在测试中分配整份对象 |
| 真实 `ld.so` | 201,344 B；628 B 解析元数据；准备 44 页；单次读取最多 256 B |
| 真实 `libc.so.6` | 1,716,616 B；891 B 解析元数据；准备 430 页；解释器路径被正确提取 |
| FILE 校验控制流 | 含 Linux 包及不含 Linux 包的实际源码回归各 5 项通过 |
| 组合源码回归 | 10 个 Python 模块共 173 项通过，包含实际 Rust 源码编译执行、修复前负向对照及运行器判定检查；该批次早于最终检查点小修 |
| 构建及包工具 | 最终检查点修复后，构建 lane 的相关 5 模块共 87 项通过，其中新构建模块 16 项；完整目标本地容量拒绝有实际回执 |
| 运行库制备 | 137 个真实签名包，重复制备树摘要相同；小 AArch64 C probe 的静态打包及回读通过 |
| 浏览器 profile 来源绑定 | 刷新当前源码摘要，保留历史记录；9 个 candidate、29 个 unbound，未提升验收状态 |
| 退出及 FILE 修复组合后的发布检查 | 来源绑定与 VA 布局两个模块共 65 项通过；完整 `cargo fmt --all -- --check` 及差异空白检查通过 |

真实运行库身份：

```text
ld.so SHA-256:
8839358cf3489b3399256c8ad6daff5147e61023cc3dd584966dfb3eb1928035

libc.so.6 SHA-256:
8ca3645e66bacafe8f1f0d3a1919ec2b1f3931ec99015beec432a88ec5a4704e

完整目标候选运行库树 SHA-256:
b5f0283ad2bccd52230f73fd36b9fb618ca581b966db7002096a853d2f3ceae9
```

真实文件验证由 `crates/posix/examples/check_paged_elf_layout.rs` 执行，只标记 `HOST_STRUCTURE`，`native_file_read` 和 `guest_execution` 均为 `NOT_RUN`。

## 早期本地 QEMU 未通过的证据

修复前的 arena 已复现 `munmap` 一次派发超过 2 ms。本批次早期的本地 native 启动还出现多个更早的 Recovery 超限或 block/journal 拒绝。固定同一修复后 kernel、相同 fresh fixture 和原判定器后，分别使用恢复的 QEMU 和当时取得的 CI 原始 QEMU 做了对照，仍未执行到 VM 清理路径。因此这些本地样本不能证明修复后的 arena/parallel 已通过，也不能证明完整 `content_shell` 已执行；后续远端真实通过样本另列如下。

parallel 运行器现在另外采集已经存在且已计费的首个 child failure 记录，保留最早错误，避免只留下较晚的 JIT 结束错误。它不改变任何运行成功判定，也不增加内核观察记录的大小。

逐次失败、二进制身份和原始证据归档索引见 [native 清理诊断](v0303-native-table-reclamation-20261212.md)、[六个 native 样本](v0303-native-table-reclamation-20261212.json) 与 [四个 FILE 启动样本](v0303-file-startup-local-samples-20261212.json)。未执行 Guest 的宿主传输失败、fixture 权限配对错误和有效 fixture 的真实内核失败分别标识，不相互替代。

## PR #312 的后续原生证据与退出修复

首次远端提交 `5fbbda76b57c9f1d8fb591e31d3278e963966213` 的 native run `48899850758` 得到 8 个 Guest PASS、2 个 Guest FAIL；host job 另因新增测试的格式差异失败。两个 Guest 失败分别是 fork-VM 子进程退出的 D01 结算超限，以及 provider 在 FILE 冷启动期间耗尽捕获期限。后者未进入业务阶段，不能归类为 provider/JIT 执行失败。

修正严格来源集合和格式后的 `c028d18a2e5db91d74faa7225af0adc99d460183`，native run `48900291919` 得到 9 个 Guest PASS、0 个 Guest FAIL、1 个 NOT_RUN。未运行的是 fork job：Runner 在准备 QEMU 时访问 Microsoft apt 源得到 HTTP 403，尚未启动 Guest。host contracts、SDK 流程和 Chromium foundation 已通过；同一提交的 development run `48900291860` 的 4 个 job 及 linux-process-native run `48900291960` 也已通过。两轮中 arena、parallel 均有真实通过回执；不能把基础设施错误补记为 Guest PASS。

首轮 fork-VM 在返回 `exit` 的付费派发中记录 3,256,832 ns，超过原 2,000,000 ns grant。随后同一 signed kernel 在第二轮通过，故不能把这次测量全部归于单一代码段。源码与实际方法回归仍确定了独立的工作量缺口：原退出入口一次可能回收多条 data row、全部 backing/owned frame 和一批页表。

新增付费退出入口现在按已有状态分步完成 data、backing、owned frame 和页表清理，保持原 fence、引用及请求身份；原 Recovery 批量入口不变。175 项实际 VM 方法、74 项 canonical table/Ledger、逐帧正负对照、14 项 VM/pipe 门禁及 AArch64 编译检查已通过。合法状态、JIT 前置阶段与全量叶表校验的边界见 [付费退出回收记录](v0303-paid-exit-retirement-20261212.md)。上述两轮 Guest 都早于此修复，不能移作其运行验收。

完整 `content_shell` run `48900285105` 保留 `c028d18a` 的构建身份，独立于后续内核回收修改。完整目标、运行库包和内核将按各自实际来源及产物摘要核对，不能重新标记旧产物的编译提交。较早 run `48899794185` 因源码更新被主动取消；中断时默认状态保留为 FAIL 的 driver summary 不构成构建代码失败结论。

### 组合提交后的宿主观察修正

退出及 FILE 修复发布为 `ec91a79d888b9634edb7b5e8598c652356081e68`，代码树为 `a659610df754d9c8d0f550f661fb4bd21f86197d`。该提交的 SDK run `48904942646`、Linux process native run `48904942556`、foundation 的 native-build/native-window 已通过。完整 Chromium 构建的重复待运行任务 `48904936374` 已取消，保留上面的 `c028d18a` 构建。

foundation run `48904936469` 的 source-and-host 在两个 mapped-backing Python 入口失败，原日志保留。对相同 `ec91a79d` 源码的本地复现及逐回合观察显示：失败回合确已释放一个 Shared frame，backing custody 从 4 降至 3（另一例 2 降至 1），reclaim 从 0 增至 1；旧正向 helper 只统计 data row、table path 和 prune phase，遗漏这类有界进度。

后续仅修正三个 HOST 测试文件：将初始 backing custody 纳入有限步数，`Pending` 只接纳其精确下降 1，保持原 fence、owner、receipt 和 VA 保留断言；包括 `Complete` 在内的每次 backing 清理调用都检查物理回收不超过一个。新增无 data-offset 的 phase/backing 同回合正例、no-op Pending 反例及批量回收后直接 Complete 的反例。7 个 Python 窄门禁通过，内部执行 191 次 Rust 正例；四个预期失败变异均被确切运行断言拒绝。生产代码和预算未改；这次修正不把原 CI 失败改写成通过，也不代替后续提交自己的 CI。

## 原生动态装载的下一块实际接线

分页组件之后应先固定真实 SDK C probe、`ld.so` 和 `libc` 的最小闭包。这三个实体共 1,926,008 B，均小于现有 8 MiB 单文件限制；实际 LOAD 合计 478 页，不能装入当前固定的 64 KiB image/32 KiB stack 布局。

这一步仍需要由签名 RuntimeBundle 和现有 FILE/ACL 权限产生私有不可变文件租约；在真实异步读取状态中逐步完成 metadata、主程序/解释器页面和动态启动栈；再由 EL0 `ld.so` 通过受保护的只读 FD 与可执行文件映射加载 libc。当前 `FrozenFile` 是 fsync 快照，版本比较也不是执行文件租约。将 `EAGAIN` 改成分页读取错误或在 kernel 内伪造动态链接，均不能完成该接线。

最小退出标准应是原始动态程序真正进入 `main`、输出 `cyxiaos-sdk:7`、以 0 退出，并留下完整配额、保管和退休记录；然后再扩大到完整 `content_shell`。这些条件目前尚未完成。

## 里程碑剩余的运行验收

1. 完整目标和依赖包实际构建成功，绑定精确二进制及配置。
2. 通过现有 FILE 权限和 immutable view 完成大运行包读取，映射主程序、批准的解释器及真实启动栈，再让 EL0 动态加载器执行。
3. 让真实 Browser/Zygote/Renderer 与所需 FD/IPC、共享内存、事件等待和进程额度接入同一个受保护 owner。
4. 证明正常 V8 JIT、软件图形输出、本地页面、输入和关闭/回收形成一次完整 QEMU 运行。

没有使用 `--no-sandbox`、`--single-process` 或 `jitless` 替代上述验收，也没有把 `HOST_STRUCTURE`、有限原生探针或启动失败计为浏览器 PASS。
