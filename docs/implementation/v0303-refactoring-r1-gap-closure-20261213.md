# V0.30.3 R1：动态 FILE、等待、应用资源视图与启动 I/O 补缺

日期：2026-12-13（Asia/Shanghai）。依据不可变 [R1 重构方案](../design/v0.30.3-refactoring/r1/CyxiaOS_V0303_Refactoring_Plan_R1_20261213.md)，从 `e4606cf9758e390bee75c2a78a3f30e01fba813f` 开始实施。本轮完成下述有限代码切片及其宿主验证，最终代码快照为 `4058232eac5fa1ec9660ffa50003a39c6cf2fde1`。

**目标验收仍为 FAIL。** 两个代码快照各进行了三次独立构建、重新签名和 QEMU 运行，共六次；全部在 Linux 业务执行前进入 `SECURE_DEGRADED`，阶段字段均为 `before_linux_retirement`。最终三项实际签名 ELF 的元数据均低于原上限，但没有形成动态 FILE、worker epoll 或应用资源视图的目标通过证据。11 个工作包的 `whole_work_package_complete` 全部保持 `false`，18 组 RF 场景仍有各自出口，正式浏览器 gate 不变。[固定验证与归档索引](evidence/v0303-refactoring-r1-gap-closure-20261213/validation-report.json)

## 1. 代码来源、执行身份与发布对象

本地执行源码与 GitHub 中 tree 等价的代码对象分别记载：

| 阶段 | 本地执行提交 | GitHub 等价代码对象 |
| --- | --- | --- |
| 首批 FILE / 等待 / 观察整合 | `31cfb9aeff675dcb30400105551a9ad4def25192` | `68f103dcd33d20df62c65f4c99fc224a40cd684c` |
| SDK 表示补修及 metered-begin 后续 | `4058232eac5fa1ec9660ffa50003a39c6cf2fde1` | `984b1da9174cff13395faca9e288fb6336a148a8` |

首批完整 Git tree 为 `996fc6cf5a8f4239e2ae3bc9f68a9b2f5e0b858e`；最终代码完整 tree 为 `6df52fb21516a647dc60c41217c2bd986b28e86b`。对应关系以 [publication-equivalence.json](evidence/v0303-refactoring-r1-gap-closure-20261213/publication-equivalence.json) 的完整 tree 比较为准。该记录只确认代码对象及内容等价；最终分支 / PR head 和 CI 状态由 PR #350 另行记录。

六次本地目标运行仍分别归属其实际执行的 `31cfb9ae` 或 `4058232e`，不能改标成 GitHub 对象上的执行。后续加入本文件、映射及证据归档的交付提交也不替换这些执行身份。历史 rebinding、旧 FAIL / NOT_RUN 和首次失败捕获分别保留；当前来源指针见固定验证报告。

## 2. 消费原所有者的实际变化

| R1 范围 | 已实现的有限切片 | 责任边界 |
| --- | --- | --- |
| WP02 / WP04 动态 FILE | 删除 `dynamic_runtime::State.fds`；stdio、只读 FILE 与原 IPC 共用原 Descriptors / Process / OpenDescriptions；独立 open、dup、FD_CLOEXEC、共享偏移和 close/reuse 消费同一张表 | FileKey 只定位签名包对象；实际读仍消费原 FILE token 和 owner |
| WP02 / WP04 线程读取 | READ continuation 保留完整 actor 和停止上下文；operation lease 保留原 OFD；唤醒原 D01 key，在 worker 原执行路径交付 | 单个 FILE mailbox 一次只受理一个异步操作；忙时在受理前返回 EAGAIN；当前 shared-root channel 使用串行保管配置 |
| WP03 临时 signal mask | epoll_pwait / ppoll 在 RuntimeOwner 下复制 8 字节 mask，消费原 Signals；正常、超时和错误路径恢复；EINTR 保留到实际 handler frame 成功提交，frame 保存旧 mask | 原 readiness adapter 不获得信号权限；原等待只选择一次终态；退出不伪造交付；目标侧 handler/sigreturn 尚未获得成功证据 |
| WP06 应用原账视图 | 从原 Group / RuntimeOwner / OFD / VmPool / Scheduler 读取代际、FD、IPC、等待、VM 承诺、CPU grant 和当前等待区间 | 无新额度、调度器或物理资源池；物理驻留、独立 COW、跨域出资和历史 PSI 等缺失来源保持 UNKNOWN |
| WP00 / WP02 / WP05 / WP06 元数据表示 | 原 OFD handle、临时帧身份和 VM 映射记录采用等价紧凑存储；覆盖原 SDK feature，完整 Frame / Mapping 仍作为值接口 | 不减少容量、地址或代际位宽，不提高原预算，不增加读取 Mapping 的 FrameMeta 查询 |
| WP08 / WP09 启动块 I/O | 原 BatchedBlock / BatchQueue 的 begin 私有准备及容量快照之间接入既有 checkpoint；scratch transfer、zero scan、flush 走同一原 owner | token 先于发布记录；原 start/deadline、DMA 和未完成责任保留；拒绝不自动 reset、ACK 或取消已受理请求 |
| WP10 验证接线 | dynamic-epoll fixture 使用真实 ld.so、两个 DSO、CLONE_FILES worker、4 次 epoll 与共享 FILE 判据；保留 C/ld.so/libc SDK 用例及原 runtime-epoll 用例 | 这是用例和执行入口的实现；六次目标运行均未到上述应用判据。V2 channel、V3 segmented、V4 image 的 profile 与判定独立 |

### 2.1 FILE 生命周期

FD 属性与原 OFD 偏移分别保存。dup 共享原 OFD，独立 open 获得独立偏移；已受理读取保有非消息 operation reference，关闭并立即复用 FD 数字不能重定向旧读取。摘除的 FD 不因迟报错误自动恢复，也不自动重放 close。

root 退出时，若 worker 有已受理的 FILE continuation，先保留其停止上下文、原 OFD lease 和 FILE 责任。原 child 终态收据成立后，再继续 root 的 VM / FILE drain。FILE 授权身份为原 bundle root；用户复制的交付身份为当前已认证 worker，两者分别核对。异常终态的引用释放仍等待原 owner 完成相应 VM / FILE drain。

用户复制暂忙时，原 actor、lease 与未推进 offset 保留。已消费的 transport reply 不跨 turn 缓存；下一 turn 可以对同一不可变签名 FILE 的同一 offset 发起新的 READ 收据。只有复制成功才推进 OFD cursor。本切片不证明 transport 零重读，也不完成所有可变文件或短 I/O 错误组合。

64 / 128 个动态 FILE FD 槽仍由原签名 runtime profile 约束，普通 native IPC 的分配边界及原 epoll watch 额度不变。扩展 FILE 的存储不自动授权 IPC 使用这些额度，也不新增 FILE 作为 epoll watch target 的能力。worker 新 open、任意动态 fork/exec、任意 FILE SCM_RIGHTS 组合，以及独立 parallel child driver 的 FILE resume 仍不在该 shared-root 串行切片的支持范围内。

### 2.2 metered-begin 与拒绝保管

旧 `31cfb9ae` 的 runtime-epoll 首次失败定位到未分段 READ begin：原 8,000,000 ns Recovery grant 实测使用 8,522,078 ns，其中 begin 同步区间为 5,534,935 ns。该观察支持在原 owner 内增加有界计费接点，不能把整个区间归因于某个 MMIO、DMA 或 cache 子操作。[首批首因复核](evidence/v0303-refactoring-r1-gap-closure-20261213/initial-source-first-failures.md)

最终代码新增 `begin_with_checkpoint`，在完整容量快照之间、私有队列准备及原发布边界接入既有 meter；不在容量高低半值之间切开读取。每次续执行后重新检查相应队列事实，已经确定的 driver 错误不被后来的预算拒绝覆盖。原请求 token 必须先于可能发布的 drain 记录；已有 Private / Published 请求和 DMA 引用仍由原 pending / retained chains 保管。

checkpoint 拒绝触发软件 fence。即使当前调用没有返回 token，也不能丢弃已经私有准备的请求；已经发布或完成状态未知的请求同样不能推断为取消。续借执行 grant 不重启原设备绝对 deadline；发布年龄与设备请求起点分开处理。原普通 begin 路由及既有错误路径保留，没有放宽 2 ms Coordination 或 8 ms Recovery 规则。

宿主测试覆盖受理前、中间准备后、旧请求发布后、最后发布前等拒绝边界、原 token 可枚举、完整容量快照重试及设备期限保持。最终 dynamic-epoll 的目标捕获实际到达了新增 stage 37，具体证据与局限见第 5 节；它没有证明启动性能已达标。

## 3. 元数据准入与各 profile 布局

本轮保留原 identity：OFD handle 使用既有槽位编码及 MAX_GENERATION；StoredHandle 保留完整 ledger、owner、frame generation 和 owner generation；StoredMapping 保留全部 64 位地址与五个标志位。临时表示与完整 Frame / Mapping 值接口分开，转换不发额、不转移 ownership、不增加 Mapping 读取的 ledger 查询。

原 SDK `v0303-dynamic-runtime-trial` 未被此前 browser-only 紧凑条件覆盖，导致 31cf SDK 的页记录仍为 120 B。后续把同一等价表示纳入 SDK feature：2048 个页记录降为 88 B，每次链接节省 65,536 B，保留原 `usize` / `u64` 页键；默认 nondynamic 表示仍为原值。browser/channel 的 u32 页键与 80 B 页记录保持其既有配置，不能将两种 key domain 混为一类。

直接读取 **4058232e 三份实际签名 ELF** 的 `V0303_KERNEL_METADATA_REPORT` 与 `V0303_VM_CAPACITY_REPORT`，得到：

| Case / feature | KernelMetadata | 原上限 | 余量 | sparse 页数 × 每行字节 | table paths |
| --- | ---: | ---: | ---: | ---: | ---: |
| runtime-epoll / native-ipc | 513,699 B | 524,288 B | 10,589 B | 2048 × 96 B | 113 |
| SDK / dynamic-runtime | 484,765 B | 524,288 B | 39,523 B | 2048 × 88 B | 118 |
| dynamic-epoll / dynamic-channel | 514,733 B | 524,288 B | 9,555 B | 2304 × 80 B | 118 |

三项 VM 元数据预算均保持 458,752 B。对应签名 ELF SHA、输入 manifest 和原始 report 在 [最终首因与链接复核](evidence/v0303-refactoring-r1-gap-closure-20261213/final-source-first-failures.json) 及固定验证报告中逐项绑定。

历史值单独保留：早期只编译的 channel 曾超出 512 KiB；31cf channel 已降至 514,733 B。31cf SDK 签名 ELF 则为 550,301 B，超额 26,013 B；最终 SDK 静态容量缺口已消除。**这些容量结果都不是六次运行的首次失败原因**：源码的 `check_charges` 位于本次启动预算拒绝之后，实际运行尚未到达它。早期 compile-only ELF、复用旧 signed catalog 的 SDK 布局检查和最终重新签名 ELF 分开归档，不能互相替代。

这三种实际链接通过原静态大小约束，不构成所有 feature 组合的容量资格，也不构成运行通过。

## 4. 应用资源观察及 UNKNOWN

来源和接口契约见 [应用资源观察说明](v0303-application-observation-20261213.md)。两个 native 快照、一个独立 CPU 样本和发布门共占 1480 B 常驻诊断，计入原 KernelMetadata。消费者为现有退休诊断和按需 Scheduler 观察，没有扩大默认 D01 wire、Sample 或 PreparedSample。

Group 内读取原 RuntimeOwner、descriptor、OFD 和 VmPool；同一进程的共享线程不重复计一张 FD 表，Group 的共享 backing / VM 承诺不按子进程重加。扫描使用实际 OPEN_MAX，区分 Wait、pipe operation、poll continuation、IPC 输入准备和未交付 wake。Closing / 退出保管中的义务仍可见，Wait 为零不能解释为整个应用没有未决工作。

Scheduler 在释放 Group custody 后单独尝试读取，不嵌套锁、不等待、不结算或补发 grant。CPU 仅汇总当时保留成员的实际时间，活动 reservation 单列；当前普通 runnable 等待区间分别给出墙钟并集和任务时间和，不能解释为应用终身 CPU 或历史 PSI。各 owner 样本拥有独立时域，不能拼成跨 owner 原子快照。

物理驻留、独立 COW 承诺、跨域 backing 出资与迁属、完整请求状态、历史 PSI 和 I/O 停顿缺少同源字段时保持 UNKNOWN / PARTIAL。缺失、损坏、未发布的 optional observation 保留错误或 null，不变成零余额，也不改写 guest 判定。是否完成退休仍以原 Linux / RuntimeOwner / FILE / VM 判定器为准。

六次捕获均未到应用执行，最终三项 Linux report / latest report 全零表示尚未初始化，不能解释为成功收尾；这些启动捕获不补齐 WP03/WP06 的应用 target 成功证据。

## 5. 六次重新签名目标运行与首拒绝

每项都执行了实际 QEMU，正式结果均为 **FAIL**，`guest_execution=true`，阶段为 `before_linux_retirement`。首次三项与最终三项分别保存，不因修复、重签或后续宿主通过覆盖原捕获。

| 实际执行源码 | Case | 本次捕获中最早可定位的原预算拒绝 | 应用业务判据 |
| --- | --- | --- | --- |
| 31cfb9ae | SDK | Coordination 端点窗口上界 2,136,840 ns > 2,000,000 ns；启动零区 READ poll 回调中的补给等待 | 未运行 |
| 31cfb9ae | dynamic-epoll | Coordination 上界 2,391,967 ns > 2,000,000 ns；首个 media Recovery 供给等待，block 观察尚未启动 | 未运行 |
| 31cfb9ae | runtime-epoll | Recovery 单 turn 8,522,078 ns > 8,000,000 ns；旧 READ begin 未分段区间之后拒绝 | 未运行 |
| 4058232e | runtime-epoll | Coordination 上界 3,724,011 ns > 2,000,000 ns；首次 media Recovery 供给等待，尚未进入 block I/O | 未运行 |
| 4058232e | SDK | Coordination 上界 2,425,912 ns > 2,000,000 ns；启动零区 READ poll，stage 32 回调中的补给等待 | 未运行 |
| 4058232e | dynamic-epoll | Coordination 上界 2,041,116 ns > 2,000,000 ns；新增 begin stage 37 回调中的补给等待 | 未运行 |

首批 runtime-epoll 的 Recovery 超额与最终三项的 Coordination 首拒绝是不同事实。最终三份连续 trace 前缀中，此前均没有 Recovery 超额、跨窗或 deadline 拒绝候选；不能将多 batch FrameMeta CPU 合计与单 turn 8 ms 限额直接比较。

### 5.1 最终 dynamic-epoll 实际证明到的位置

最新 block 观察为 `first_sector=3520`、`part_ordinal=2`、`begin_before`、stage 37、checkpoint ordinal 15、poll ordinal 0。stage 37 位于一次完整容量快照之后、重试或当前第三条 READ 的私有 DMA 准备之前；本次捕获确实执行了新增 begin 门。

原 Recovery 使用 5,289,817 / 8,000,000 ns，未超额。随后回调内补给等待的 CPU 为 1,010,205 ns；旧窗口已有 1,030,911 ns Coordination，端点上界合计 2,041,116 ns，超过原限额 41,116 ns。该拒绝不是把整个 callback 时长归作容量读取或 MMIO 成本。

拒绝返回后，UART 列出此前两条 READ：sector 3520、3524，slot 0、1，generation 296，未证明完成；当前第三条还没有建立新的 Private/token。原 owner 保留这些责任并进入软件 fence，不能从预算拒绝推出 reset 成功、ACK、取消或完成。UART 也不足以把此前两条链进一步分类为 Private 或 Published。

该目标结果支持“新增门已接入，受理前拒绝保留旧请求”的有限结论；Linux report 仍为零，worker FILE、ONESHOT、共享 close 和业务 epoll oracle 均未执行。一次前进位置变化不能证明稳定性能改善或启动预算资格。

### 5.2 首因定位的证据限制

两批 budget trace 的 magic/version/count 未封口，不能作为 sealed budget acceptance。首因复核根据各固定源码的 dense 布局重建停止后的连续非零前缀，并与独立 UART、受保护 wait/block 观察交叉核对。它们是故障定位证据，不授予预算或业务验收资格。

原账本只记一次实际 gap CPU debit，同时对跨窗 gap 的两个端点窗口检查保守上界；该上界不是各窗真实 CPU 分摊。不能按 wall 比例分摊 CPU、只检查新窗、把等待改记 Recovery 或修改阈值以取得绿色结果。现有探针也不能唯一归因到某个设备、宿主调度、PMU 后端、timer 指令或 IRQ 风暴。

详细推导分别见 [31cf 首批复核](evidence/v0303-refactoring-r1-gap-closure-20261213/initial-source-first-failures.md) 与 [405 最终复核](evidence/v0303-refactoring-r1-gap-closure-20261213/final-source-first-failures.md)，原始文件、source manifests、签名 ELF 与捕获摘要见 [固定报告](evidence/v0303-refactoring-r1-gap-closure-20261213/validation-report.json)。

## 6. 宿主验证与计数归属

| 验证组 | 固定结果 | 归属及限制 |
| --- | --- | --- |
| 历史 workspace 宿主 | 3505 passed、0 failed、1 ignored；269 个结果组 | 执行期间生产源码与 31cf 一致，只有动态 fixture allocation/oracle 修正提交；这是历史全仓结果，**没有在 SDK＋driver 后续 405 源码上重跑全仓** |
| 最终来源绑定与 fixture | 276 个 Python unittest 用例 PASS | 后续来源摘要、profile/fixture、driver packaging 等定向验证；不代替全仓或目标运行 |
| driver 既有回归 | 196 unit＋8 PCI＋3 RNG，共 207 个 Rust cases PASS；doc-test 为 0 | 原 driver crate 的专门回归；不与 3505 或其内部已覆盖用例加总 |
| scratch / metered 接线 | 20 个 Python wrappers PASS | 内含实际原方法的 Rust harness 与有限设备/clock seams；wrapper 和 Rust case 是不同计数单位 |
| SDK 存储与 Mapping | 5 个 Python wrappers PASS；六个 harness 各为 SDK 9、browser 6、segmented 6、image 8、storage browser 2、storage default 2 个 Rust cases PASS | 原 SDK keys/容量、全部 32 标志组合、高位地址与代际、保管及退休行为；另有实际 kernel-core StoredHandle 单项 PASS |
| 原生应用观察 | 最终观察 wrapper 内 5 个 Rust cases PASS；此前原生整合 17 wrappers PASS | 原函数与身份生命周期执行，clock、FD/VM 存储与锁仍有宿主 seam；不证明真实 FrameMeta/PTE/TLB 或 guest 生命周期 |

276 来自 `followup-bindings-fixtures.log`；207 来自 `dynamic-file/metered-begin-driver-regression.log` 的三个 Rust 结果组；20 来自 `dynamic-file/metered-begin-scratch-host-initial.log`。命令、退出码、源码摘要及完整原始日志通过 [固定验证报告与归档](evidence/v0303-refactoring-r1-gap-closure-20261213/validation-report.json) 关联，不按本表做跨 suite 总和。

行为 RED 与接线失败分别留存：原动态 dup 的 -95、旧 Handle/Mapping/SDK 行宽和 Scheduler 行为断言在可执行代码上失败；实现后相应行为通过。旧 harness 的模块路径、PageState accessor、StoredHandle 导出条件以及精确负控 mutation needle 的编译/接线失败单独归档，编译失败不算有效行为负控。全仓首次 ENOSPC 编译失败也保持原记录，不能被后续成功日志覆盖。

本轮不会将宿主计数转换为 18 组 RF、11 个工作包或任何正式浏览器场景的通过数。

## 7. 来源绑定、CI 接线与固定证据

Chromium reference source 集合纳入新增 FILE、Scheduler、native observation、mapping storage 和实际 driver 输入，逐文件摘要绑定；旧 rebinding 保持历史身份。driver 源码批准摘要随实际修正更新，权限、capability、预算和判定器不因摘要更新扩大。正式参数仍为 **38 项：9 candidate / 29 unbound**，没有自动变成 bound；正式 gate 状态不变。

Native dynamic SDK 工作流增加 R1 分支选择条件，分别接入 C/ld.so/libc 与动态线程 epoll/FILE；development 和 native-owner host 接入同源等待、观察及 64/128 FD profile 回归。原 native-owner 11-case、默认实时和其他门的执行入口仍在。上述是工作流接线事实，不是任何新 PR head 上 CI 成功或合并的声明；实时 CI 必须另查其实际运行的精确 head，不能继承其他提交的状态。

固定证据统一位于 [本轮证据目录](evidence/v0303-refactoring-r1-gap-closure-20261213/)；主入口为 `validation-report.json`。归档应能分别定位历史全仓、各切片 RED/GREEN、两批六次签名目标运行、两个来源树、签名 ELF/输入清单、首拒绝复核和 publication-equivalence。固定报告中的历史首因推导与实时 CI 状态保持分离，不以文件名中的 `final` 替代实际 source commit。

## 8. 整个 R1 仍有独立出口

- 11 个工作包与 18 组 RF 场景的完整退出条件；本轮各条实现都只是明确子范围，全部 `whole_work_package_complete=false`。
- 通用动态 fork/exec、所有 CLONE_FILES/SCM FILE 组合、可变文件、完整短 I/O 语义及完整 Linux/POSIX 闭包。
- 目标侧实际 signal handler/sigreturn、共享 close/注册竞争、network/nested epoll、更广 futex/PI 以及最坏等待供给。
- SDK、native IPC、channel 的应用业务目标通过；其他 feature 组合的布局和容量；生产浏览器 VA 几何、熵与对应绑定。
- 真实 V8 safepoint、旧栈/返回地址/回调终结、子页 GC 与 allocator 长期复用；默认沙箱和正常 JIT 的验收条件。
- 缺失来源的物理驻留、独立 COW、跨域 backing 出资及迁属、完整 UNKNOWN 请求投影、历史 PSI 和 I/O 停顿。
- 合格 rollback 镜像和双向演练；关闭、最小、详细观测的同语义性能对照；仍然阻塞启动的 Coordination 供给与等待成本资格。
- 所有设备的 submit/quiesce/reset/rebind、迟到完成/DMA 停止，以及持久更新/同步/替换/重启的真实端到端闭环。
- CLI、多进程 content_shell、完整 Chromium 三个独立应用阶段。

历史映射中的 FAIL / NOT_RUN 保留原来源；当前切片的 source / result 指针单列。元数据余量、host PASS 和新增 begin 门的受理前保管证据各自成立，但没有改变本轮六次目标 FAIL、应用业务尚未执行及整包未完成的结论。
