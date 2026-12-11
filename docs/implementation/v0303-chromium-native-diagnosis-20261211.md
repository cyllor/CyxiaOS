# Chromium 原生运行故障诊断（2026-12-11）

## 最新证据索引

最新已冻结验证的本地组合为 `ff650d93dc5ad0252a00601ea5fc89890adaaf95`，tree `ea5d8ec5c2c5a9453a956e4de03feaccac02c380`。它补充显式块设备 drain 内部预算检查，并修正 Recovery 源码顺序回归的分支定位。**279 Native Python、130 Foundation preparation、168 driver Rust、22 CDCF、119 binding 及 rustfmt 均 PASS**；这些是各门禁的计数，不把交叉覆盖或内嵌 Rust 再次累加。

该精确版本完成一次完整 PUBLIC 签名构建与原生 arena 执行，**三进程固定用例 PASS**：三个角色实际进入并退休，两次 wait 成功，VM／预约／OFD／等待归零；3,345 项源码输入前后完全一致，独立审计确认实际 KernelMetadata 仍为 **513,603 / 524,288 B**。这是一次固定用例通过；正常 Chromium / `content_shell` 仍为 **NOT_RUN**，没有强制 quarantine 路径或稳定性的新原生证明。

最新已完成远端轮次是 **d300226f：17 Guest PASS、3 Guest FAIL、0 NOT_RUN**（Push 9/1，PR 8/2）。两轮均为首次执行；两份启动 Recovery 墙钟超额和一份业务 PANIC_STOP 分别保留。f5 的 19/1、772 本地启动 CPU 超额及更早失败继续保留，不以新单次通过覆盖。

## ff650d93：显式 drain 检查点与单次原生通过

完整源码、组件回归、CDCF 审阅与独立原生审计见 [本轮证据](evidence/v0303-metered-drain-20261211.json)。

### 修改与检查点边界

保留原 `drain` API，新增 `drain_with_checkpoint`，接入 scratch transfer 的显式 drain。正常路径在有效 status 之后、完整且可继续的容量快照之后，以及容量匹配后／原队列发布之前检查，共 3 次；前七次快照不确定、第八次匹配时最多 10 次。容量高低位与两次 generation 读取之间没有检查点；原 `queue.drain` 提交段未拆分。

已确定的 Driver 错误先沿原路径处理，checkpoint 拒绝仅软件 fence。原 token、generation、operation、start、绝对 250 ms 设备期限与未完成 DMA 责任保留；拒绝后不执行新设备操作、reset、poison 或 ACK。回归覆盖空／一条／两条 private 请求、重复调用，以及完整 drain 返回后第一次外层检查点拒绝。容量快照只在采样点成立，不保证跨 grant 等待冻结配置，后续 poll 仍重新验证。

`begin`／`poll` 中的自动 `flush_due` 及 begin 内 FLUSH 强制发布不属于新 API 的内部覆盖。单条 MMIO、屏障或原子发布段仍可能跨过预算；本次不承诺原生最坏时限，也不把原 5,651,397 ns 宽区间唯一归因于某一操作。

复用原 256 B observer，追加 stage 29–31，保留 Drain phase 4/5。phase 5 仅说明返回，不能解读为发布或成功。首次拒绝仍冻结，下一外层操作清除旧阶段；实际静态增量 0 B。CDCF 仅更新已审阅 driver 的一个输入摘要，两个实际变更文件是 `block/batched.rs` 与 `lib.rs`；包、依赖、source path、保护域和 profile 未变。现有 Chromium 显式文件引用均未陈旧，无需修改其资格绑定。

### 保留的源码顺序门禁失败

在 d300 的 Foundation Push／PR 与 Development host 中，同一旧检查分别在 129、129、187 个 Python 测试里失败 1 项：它把 arena 分支提前完成并返回前的 settlement 位置用于后面的普通角色恢复断言。本地 `fafef207` 仅修改测试，把普通分支的 step／settle 比较限制到完整 arena 分支之后，并新增 arena 的预付、step、成功 settle、complete、return 顺序断言。原 Foundation 步骤 130 项通过；两个结构负控仍拒绝普通路径提前结算和 arena 提前发布完成。没有生产代码或成功判据放宽。

### 单次完整签名原生证据

签名 ELF SHA256 为 `e4cff1f5854ccdb3f58aa8672ba96358e4d86ac31a458559ed9fd7b13735445a`，3,345 项输入 manifest SHA256 为 `b0efea62cedddd66e6ae06aabb62fe714c4ea1a03857138fa31c0ec9186be213`。prepare、unsigned build、PUBLIC sign、signed build、Guest 与原始报告复核全部通过；driver 和 helper 均明确完成运行后输入检查，独立复算一致。整个 pipeline 113.237100 s，只有一次 Guest 尝试。

实际 Browser／Zygote／Renderer PID 为 258／288／289，三个根地址不同；published、peak 和 retired_processes 均为 3，entered／retired role mask 均为 7，successful_waits 为 2，exit_error_or 为 0，VM 页、预约、OFD 引用、等待项均为 0。原 UART 56 帧，lost／corrupt 均为 0。链接元数据 513,603 B，仍留 10,685 B。

## d300226f：最终远端原生矩阵与三个不同停点

[Push 48676785186](https://github.com/cyllor/CyxiaOS/actions/runs/48676785186) 为 9 PASS／1 FAIL；[PR 48676795568](https://github.com/cyllor/CyxiaOS/actions/runs/48676795568) 为 8 PASS／2 FAIL。全部 20 项实际进入 Guest，构建与签名均成功。完整逐项身份、产物和其他 CI 结果见 [d300 最终证据](evidence/v0303-chromium-native-d300-final-20261211.json)。

| Case | Push | PR |
|---|---|---|
| jit | PASS | FAIL：启动 Recovery 墙钟超额 |
| jit-tombstone | PASS | PASS |
| provider | PASS | PASS |
| provider-dynamic | PASS | PASS |
| runtime-thread | PASS | PASS |
| runtime-fork | PASS | PASS |
| runtime-fork-vm | PASS | PASS |
| runtime-continuation | FAIL：启动 Recovery 墙钟超额 | PASS |
| runtime-parallel | PASS | PASS |
| runtime-arena | PASS | FAIL：业务 PANIC_STOP |

20 份回执均匹配 d300 commit／tree／3,345 项输入，manifest SHA256 为 `5488a10dadad6c24cb8208bad29744f834d69f7d97a4464c9516c265d8674214`；10 组同用例 signed ELF 两两一致。17 份通过回执有明确的成功后 inputs_unchanged；3 份失败完成构建后／Guest 前校验，但没有成功路径专属后验检查。两个 Native host 各 276 Python 及 fmt 通过。其他五个 workflow 共 12 个 job，9 PASS／3 FAIL；三项失败均是上节的旧源码顺序断言。

| 失败 | 实际边界与限制 |
|---|---|
| Push runtime-continuation | Recovery CPU 2,514,089 / 8,000,000 ns；wall 141,216,224 / 50,000,000 ns。READ 3384 的第二次 begin 返回后，第 3 次检查拒绝；外层 begin CPU 81,849 ns、wall 界 137,420,016–137,426,880 ns。尚未进入显式 drain 或业务。 |
| PR jit | Recovery CPU 1,115,334 / 8,000,000 ns；wall 147,692,992 / 50,000,000 ns。READ 17896 的 queue-decode 检查点入口观察中，wall_before→wall_after bracket 宽 145,927,408 ns；不能把这一宽区间归给 queue decode 或原回调体。没有 JIT 业务进度。 |
| PR runtime-arena | BUSINESS_READY 后有效 PANIC_STOP。published_processes=2，但实际 role peak=1、entered mask=1、retired=0；仅 Browser role PID 258 有进入记录。CPU1 主动 software-stop，reason 0x53420001；CPU2 未确认位不是它导致故障的证据。UART lost1／corrupt64，因此不声称完整串口历史。 |

PR arena 的最后 D01 样本 stage0x100/result59、557,009 / 2,000,000 ns、settled=1 是历史观察，不能当作该 PANIC 的原因。CPU1 software-stop 的 ELR 是当时 ELR_EL1，不是 fatal 调用位置；共用 fatal 块仍需结合精确源码与可复现回归核对。

Push arena 完成三个进程进入／退出、两次 wait 和资源清零；同 ELF 在 PR 中未完成。两轮 fork-VM 与 tombstone 均通过，tombstone execution／ACK 仍为 0x4、CPU2-only。没有新的同时多核 JIT 或 V8 不透明引用终结证明。

三个失败均取得完整 QMP 命令／返回序列，停止后没有 cont，所需捕获返回。Push continuation 的 16 项捕获用时 15.165981 ms，PR jit 的 16 项为 18.319361 ms，PR arena 的 18 项为 12.045110 ms（含 CPU1 stack）。主机 QMP 与 Guest 仍没有共同时钟锚点，不能给出唯一宿主／QMP 因果结论。两个墙钟失败都不在新显式 drain 检查点路径内。

## 772eb342：隔离后清理、分步缺页与完整证据

完整组件源码、回执 SHA、原失败分母、组合校验和单次本地原生审计见 [本轮证据](evidence/v0303-native-arena-recovery-fault-20261211.json)。

| 改动 | 结果与边界 |
|---|---|
| arena 失败交接 | 真实 D01 超额后，在 Scheduler 锁释放前原子地写入整体失败、关闭 custody 并请求恢复，防止 peer 提前发布最后一个 Context 的成功终态。该交接不执行 VM／FD 清理。 |
| 现有 Recovery 清理 | CPU0 使用原 Recovery 预算与轮转，逐步清理已关闭的 group；重查 gate、active dispatch、Context loan 与精确 root proof。保持 CPU3 隔离。 |
| 完成发布 | `Requested → Drained → Settled`。物理清理发生在预付 Recovery turn 内；只有实际结算成功，才发布 Settled、允许等待中的固定父 worker 继续最终退休。结算失败继续保管责任。 |
| 整体退出结果 | 保留每个进程已经接受的首次退出码，同时保留 arena 整体首次非零错误。两次有界 CAS 正确处理 MAX 哨兵、正常 0 和后续非零，正常 close(0) 不能覆盖执行器失败。 |
| 新匿名页缺页 | BrowserTrial256GiBV1 新匿名数据帧先保存原预约和页表路径，下一次已计费调度再提交并发布叶项；使用实际新 L3 FSC，并重新检查准入和 owner。已有 eager 预约不增加让出，但共享新的复核；file/shared 与 legacy 几何不增加让出。 |
| 超时取证 | Guest 超时原错误先固定；失败路径只尝试一次 stop。停止成功后所有诊断读取共用不续期的 5 秒 QMP 期限，随后恢复原 deadline；不会恢复 Guest。短读保留字节与 hash，并由解码器记录错误。 |

本轮另确认了失败报告的可达并发窗口，不能据此倒推某个历史 PASS 确已遭遇该窗口。f5 的 19/1 继续按原始 driver oracle 分类保留。

### 组合回归与测试准备阶段修正

最初冻结的 `6bcc3267`、tree `00944c27faa802a7854fc4d397fa01ed77fb2901` 执行 **274 项 Python，5 项 FAIL**，binding／fmt 通过。五项分别是 JIT budget、JIT tombstone、partial protect、VM expansion 和 sparse cost；旧正向准备把第一次 handled fault 当成已发布映射。原失败日志未被覆盖，Guest 尚未执行。

后续五个测试文件仅补完实际、有界的缺页续办，并在原操作前确认 present RW/NX、实际叶描述符及一次提交／发布。原工作上界、容量、外属记录、错误顺序、JIT 期限、BBM／ACK、权限前后缀、部分失败回执与退休断言保留。两个新 JIT 负向变体准确拒绝“只有预约”和“缺少实际叶”。冻结 `772eb342` 再执行 55 个模块，**276 Native Python、119 binding、rustfmt 全部 PASS**；内嵌 Rust 计数不重复累加。

空稀疏池 fixture 的 pool→fault 行访问为预约阶段 **6,146**、完成阶段 **4,097**；直接 VM fixture 分别是 **4,098 / 2,049**。首次数据页 commit／leaf publication 为 0，续办各为 1。这是分阶段工作证据，不是通用扫描上界、总工作量下降或 2 ms 原生保证。

### 单次本地 Guest：启动媒体 CPU 超额

实际签名 ELF SHA256 为 `96d62fd6f933ae87193733abf5470a462b6edcf28255d8b9447526aa0bc68462`，source manifest SHA256 为 `5488a10dadad6c24cb8208bad29744f834d69f7d97a4464c9516c265d8674214`。驱动成功路径专用后验检查未到达；helper 和独立复算均确认 3,345 项输入一致、源码与 QEMU 未变。运行只有一次。

Guest 通过校验的 UART 报告 `SECURE_DEGRADED`，arena／runtime／业务进度均未记录。CPU0 未封存预算前缀连续 616 行，最后一行的 **9,309,296 / 8,000,000 ns** 与 UART 一致，未越过原墙钟 deadline。冻结观察位于 READ sector **10856** 的 `drain_after`、第 4 个检查点：前一成功检查点返回时已用 **3,521,255 ns**，外层 drain bracket 为 **5,651,397 ns**，拒绝回调入口已用 **9,264,745 ns**。原错误值 6 对应 `SecurityError::Unknown`，包装的是底层预算结算失败；结算后另有 100,318 ns 诊断工作，不回填原 grant。

这一 bracket 包括观察包装，以及容量复核和可能的私有队列发布；当前记录没有 private-count 字段，不能独占归因于 MMIO、队列循环、驱动某条指令或宿主调度。两个 READ token（slot 0/1、generation 1537、sector 10856/10860）继续保管，均未完成、未 reset。

独立 QMP 核对为 498 次有序调用／返回、无记录错误或丢弃；唯一 stop 后的 17 项捕获全部返回，最后一项在 stop 返回后 30,750,861 ns 完成，没有 cont。此次并未触及 Guest 超时，故“过期 Guest deadline 后仍可取证”的边界来自 host 回归，不能冒称由这次原生超时验证。QMP 与 Guest CPU 没有跨时钟锚点，不能用其主机时间认定失败因果。

全部预算仍为 **512 KiB metadata、2 ms D01、8 ms Recovery CPU、50 ms Recovery wall、60 s Guest**；9 CANDIDATE／29 STILL_UNBOUND、默认 profile、native_ready=false、production_acceptance=false 均保持。

## f5bcb953 的最终远端原生矩阵

[Push 48665908326](https://github.com/cyllor/CyxiaOS/actions/runs/48665908326) 为 **10/10 Guest PASS**；[PR 48665915494](https://github.com/cyllor/CyxiaOS/actions/runs/48665915494) 为 **9/10 Guest PASS、1 Guest FAIL**。均为 attempt 1，未用重跑替换失败。完整 job、artifact、ELF 和回执映射见 [f5 最终证据](evidence/v0303-chromium-native-f5-final-20261211.json)。

| Case | Push | PR |
|---|---|---|
| jit | PASS | PASS |
| jit-tombstone | PASS | PASS |
| provider | PASS | PASS |
| provider-dynamic | PASS | PASS |
| runtime-thread | PASS | PASS |
| runtime-fork | PASS | PASS |
| runtime-fork-vm | PASS | PASS |
| runtime-continuation | PASS | PASS |
| runtime-parallel | PASS | PASS |
| runtime-arena | PASS | FAIL：D01 超额后退休超时 |

20 份回执的 commit、tree 和 source manifest 全部匹配；manifest SHA256 为 `93b59a3176ed8e5df1e84370fd3ac1f46bf4a7fb69fb21deb15c1d7dd61a276a`。同一 case 的 Push / PR signed ELF 两两一致。19 份通过回执明确执行了运行后输入检查；失败回执通过 signed build 后、Guest 前的输入比较，但没有成功路径末尾的运行后检查，不能宣称第 20 项也有后验一致证据。

两项 Native host-contracts 均通过，每项 native-method 集合为 264 项 Python 测试；内嵌 Rust 测试不重复累加。Foundation Push / PR 各 3 项、Development 4 项、target SDK 和 Linux-process-native 均完成并通过。宿主与构建检查不计入 20 项 Guest 分母。

### 保留的三进程失败与清理缺陷

PR arena job `149578882570`、artifact `16466231025` 已完成启动，属于业务阶段 Guest FAIL。最后 D01 预留 `2,000,000 ns`，实际 `2,508,827 ns`，`settled=2`，结束时间 `32,590,507,328 ns`。快照中 Browser 258 正在等待 pipe，Zygote 288 的 ESR 为 `0x92000045`、FAR 为 `0x2000000000`；Renderer 尚未出现。child 进度记录比该结算早 18,704 ns。

源码可达路径已经确认：`settle_dispatch` 超额后隔离对应 CPU，worker 随后通过 `retire_child(...,125)` 留下 `exit_pending`；但子 Context 仍需 CPU3 的下一次已计费 dispatch 才能清理。CPU3 已被隔离，后续 dispatch 返回 NotReady，固定 worker 的退休路径不能替它完成 arena 退出；父进程可能一直保管 pipe wait。这是必须修复的生命周期缺陷，当前快照没有最终 CPU3 PC 或 quarantine bit，因此不把源码推断写成已观测寄存器值。

同时更正前轮对 closed-group caller 的描述：f5 中 `parallel::retire` 在 GROUP_CPU 同步循环 `shutdown_step`，并没有独立 CPU0 Recovery grant。前轮 `None` 入口只解决了零 deadline 使清理停滞的问题，尚未兑现可独立推进的已计费恢复路径。后续修复必须先关闭并排空 gate、active dispatch 和 Context loan，再使用现有 Recovery 预算逐步退休；不得恢复被隔离 CPU 的业务配额。

D01 记录没有 actor/CPU key，`vm_stage=2/result=1` 是更早 VM 完成留下的观察；因此不能凭它唯一归因到某个 fault 内部操作。更早 `arena_root_prepare` Error5 也不是当前终结原因证明。`loaned=true` 的采样点在归还前，不代表 loan 丢失。

### 已通过范围与超时取证问题

Push arena 完成三进程闭环：published / peak 均为 3、entered / retired role mask 均为 7、成功 wait 2、退休进程 3，exit error 和剩余义务为零。两份 arena ELF 相同，编译元数据都是 **513,595 / 524,288 B**。两份 fork-VM 都完成父子退出、wait status copyout 及 VM / OFD 清理。两份 tombstone 均完成 Begin / End 各 2 次、retire_complete=1、显式引用清零及物理退休；实际 execution / ACK mask 仍仅为 **0x4（CPU2）**，不证明多核同时 JIT 或 V8 不透明引用终结。

失败 arena 超时时，原 runner 在 Guest 的 60 秒期限已到之后仍把 optional QMP 读取绑定到旧期限，导致 CPU fault、stop、预算和启动观察均在发送前拒绝。该轮只有一次 stop；8 项基础读取成功，后续 9 项 optional 读取报 `QMP capture deadline`。这些缺失仍保留，不从旧成功轮次补填。后续 host 修复只允许 Guest 停止后的读取共用有限诊断期限，原 Guest 超时与 FAIL 不变。

## 4661 历史结论与范围

PR #298 的精确提交 `4661fd84a0cd8c0b74f1326825d428efc16138a7`、tree `9ce927127d508cf0576d028837ebd21a32f929e7` 的两轮原生验证已结束：20 个 Guest 运行项中 16 PASS、4 FAIL。host/build 结果不计入这 20 项。正常 Chromium / `content_shell` 仍为 **NOT_RUN**。

以下历史分母全部保留，没有以重跑成功覆盖失败，也没有更改原生 oracle、512 KiB 元数据上限、2 ms D01、8 ms Recovery、50 ms wall 或 60 s Guest 上限。

| 精确提交 | 两轮 Guest PASS | 两轮 Guest FAIL |
|---|---:|---:|
| `cfc61b9f0404541f531ab6d998547149841b8a92` | 12 | 8 |
| `c939cd83280736c8c7916e3bcc4bcf77860bf6b3` | 15 | 5 |
| `4661fd84a0cd8c0b74f1326825d428efc16138a7` | 16 | 4 |

## 4661 的完整运行矩阵

[Push run 48643447485](https://github.com/cyllor/CyxiaOS/actions/runs/48643447485) 与 [PR run 48643458326](https://github.com/cyllor/CyxiaOS/actions/runs/48643458326) 使用同一 source commit。各 QEMU 均保持原真实源码构建及工具身份验证。

| Case | Push | PR |
|---|---|---|
| jit | PASS | PASS |
| provider | PASS | PASS |
| provider-dynamic | PASS | PASS |
| runtime-fork | PASS | FAIL：child exit 10，parent exit 8 |
| runtime-continuation | PASS | PASS |
| runtime-parallel | PASS | PASS |
| runtime-thread | PASS | PASS |
| jit-tombstone | PASS | PASS |
| runtime-fork-vm | FAIL：child exit 125，parent exit 8 | PASS |
| runtime-arena | FAIL：匿名 fault D01 超额 | FAIL：Renderer 停在 Admit |

两次 Native host 均 PASS，两次 Foundation 各 3/3 PASS，Development 的 host、native-builds、app-net-optin、reference-registers 四项全部 PASS。这些检查仍不替代 Guest 或浏览器执行证据。

## 已证实的三进程准入容量缺陷

PR arena 的 584 字节进度记录首尾 sequence 均为 74752，当前 constructor 为 Renderer actor 289/gen1，caller 为 Zygote 288，request 3，page 24，phase Admit；flags 356 表示 prepared、pending D02、admission、fork 均保留。该具体实例已经完成内存准备与 fork copy，最后 D01 为 237142 ns。

原引导逻辑仅在 CPU3 预留一次 20 ms child 预算，普通 worker 承诺 70 ms。Zygote 再承诺 20 ms 后，CPU3 已达原 90 ms 上限，Renderer 的第二份 20 ms 因此永久 Deferred(Capacity)，而父进程等待其退出。

实际源码回归用原启动预算表达式、原 `runtime_construction_admit`、真实 Scheduler 与 D02 复现了 RED：Renderer 返回 Retained，committed 为 90000000，D02 为 Unknown。修复按已验证签名 profile 的 `max_contexts() - 1` 为所有非根 Context 预留；本 arena 的普通 worker 改为 50 ms，两 child 各 20 ms，总量仍是 90 ms，另有原来的 10 ms IRQ/维护保留。CPU2 与非 arena 行为不变。

修复提交 `43b826f3e064cb58f594fd0ea2b51c4ca4390d24` 的相同回归 GREEN：arena 4/4、parallel 1/1、legacy 1/1。测试保留父 active credit，区分 caller 258/request 3 与 caller 288/request 3，验证额外承诺仍拒绝、真实压力下同一 ticket 跨窗保留、真实释放后才接纳。profile getter、时钟与锁是明确 host seam；该测试不证明完整 RootLease 或 Guest 运行成功。

Push arena 是不同停点：Zygote 首个匿名写 fault，ESR 0x92000045，FAR 0x2000000000，尚无 Renderer constructor，D01 为 2266493 ns，超出 2 ms。不能把该失败归为准入容量问题。

## fork-VM 已有一次完整原生通过，另一次仍失败

PR fork-VM artifact 16455817462 的 3333 项 source manifest 与已核验 Push 完全一致；两份 signed kernel 的 SHA256 都是 `7c7d60bc5268fdde426b17db5b31cfbdee2bf996798af828b67a44c88882e604`。

通过实例：parent exit 0/state 4，child actor 288/gen1 exit 0，child_entries 9，pipe read/write 各 1，wait status copyout 1、wake/delivery PID 288，CPU2/3 entered/returned mask 0xC；VM/OFD/pending waits/outstanding 均已清零。固定 fixture 因此验证了私有复制、子 lazy zero、只读权限保留与父数据独立，不能据此扩大为任意 Linux fork/COW 或完整 Chromium 已通过。

失败实例（Push artifact 16456220935）：child 同为 288/gen1，在 13540294016 ns 以 125 退出；parent 正确收到状态后按 fixture 以 8 退出。最后 parent D01 为 1294084 ns，未超过 2 ms。现有全局 D01 观察只接受主线程 key，不能用该父样本解释子线程的预算结算。该失败继续保留，需取得子进程自身的终结前寄存器与结算记录。

## 普通 fork 的新失败单独处理

PR runtime-fork artifact 16455497826 的 ZIP SHA256 为 `87d69be7747badd33a277387b94fd4216a60eafc9b0b307b2c0fd9674a8b4100`。child actor 288/gen1 在 17537442592 ns 以 10 退出，parent 以 8 退出；wait copyout 1，返回 PID 288。fixture 的退出 10 对应 child HELLO 的 ioctl 返回、回复状态和 session 独立性检查。它尚未执行数据 pipe 读取，不应混同 fork-VM 的 child 125。当前原始 artifact 未保存首次 HELLO 的具体失败分支，实例因果仍需继续核对。

## 启动诊断输出与验收边界

局部修复 `1fbd04a0efb53e1c27167ae59abf45d1db49a712` 将 `V0303_KERNEL_METADATA_CHARGE` 放入现有有界、预付 Coordination 控制台队列，原 immutable 元数据报告与检查仍立即执行。实际源码回归覆盖 128 字节槽、短写、Again、32 槽满时 loss 记账和 524289 字节拒绝。

该精确局部分支的一次原生运行跨过启动阶段并发布 8 个角色，随后仍在业务 VM 处失败；该分支不含 4661 的 sparse 性能修复，不能把它报告为 fork-VM PASS，也不能把原先未分项测量的启动尾段全归因于 UART。

九项 CANDIDATE、二十九项 STILL_UNBOUND、默认 profile 与 normal-browser NOT_RUN 状态保持不变。后续组合候选的运行结果必须另记 source commit/tree，不能继承本页任何 PASS。

## 后续修复与独立失败记录

远端 `96b318567f2d178d50238f3d31ddcd49c3e71392`（tree `68be24df27b59b51f095013052720b2746c5d904`，同树本地 `3200218f`）的新增诊断模块缺少显式 Rust 路径声明。本地 unsigned AArch64 构建失败，Guest **NOT_RUN**；原始证据保留，不计入 4661 的 Guest 分母。随后补入 `#[path="parallel/child_failure.rs"]`。

修正后的本地 `044356725e9d3ddbe4ef9dc3e05c459b333b9aca`、tree `06f6f46a045bf3e20016d21a1cad4849c67cc867` 完成 prepare、unsigned build、签名及 signed build，3335 个源码输入后验一致。单次 Guest 因启动早期 Coordination 计入 2451848 ns 超过 2 ms 而关闭；尚未到 FrameMeta 或业务阶段，arena、D01、Linux 观察均未记录。没有重跑，不能据此判定三进程准入修复的结果。完整 CPU0 原始预算轨迹 SHA256 为 `0f650533ffa628dcf936f6fb56678ced457709ba84f6e8397530746dc1ed833e`，启动原因继续单独分析。

### HELLO 接纳前续办

原始补丁 `2bb39bac1e95bc0d0ce569c2ee25af21bba76c61` 修复实际源码可复现的 Busy 路径：原实现把输入复制或输出校验的暂态失败返回为 `-14`，把 endpoint identity 暂态返回为 `-11`，没有保存停止 Context。新实现复用 Pending 保管原 actor/root/session/caller 和 Context；完整输入一经复制就保留同一快照，后续暂态不重新读取用户缓冲；完整复制尚未成功时才经原 Context 重读。

接纳前不消费请求号前沿、不分配 VM request、不执行 owner；原有 session/actor 首次绑定、永久错误和已接纳请求的执行/交付语义保持。原源码新增回归 legacy 7 PASS/5 FAIL、arena 7 PASS/6 FAIL；修复后分别 12/12、13/13 PASS，既有顺序负控继续按预期失败。两个状态位占原 padding，Pending/State 元数据大小不变。该可达缺陷仍不是对历史 child exit 10 的唯一因果证明；另一 actor 占有单个 pending 时的既有直接 `-11` 行为未在本补丁中改变。

### 首次缺页配额遍历合并

原始补丁 `4cfe161521ab6d4e073826aa81783f06e4acec02` 在同一独占只读阶段，由完整配额遍历同时取得目标 PageState，省去独立的 missing-key 全池扫描。外属责任、完整配额检查以及 canonical insert 的冲突/容量校验仍执行。

实际 `VmPool::with_space → Vm::fault` 回归由 8194 次稀疏行访问降至 6146 次；新 3/3、原 VM 172/172、稀疏 4/4、共享池 13/13 均通过。这证明确定的工作量减少，不能换算成未测量的原生纳秒收益或预算门通过。完整入口成本回归已加入 Native 与 Foundation 的 host 门及两种路径触发条件。

## e875 的最终远端原生矩阵

[PR #298](https://github.com/cyllor/CyxiaOS/pull/298) 的源码提交为 [`e8752ca323a67eb7bf2bf59b92f6eb5f048ceac9`](https://github.com/cyllor/CyxiaOS/commit/e8752ca323a67eb7bf2bf59b92f6eb5f048ceac9)，tree 为 [`ea3e49d26a6c4d21aa04a1ce89de9322c832a54c`](https://github.com/cyllor/CyxiaOS/tree/ea3e49d26a6c4d21aa04a1ce89de9322c832a54c)。[Push run 48654568771](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771) 和 [PR run 48654578507](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507) 均已终结。

以下分类来自 20 份 driver 回执中的实际 Guest 执行与 oracle 结果；每份均核对 source commit、tree 和 manifest，且 `guest_execution=true`，不只采用 Actions job 的 conclusion。统一 source manifest SHA256 为 `a49ca08142bae7abb9d714794c999edc9429ea5c3d0e8dadcc672e7531e9bb02`。两项 host-contracts 均 PASS，但不计入 Guest 分母。

| Case | Push Guest / job | PR Guest / job |
|---|---|---|
| jit | [PASS · 149538735841](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735841) | [PASS · 149538772923](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538772923) |
| provider | [PASS · 149538735881](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735881) | [PASS · 149538772949](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538772949) |
| provider-dynamic | [PASS · 149538735550](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735550) | [PASS · 149538772943](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538772943) |
| runtime-fork | [PASS · 149538735739](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735739) | [PASS · 149538773019](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538773019) |
| runtime-continuation | [PASS · 149538735992](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735992) | [PASS · 149538773310](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538773310) |
| runtime-parallel | [FAIL · 149538735761](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735761) | [PASS · 149538772962](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538772962) |
| runtime-thread | [PASS · 149538735558](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735558) | [PASS · 149538773145](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538773145) |
| jit-tombstone | [FAIL · 149538735660](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735660) | [PASS · 149538773054](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538773054) |
| runtime-fork-vm | [FAIL · 149538735807](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735807) | [FAIL · 149538772994](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538772994) |
| runtime-arena | [FAIL · 149538735696](https://github.com/cyllor/CyxiaOS/actions/runs/48654568771/job/149538735696) | [PASS · 149538773007](https://github.com/cyllor/CyxiaOS/actions/runs/48654578507/job/149538773007) |
| **合计** | **6 PASS / 4 FAIL / 0 NOT_RUN** | **9 PASS / 1 FAIL / 0 NOT_RUN** |

机器可读的完整映射、artifact ID、日志摘要及组件验证范围见 [e875 最终证据摘要](evidence/v0303-chromium-native-e875-final-20261211.json)。原始 driver 日志、下载记录和四份复核 artifact 保存在本次工作区 `diag-evidence/remote-e875-final/`；旧 push arena / parallel 原始 artifact 仍在前轮 `diag-evidence/round4-e8752ca3/`，没有用新结果替换历史失败。

### arena：PR 首次完成三进程闭环，Push 仍在退出结算失败

PR artifact `16459714534` 是本项目已保留轮次中首份完成实际 Browser、Zygote、Renderer 三进程闭环的 arena 原生证据。原始 arena report 为 `published_processes=3`、`peak_live_at_actual_role_entry=3`、`entered_roles=7`、`retired_roles=7`；Browser / Zygote / Renderer PID 分别为 258 / 288 / 289，三个页表 root 分别为 1081552896 / 1168117760 / 1168252928。`successful_waits=2`、`retired_processes=3`、`exit_error_or=0`，最终 OFD 引用、pending wait、VM live pages 与 reservation 均为零。这是具体 fixture 的真实完成证据，尚不足以证明重复运行稳定或正常 Chromium 可用。

Push artifact `16460195697` 已出现三个实际角色，但 Renderer slot 2 停在关闭过程：`x8=93`、`x19=11`、`exit_pending=true`。末次 D01 为 2290620 ns，超过原 2000000 ns；`vm_stage=256`、`vm_result=93`、`settled=2`，最终进入 `PANIC_STOP`，stop ack mask 为 `0xF`。元数据计费仍为 513339 / 524288 字节。该实例没有完成两次 wait 和三次退休；结算记录也不能单独把 2290620 ns 全部归给某个内部退出步骤。PR 的成功和 Push 的失败均保留。

### fork-VM：两次停在 continued copy，尚未构成 child_failure

Push artifact `16461510026` 与 PR artifact `16459619870` 均记录 `vm_stage=290`（`0x122`）、`vm_result=29`、`continued=1`、`settled=2`。Push 实际 D01 为 2778494 ns，PR 为 2802645 ns，预留均为 2000000 ns。该 stage 在 `native_runtime.rs` 调用 `VmPool::fork_copy_step` 之前写入；前面的 `0x120` / `0x121` 是启动与固定区复制，后面的 `0x123` / `0x124` 才是子进程安装与准入。

两份终结报告均属于 parent task 258/gen1，exit 125，syscalls 2、faults 2、pending resumes 3、request 2；清理后 VM live pages / reservations 为零。`child_failure.recorded=false`，因此不能把这两次归为历史 child HELLO exit 10。原始 artifact 没有逐页 cursor 或内部步骤计时；两次相同阶段的结算失败确定了续办路径，尚未唯一证明某个页面复制操作解释全部超额。

Push / PR ZIP 的 SHA256 分别为 `8de95bd0963694cbe36993a629dc647f14be49e919e0373dbe50866b23947af1`、`700a4b9b62ddb3e39e0c09dc3cc3a219af60b3fdc23b8978c62fa9be9fa7ab02`。

### tombstone：停在首次 EndWrite，原生 Again 不是 EACCES

Push artifact `16460585387` 的 protected JIT 报告为 `begin_completed=1`、`end_completed=0`、`registered=10`、`cache_clean_pages=8`、`pte_breaks=8`、`pending_request=14`、`last_completed_request=3`、`retire_complete=0`。结合原 fixture 的请求顺序，request 14 对应 phase 8 的**首次 EndWrite**；尚未到后续执行验证、主动 tombstone retirement 或正常退出。进程清理后的 `vm_physically_retired=1` 不能反推 fixture 的主动退休已完成。

此前 request 14 的 owner 5 / stage 4 `metadata_gate` 返回 `native_errno=-13`。这是原生 `control_rpc_v1::Error::Again`，不能按 Linux errno 解释成 EACCES。该记录的 started / finished / deadline 为 18867395472 / 18869061360 / 18868226047 ns，elapsed 1665888 ns；它是一个已记录的返回点，不能单独作为随后终结的唯一原因。

终结结算实际为 2617341 ns，`before_settle=2615297`、`setup=55102`、`continued=1`，超过原 2 ms，随后保守退出 125。报告中的 `vm_stage=2` / `vm_result=1` 是更早 mmap resume 的残留观察；`continued` 也覆盖 native owner resume，不能把这两个 VM 字段当成终结时正在执行的 JIT 内部阶段。现有证据支持“首次 EndWrite 仍 pending，随后预算结算失败”，不支持唯一的内部耗时归因。

该 artifact ZIP SHA256 为 `6f42f6b7f7c130200e19586e5943f07af5513b5c4a518e48e813c41969d7d0b7`，原始 `native-jit.bin` SHA256 为 `50bfa5d7883f392df4c5f1654744a0c12392b92f1289381d6b8e433d6974b4e3`。

### parallel：业务前的 Recovery wall 失败单列

Push artifact `16458224717` 最后 Recovery 记录为 wall 115253040 ns，超过原 50000000 ns；CPU 计费 2927121 ns，仍小于 8000000 ns。记录的 start / end / deadline 为 4000105536 / 4115358576 / 4050105536 ns，跨窗口 40 → 41。Guest 已实际启动，因此归为 Guest FAIL；parallel 业务阶段尚未开始，不能报告其业务逻辑已经失败或通过。

这是一条早期 Recovery wall 证据，不足以区分宿主调度、QMP、MMIO、TCG 或中断等候选因素。原始 CPU0 trace SHA256 为 `bceb0e2bb0a3c5ff1f78e21172f7114f2a4ffaad4b41e50644a95d90670d5367`。

## 61a→3a5e 组合修复与验证边界（历史截面）

以下五个代码提交已组合到审阅基线 `61a23109`。这些变更针对可达行为和已证实的单次工作量；不能由组件 host 通过推定上述五项原生失败已消失。

| 提交 | 行为变化与保留条件 |
|---|---|
| `fd1c199f` | arena 先保留 `exit_pending`，在 Live 线程和 FD 关闭后返回 Blocked，将 VM 物理退休留给下一次已计费 dispatch；drain / finalizer 前后检查期限，保留关闭状态和资源保管。 |
| `dec2ebea` | 将实际 Recovery checkpoint 传入块设备内部队列轮询和 flush 的安全边界，区分驱动错误与 checkpoint 拒绝。拒绝后保留原 token、start、deadline 及 pinned buffer，不以预算拒绝为由 reset 或释放。完成响应经过状态、长度、token 和字节校验后才标 completed，直到 ACK 前保管不变；原 250 ms deadline 不变。 |
| `c8093d9f` | 新增默认关闭的 `--host-qmp-timing`。只用宿主单调时钟记录既有 QMP 调用的名称和区间，不记录参数或回复；上限 4096 条 / 1 MiB，清理后落盘，超限截断。既有命令数量、次序、deadline、transcript 与 oracle 不变；观察器失败只影响诊断，不构成 Guest CPU 或暂停归因证明，也不声称零开销。 |
| `681f62de` | 修正 arena 关闭组 caller 的回归：该 supervisor 原先传 0，新增期限检查会将其永久判过期；改为内部有界单步入口 `None`，正常 dispatch 仍传 `Some(deadline)`。保留既有 caller 控制流和单步推进，不伪造零或无限 deadline，不重新派发已关闭的用户线程；该同步 caller 当时尚无独立 CPU0 Recovery grant，见 f5 更正。 |
| `61a23109` | fork VM 每成功安装一页即保存 cursor 并返回 Pending。原 `COPY_SLOTS=2` 仍限制空项或外属页扫描；同一 fork job、父/子 key、request、digest、stop、保留页与剩余 credit 不变，Resume 继续独立计费。 |

### 已完成的组件 host 验证

以下为不同组件分支或审阅基线的结果，配置之间存在重叠，**不能相加作为组合树的总通过数**。日志摘要和具体范围同时记录在证据 JSON。

| 组件 | RED / GREEN 与范围 | 原始日志位置（本次工作区相对路径） |
|---|---|---|
| arena 实际 caller | 关闭组回归 RED 为 7 PASS / 1 FAIL；修正后实际 coordinator caller 8/8、相关 arena 套件 14/14，三个负控均按预期失败。4 个 Python 测试入口通过。 | `diag-evidence/arena-exit-e875/{red,green}/shutdown-caller-review.log` |
| 块设备内部计费与保管 | caller RED 1 PASS / 3 FAIL，GREEN 4/4；驱动默认配置 162/162，compat 配置 164/164；驱动 crate 的 AArch64 check 成功。该 check 不等同完整内核目标构建。 | `metered-block-evidence/caller-{red,green}.log`、`driver-all.log`、`driver-features.log`、`driver-aarch64.log` |
| 可选 QMP 宿主观察器 | 原定 targeted 集合 158 PASS；扩大集合 163 项中 162 PASS / 1 FAIL，失败为 socket 环境 EPERM，原基线同一用例亦失败。另一次基线 import path 失败也保留；没有改成成功或从原日志删除。 | `diag-evidence/qmp-host-timing/green-targeted.log`、`green-final.log`、`baseline-runner-socket.log`、`baseline-runner-environment.log` |
| fork 单页续办 | 真实 pool 源码 RED 为 13 PASS / 1 FAIL，直接观测原实现单次安装两页；GREEN pool 14/14、VM core 54/54。最终 4 个 Python 入口通过，另覆盖 staging fork 9 / legacy 3、预算 profile bounded 10 / browser 10 / arena 14。 | `diag-evidence/fork-vm-budget-e875/red/pool-test.log`、`final/test.log`、`final/receipt.json` |

fork 回归的成功安装序列由单次两页变为逐次 `1, 1, 0, 0`，并覆盖 stop 保留、usage 不变、错误 digest、stale resume 和一次性恢复。它证明了实际调用路径的工作量上界收紧，没有把 host 工作量换算成未测量的 Guest 纳秒收益。

### 组合 host 与首次目标构建结果

组合 Native host 在代码 `89c0e160a8a39cdf85775e27e68a48d63548048b`、tree `ea852e5fb152f83640ae84e7096eaaee553a02ed` 上完成：52 个模块、256 个测试 PASS。执行期间进入的 `3a5e12a2` 仅更改 CI 接线，生产源码、tools 与 tests 字节未改变；该执行事实保留在独立回执，不将其冒称为后续任意源码的通过。`3a5e12a2f8b87db342ed7ff6a4706d4fd4eec232` 的 source binding / profile / VA / port 集合另有 119 个测试 PASS。原始日志及命令回执位于 `diag-evidence/composed-budget-host/`。

首次本地 arena 目标尝试使用 `3a5e12a2f8b87db342ed7ff6a4706d4fd4eec232`、tree `32ad6872b21ca34628ec49049007f961013287ea`，source manifest SHA256 为 `ba9da106e31139604970a464cc09ce58a007f159347db680dff2c2bd34b15465`。prepare 成功，unsigned-build 返回 101：CDCF 的 `cyxia-driver-virtio` 输入 pin 仍预期 `7eaa161cf0699e08b9ccdfe0fe36c27119a0fb4e7745ed2ee7bebc42123ff499`，实际为 `e80cac128c9c1b54bcad19ad117f4399eba92adedf8d1f08ec9a9b224b5d8b15`。这对应队列 / batched 源码变化后尚未更新的审阅绑定；3341 个源码输入的后验哈希一致。

本次尝试记为 **UNSIGNED_BUILD_FAIL / Guest NOT_RUN**，不是 Guest FAIL，也没有证据表明发生了编译器误编译。原始失败保存在前轮工作区 `diag-evidence/budget-continuation-local-runtime-arena-3a5e12a2f8b8/`。驱动闭包审阅及绑定修正后的目标构建、签名和 native 结果仍 **PENDING**；本页没有修改绑定。

首次 EndWrite 的 JIT 预算问题尚未由上述五个提交修复，独立诊断与后续变更应另记。此前 e875 的 15 PASS / 5 FAIL 不能继承给组合源码。可选 QMP 观察记录也不能替代 Guest oracle 或改变预算结算。

512 KiB 元数据上限、2 ms D01、8 ms Recovery CPU、50 ms Recovery wall、60 s Guest 上限及原生成功判据均保留。九项 CANDIDATE、二十九项 STILL_UNBOUND、默认 profile、`native_ready=false`、`production_acceptance=false` 与正常 Chromium / `content_shell` **NOT_RUN** 继续保持；本页更新不构成绑定或生产验收提升。

## c2ab：CDCF 审阅绑定修正与新的原生失败

`c2ab23dc542ecd8031652f3eb4fad7ad53b7557b` 只更新 `kernel/build/cdcf-policy.json` 中已审阅 `cyxia-driver-virtio` 输入摘要。闭包复核显示，驱动 17 个输入中实际变化只有 `crates/driver-virtio/src/block/batched.rs` 与 `crates/driver-virtio/src/queue.rs`；Cargo manifest 和路径集合未改变，`cyxia-contracts` 的 15 个输入亦未改变。新摘要 `e80cac128c9c1b54bcad19ad117f4399eba92adedf8d1f08ec9a9b224b5d8b15` 与本轮 metered polling 源码一致，未绕过原 CDCF 检查。policy / evidence 两个测试模块共 **22 PASS**，原拒绝日志及新 manifest 均保留于 `cdcf-poll-rebind-evidence/`。

### 精确构建与 Guest 判定

| 项目 | c2ab 本地尝试的实际结果 |
|---|---|
| source commit | `c2ab23dc542ecd8031652f3eb4fad7ad53b7557b` |
| source tree | `ec9872acd7e74b097080ac9ad96fa8511254cc7e` |
| source manifest SHA256 | `a88266726c5b83ed07dc957d35b64304df561800548db74b810d0aa37fbdc2ff` |
| prepare / unsigned-build / sign-lifecycle / signed-build | 四项返回码均为 0 |
| signed kernel ELF SHA256 | `1cf3e3a92e4cc566b4df7ce82441c01b063776073b3b7bb2d3d642cd15e62b6f` |
| 源码后验 | 3341 个输入全部匹配，保留的隔离 worktree 干净，ELF 文件与 signed build 摘要匹配 |
| Guest | 已启动，返回码 1；**FAIL**，终结 UART 为 `SECURE_DEGRADED` |
| 业务阶段 | 启动 media 阶段终结；arena / runtime admission / runtime wait 观察均未记录，未产生 arena 业务判定 |

原始证据目录为前轮工作区 `diag-evidence/budget-continuation-local-runtime-arena-c2ab23dc542e/`。该源码尚未包含后面的 JIT 修复，因此这次构建和 Guest 均不能作为 `58c6c70a` / `a93fe59b` 的目标验证。

### Recovery 与保留 READ 的实际停点

原 CPU0 budget trace 第 210 行（从 0 起算）是 Recovery，原始 trace SHA256 为 `624e99f5a7d19aa84e7a5c0cfd2d2e1e77d7235d9152d58e4319e1490b486fe7`。与上一行 CPU 累计值求差得到 **57243002 ns**，超过原 **8000000 ns** 预留；UART 的 `V020_SIGNED_RESIDENT_OVERRUN` 记录同一 CPU 数值。该 turn 的 wall 起点为上一行结束的 **4200213264 ns**，终点 **4259786416 ns**，原绝对 deadline **4250213264 ns**：跨度 **59573152 ns**，超过原 50 ms。trace 仍是失败后捕获的未封口诊断，未改变预算账或成功判据。

`report_handoff` 输出的保管状态为：

| slot | 原操作 | sector | token generation | completed |
|---:|---|---:|---:|---|
| 0 | READ | 6176 | 952 | false |
| 1 | READ | 6180 | 952 | false |

handoff 的 `reset=None`，报告 epoch 为 0，尚未绑定已确认 BootEpoch。两条记录保留原 token 和未完成状态；这些字段不证明设备已停止，也不授权释放或重发原请求。现有记录确定了启动阶段超额以及关闭时仍在保管的 READ，尚未记录第一次拒绝的具体 checkpoint 和各内部步骤耗时，不能据此认定唯一根因、断言该 read 自身占满全部时间，或宣称 arena 退出修复已被本次验证。

### 可选 QMP 宿主观察的范围

本次开启的观察器保存 **185 条命令记录 / 26921 字节**，无丢弃、未达到上限、`observer_error=null`，所有记录的 outcome 为 `returned`。逐条核对 `qmp-host-timing.jsonl` 与原 `qmp.jsonl`，185 个 command name 和 ID 顺序一致；每条单调时钟区间内部一致。观察文件 SHA256 为 `2d1efe92ede2892dc1b428f0784808d221fb8569061a8ab468e706c67019be1c`。

这些是既有 QMP 调用的宿主区间。它们不提供 Guest CPU 计费、暂停时长或因果分解，也不证明观察器零开销；不能把本次 Recovery 超额直接归因于 QMP、宿主调度或任一设备步骤。

## 58c6→a93：已接纳 JIT 续办的有界修复

修复原提交为 `3f111caeacd9b31d0cf1a6c70ed408d6551fbd78`，组合代码提交为 `58c6c70a02fe78c2b4d4120d4660106531a1bbb9`，CI 接线提交为 `a93fe59b23b8d2ad24b41bc9f14cffdfd4b5ac37`。独立审查与回归对应的生产 `task_vm/jit.rs` SHA256 均为 `ef1e4c3b04328bc1b2711ca02e8126d89207c0ef21f040e0daea86456cd8c90c`。

实际源码 RED 显示两项具体行为：新请求在 metadata admission 可拒绝过期 deadline，已经接纳的 Break 续办却仍可在相同过期期限下清理并 make 八页；一次正常续办也会连续承担整个八页 batch。新增前三个回归在原代码上 **0 PASS / 3 FAIL**。独立合成成本试验设置每次 clean 为 400000 ns，得到同一旧续办累计 3200000 ns；这是受控工作量模型，不是 e875 的实际硬件时延，也不唯一解释其终结原因。

修复保留八页 batch 容量，并在 Pending 中加入 `u8 cursor`；已测 host cfg 下 Pending / State 大小与原代码相同，最终目标总量另由链接后报告核实。普通已接纳续办在入口检查本次 dispatch deadline，收齐原 ACK 后再次检查；过期即保留原 request / fence / targets / pins 返回 Pending。Break 每次只核验并清理一页，全 batch 的 fallible clean 完成后才进入新增 Make；Make 每次最多建立一页。成功才推进 cursor，后续暂态拒绝不重复已完成页。

每次 Break / Make 都重验当前授权，并在进入可能失败的 ledger 操作前持续保存 `refused`。如果部分 RX 已建立后撤权，入口始终关闭，其余页按 invalid 完成，原义务交给最终 VM retirement。退休 caller 使用 `None`，在其原有供给下执行同样有限步骤，不被普通过期期限永久阻塞。原请求身份、stop、BBM / code-publication 独立 ACK 与最终成功复制后的 exact receipt delivery 保持。

### 本修复的组件验证与独立审查

| 范围 | 结果与实际覆盖 |
|---|---|
| 新预算 / caller 集合 | **10 PASS**；过期的各 accepted phase、ACK 耗尽期限、后续 clean 暂态重试、多 batch 原键完成、首次 make 后撤权与 Busy latch、None 退休、布局及生产 caller 组合 |
| 既有 JIT owner | **17 PASS**；停止、BBM 与发布 ACK、重写、引用和退出保管 |
| tombstone | **10 PASS** |
| JIT stop custody | **3 PASS** |
| 原 stop target / 负控与 launch custody 两个 Python 入口 | 显式指定保留的 `RUSTC` 后 **2/2 PASS**；初次工具路径缺失的失败单独保留 |
| 固定 host cfg / compiler 的类型布局 | `Pending=1712`、`State=7816` 字节，与原代码相同 |

新 caller 用例组合未替换方法体的生产 `resume_native_owner`、`owner_execute`、`owner_jit_reply_delivered` 与实际 `Vm::jit`。策略、已认证空间查找、用户复制及硬件/时钟为明确 seam；用例验证过期时完整 Message、停止 Context 的 PC/SP/TLS/SIMD、vm_key/session 和 VM 保管不变，后续新 dispatch deadline 可完成，最终一次成功复制回收真实对应收据。它不证明真实 Context 切换或硬件缓存指令。

原始 RED、最终绿回执和独立 caller 日志分别位于 `diag-evidence/jit-budget-red/`、`diag-evidence/jit-budget-final/`、`diag-evidence/jit-budget-stop-caller-green.log`。构造新 host harness 时的一次 Context move 编译错误保留于 `jit-budget-green-endpoint/`；修正只保存 move 前的期望标量，未改生产实现。相关 wrapper 初次找不到 rustc 的日志保留于 `jit-budget-related.log`，没有计为源码回归或删除失败。

独立审查沿实际 endpoint、VM、canonical ledger、transition 和退休 caller 检查了拒绝保管、授权丢失、部分 make、原 ACK、重试及有限进展，在上述源码摘要范围内未发现新增阻断。该结论不替代原生或正式验收。起始批量 BBM break 与最终 pin release 仍使用原八页上界；本修复只收紧 resumed verify / clean / make，不能声称所有 JIT 内部步骤均为单页或已经满足实际 2 ms。

### 当前待验证范围

含 `58c6c70a` 的组合源码及 `a93fe59b` CI 接线尚无本页可报告的完整目标构建或 native Guest 结果，均为 **PENDING**。`c2ab` 的 Guest FAIL、`3a5e` 的 Guest NOT_RUN 与 e875 的完整 20 项分母各自保留。正常 Chromium / `content_shell` **NOT_RUN**，原预算、九项 CANDIDATE、二十九项 STILL_UNBOUND、默认 profile、`native_ready=false` 及 `production_acceptance=false` 不变。

## 6632：完整组合验证与启动拒绝的进一步定位

组合源码 `6632033e58b58bd700ec6d20cfef50aecd34f44b` 包含 JIT 修复、`2b6d9c73` 首个 metered block 拒绝观察、`034e8c11` CI 接线和本次显式 source binding 更新。九项 CANDIDATE、二十九项 STILL_UNBOUND 和 normal-browser NOT_RUN 保持不变。完整机器可读记录见 [本轮证据](evidence/v0303-native-budget-continuation-20261211.json)。

### 观察范围与验证

观察器的全部永久状态位于实际 32 个 AtomicU64 内，共 256 B，并在相同 AArch64／startup／native-owner 配置下按实际尺寸计入 KernelMetadata。CPU0 记录 transfer／flush 的操作边界、队列阶段、checkpoint ordinal、上次成功返回与当前回调的 wall／CPU 样本；首次拒绝后冻结。每次仍只调用原预算回调一次，保留原 Result，没有增加 reset、ACK、DMA 释放或验收授权。默认配置的实际空实现不采样时钟。

它只覆盖 drive_metered 的 transfer／flush，排除 attach 和 finish_io recovery。新 I/O scope 清除上一 scope 的样本；ordinal 不是 durable request identity，缺失或未冻结记录不能排除其他路径的失败。停止后的 host capture 保留精确 256 B 原始数据；捕获或解码失败仅写入诊断字段，不改变 Guest 判定。QMP 记录同样不提供因果证明。

作者组件回归为 67 Python PASS，内嵌实际 Rust 用例启用／关闭路径分别为 9／5，既有 metered caller 为 4；这些 Rust 数量不重复计入 Python 分母。另有 4 项原布局及元数据拒绝兼容性包装器 PASS、实际 AArch64 kernel cargo check PASS。独立复核核对 6 个文件、5 份日志摘要，无剩余阻断发现。随后 root 在冻结的组合源码上重新运行 54 模块 **264 Python PASS**、绑定 **119 PASS** 和 rustfmt PASS；该组合门是本轮统一依据。

### 单次签名 arena 尝试

| 项目 | 结果 |
|---|---|
| prepare、unsigned build、签名、signed build | 全部返回 0 |
| signed ELF SHA-256 | `e93e5a0fd74f637d737be6ca02f6fbd404aa5734cb7932a641a6d7260ca10e75` |
| source manifest SHA-256 | `93b59a3176ed8e5df1e84370fd3ac1f46bf4a7fb69fb21deb15c1d7dd61a276a` |
| 源输入后验 | 3,343 / 3,343 一致，checkout 干净 |
| 链接后 KernelMetadata | 513,595 / 524,288 B，剩余 10,693 B |
| Guest | 实际执行，SECURE_DEGRADED / FAIL，arena 业务未进入 |
| 观察器原始记录 | 256 B，首尾 sequence 302518，相等且为偶数；active 0、frozen 1 |

本次终端 CPU0 Recovery grant 位于未封存原始 trace 的有效前缀 row 455：CPU 从 422,812,563 到 434,280,513 ns，实际 **11,467,950 ns**，超过原 8 ms。wall 从 9,100,186,960 到 9,112,320,464 ns，仍早于 9,150,186,960 ns deadline，未跨原时间窗。未封存前缀仅用于诊断，不替代验收 witness。

新观察记录 READ first_sector 8928（4 KiB block 1116），outer phase 为 io_entry，checkpoint ordinal 为 1，尚无本次 begin、drain、poll、copy 或 ACK。回调入口 CPU 为 434,273,510 ns，说明在进入拒绝检查前，这份 grant 已用 **11,460,947 ns**；入口到真实结算样本为 **7,003 ns**。整个回调 bracket 是 **21,328 CPU ns**、**396,448–400,400 wall ns**，其中结算后 14,325 CPU ns 不能追溯加入原 debit。

因此，本次证据排除了“当前 READ 的内部 poll 或长拒绝回调导致这笔超额”的解释，但没有保存前一 I/O 尾段及中间文件系统工作，不能定位唯一指令、MMIO、QMP 或宿主原因。它也不能反推 `c2ab23dc` 的 57 ms 失败具有同一成因。当前原生修复仍未通过完整运行验证；必须保留失败分母，等待新精确源码矩阵继续定位。

独立核对还确认，seed 与运行后 disposable 介质字节完全相同，redo 区块 2–4097 全零。由源码与输入推断，空 boot pair 绕过活动 redo Journal／preflight，完成 resident home 校验后进入 `require_zero_blocks(8..4098)`；block 1116 的逻辑前驱是 read 1115 及其 4 KiB 零值检查。此结论定位逻辑扫描路径，不是当时 PC 采样，也不说明 CPU 成本全部来自零值检查。此前 84 个 media grant 均在 CPU／wall 限制内，最大 5,826,706 ns；紧邻失败 grant 之前的 wait 只使用 28,440 CPU ns，且 fault 为 0。

可选 QMP 时间记录与 374 条原始命令的 ID、名称和顺序全部对应，无丢弃或捕获错误；唯一 stop 出现在已读到 SECURE_DEGRADED 之后。该宿主记录没有与 Guest 计数建立共同时间锚点，不能据较长的宿主命令时长断言其导致 Guest CPU 超额。没有据此修改 QEMU、操作余量、预算或失败判定。
