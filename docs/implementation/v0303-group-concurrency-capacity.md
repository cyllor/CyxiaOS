# v0.30.3：Group 并发保管与容量增量

日期：2026-12-10。实现基线：`b19a0603286ffd31c029bdcba87076109171ab49`。正式设计基线仍是 `docs/design/v0.30.3` 的 `browser-lac-candidate-integration-r2`。本页记录独立 opt-in 候选，不把宿主状态机结果或旧提交的 QEMU PASS 转移到当前源码。

## 原因与实际变化

原生 `Group` 曾由 CPU2 的 worker 永久持有 `&mut Group`。一个额外的线程或进程也在同一条 worker 链中串行进入 EL0。另一方面，VM 的总页状态容量与一次事务的八页工作数组共用同一常量。直接扩大这个常量既会扩大栈帧，也会扩大单次页表维护工作和静态元数据；仅修改运行时 manifest 的数量不产生实际进程、地址空间或回收能力。

`v0303-group-parallel-trial` 引入两类不同的保管：一次短暂、互斥的 Group 元数据访问，以及独立的上下文借用。D01 仍是唯一的调度和 CPU 预算来源。准备入口时登记准确的 CPU/根/代际，随后释放整个 Group 的可变引用；只有独立 Context 和不可变的根页表凭证跨越真实 EL0 运行区间。返回后重新取得元数据访问，先记录实际停止，再写停止回执，再处理系统调用、缺页或退出。另一个 CPU 可以同时运行它自己的 Context。

owner_context 的注册槽不再存一个唯一执行 CPU，而是记录当前各 CPU 的激活位。每个 CPU 仍只能激活一个准确的 owner/root/ASID。激活本身不授予调度额度，也不等于进入或停止的证据。独立 fork 子地址空间使用自己的 Registration；短暂的跨 owner 页表/复制操作由同步作用域切换并恢复原注册，EL0 则持有子地址空间自身的激活。

测试部署将父线程放在 CPU2、共享线程和已注册 fork 子进程放在 CPU3。CPU3 的普通 worker 同时预留签名 child_budget，避免只在 CPU2 留出额度而使实际 CPU3 准入永远推迟。原 CPU2 额度仍保守预留，供 legacy 独立子进程 fallback 使用。这是确定性的测试亲和性，不给 CPU 编号新增身份或权限，不创建控制核/业务核角色，不改变统一 CPU 的架构原则。

## VM 变更与停止上下文

新的 Linux VM 请求在原请求号和参数下保管停止义务。只有真实执行 CPU 集合都返回并写下正确代际的回执，映射变更才开始。Busy、通知失败、缺 ACK 或下一批页表维护均保留原请求和 Context。已有 JIT、缺页或其他 VM 操作的停止门不能被另一个请求占用。

缺页同样保留原 fault Context 与捕获根。它在后续收费调度 turn 收集停止回执、补充页表并恢复入口，而不会让 Context 在尚未解除的停止门上反复尝试 EL0。并发退出时，关闭状态转移子对象最终回收权给父进程；子线程在元数据锁内检查该状态，防止两个 CPU 重复退出 D02 对象或释放同一资源。

扩大 VM 总容量后，单批物理页面操作、PTE 操作及页表页回收仍有独立上限。外置页状态表在静态注册 arena 内原地初始化，不依赖 Rust Option 的全零表示，不在 EL1 栈上构造大型数组。实际 Vm、外置页状态、续执行、fork 快照、运行时对象和运输元数据都计入既有 KernelMetadata 账本。

详细容量、真实结构大小与限制见 [VM 容量说明](v0303-vm-capacity.md)；fork 与动态 PIE 见 [fork / 动态 PIE 说明](v0303-native-fork-dynamic-pie.md)；运行中代码页退役见 [JIT 退役说明](v0303-jit-page-retirement.md)。

## 独立的原生并发判定

`tools/fixtures/v0303-native-runtime-parallel.S` 的父、子线程通过真实 CLONE 产生，分别在两个 CPU 上进入同一受保护地址空间。父线程在用户态等子线程发布 ready；子线程不靠 syscall 主动配合 JIT 停止。双方执行同一段生成代码并观察返回值 42，原生 JIT 接着撤销执行权限、改写为 7、完成缓存与页表发布，然后双方必须都执行到 7。最后执行 clear_child_tid、退出和物理回收。

独立 case `runtime-parallel` 同时检查：

- 受保护 Linux 进程以成功码退出，VM 实际页与保留义务归零；
- 原生 runtime 记录真实 clone、子上下文进入和一次子对象回收；
- 两个真实 EL0 执行区间发生重叠，而非只把执行集合设置为两个 bit；
- 实际进入与返回 CPU 集合都是 `0xC`，并发上下文峰值为 2；
- JIT 两轮发布均完成，最终执行集合与发布 ACK 均是 `0xC`，不能用既有单 CPU 的 `0x4` 代替；
- 最终不存在未归还的 Context 借用。

`test_native_owner_parallel_ci.py` 只是判定器的负向校验：它拒绝单 CPU 回执、无真实重叠、残留借用、错误发布 ACK 和被截断的报告。`test_native_owner_group_custody.py` 使用真实宿主线程执行生产保管门，验证互斥元数据访问与独立 Context；它不证明真实 SGI、TLB 或 EL0 行为。

## 首轮候选本地验证（代码提交 `1bd64458`）

完整代码提交为 `1bd644581ad910f63970d27b392cfc2fcab2fa71`。以下测试和构建开始、结束时工作树均为干净状态；95 项宿主测试前后 3,286 个源输入的聚合 SHA-256 均为 `8cb5b04be652a21d7f074582eab70919955b04e6a92de0dfa38c23dad2ffeaf4`。

| 验证 | 实际结果 | 证据边界 |
|---|---|---|
| 17 个相关宿主套件 | 95 tests，全部 PASS | 包含真实保管/VM/runtime 方法与明确标注的硬件测试替身；不替代 Guest |
| Signed fork AArch64 release | 编译、链接 PASS；metadata 519,363 / 524,288 B | ELF `7054e01cfc6d5844ce40bdb0bf4904ca598abb8d93b134e2f815d23738e9991c` |
| VM + parallel + fork + JIT retirement 组合 release | 编译、链接 PASS；metadata 523,155 / 524,288 B | ELF `24cc6d266b2cffc4325633a4d67bcb92284e1bb3a8fa960f0e776a36994c8003` |
| Formatting / diff whitespace | PASS | 未更改测试判定或门禁预算 |
| 当时该代码提交的 Guest / Actions | NOT_RUN | 此表封存发布前的本地验证；发布后的实际结果见下文 |
| 正常 Chromium / content_shell | NOT_RUN | 本轮有限候选不能关闭此项 |

日志、构建身份、实测布局和旧失败均见[证据索引](evidence/v0303-group-capacity-20261210/index.json)。原始日志采用无损 gzip 保存。一次完整宿主复核曾因本地构建缓存耗尽磁盘而出错，保留为 `environment-no-space-failure`；清理本轮可重建缓存并复用既有目标目录后，在同一干净提交上完成上述 95 项全部通过的复核。该环境错误没有被标记为源码测试通过。

## 验证与范围

本地日志、链接大小及失败 Guest 报告记录在[本轮证据索引](evidence/v0303-group-capacity-20261210/index.json)。这些是开发期间不同源码快照的证据，不共同构成最终提交的精确源码验收。所有本地失败均保留。当前已观察到本地 QEMU 在 Linux 发布前触发既有启动预算门禁；同一宿主重放先前已在 Actions 通过的 `b2970e0` JIT artifact，也在同一 8 ms 启动门禁前失败。这只能说明当前宿主条件也影响旧 artifact，不能证明当前候选的原生功能通过。没有提高预算、删除失败判定或把未进入业务进程标记成 PASS。

本增量仍有明确结构边界。真实运行时仍是父上下文加一个同时存活的子槽；它不是普通 Chromium 所需的通用多进程表。扩大 sparse 页状态不等于已有对应数量的物理页，也不等于 Chromium 的 RSS/地址空间配置已合格。fork-VM 提供私有匿名页 eager-copy；COW、文件/共享/JIT 映射继承与任意映像 exec 仍未完成。动态模型 3 解析受保护的 PT_DYNAMIC 相对重定位闭包，仍不接纳外部 PT_INTERP/DT_NEEDED 动态运行时。JIT 页级 VA 保留阻断旧地址复用，但不证明所有 V8 栈、回调、GC 和 free-list 的不透明引用已经终结。

收尾源码审核还确认以下容量边界，后续不能只提高 manifest 的数字：

| 入口 | 当前限制 | 必须补足的结构 |
|---|---|---|
| `Group` / `native_runtime::State` | 总 Context 两槽；线程和独立进程共用唯一 child；child 不能继续创建后代 | 有代际的进程表、线程表、父子关系及原请求保管 |
| `PAGE_STATES` / fork `SNAPSHOT` | 各一个全局存储；独立 fork 从 Staged 到 Retired，尚无运行期重建 | 按地址空间分配并回收的共享元数据池及完整生命周期 |
| `owner_context` / `fixed_tables` | 注册限启动 staging；固定 child backing / ASID | 运行期注册、停止、精确 ACK、注销与安全复用 |
| `TableBudget<2>` | 固定父子账户；每个根的固定表成本必须计入 128 页总账 | 按真实 subject 登记、仍受组总额限制的页表账户 |
| sparse 页面 | 父 2,048 页、fork child 256 页 | fork 准入必须以 child 实际存储为限；不能宣称可复制整个 8 MiB 父 VM |
| `OpenDescriptions` | 存储与当前最大准入均为 32；全局 epoll 8、每 owner 2 | 区分每进程 FD、全局 OFD、在途引用和 backend 关闭义务 |

首轮 Actions 后的组合链接实测 KernelMetadata 为 522,547 / 524,288 字节，余 1,741 字节；仅一份 fork snapshot 已占 73,673 字节。下一阶段先将 sparse 元数据改为有预算、有代际、可回收的共享池，并以索引与续行游标控制扫描成本；随后拆开进程、线程、地址空间表以及运行期注册和复用。首个结构验收应包含三个同时存活的独立地址空间、child 再创建 child，以及退出后以新代际重复创建。通用 fork/COW 与 Chromium 进程树的容量验收依赖这些结构完成。

收尾另修复两项确定阻断：父根页表清理重新取得短 owner Activation；fault 已拥有停止门时，尚未获 VM 接受而排队的 Linux 请求不能阻止原 fault 继续。实际 owner 与 Group/VM 宿主回归均包含移除修复的负向变异，分别检测失去授权和两个请求互等。已经接受的 Linux VM 请求仍由 `pending_vm_stop` 排斥 fault，未放松停止门的归属规则。

容量候选的父进程带 live child 退出也已接入按调度轮次续行：保留父退出 Context、状态码和原请求，由 child 在自己的真实返回或后续 prepare 中处理退出，父进程等待真实 child terminal receipt 后才继续自身 VM 退休及 LinuxExit。父线程单独 `exit(93)` 且仍有共享线程时保持原有等待语义。这保留了当前候选的受控父子共同生命周期，不构成通用孤儿进程收养规则。强制 epoch 关闭与恢复 finalizer 的完整收费/WCET 证明仍待补足。

因此，这些候选不能关闭正常 Chromium/content_shell、完整 V8、完整 fork/COW 或正式 BrowserProfile 验收项。默认 profile、原生 syscall/wire schema、冻结资源行和正式 NOT_RUN 状态保持各自的原有依据；当前增量的可用范围必须以所选 feature、签名输入、实际构建和对应运行证据共同确定。

## 首轮 Actions 与修复

公开候选提交为 `062611dd383a933006eb44dd4257f306aba9d2dc`，tree 为
`0c02f4e670d893cba9be2772bd2f91a9f7d72472`，与本地 `75119320` 内容相同。
[Draft PR #298](https://github.com/cyllor/CyxiaOS/pull/298) 的首轮
[push 运行](https://github.com/cyllor/CyxiaOS/actions/runs/48523552549) 和
[PR 运行](https://github.com/cyllor/CyxiaOS/actions/runs/48523644907) 都保留原结果。
JIT、线程和运行时延续在两次运行通过；基础 fork 一次通过、另一次失败，不能
把单次成功表述为稳定通过。动态 provider 在 PR 运行真实执行通过；push 的两项
provider 则在下载锁定源代码时遇到 HTTP 503，没有执行 Guest。

实际失败与对应修复如下：

| 观测 | 修复及验证范围 |
|---|---|
| 两套扩容 Guest 在 Linux 发布前由 CPU0 PANIC_STOP | 精确 CI ELF 证明 Group/VM 按值构造超过固定启动栈；改为原位初始化。链接后的选定调用链降至 132,928 B，仍需新源码 Guest 验证 |
| 五个 epoll 跨 owner 图用例因全局槽仅 2 而 Mfile | OFD 存储与已存在的实际准入 32 对齐，将全局 epoll 恢复到 8；完整 POSIX 库测试 348 / 346 全部通过，联合 metadata 实测降低 608 B |
| PR 运行的 parallel、fork、provider 都记录 scheduler_lock_unavailable / custody_mask 8 | 私有 child 已有资源时保留原 construction，锁竞争不销毁它；真实 D02/预算拒绝仍终结。实际 D02 与调度器回归覆盖重试、去重、不可提前运行及撤销授权 |
| 跨核 wake 可发生在目标线程归还 Group 元数据之后、结算其 active Dispatch 之前 | 调度器此时合法返回 Busy，wake 保留原 pending、唤醒结果、睡眠或 join 义务，下轮再试；只有真正成功唤醒才清除睡眠或发布 join.ready，其余实际错误继续拒绝，不改变正在结算的 Dispatch |
| 只启用 parallel 的线程仍带有绑定 CPU2 的未使用独立 child 根，CPU3 退出清理会违反其原权限 | 精确 Created 回执到达后、线程仍 BLOCKED 时，由父 CPU2 清理该根并保全新线程 Context；准入 Retained/Rejected 不清根，允许后续独立进程 fallback，重放不会再次清理。此项是单独源码确认的缺陷，不归因于尚未取得故障现场的 push PANIC |
| push parallel 已有 CPU2/CPU3 真实重叠，随后 CPU3 PANIC_STOP | 不作成功判定。已有报告不能还原故障 PC；采集器追加既有异常 scratch 与终止记录，PANIC_STOP 立即判失败，等待下一次精确源码运行定位 |
| Chromium 来源摘要漂移、默认容量常量解析失配 | 重绑真实来源并补纳四个新增子模块，默认 profile 仍为 revision 1；保留 9 CANDIDATE / 29 UNBOUND 及正式 NOT_RUN |
| 旧 UART 日志末尾空行触发 diff 检查 | 原字节无损 gzip 保存，索引同时记录原始与压缩摘要；不删除失败证据 |

原始失败报告、串口、受保护二进制和单独的本地修复验证见
[首轮 Actions 证据](evidence/v0303-group-capacity-20261210/actions-062611dd/index.json)。
这些记录明确区分历史 Guest 失败、源码修改后的宿主测试和链接检查，不构成
最新源码的 Guest PASS，也不构成正常 Chromium 或完整动态运行时验收。

本轮修复封存前，Chromium 绑定、容量与 SDK 相关 190 项检查通过；采集器及
原生 CI 相关 101 项检查通过。实际 runtime 方法回归覆盖私有构造、准入拒绝、
审计暂停、完整线程 Context 和退休顺序；新增 8 个实际 Scheduler 用例验证
活动 Dispatch 的 Busy、精确结算、后续唤醒、sleep/join 义务及非 Busy 错误。
上述宿主结果均保留各自输入身份和明确的硬件测试接口范围。

最后组合链接的 ELF SHA-256 为
`0e010dd04fc79da804273b69522040d3f12b42be85bcda54e79d654477b27d9c`；
KernelMetadata 为 522,547 / 524,288 B，所选启动直接调用链为
132,928 / 262,144 B，构建前后源码和签名 catalog 摘要一致。四个 CPU 的
异常记录与正常 EL1 栈范围均依据此 ELF 验证。软件终止只采集同 CPU 正常栈
内至多 128 B 原始数据，不将上次异常 ELR 或栈字节自行解释为完整 backtrace。
这些仍是新一轮 Actions 前的链接与宿主结果，后续以远端精确提交的实际
Guest 结果继续判定。

## 第二轮 Actions 与退出、复制和校验修复

第二轮公开提交为 `c486ce3de453685d12f02146403ecee9e8440733`，tree 为
`36ee48365fcf7e6f697c0ece37bc3978a11cd860`，与本地 `ca513c71` 内容相同。
[push 运行](https://github.com/cyllor/CyxiaOS/actions/runs/48534758414) 与
[PR 运行](https://github.com/cyllor/CyxiaOS/actions/runs/48534765006) 均已完成。
development 四项、Linux process native、target SDK 以及 push/PR 两套
Chromium foundation 均通过；这不能替代下表中失败的执行端测试。

| 原生执行端 | push | PR |
|---|---|---|
| host-contracts | PASS | PASS |
| JIT、线程、continuation、基础 fork、静态 provider | PASS | PASS |
| runtime-parallel、runtime-fork-vm、jit-tombstone | FAIL | FAIL |
| 动态 provider | 启动期 SECURE_DEGRADED，未发布 Linux | PASS |

四个 push 失败的原始报告、串口、受保护报告、终止现场、精确 parallel ELF
及完成的 job 状态均在[第二轮 Actions 证据](evidence/v0303-group-capacity-20261210/actions-c486ce3d/index.json)。
相同提交的动态 provider 一次失败、一次通过仍保留为两个结果，没有归因为
已证实的宿主问题，也没有提高启动门禁。

### 终态父线程与晚到唤醒

parallel 的 CPU3 软件终止现场由同一 artifact 的精确 ELF 解释：ELF SHA-256
为 `7fe3bf16784b4cf5605ada88d2ea1e2b833b48adcf3eb13a0809a6fb51628fb2`，
捕获的 SP 为 `0xffffffc040953600`。依据 `fatal` / `stop_failed` 各自保存
16 字节的实际序言，样本 `SP+16` 的 LR 对应 `Group::wake` 中
`0xffffffc04049eefc` 的 fatal 调用。该定位使用精确保存布局，不把软件 ELR
或未经解释的整段栈字节当成完整 backtrace。

父 Linux 此时已经报告终态，原 custody 却到 `parallel::retire` 才关闭。
修复将父上下文三个终态返回位置统一为锁内 `Turn::complete`：在交出
`Exited` 和结算调度 Dispatch 前关闭新借用。`wake` 取得同一元数据 guard
后再次检查关闭状态，封住已经通过外层检查的晚到调用。child 自己退出不
关闭整组；已在途的 child Context 仍须真实返回、捕获停止、写 ACK 和归还。
父 retire 等待 outstanding 归零时不持元数据 guard，之后才清理资源。
真实 production 方法与 Scheduler/Custody 的宿主交错测试覆盖这些边界。
这处理退出期的二次 PANIC，不等于已经解释此前的状态 125。

### fork / exec 的复制游标与预算边界

fork-vm 的原始 D01 诊断为预留 `2,000,000 ns`、实际 `2,097,847 ns`，
随后保守关闭；现场尚无 child EL0 进入。修复把同一原请求拆为三个明确阶段：
建立私有 FD/Context 后让出；首次进入 `Copying`、保留真实停止义务后让出；
后续每轮固定页面复制最多检查两页。只读或未映射页也消耗检查额度，失败页
不提交游标，成功页只提交一次。预算、池大小和提前准入规则均未扩大。

源码复核同时发现，原复制循环把注册作用域返回的 `Retained` 也当成只读页
跳过。页分类现在在注册作用域内部产生布尔结果，作用域外层错误原样保留
请求和当前位置。相同规则也用于受限的同映像 exec，防止授权暂不可用时
漏掉应复制的页面。此变更没有扩展任意映像 exec 或动态运行时接纳范围。

宿主测试只能证明请求、FD、Context 和游标的保管及工作量边界；没有将超出
的 `97,847 ns` 精确归因于某一个函数，也不据此宣称新的 Guest 已满足 2 ms。

### 页表校验工作量

jit-tombstone 的历史 `LAST_VM_JIT_ERROR` 曾记录 stage 4 原生 RPC `Again(-13)`，
先前分析把该数值误标为 Auth；实际 `control_rpc_v1::Error::Auth` 是 `-1`，
不能将这份原生 RPC 诊断按 Linux errno 解释。
记录耗时为 `2,185,904 ns`，进入时剩余 deadline 为 `1,095,891 ns`。
第三轮复核纠正了先前将此记录当作终止点的推断：第二、三轮的完整报告均有
`begin_completed=1`、`last_completed_request=3`，说明 BeginWrite 随后完成，
实际失败发生在 mmap 之后的填页路径。该诊断不是清零的当前操作状态，不能
用它独立证明终止原因。原始记录保留；具体供给缺口及更正见下文第三轮章节。

一个独立、确定的低效路径已经移除：旧 `validate_tree` 对每个空 root/middle
槽反复查找完整稀疏节点数组。新实现先逐个登记节点执行原来的精确 key、
parent、Frame handle、描述符和 RO alias 检查，再比较 root 以及每个 middle
各自的非零链接数量。已认证的登记键是实际链接的子集，逐父表基数相等才能
通过，不能用不同父表之间的链接总数相互抵消。

实际 Tables/Ledger 差分用例中，空树 find 调用为 `256 -> 0`，三 middle、
四 leaf 树为 `1,792 -> 11`。旧实现的两个查找次数负对照如期失败，损坏树
拒绝对照仍通过。优化保留接受/拒绝集合，不保证一棵树有多种损坏时首个
错误类型的顺序相同，也没有新增全局 frame 唯一性或完整 frame 代际认证。
这些是算法和宿主结果，最新源码的 Guest 判定须另行记录。

### 第二轮修复的发布前检查

最终源码重绑后，Chromium 绑定、容量与 SDK 检查 190 项通过。Group 退出保管
为 2 Python / 10 Rust 通过；fork/exec 分段及原 caller custody 为
2 Python / 17 Rust 通过，六个逐项撤回修复的对照都检测到预期错误；页表
校验为 3 Python / 73 Rust 通过，旧算法另有两个查找次数对照按预期失败。
每份回执分别保留源摘要、实际执行的方法和测试替身边界。

最终组合 v8 AArch64 release 编译、链接成功，ELF SHA-256 为
`ba7a60a50446cbf693518e037ec7158d01e5063528f404d987bb890ad12b6392`。
KernelMetadata 实测仍为 `522,547 / 524,288 B`，VM 计量为 `397,001 B`；
所选启动直接调用链仍为 `132,928 / 262,144 B`。这不是完整中断/回调栈证明。
构建前后源码和 catalog 输入摘要相同；格式和 diff 空白检查通过。
完整记录见第二轮证据索引的 `local-fixes` 部分。上述结果只覆盖组件宿主
检查与构建，新提交的原生执行和正常 Chromium 状态仍须分别判定。

## 第三轮 Actions 与无效果拒绝、签名供给修复

第三轮公开提交为 `d6f050d9fe6673b893daa13d5f2d0d2976c0ef24`，tree 为
`c3c5d95a7df3e8c757b595d85128260b53d3ec10`，与本地 `caca78a7` 内容相同。
[push 运行](https://github.com/cyllor/CyxiaOS/actions/runs/48541468735) 和
[PR 运行](https://github.com/cyllor/CyxiaOS/actions/runs/48541483737) 的实际结果如下。

| 原生执行端 | push | PR |
|---|---|---|
| host-contracts | PASS | PASS |
| JIT、线程、continuation、基础 fork、动态 provider | PASS | PASS |
| runtime-parallel | FAIL，进程状态 125 | FAIL，进程状态 125 |
| runtime-fork-vm | FAIL，父程序 phase 8 / exit 8 | FAIL，父程序 phase 8 / exit 8 |
| jit-tombstone | FAIL，进程状态 125 | FAIL，进程状态 125 |
| 静态 provider | PASS | 锁定源下载 HTTP 503，未执行 Guest |

development、Linux process native、push/PR Chromium foundation 均通过。
target SDK 首次在 libunwind 锁定源下载处 HTTP 503 失败；同一源提交仅重试
该失败 job 后通过，包含实际 AArch64 adapter 编译和链接。首次失败 job
`149134455402` 与第二次成功 job `149136471868` 分别归档，不把前者改写为成功。
完整结果与原始现场见[第三轮 Actions 证据](evidence/v0303-group-capacity-20261210/actions-d6f050d9/index.json)。

### 已结束停止责任的拒绝结果

parallel 已不再重现此前退出期的 CPU3 PANIC。当前故障点是 fixture phase 10
预期得到 `EACCES` 的 mprotect：实际 JIT 首轮 BeginWrite、EndWrite 已完成，
`last_completed_request=6`、`pending_request=0`，发布 ACK 为 `0xC`。
Linux VM request 3 先等待实际另一执行 CPU 停止，因而被 Process 标记为
accepted；随后 JIT overlap 检查正确拒绝权限变化，原停止责任也已释放，
但旧包装层仍交付普通 `Err(Access)`，使 accepted-error 分支关闭进程。

修复为这一个新请求、尚无映射修改的拒绝增加内部 `Outcome::Refused`。
包装层只有在原请求的 mutation_resume 成功、pending unmap/protect 为空、
execution stop/stopping/frozen 责任均结束后才交付它；延迟仍使用原 key、
参数和完整 Context。Process 将明确的 Refused 恢复成用户 errno。
普通 accepted `Err` 继续关闭并保管资源，尤其不能把多批 protect 已修改
前批 PTE、后批失败的情况当作无效果拒绝。JIT 权限、重叠规则和 CPU 路由未变。

联合实际 wrapper、Process 和停止方法的宿主回归最终为 12 个 Python 测试、
56 个 Rust 正例通过，6 个撤回修复的负向对照命中。包括真实分批 protect
前批已提交、后批失败的 receipt 保留。一项旧 tombstone 内部断言从
`Err(Access)` 适配为 `Refused(Access)`，errno 和 guard 检查仍保留；首次
断言失败与定向复验均存档。这些结果不替代新提交的多核 Guest。

### 动态页状态容量与签名物理供给分别核对

从第三轮精确 artifact 取得并验签的 32 字节 task-services grant，实际为
`owned_pages=1`、`vm_pages=4`，SHA-256 为
`ad7f6ff0eeeea2ba30aa8578857bdbc2b9d000f11d9a64ad44ff5a4d4152f3f8`。
已有 sparse 元数据扩容没有改变该签名物理供给。

| 用例 | 实际需要 | 修复后的明确供给 |
|---|---|---|
| runtime-fork-vm | owned 1 + parent 2 + child 3，共 6 页 commitment | owned 1 / vm 5 |
| jit-tombstone | owned 1 + 同时触达的 10 个动态页，共 11 页 commitment | owned 1 / vm 10 |
| 其余原生用例与原 Linux fixture | 保持其原有用量和原有范围 | owned 1 / vm 4 |

fork-vm 本轮已完成私有复制，child 确实进入 EL0 并进行 pipe 读写；父程序在
wait4 结果断言失败。旧供给在 parent 2 + child 2 + owned 1 时已耗满，child
新增一页必被真实 preflight 拒绝。这是已证明的必要修复，但原报告没有保存
child 的具体退出码或 wait4 返回寄存器，因此不把推导的 fault 退出码写成
已观察事实，也不排除新 Guest 继续揭示别的问题。push 最后退出调度轮曾
超出 2 ms，而 PR 同一程序断言失败时仅用 1,094,161 ns，故不能再把该
最后一轮的超限作为两次共同根因。

供给只从工具内固定的 case 表选择，仍绑定确切配置和 ELF 并签名。独立
判定器重新验证 grant 的精确字节、Ed25519 签名、准备记录、run 记录及
内核嵌入内容；少供给、多供给、修改其他字段或错误签名均拒绝。
内核预算与准入规则没有扩大，这也不是正式 BrowserProfile 的容量授权。
实际 VmBudget/TableBudget/SparsePages 与原 usage/fork_usage/preflight
的边界回归在两种配置共 6 个 Rust 用例通过：旧供给拒绝第六页，新供给
允许第六页但仍拒绝第七页；尚未落页的 planned copy debt 继续收费。
三个移除收费或恢复旧供给的负向对照均检测到错误。

### 下载边界与发布前实测

锁定 C++ 源下载增加有限重试：只对接收任何 archive 内容前的 HTTP
502/503/504，最多三次、间隔 1/2 秒，使用同一 URL、同一 origin 规则。
部分响应、其他 HTTP/网络错误、归档大小及身份不匹配均不重试；固定 Git tree
和 materialized SHA-256 均通过后才发布缓存。已有缓存仍重新验证。
这处理实际观测到的临时源不可用，不降低来源身份检查。

本轮签名供给、fixture 与采集器 130 项检查通过；最终 Chromium 绑定、SDK
和容量检查 195 项通过。正式状态仍是 9 CANDIDATE / 29 UNBOUND，默认
profile revision 1 与正常 Chromium 的 NOT_RUN 均未变。
v9 单次 AArch64 组合 release 编译、链接成功，ELF SHA-256 为
`8c2be567a3e047e2b0f29cd1ac2bee067475dbace2b3e373f30759f6ee06c6ba`。
KernelMetadata 为 `522,547 / 524,288 B`，VM 为 `397,001 B`；选定启动直接
调用链为 `132,928 / 262,144 B`，仍不是完整中断栈证明。构建使用原有
runtime-thread 的 1/4 catalog，仅用于源码编译和链接布局测量；没有用它
声称新 fork 1/5 或 tombstone 1/10 供给已真实执行。

本轮源码、测试、签名工具和绑定文件各自的精确摘要及本地日志在第三轮证据
的 `local-fixes` 内。新提交的原生运行结果须继续独立记录。三个同时存活
的普通地址空间、运行期注册与代际复用、通用 COW、外部 loader/libc 闭包和
完整 V8 引用终结仍是后续结构工作，不能由上述有限用例的通过替代。


## 续接后的 wait4 责任修复与 v10 验证

本轮恢复 `6af99ac4` 检查点，在原 `8690ce65` 候选上完成 wait4/futex 暂时失败保管及非权威诊断的源码绑定。临时 Retained/EAGAIN 保持原等待、status 地址、futex key/bitset/deadline；真实状态写回成功前不 reap。永久错误和非终态 WNOHANG 语义保持。256 B 可选观测记录实际 child terminal、validation/copyout、wake 与用户寄存器交付，不能替代成功判定器。

135 个相关 Python 用例最终均已执行通过：首轮 134 PASS、1 项因 PATH 缺 cargo 未执行；该项补跑曾因构建缓存磁盘耗尽失败，迁移可再生缓存并使用已安装工具链后单独 PASS。原始环境失败与成功均保留。AArch64 组合 release 编译链接成功，ELF SHA-256 `67b1179b0856f9dcb7fc8a2a1a8b22bb956292ab00b545abf8b7866ebae16e10`，2,629,344 字节；KernelMetadata 实测 522,803 / 524,288 B，余 1,485 B；wait 诊断 ELF 符号实际 256 B。构建前后源码和签名 catalog 字节一致。

编译使用原 runtime-thread owned1/vm4 已验签 catalog，仅证明编译与布局。发布时新 Guest 尚未运行，不能据此解释旧 fork-vm exit8，亦不能关闭启动期 deadline 失败。九个 CANDIDATE、29 个 UNBOUND、default revision 1、原生成功判据及既有时间/容量硬上限保持。三进程 arena 仍为独立 WIP。完整记录见 [v10 证据](evidence/v0303-group-capacity-20261210/wait-custody-v10/index.json)。
