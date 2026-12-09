# PR #285：Linux munmap 数据清理的有界继续执行

## 问题与证据范围

native run `48426992695` / job `148743139977` 在首次 munmap 的继续执行后，
以原 `2,000,000 ns` 调度预留结算出 `2,262,751 ns`，保守关闭为 `exit125`。
这条失败保留；它没有细分阶段计时，不能用后来的成功样本反推其单阶段成本。
启动媒体超时 run `48423736503` 也仍是独立开放问题。

随后诊断 run `48432338943` / job `148762002198` / artifact `16348165992`
在相同 2 ms 结算门下成功完成 fixture。其源树为
`081dfdbae93e48d2114b133450df5f7161c771b2`，首次请求 6 / fence 4 的
`advance_unmap` 观察区间为 `1,172,127 ns`，其中数据阶段增量 `259,954 ns`，
prune 阶段增量 `789,680 ns`。该区间不含首次 `unmap_owned` 的前置验证与 break，
也不含完整外层调度成本，**不能当作整轮 D01 计费**。原 72 字节诊断属于后续请求，
不能与首次请求的 320 字节记录直接作差。

本次修复消除源码可确认的同一轮数据回收与整棵页表校验/回收叠加。
它不声称已精确归因旧失败，也不凭一个页数上限声明单轮耗时必然小于 2 ms。
新提交的实际 Rust 用例和 native 预算结果仍须由 Actions 验证。

## 正常 Linux 路径的安全挂起点

`advance_unmap` 依据已有受保护的 `PendingUnmap.receipt.operation` 判断
`Operation::Linux(Munmap)`，并且只在 VM 未进入退休时采用以下边界。
不新增 feature，不改变默认关闭状态，不增大任何池、预算或 continuation 结构。

1. 保留原请求、范围、owner/root/ASID、原 CPU incarnation 集合、transition ticket
   与 execution fence。首次 syscall 与既有 Pending 的继续执行都调用同一个方法。
2. 原 ACK 与整批无效叶验证成功后，每轮最多完成一个数据状态行的
   `drop_page → transition.finish → states.remove`。不在引用释放与
   `cleanup_stage` 写入之间插入挂起点。
3. 只有确实移除了一行，才通过原 Busy/Again 映射返回 Pending。返回会退出 transition
   与 ledger guard。不存在剩余数据行时不会制造无进度 Pending。
4. 移除后的稀疏行本身就是已有的持久进度。下轮跳过它，不重新消费已完成 ticket，
   不重复释放 Mapping/Pin/独立预留。原有外部引用 Busy 继续使用原 cleanup stage。
5. 最后一个数据行完成的轮次也返回 Pending。下一轮才执行原样 `prune_empty`、backing
   收口与 finalize。`data_retired` 仍只在完整 prune 成功后置位。

`tables.rs` 和完整 `validate_tree` 均未修改，避免将每张表的清理拆成重复整树验证。
洞发布、`finish_execution_fence`、清除 Pending 与 completion receipt 保持原子收口段，
不在其中插入 Pending。全过程继续拒绝另一请求；同一请求的不同参数也仍被拒绝。
已完成请求重放不会移除后来复用该虚拟地址的新区域。

## Deadline、计费与作用域

正常 Linux 入口和重入透传调用方这次 dispatch 的绝对 deadline。该 deadline 已由
`signed_business` 从原 2 ms 预留中扣除已有退出余量和 setup CPU 成本，并受当前窗口
余量约束。VM 不自行生成新的 2 ms，不重置原 PMU `started`，不清零累计 credit，
不扣除诊断或挂起成本，也不修改 `settled`、`exit125` 或 fixture 判据。

新增到期检查位于 `advance_unmap` 入场、ACK 后、ledger 入场和整批验证后。
初次 `unmap_owned` 建单仍保留原 `try_metadata(deadline)` 入场检查、原 break/发布段
以及进入 `advance_unmap` 前的第一次 ACK；不把新检查描述为整个首次入口的全程截止
证明。检查是安全边界的入场控制，不是单个不可拆分回收单位的 WCET 证明。

原生 `Operation::Unmap` 继续使用原 drain 行为。`finish_owner_work` 内调用
`advance_unmap(None)` 之前已有 Linux Pending 排除，未获得 deadline 的 live Linux
误入会保守返回 Again。
`try_retire` 先进入 retiring 状态，再用 None 沿原预付恢复预算清理现存责任；
不将过期用户 deadline 带入退休，避免产生无法排空的恢复请求。

## 回归与可证实边界

`test_chromium_native_vm.py` 逐次从生产源码提取真实方法。其 process feature 保持
关闭，但受保护 Operation 的判断让新增分支在真实 VM 方法中实际执行，而非只测
scripted Process Vm。固定计数 seam 记录 ledger、页表、TLB 与 clock 的副作用，
真实页表/FrameMeta 的既有独立套件继续承担相应验证；host seam 不是原生执行证据。

新增直接状态用例覆盖：两页分别 Pending、最后一页后不提前 prune、原 owner/fence/
目标集合与 VA/receipt 保留、执行 CPU 改变不替换原目标、精确重放与拒绝新请求；
过期初次入场及继续执行不新增副作用；ACK 后到期保留数据责任；部分释放遇到外部
Share 时不重复释放；无数据直接完成；原生 drain 与退休排空不继承 Linux deadline。
已有 mapped-backing 外部 Pin Busy 用例保留，并区分第一轮仅完成第一页与第二轮实际
触及第二页后 Busy 的引用责任。

四个 harness-only 变异负例分别移除单页停止、重放 Mapping 释放、忽略续跑 deadline，
以及制造无进度 Pending。每个负例必须实际执行对应 Rust 用例并命中指定状态断言，
编译失败或静态锚点匹配均不能代替负例结果。通用成功用例的 helper 也强制每次
Pending 恰好少一行并保留 owner/fence/targets/VA/receipt，不能吞掉任意 Busy 或空转。

本地未安装 Rust 工具链，不能声明这些 Rust 用例已运行。Python 提取、摘要绑定与
fixture 规则检查只验证相应层次；最终接受仍需要本提交的 host/native Actions，
保留原预算、原报告与所有历史失败事实。
