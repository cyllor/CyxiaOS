# F02-05：原生 PRIVATE futex 队列迁移

审核基线：`4cbf7c5a946ab036a4cd0b1545e7dace2f9e500d`。本项补齐融合设计 F02 Linux 同步语义中的有界 `FUTEX_REQUEUE_PRIVATE` 与 `FUTEX_CMP_REQUEUE_PRIVATE`。完整 F02-05 继续 OPEN：本项不覆盖通用 fork/vfork、其他可信映像或活跃同组线程的 exec、共享 futex、PI requeue、robust owner-death 与完整动态 L2 运行链。

## 实现和所有权

真实 `runtime_futex` 分派器接受非 PI PRIVATE 命令 3/4。先验证操作、非负有符号计数、源与目标地址的四字节对齐及可读映射，然后在 CMP 模式下读取并比较源值；任何前置失败均发生在首次唤醒或迁移之前。第四参数按重排数量解释，不把它当超时指针。比较不等返回 `-EAGAIN`，成功返回实际唤醒数与迁移数之和。

队列操作保持在原 Group metadata owner 内：先使用原 `runtime_wake_futex` 唤醒，再有限扫描原固定 Context 槽位，迁移尚未提交回复且 full key 匹配的等待。每个等待继续携带原 bitset 和绝对 deadline；目标地址与目标物理页/FrameMeta 代际一同更新。不会重新登记第二个等待、改变原预算或分配新队列。arena 路径还检查 Context incarnation 与 live 关系，已经提交的终态不会被迁移。

WAIT 与 CMP 的源值读取使用同一受保护标量入口：在现有软件 PAN copy window 内保持实际 Fragment pin，通过单次 AArch64 `LDAR` 读取对齐 u32，避免多个字节读取产生撕裂，也不为不可信并发用户内存建立 Rust 独占引用。窗口只读，不要求用户 futex 页可写。Group owner 串行化比较/入队与其他 wake/requeue 队列提交；EL0 对值的并发写仍可进行，并在单次读取点观察。完整 key 在消费非 Copy Fragment 之前保存，pin 完成后无用户指针逃逸。

地址释放或重映射继续由原等待完成路径检查完整物理代际，不能用新的同地址 key 唤醒旧等待。信号取消与超时终态继续使用原 publish/resume 协议；不增加旁路完成或未知效果重放。

非 PI requeue 的计数、返回值与可读 key 语义核对 Linux v6.12 原始实现：

- <https://github.com/torvalds/linux/blob/v6.12/kernel/futex/requeue.c>
- <https://github.com/torvalds/linux/blob/v6.12/kernel/futex/syscalls.c>

## 验证边界

测试提取实际 native decoder、queue commit、等待完成与标量读取包装，时钟、内存映射和主机上的单条 AArch64 指令替代均显式标记。固定槽位与 arena 两种配置各运行十项行为：计数与唤醒、CMP 无效果拒绝、deadline/bitset、所有前置失败、跨 root/代际隔离、已提交回复、目标重映射、只读字与实际 WAIT 读取，以及 arena 无效 Context。三个 mutation 控制分别删除 CMP、丢弃 deadline 或只返回唤醒数，均必须由原断言拒绝。

原信号重启十二项实际函数测试和编译后的 thread signal 夹具契约保持。原生 thread 夹具在原十四阶段内要求先观察 CMP 不匹配、再把真实父等待迁移到第二个 futex；原地址 wake 必须返回 0，目标地址 wake 必须返回 1。精确 syscall 指令序列已随两个新调用更新，成功或错误判断没有移除。

首次 arena AArch64 typecheck 捕获了新代码在 pin 消费 Fragment 后再读取它的所有权错误。修复为先保存 full key，同时去除 host seam 的 Copy/Clone 假设；原失败日志和更正后的真实 AArch64 PASS 均保留。这不是可忽略的 host 报告差异。

完整组合测试、固定源身份和 Guest 结果如下；不声明 Guest futex、EL0 时序或 L2 验收通过。

## 固定源码与实际 Guest 结果

最终组合158个Python方法通过，其中新队列测试在fixed/arena各执行10项真实函数行为，新增信号/超时/映射组合执行6项真实函数行为；不把这些内嵌Rust用例与Python方法相加。新增6个定向变异与原重启3个变异均按预期拒绝。原source-binding冻结状态保持，真实AArch64 arena typecheck和格式检查通过。

受测干净提交 `851cfcf54c11d1b6bc82e9b26ec416e2d4a60fb6`（tree `a4e92bb27538b14c0909890996908821cd916178`）完成真实未签名/签名release构建后启动QEMU。该次已到达 `V020_SIGNED_BUSINESS_READY a=1 b=14 c=0` 及resident角色运行，随后报 `PANIC_STOP g=1 o=2 a=f u=0`。保护终态诊断记录CPU2、reason `0x53420001`，捕获phase为 `before_linux_retirement`；admission/wait观测未记录可验证工作。

本次结果是 **Guest FAIL，futex运行语义未建立**。它与旧startup Recovery超限是不同的已观察失败类别，不能在根因尚未确定时归为同根，也不能仅凭worker终态ELR认为已执行futex。精确ELF与原栈正在用于独立entry路径诊断；本项没有通过重复运行挑选成功样本。

`evidence/f02-05-futex-requeue-20261214/` 保留原始RED/GREEN、编译/调用配置错误、更正结果、生成测试源码、native输入与编译器记录、实际kernel.elf、串口、终态寄存器/栈、预算trace和QMP记录。两个可重建512MiB测试磁盘不重复放入Git，逐个路径、大小、SHA-256与排除理由在validation中记录，准备源和manifest保留。checkpoint bundle用于恢复实际受测提交；最终说明/证据追加不改变该次源身份。

## 发布分支组合

在 `84b29337b4dd4bb91e1a57afbbc5094f13a6c43f` 之后组合本项，保留完整D02收费与已确认线程回收，重新生成两份生产源的绑定链。166个Python方法、真实AArch64 arena typecheck、格式门通过；82个native-owner CI模块均存在。新的两类futex实际函数测试与对应path filters已纳入同一CI门。日志与源码散列见 `integration.json` 和三个 `f02-05-futex-publish-*.log.gz`。此组合未重跑Guest，前述固定851cfcf原生失败依然有效，不提升L2或整个F02-05判定。
