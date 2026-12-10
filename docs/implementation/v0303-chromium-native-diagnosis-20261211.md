# Chromium 原生运行故障诊断（2026-12-11）

## 当前结论与范围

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
