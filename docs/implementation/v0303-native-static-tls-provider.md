# V0.30.3 有界静态 TLS 与真实 C++ Owner provider

日期：2026-12-10。设计依据为同版 `browser-lac-candidate-integration-r2` 的 SAD、F01、F03、F13 与 Browser LAC。此增量保持 `v0303-native-owner-trial` 显式启用和独立签名资格，未修改冻结的 BrowserProfile、TestRegistry 或 G0–G5 验收结论。

## 实际接线

新增 native-owner manifest 执行模型 `STATIC_TLS_RELATIVE = 2`。选择字段原本就是该独立候选 manifest 的执行模型字段；其值和完整 ELF 摘要一起受独立签名保护。原模型 `STATIC_SELF_CONTAINED = 1`、普通签名 ELF 解析入口、原生 syscall 与 reserved 空间均保持原语义。把旧签名的模型字段直接改成 2 会失败，普通路径仍拒绝 `PT_TLS`。

生产解析和加载代码位于 `crates/kernel-core/src/control_plane/pie_image_v0199/native_static.rs`。启动资格、首次进程装载、非 fork 子映像恢复和 self-exec 都使用同一个经过验证的解析结果，不重新接收用户提供的重定位表或运行时资格。

| 机制 | 本增量实际实现 | 明确界限 |
|---|---|---|
| 静态 TLS | 单个只读 `PT_TLS` 模板；初始化字节绑定实际非执行 LOAD；16 字节 TCB，按模板对齐复制初始化数据，其余页清零 | 每上下文保留一个 4 KiB 栈底页；模板加 TCB 必须装得下；无 DTV 或动态 TLS |
| 初始线程 | ELF 资格完成后装载模板，`TPIDR_EL0` 指向该线程私有预留页；参数栈避开该页 | 使用 AArch64 local-exec/initial-exec 的固定 TCB 布局 |
| clone | 现有 `CLONE_SETTLS` 把调用者准备的独立 TLS 块地址写入真实子上下文；测试检查父子 cookie 互不覆盖 | 没有承诺在内核实现 libc 的线程分配器 |
| fork / 非 fork 子启动 | fork 保留复制的父栈和 TP；非 fork 从已验证模板初始化自己的栈底页 | 仍是相同固定签名映像；动态 VM/COW 不因此接通 |
| self-exec | 有界恢复映像页和 RELA，重新清零并初始化 TLS，最后提交新的 TP、参数栈与保护会话 | 仍限定 `/proc/self/exe`；任意映像 exec 未实现 |
| 静态 RELA | 最多 64 个节头、一个已签名的分配型 `SHT_RELA` 表、最多 128 条 `R_AARCH64_RELATIVE`；实际装载基址参与计算 | 仅 symbol=0，8 字节对齐且不重复的可写目标，addend 必须映射；无符号查找 |

`.tbss` 是每线程单独清零的区域，不要求整个 TLS 内存范围同时存在普通 LOAD 别名；文件模板仍必须与 LOAD 的文件映射完全相符。每页 exec 恢复重新读取不可变签名 ELF，并按相同基址应用已经验证的 RELA。

以下输入继续直接拒绝：`PT_INTERP`、`PT_DYNAMIC`、符号重定位、隐式或压缩重定位、非空 init/fini/preinit 数组，以及写入 TLS 模板范围的 RELA。最后一项防止只修复普通映像的指针值、却漏修每线程 TLS 副本。完整 loader/libc/libc++ 闭包和动态 RuntimeBundle 尚未贯通。

## 真实 provider 原生用例

`tools/native_owner_provider_fixture.py` 链接仓库中未经替换的 `ports/chromium/native/native_owner.cc`、`runtime_bridge.cc`，并保留其真实虚表、TLS 与 AArch64 `svc #0` 传输。使用固定 SDK 的 Clang、目标 sysroot 和固定 libc++ 头；不链接宿主运行库。有限用例的 memcpy/memmove/memset/memcmp/memchr 是实际实现，意外 heap deleting destructor、纯虚调用或 abort 会退出失败。

该二进制包含两个 LOAD 和一个 TLS 头，TLS 文件数据 8 字节、TLS 内存 56 字节，真实 RELATIVE 重定位 17 条。具体 ELF 大小、摘要和实际链接器由每次编译 receipt 记录：初次固定 SDK lld 产物为 18,144 字节，原生 CI 使用固定 Rust lld 的初次产物为 18,120 字节，二者分别保留自己的证据。编译时和编译后重验 SDK、libc++ 源树及固定仓库输入；独立 `contract(raw)` 可在没有安装 SDK 的环境重新检查 ELF 和全部 30 个仓库输入摘要。

用例只在以下动作全部成功后退出 0：

1. 初始线程读取真实 TP，检查初始化 TLS cookie 和零填充。
2. 用 `CLONE_SETTLS` 启动真实子线程，子线程读取自己的 TP、调用真实 RuntimeOwner，并修改自己的 TLS；父线程确认独立 cookie 与 clear-child-tid。
3. 执行 `/proc/self/exe`，检查 TLS 初始化值、零填充和普通 BSS 已重建。
4. 经真实 provider 查询并进入当前保护会话，调用 Memory 分配 RW/NX 匿名页。
5. 经 BeginWrite/RegisterObject/EndWrite 发布实际返回 42 的 AArch64 代码，并实际调用。
6. 再次 BeginWrite，将代码改为返回 7，EndWrite 后再次调用，并检查 TLS 内容仍正确。

这证明对象是实际强 C++ provider，而非模拟 transport；是否已经在 Guest 成功执行，必须由本轮原生 case 的保护进程退出报告、Runtime 报告和 JIT 报告一起判定。交叉编译与宿主生产解析器检查不构成 Guest 执行证据。它也不等于正常 V8 JIT 或 Chromium `content_shell` 执行。

### 用例预先确定的报告约束

| 报告 | 由源代码确定的条件 |
|---|---|
| 保护 Linux 进程 | 最终 exit=0、state=4；syscalls=1（最终父退出）；内部 request_id=2（clone 和 Memory 各一次）；faults 至少 1（匿名代码页首次写入，Busy 重试可增加）；最终 VM 页和预留为零 |
| Runtime | launches=0、clones=1、execs=1、retired_children=1、clear_tid_stores=1；子 EL0 进入至少 2 次；无 pipe 字节；身份拒绝为零；最终引用和等待为零 |
| futex | 子线程先结束时 waits/woken=0/0；父线程先等待时为 1/1。两种源代码允许的调度次序组成有限集合 |
| JIT | Begin/End 各 2、Register=1、cache clean=2、PTE breaks=3、内容代际=2、最后请求=10；无未决请求、未决退休或显式引用，完整进程退休后物理回收 |

exec 后 provider 请求号依次为 Query 1、ExpectedRuntimeIdentity 内部 Query 2、EnterProcess 内部 Query 3 与 Enter 4、Memory 5、Begin 6、Register 7、End 8、Begin 9、End 10。exec 前子线程的 Query 属于旧会话；受保护 exec 提交重置该会话序列，内部 VM 请求分配器保持单调。

## 本轮原生执行结果：b2970e0

代码提交 `b2970e0b792504e609bb9fe345ce7f5fd34ea796` 在
[Native owner Actions 48482044448](https://github.com/cyllor/CyxiaOS/actions/runs/48482044448)
的 provider job `148931755583` 通过。原始 artifact 为 `16371340861`，
SHA-256 为 `1b388bff3667f5d90c9ccfbfe5c9e8edd744bb072d9a72dd563320908cd1a05c`。
完整结果及原始报告索引见
[b2970e0-ci.json](evidence/native-owner-continuations-ci/b2970e0-ci.json)。

独立复核重新检查了实际 ELF、签名目录、内核嵌入、编译后调用契约、3,269 项源码
摘要与 SDK/C++ 源树。应用 ELF 为 18,120 字节，SHA-256 为
`4bbddc777e95d19bcc8e43844819673e05601604e49d13f6ecc57a777ebc557a`，与前次
失败的 `44970ef` 用例相同；没有替换 provider、加入 clone 重试或放宽判据。

原始受保护报告给出 exit=0、state=4、request=2、faults=1，最终 VM 活页和预留为零。
Runtime 报告给出 clone=1、exec=1、child_entries=2、futex waits/woken=1/1、
clear_child_tid=1、retired_children=1，最终 OFD 引用和等待项为零。结合固定程序
控制流，这次真实执行已走过初始化/零填充 TLS、父子 TLS 隔离、同映像 exec 重建、
强 provider 虚调用及两轮返回值检查。

JIT 报告给出 Begin/End 各 2、cache clean=2、PTE breaks=3、内容代际=2、最后
完成请求=10，最终未决请求和显式引用为零、物理退休完成。execution_seen_mask
和 publication_ack_mask 均为 `0x4`，仍只有 CPU2；live-object retire_complete
为 0。保留的旧 metadata_gate `Again=-13` 是非权威历史观察，不能覆盖最终完成。

该结果证明有限静态程序中 provider 的目标接线已经执行。PT_INTERP/PT_DYNAMIC、
完整 libc/libc++ 动态闭包、正常 V8 和多进程 content_shell 仍未运行，正式 gate 不提升。

## 初次原生诊断与失败保留

本地源码 `bdd7c92` 的首轮 provider Guest 已执行并退出失败 13；保护报告记录内部请求 1、faults=0，Runtime 记录 clone 构造计数 1、子 EL0 进入 0、clear_tid=0、exec=0。该结果没有进入 JIT，不能归为 provider 或动态闭包通过。原始失败目录及当次 ELF、签名输入、内核摘要由本轮原生证据保留。

旧失败码 13 合并了 clone 非正返回和父 TID 不匹配，无法据此单独证明根因。后续 fixture 把负 errno 1..63 编成退出码 65..127（`EAGAIN` 为 75），意外零返回仍为 13，父 TID 不匹配为 18；成功条件与原生成功报告约束均未放宽，没有增加盲目重试。clone admission 的锁忙、明确无效果拒绝和已受理保管状态须分别核对。

第二轮本地诊断在进入 Linux 进程前发生启动媒体恢复拒绝与 `COORD_OVERRUN`，进入 `SECURE_DEGRADED`，未产生新的 clone errno 证据。同轮 continuation 诊断也在启动阶段失败。独立复核确认实际触发的是 CPU0 协调预算检查，而非 Recovery 的 50 ms deadline；串口 b 是结束时刻，不是持续耗时。continuation 单段 CPU 差值 2,454,117 ns 已超过内核协调的每窗口 2 ms 额度；provider 单段 1,954,458 ns 需结合两个端点窗口的既有支出才能判断具体累计上界，现有记录没有保存该预算 trace，不能归因为主机抖动。这些启动失败与首轮的 clone 检查失败分别保留；没有据此修改 clone 语义、增加重试次数或放宽 Guest 成功门限，后续结果须由干净 runner 的本轮完整 case 产生。

独立源码审查随后确认并修复了 admission 的另一个保管边界：已有 pending 请求、admission 完成责任或 receipt 时，再遇调度器锁忙必须继续保管同一责任；只有首次、明确无效果的锁忙才返回原 `EAGAIN`。6 个实际方法测试分别覆盖首次无效果拒绝、已有责任保管和后续推进。此修复不构成首轮失败根因的运行证明，也没有引入 fixture 重试。

## 本地行为验证与边界

- 生产 Rust 静态 TLS/RELA 行为测试：7 项通过，包含初始化/零填充、独立存储、exec 复位、两种实际基址、每页重建与不支持输入拒绝。
- 独立签名 native-owner 资格测试：6 项通过，包含模型字段签名替换拒绝和旧路径 TLS 拒绝。
- Python 签名输入与模型资格测试：旧 6 项和新增 7 项共 13 项通过。
- 实际 C++ provider ELF 已交叉链接；`validate_native_owner_image` 使用生产 Rust 解析器在两个 ASLR 基址装载，并逐页核对恢复结果与 TLS 初始化。
- 新增原生执行 case 已取得上节所列 `b2970e0` 的独立 Guest 结果；本地行为测试与目标结果分别记录。
- 正常 V8 JIT、动态 RuntimeBundle、正常多进程 `content_shell` 仍为 `NOT_RUN`，完整动态运行时仍未实现。

## 派生源绑定

`tools/chromium_va_layout.py` 的精确引用集由 46 项扩至 80 项，覆盖实际 loader、资格、Runtime/JIT/stop 执行模块，以及 `OpenDescriptions`、`Process`、`Pipes` 的内嵌类型和容量定义。父模块源码和 `size_of` 表达式未改变时，子模块仍可改变实际元数据布局，因此必须独立绑定。

`sandbox_profiles.json` 的每项历史 `drift_reason` 保留并追加本次重绑说明；其摘要继续经 `upstream.lock.json` 和 `profile_binding_candidates.json` 形成完整派生链。此处上调的是宿主 JSON 证据列表长度上限，不是内核运行容量。`native_ready=false`、`target_runtime=NOT_RUN`、候选分类和正式 gates 不因绑定刷新而提升。
