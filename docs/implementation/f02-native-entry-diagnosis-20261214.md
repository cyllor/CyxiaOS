# F02 原生 entry 终态定位输入

这是单次可证伪诊断和原始证据，不是功能修复或验收通过证明。

## 原始失败

固定原始源码 `851cfcf54c11d1b6bc82e9b26ec416e2d4a60fb6`，tree
`a4e92bb27538b14c0909890996908821cd916178`。原始 runtime-thread 的 unsigned /
signed 构建通过，Guest 在 BUSINESS_READY 14 之后由 CPU2 发起 PANIC_STOP，reason
`0x53420001`。原始 signed ELF SHA-256 为
`6a737a20ff616df01c0306ee4b963811fa19d767d290abffd9e09a391afdb1bd`。

该 ELF 中终态记录的 ELR `0xffffffc0404c14d8` 是 worker 定时等待的 WFI 返回指令，
不能用作主动 fatal 的调用位置。128 字节保留栈在偏移 16 处为
`0xffffffc040475eec`，对应 enter_tracked 公共错误尾部对 fatal 的 BL 返回地址。
该尾部由大量不同的校验分支共享，现有记录不足以唯一恢复失败 guard。
业务 admission/wait 观测未记录，不能由此宣称已经执行 futex。

## 诊断约束

仅将 enter_tracked 及其原 observe_owner_enter 返回错误按阶段编码到现有终态
reason 字。无新增静态缓冲、采样或时钟读取；原 Group 方法仍把原 SvcError 返回
其既有调用者。Busy 继续原来不进入 EL0 的返回路径；其它错误仍执行原终态停止。
保留 CPU 实际计费、原输入 profile、8ms / 2ms 等预算门及所有接受判据。
新增的失败路径指令也在原运行计量范围内，reason 不具有授权或完成证明作用。

reason 编码为 `0x53450000 | (phase << 8) | error`。error 为 0 表示本地不变量；
1..8 依次为 Invalid、Unauthorized、Stale、Conflict、Capacity、Busy、Unknown、Exhausted。
阶段和错误由 `tools/decode_native_entry_fault.py` 机械解码；未识别值拒绝解码。

阶段 1..6 是 EL0 进入前 CPU、窗口、旧 root、表证明、邮箱校验；17..22 是
Group 授权、JIT 投影、Context 身份、Binding 身份、VM 投影、VM execution 登记。
阶段 7..11 是返回后的邮箱、Context、root/ASID、owner stopped、stop ACK。

新 Guest 只用于区分这几条真实错误链。即使诊断 Guest 再次在 startup 预算门失败，
也不把它视为 entry 分支结果，不无改动重复运行以挑选成功样本。

## 实际结果与证据

受测源码为 `71c5aedb653507a219cce48b9e6c4f6ec016e5ea`。唯一一次完整
unsigned / sign / signed / Guest 运行中，两次 AArch64 release 构建通过；Guest
在业务 READY 前因原 Coordination 2,931,055ns 超过 2ms 而 SECURE_DEGRADED。
全部 CPU 终态 reason 未记录，没有任何 entry 分支诊断结果。此项仍不能确定
原 CPU2 fatal 的具体 guard，且不改变原 futex 功能验收 FAIL。

现有 startup wait 记录拆分为 9,882 + 775,507 + 1,331,487 + 803,545 + 8,188
以及 2,446 = 2,931,055ns。各分段包含其原 PMCCNTR 端点开销，不能把某段独占
归因单一硬件指令。最后 Recovery 为 4,504,904ns，没有超过原 8ms。

`evidence/f02-native-entry-diagnosis-20261214/` 保留原 851cfcf 和新 71c5aed
两套真实 ELF（gzip）、完整 raw 终态/栈/预算记录、UART、构建日志、源码清单、
工具和输入绑定、实际反汇编与受测源码 patch。未保存 512MiB 可再生 seed/raw
磁盘镜像；prepare 的原摘要与输入文件均保留，失败不作磁盘状态通过证明。
manifest 的每项散列和 ELF 解压散列由 verify.py 复核；它只验证材料完整性。

编码的 153 个合成 phase/error 组合及四个未知/其它 namespace 值拒绝检查通过，
格式门通过。首次格式命令漏加工具链 PATH，报 no such command: fmt；补齐
环境后完成，未把环境失败算作产品行为测试。

主机 page-table 夹具首次提取缺少新的 `entry_fault` 和 diagnosed 方法，编译失败；
原始失败日志保留。同步实际函数提取与负控锚点后，五个针对性 Python 方法通过，
覆盖实际 table/ledger/entry 控制流、原 Busy 重试、全部非 Busy 注册错误的原始
终态编码，以及保留的缺少 owner hook、伪造 CPU0 捕获等七个负向变体。负向
变体必须由执行时断言失败，不能以编译失败代替。主机的 timer、EL0 和硬件
捕获仍是明确夹具接缝；这些结果不提升原生验收等级。

最终交付在受测 checkpoint 之后仅补齐上述测试夹具、说明及证据，原生生产代码
未改变。材料中的受测 SHA 仍指向 `71c5aed`，不将交付提交或后续组合提交称为
本次已执行 Guest 的源码。

## 公开分支组合

在 `a1f6c3f4`（含 arena 已确认历史和 PRIVATE futex）后组合本项，并刷新实际源码绑定。60 个 Python 方法、AArch64 arena release typecheck、格式门通过；原证据完整性校验通过。组合提交没有追加 Guest；本项保留诊断性质，原生具体失败原因和验收继续 OPEN。日志位于本项 evidence 的 `integration/`。
