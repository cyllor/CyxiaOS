# R10 原生首故障独立只读复核

## 结论

**本轮首先失败于 CPU0 启动 Recovery 的 dynamic runtime qualification 批次结算，不能作为 R9 后期 CPU3 停滞的复现或修复证据。** 已发表的首个 containment 记录是 `Fault::Budget`，actor 0，实际 CPU 计费 **10,471,031 ns**，原有配额 **8,000,000 ns**，超出 **2,471,031 ns**。原始 trace 与精确构建的预付次序把它进一步限定在第七个资格校验批次；批次内的具体耗时来源尚未确认。

本复核只读取冻结源码和本轮证据，未改生产源码、未重跑目标、未执行远端写。此报告及 JSON 是分析产物，不是新增验收凭据。原始结果仍为 **FAIL**；QEMU 的退出码 0 表示宿主有序关闭，不表示 guest 通过。

证据入口：[run.json](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/guest/run.json)、[summary.json](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/summary.json)、[机器可读独立复核](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/INDEPENDENT_R10_FAILURE_REVIEW.json)。

## 源码与捕获身份

- 测试源码 commit：`8ea223ae9d74915aadf060a701a6c7b156a19afc`。
- 测试源码 tree：`6e903dc143ad0f72eafba391e81f6716cfa896ab`。
- 精确 `kernel.elf`：3,065,696 字节，SHA-256 `33d16d70f99604a2c13d7f2e6d9f3d35702034d063dfba4dcb9dde79ebc71872`。
- `source-inputs.json` 的实际 SHA-256 与 summary 一致：`32ae96b845713df379134f55f79c21da13b25778da4802b36e0982f35f04c7ea`。本复核涉及的 10 个源码文件均与此清单一致。
- `run.json` SHA-256 与 summary 的收据一致。JSON 附件保留逐文件摘要、原始字段、符号地址及 QMP 命令编号。

从精确 ELF 的已验证 `PT_LOAD` 独立解析了 11 个符号，包含下列 6 个新捕获及 CPU0 budget、startup wait、IRQ、block、fence。符号 VA/PA/extent、QMP 读取参数与实存文件长度均一致。六个新捕获合计 **12,088 字节**：

| 符号 | 物理地址 | 字节 | QMP id | 原始状态 |
| --- | --- | ---: | ---: | --- |
| `V0303_FILE_WORKER_OBSERVATION` | `0x40922400` | 256 | 63 | 全零；捕获成功 |
| `V020_SIGNED_BUSINESS_RETIRED` | `0x40807de8` | 8 | 64 | 全零；捕获成功 |
| `V020_SIGNED_FILE_OWNER_EVIDENCE` | `0x40a71620` | 72 | 65 | 全零；捕获成功 |
| `V020_SIGNED_FILE_READ_CUSTODY` | `0x40a712f0` | 32 | 66 | 全零；捕获成功 |
| `V020_G1_FILE_OWNER_BUDGET` | `0x40805000` | 9,280 | 67 | 全零；捕获成功 |
| `V020_G1_FILE_OWNER_WINDOWS` | `0x40807440` | 2,440 | 68 | 全零；捕获成功 |

[QMP 原始记录](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/guest/qmp.jsonl) 的序列为：`stop` id 55 获得 STOP 事件与成功回复，随后完成 `pmemsave`，`query-status` id 79 返回 `paused/running=false`，最后 id 80 执行 `info registers` 且 `cpu-index=3`。stop 后没有 `cont`。寄存器文件与 id 80 的返回字符串 UTF-8 字节逐字节一致，长度 **764 字节**，SHA-256 `4ee51f99c46ab92a9f0ecfa32d7aeff364baf56d5f61c41b1f6a74f2e6f944a0`。这些检查验证捕获链及符号对应关系，不扩大执行验收的范围。

## 七个 Recovery grant 的源序映射

[signed-build.jsonl](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/signed-build.jsonl) 的真实 build-script cfg 包括 `cyxia_startup_catalog`、`cyxia_lifecycle_package_signature`、`cyxia_business_package`、`cyxia_file_owner_package`、`cyxia_file_read_client`、`cyxia_business_task_services`；实际 feature 含 Linux、native-owner、dynamic-runtime trial。

[signed_resident.rs](sandbox:/workspace/scratch/dab3c6bfbb1d/CyxiaOS/kernel/src/arch/aarch64/production/signed_resident.rs) 的 `qualify_startup_packages` 首先为 lifecycle 调用一次 `prepay_signature()`；随后 [signed_business.rs](sandbox:/workspace/scratch/dab3c6bfbb1d/CyxiaOS/kernel/src/arch/aarch64/production/signed_business.rs) 的 `authorize` 在该 cfg 下依次另调用六次。`prepay_signature → prepay(true) → next_operation(separate=true)` 强制先结算原批次，再预付下一批次，不按消耗不足而合并批次。因此从 `begin_media()` 之后观察到的七个非零 grant，与源码次序一一对应。

[原始 CPU0 trace](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/guest/failure-cpu0-budget-trace.bin) 长 266,240 字节，精确源码布局为 22 个 u64 header、4,096 行 × 8 u64，末尾对齐填充。`media_start=31`，`media_finish=0`，`frame_start=1`，`frame_finish=26`；非零行连续为 **0–65**，其余行与尾部 padding 全零。

以下行号为 **从 0 开始的原始行索引**；偏移从文件开头算起，为 `22×8 + row×64`。grant 起点来自前一行 `sample_gap` 所写 cursor，CPU 计费用相邻结束样本的 PMU 差值重建。

| media 批次序号 | 原始行 | 文件字节偏移 | 依源码推断的批次 | CPU 计费 ns |
| ---: | ---: | ---: | --- | ---: |
| 1 | 35 | 2416 | 生命周期包 | 505,549 |
| 2 | 40 | 2736 | business 包摘要与签名资格校验 | 517,107 |
| 3 | 45 | 3056 | Linux 包摘要与签名资格校验 | 684,482 |
| 4 | 50 | 3376 | FILE owner 资格校验 | 2,889,405 |
| 5 | 55 | 3696 | FILE client 资格校验 | 1,713,515 |
| 6 | 60 | 4016 | task services 与 native-owner 资格校验 | 1,407,807 |
| 7 | 65 | 4336 | dynamic runtime bundle 资格校验及返回结算前工作 | 10,471,031 |

每个非零 grant 行均为 `scope=5`，即 Recovery class、没有 role slot/domain/返回事件，actor id/generation 为 0。第七批次的起止与配额为：

| 字段 | 原始值 |
| --- | ---: |
| 起始 gap 行 | 64 |
| 起始 CPU 样本 | 39,449,481 |
| 结束 CPU 样本 | 49,920,512 |
| CPU 差值 | 10,471,031 ns |
| 起始 wall | 1,348,900,624 ns |
| 结束 wall | 1,377,583,984 ns |
| wall 差值 | 28,683,360 ns |
| wall deadline | 1,398,900,624 ns |
| 保留 CPU 配额 | 8,000,000 ns |

该批次结束早于 deadline，且起止均在第 13 个 100 ms 对齐窗口。`Budget::settle_observing` 先完成计费和 trace 写入，再判 `receipt.actual_ns > reserved_ns`。这与 fence 的 `used=10471031`、`prepaid=8000000`、`last_accounted_wall_ns=1377583984` 完全一致，所以这里确实是 CPU 额度检查，不是这个批次的晚到窗口收费或 wall deadline 分支。fence 的末尾时间是最后已计费 cursor，不应改称另采样的故障发生时间。

**映射的限制：** header 的 magic/version/count 均为 0，整个 trace 尚未封口。66 行是从精确布局和原始非零前缀重建，不能作为 sealed accounting success 证明。以上阶段名不是 guest 写入的阶段码，而是实际 cfg、强制分批控制流、prefix 和 fence 的共同推断。批次累计包括预付返回、资格校验、结果/对象复制和结算取样前的有限调用返回工作；最后 `settle_checked` 在检查 `checked` 成败之前运行，因此无法证明 `qualify_dynamic` 已返回 `Ok`。

## 第七批次还能缩到哪里

[task_services.rs](sandbox:/workspace/scratch/dab3c6bfbb1d/CyxiaOS/kernel/src/arch/aarch64/production/signed_business/task_services.rs) 的 `Grant::qualify_dynamic` 调用 `startup_catalog::qualify_dynamic_runtime`，再检查固定 VM/fd/read/output envelope。[dynamic_runtime.rs](sandbox:/workspace/scratch/dab3c6bfbb1d/CyxiaOS/crates/kernel-core/src/security/dynamic_runtime.rs) 的 `verify_payload` 操作一个 **608 字节 manifest**，构造签名消息、调用 `VerifyingKey::from_bytes(...).and_then(verify_strict)`、计算 manifest SHA-256、检查三个对象记录及范围、复制证明对象。这里不会读取 FILE 内容，也不会重新哈希 loader/libc 容器字节，不会建立映射或发布 runnable task。

现有 trace 没有这些子段的时间戳或返回码，因而不能把 10.471031 ms 直接归因于 Ed25519、某条 manifest 检查或对象复制，也没有证据把它归为 PMU 错误或 IRQ 问题。计时依据是本轮固定 QEMU patch 的 per-vCPU TCG 执行区间宿主线程 CPU 时间；`timer::cpu_ns` 是该锁定后端的恒等转换，不是实体 A53 的硬件耗时测量。patch 在 `tcg_qemu_tb_exec` 外侧计起停，不能据此把区间外的翻译耗时或宿主等待算入本次 CPU 计费。

## CPU3 的停止位置及语义

[CPU3 寄存器](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/guest/failure-cpu-3-registers.txt)：PC `0xffffffc0404e1240`，LR `0xffffffc0404e11d4`，SP `0xffffffc040a1bf30`。精确 ELF 的 llvm-symbolizer 和反汇编均定位到 `signed_business::worker`。该构建没有 DWARF 行号；源码对应依靠函数符号、分支及指令序列：

- `0xffffffc0404e117c` 读取 EPOCH，零分支以 `STARTUP_POLL_NS = 100,000,000` 计算定时器期限。
- `0xffffffc0404e1224` 写 `CNTP_CVAL_EL0`，随后开 timer/IRQ。
- `0xffffffc0404e123c` 是 `wfi`。
- 保存的 PC `0xffffffc0404e1240` 是紧随其后的 `msr DAIFSet,#2`，之后关定时器、清 IDLE_ARMED、重新读取 EPOCH。

这对应**尚未拿到已发布业务 epoch 的启动 sleep**，不是运行后的 FILE worker retire/cleanup。WFI 期间 QEMU 也可能把 PC 保存在下一条指令，所以不能断言 WFI 已返回；寄存器 X20=0 只是先前分支读取值，不是暂停时对 EPOCH 的新读取。CPU0 fence 可能在这次 sleep 中已经关闭 epoch。单张暂停快照也不构成长期卡死证明。

新 first-stop、dynamic execution、FILE owner/custody/budget/windows 均未初始化，与这一位置相容。这里的“未初始化”仅描述**运行态和执行观测**；CPU0 的 dynamic bundle 启动资格校验已经尝试。空 first-stop 不证明 worker 永不 park，初始 `CLOSED + PUBLISHED=0` 本来就可直接 park 而没有运行后退休记录。

## Wait、IRQ 与 block 的约束

[startup wait raw](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/guest/failure-startup-wait-trace.bin) version 2，publication sequence 26 为偶数，wait count 13。最新 wait 从 wall 1,204,729,200 到 1,348,884,512 ns，CPU 仅 **34,999 ns**，IRQ 计数前后均 0，fault=0；这对应行 62→63，发生在第七 grant 的起始行 64 **之前**。最大 CPU wait 为第 10 次，387,351 ns。该累计 wall wait 不能加进后续 grant 的 10,471,031 ns CPU 差值，也不是已记录的本次拒绝原因。

[IRQ raw](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/guest/failure-irq-timing.bin) 的 CPU0 行 sequence=70、timer_samples=35、invalid=0；其最后完成 wall 为 **1,416,237,664 ns**，晚于 fence cursor。ack/handler 累计超限分别 1/9。它们没有逐 grant 绑定，且包含 fence 后活动，不能拿来解释第七 grant 的 CPU 超额。

[block raw](sandbox:/workspace/scratch/dab3c6bfbb1d/evidence/native-cpu3-observation-r10/trial/guest/failure-block-budget-observation.bin) 全零。其覆盖范围是 `drive_metered` transfer/flush 工作，明确不包括 attach 和 `finish_io` recovery；全零只能直接证明未记录到这些被观测工作。进一步结合上面的源码次序，本次失败批次在 `stage_with_policy` 之前，不能归因 FILE 数据传输、loader 读取或被观测的 block checkpoint 拒绝。不要泛化成对所有可能存储代码路径的完整执行证明。

## 下一步唯一优先子边界

**优先记录 `verify_payload` 中签名验证返回的那个边界**：在 `VerifyingKey::from_bytes(...).and_then(verify_strict)` 返回后，保留该结果和一次相同后端的 CPU/wall 观测，绑定当前原有 Recovery grant；成功和错误都保留原本传播行为。将它与现有 grant 起点和最终结算比较，可把“签名前序及验证”与“验证后的 manifest/三对象检查、复制、envelope 和返回工作”分开。只用这个边界仍不能声称隔离出了纯 Ed25519 时间，因为起点还包含签名前序。

这一建议是下一次诊断设计，不是本轮修改。不得为观察新增 `prepay`/预算 checkpoint、拆 grant、加额度、放宽 deadline 或重试。新增固定大小记录的计时扰动也必须如实列明。应在相同冻结基线和原有验收条件下先保存首故障，再按是否重现早期 qualification 超额或回到 R9 后期 CPU3 问题分支选择后续工作。

## 对父文档的复核

已只读核对 [v0303-cpu3-stop-diagnosis.md](sandbox:/workspace/scratch/dab3c6bfbb1d/CyxiaOS/docs/implementation/v0303-cpu3-stop-diagnosis.md) 的 R10 末节。其 grant 映射、未封口限制、CPU3 WFI 暂停语义、qualification 返回值未知及 R9 尚未复现的边界与本复核一致，**未发现需要阻断或纠正的表述**。
