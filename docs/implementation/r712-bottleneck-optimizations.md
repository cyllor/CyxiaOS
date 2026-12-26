# V0.4 六项瓶颈优化与复核

2026-12-26 · R7.12 · AArch64 签名业务 · CyxOpt

**当前状态**　本文的 B1–B6 数据采自角色跨核交接之前。新增的六项跨核改动、适用配置及停止回读单独列在[角色跨核交接验证](r712-role-handoff.md)。

## 变更边界

| 项 | 原因和处理方式 | 判据与残余风险 |
|---|---|---|
| B1 启动恢复 | `scratch_blk.rs` 经 `driver-virtio/src/block/batched.rs` 在已完成、尚未 ACK 的 DMA 槽中扫描。核对设备、代次、操作、长度和状态，每 256 字节检查预算，拒绝时保留恢复责任。用仍在途的兄弟半块判断整块完成，移除会被长乱序覆盖的历史环。 | 空日志尾区 4090 块共 8180 次 2048 字节传输，省去向栈复制的 16,752,640 字节。仍读全量介质。乱序 40 块用例由 39 修正到 40。未调整 8 ms CPU、50 ms 墙钟、3.5 ms 余量和 100 ms 账窗。跨窗等待及宿主抢占仍可导致越期。 |
| B2 CPU0 普通派发 | `production/signed_resident.rs` 在角色和受保护工作后允许固定 GENERAL 根在诊断帧积压时尝试派发。每角色窗最多 4 次额外探测，失败也计数。协调消耗达到限额一半后停止，受阻时最早已有唤醒优先，附加重试按 2 ms 安排。 | 宿主积压模型原为 0 次派发，现为 3 次派发、1 次抢门失败。未改变抢门、计费、休眠、退出、实时及迁核条件。四次是开销上限，不能保证四次成功。需继续观察诊断排空及角色切换。 |
| B3 签名窗口 | `window_owner.rs` 通过当前证书及时钟检查后调用 `resume_shared_window`。只迁移完整、非活动、无保管责任的承诺。保留旧消耗、缺口、跨窗扣减和 RT 截止时间。 | 仅作用于选配的 `v040-signed-window`。100 ms 周期反例在 111 和 150 ms 仍拒绝，200.002 和 205 ms 恢复。百万窗跨度仍只做一次固定规模扫描。未给漏窗补发供给，持续错过有效时段仍拒绝。 |
| B4 停止回执 | `signed_business.rs` 在定时器布防后读取 COMPLETE，最多用两次 WFE 接收已有 SEV，随后按原 WFI 等待。仍由原核领取并解除屏障。 | 等待模型中提前完成省去一次 WFI 和一次定时器中断。APPLIED 不能领取，无关事件仍回退到定时器。全局派发屏障仍在，未证明跨核等待上界。 |
| B5 VM 进入与退出 | `task_vm/pool.rs` 以 `with_execution` 只访问执行状态。共用属主绑定检查，保留 CPU、代次、映射变更、停止与 JIT 门。分配和故障处理仍使用完整容量视图。 | 2048 槽宿主测试中一次 enter + stop 的稀疏行访问由 4096 降到 0。首次匿名缺页和完成仍分别访问 6145、4097 行。仍有有限的地址空间头查找，行数不等于执行时间。 |
| B6 测量口径 | 默认相对周期业务 ELF 保持不变。新增以首次读钟为相位的绝对周期对照，迟到则报告失败。M1 等待四根终态和两项进度，确认暂停后重读，区分批次、恢复与收尾。 | 根 3 的 5 次主动节拍等待纳入批次墙钟，实际阻塞、模型 CPU 和文件等待仍为未知。保留未完成样本。详见 [测量说明](r712-measurements.md)。 |

## CPU0 追加优化

这次把可由原工作核完成的结算留在原核，并压缩 CPU0 每次启动和处理陷阱的工作量。此阶段有状态的角色授权、EL0 陷阱登记、RPC 对象和常驻总账仍由 CPU0 串行管理。完整的跨核角色迁移还需要把活跃上下文、页表和 ASID、待处理 RPC、物理 CPU 计量及停止回执作为同一次交接。仅放宽 CPU 掩码会让两个核访问同一份非原子注册表。

| 路径 | 最终实现 | 核对 |
|---|---|---|
| 角色装载 | [role_loader.rs](../../kernel/src/arch/aarch64/production/role_loader.rs) 的 `stage_image` 直接验证、解析和装载构建时内嵌的只读包。保留签名、摘要、代次、独占装载、映射和整组发布。 | 本次控制面冷 OFF 装载 2、8、11 三个角色。按镜像长度合计省去 194,816 字节拷贝，以及三次合计 393,216 字节的暂存区清零。共享缓冲仍供其他功能使用，未减少常驻分配。 |
| 陷阱和 RPC | [signed_resident.rs](../../kernel/src/arch/aarch64/production/signed_resident.rs) 的 `Task::syscall` 消费本次陷阱刚取得的注册结果。Clock、Sleep、Yield、Exit 免建 RPC 调用者。续执行仍查实时注册表。 | [signed_syscalls.rs](../../kernel/src/arch/aarch64/production/signed_syscalls.rs) 的 `IpcRetry` 只保留角色身份、根和系统调用号。等待桥开启时沿用已停止的寄存器和 SVC 后 PC，下个合格授权内复验权限与队列，扣除一次陷阱名额，不增加虚假 EL0 返回。关闭时恢复 PC 回退。角色重建清除旧重试。 |
| 工作核结算 | [signed_business.rs](../../kernel/src/arch/aarch64/production/signed_business.rs) 的 `try_claim_settlement_scheduler` 仅原子置位所有权。其他核同时改变回执预约位时，已停止的原核仍可拿门结算。 | 512 组交错，保留所有预约。真实占用仍进入原回执和唤醒协议。普通派发仍须整字为零。未增加抢门次数，未将前台额度借给工作核。 |
| 常驻账本 | [role_budget_v0199.rs](../../crates/kernel-core/src/control_plane/role_budget_v0199.rs) 中，同窗协调间隔复用支付前的上界。标量结算复用已检查总额。 | 跨窗仍核对新旧窗。跨窗后的新总额只含本次实际消耗，已被旧总额加本次消耗覆盖。实际消耗、序号、超额关闭和边界归属不变。 |

新增的 [宿主测试](../../tests/host/test_signed_cpu0_cost.py) 提取实际入口，使用可控注册表和服务响应检查权限撤销、身份代次替换、重复领取、PC 语义和 Clock 零会话捕获。另有实际对象、等待队列和授权测试。M1 未单独测量这些角色调用的发生次数，不能把端到端变化拆给某一项。

## 采集口径

工作分支 `work/v040-r712-wp60-20261226`，起始 HEAD 为 `c408776d`，基线包含开始本次优化前的本地修改。另有并行开发，包含独立的域预算试验改动。M1 未开启该试验。采用本地快照、同一工具链、release、`prototype-memory`、四核 A53 MTTCG、签名角色、控制面冷 OFF、同一业务包与每轮重新生成的文件盘。两版均独立核对签名消息，采集器和 90 秒上限相同。共用宿主，未锁频或隔离负载。

各组预定按基线、候选、候选、基线交错执行。完整成功要求四根输出正确、两类进度、确认暂停后的回读、串口无丢失损坏。区间单位为客体毫秒。首读差为根 0 首读减根 1 首读。批次从首读到批末，恢复从批末到下一读钟，含目标为 2 ms 的 Sleep 请求和多次派发。介质 CPU 为日志报告的全部恢复批次消耗。正式性能门缺少阈值、时钟误差与完整负载矩阵，仍为 NOT_MEASURABLE，无正式裁决。

| 轮次 | 状态 | 介质批次 / CPU ms | 首读差 ms | 根 0 批次 ms | 根 0 恢复 ms | 根 1 恢复 ms 或失败原因 |
|---|---|---:|---:|---:|---:|---:|
| ref1 | PASS | 131 / 562.468 | 519.685 | 600.354 | 699.292 | 3.366 |
| now1 | PASS | 242 / 1051.544 | -3.824 | 4.599 | 4.026 | 5.880 |
| now2 | PASS | 218 / 951.461 | -4.620 | 1.442 | 90.005 | 7.722 |
| ref2 | PASS | 128 / 551.469 | 737.004 | 99.742 | 999.511 | 6.261 |

两轮冷 OFF 候选均缩短了根 0 的首读等待和批后恢复间隔，但介质 CPU 消耗和批次数均增加，无法据此宣称启动更快。根 0 首读差为负表示它先于根 1 读钟。以上结果仅适用于本轮样本，未分离宿主争用与实现变化。

## 过程记录

- 首轮预检通过，恢复 280 批，介质 CPU 1023.865 ms，根 0 恢复 195.533 ms。第一组对照的快照绝对路径进入角色 11 的错误位置信息，生命周期签名消息有 32 字节不同。a1、a2 按原规则拒绝，组内 b1run、b2run 均发生启动恢复越期，分别超出 12.026 和 0.494 ms。该组全部保留，不进入同输入时延比较。
- 后续基线改用仓库已有的外部角色包入口。逐字节核对 8 份 ELF 和生命周期消息，并用测试公钥验证原签名。没有放宽校验。首版六项优化的两次有效基线恢复为 1997.924、1498.737 ms，候选 294.975、302.725 ms。
- 追加角色装载、陷阱、结算和账本优化后，ctrl1/opt1/opt2/ctrl2 的根 0 恢复分别为 600.245、202.497、302.342、1296.800 ms。此时根 0 首读差在两次候选中分别达到 848.644 和 786.614 ms，超过同期两次基线 726.291 和 555.401 ms。角色名单报告仍挡住 CPU0 普通根。冷 OFF 下启动名单每窗编码一帧，原路径等到全部报告后才允许探测。
- 最后仅对已发布的固定 GENERAL 冷 OFF 路径提前开放原有四次探测。必须先完成角色服务、通过保护条件和独立的派发准入，且等待输出时只能通过有限探测进入。红灯用例确认原实现有名单积压时零派发，补测覆盖等待名单与已报告、开关、实时和迁核组合。未删除或跳过串口证据。
- 两种 B02 周期镜像使用上一步 CPU0 版代码，在上述冷 OFF 提前探测调整之前构建。该调整对 RT 配置关闭。相对和绝对各一次，采集器分别观察到 5、7 个完整 RT 作业，均无可见丢帧，原始探针的累计次数与完整可复核作业分列。观察时长及停止点不同，不能据此推断吞吐量或抖动改善。

## 复核和回退

本地静态检查覆盖 R7.10 绑定及候选覆盖、R7.12 设计与实现绑定、归档、自测和格式。R7.10 的 74 项、R7.12 的 71 项、常驻账本 24 项通过。AArch64 的 IPC 旧路径、签名窗口、域预算、统一池、RT 控制面开与关、任务服务、迁核共八种配置完成编译检查。各测试组存在重叠，未累加。开发分支原有编译告警仍在。未验证实体机、完整 CI、全部混跑组合、硬实时上界或正式 G 门。

从仓库根目录可运行定向回归。M1 每次使用新的闭环测试目录，编译与签名沿用仓库原工具。重新测试基线需保留同一组角色镜像，并核对生成的签名消息。

```sh
export RUSTC="$(rustup which rustc)" PYTHONPATH=tools:tests/host:.
python3 -B -m unittest tests.host.test_signed_cpu0_cost tests.host.test_fixed_general_progress tests.host.test_signed_wait_observation tests.host.test_signed_startup_wait tests.host.test_signed_scheduler_settlement tests.host.test_native_vm_fault_cost tests.host.test_scratch_zero_batch
cargo test --locked --offline -p cyxia-driver-virtio --all-features
cargo test --locked --offline -p cyxia-kernel-core --lib role_budget_v0199
cargo test --locked --offline -p cyxia-kernel-core --test window_ledger --test f12_signed_certificate
cargo test --locked --offline -p cyxia-prototype --features unified-cpu-pool --test f12_signed_window --test f12_window_admission --test realtime_scheduler
work=$(mktemp -d)
python3 -B tools/verify_r712_m1.py --fixture "$work/fixture" --target "$work/target" --output "$work/run"
python3 -B tools/r712_measurements.py --m1 "$work/run/result.json"
```

回退时以各项代码和配套测试为单位，驱动随 CDCF 输入摘要一起回退，角色装载、IPC 和常驻循环变更同步核对 R7.10 依赖与来源摘要。保留既有域预算试验及其他并行修改。关闭等待桥可恢复旧 SVC 重试方式。已触发的越期、历史错误和旧密钥授权记录保持原判。

原始记录在本工作区 `artifacts/cyxopt-v04-6/`。其中 `results.zip` 含分组日志、构建标识、QMP、串口、回读、失败样本和 SHA-256 校验清单，不含磁盘与目标编译缓存。
