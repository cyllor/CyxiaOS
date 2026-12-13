# 本地首轮 runtime-epoll 启动失败诊断

## 结论与适用范围

本记录仅覆盖 `epoll-native-587` 中保留的**本地首轮运行**。源码为 `587db4d9171ca34bb512608bbecce4690143d2fa`，tree 为 `bfa1099fd12165e76297d033f14815ba13f39b07`，feature 为 `v0303-native-ipc-trial`，case 为 `runtime-epoll`。

本地结果为 **FAIL**：失败发生在 EL0 准入之前的签名启动介质恢复阶段。已确认的首次预算违约是 `Budget::idle_until()` 内 Coordination 区间消耗 **3,839,597 ns**，超过既有 **2,000,000 ns** 内核 Coordination 上限。**没有进入 epoll EL0 工作负载，epoll 运行时语义在这次运行中为 NOT_RUN。**

父代理另行报告：相同 `587db4d` 的 GitHub CI `runtime-epoll` job **150989016201** 已 success，原始 artifact 正由独立代理取回重放。本诊断没有独立核验该 CI artifact。CI 成功与本地 FAIL 是两条结果；前者不能覆盖后者，本地故障诊断继续有效。

本次诊断仅解析保存证据、核对源码、读取当前签名 ELF 并写入这两份诊断文件。未修改仓库源码，未重新执行 guest，未增加采样，未调整预算或判定器。

## 1. 首次违约及错误传播

`guest/serial.txt` 首先出现以下相关记录：

```text
V020_SEC_D_BOOT_RECONCILE_REFUSED a=1 b=6 c=0
V020_W11_MEDIA_STEP a=2 b=0 c=6
...
V020_SIGNED_RESIDENT_COORD_OVERRUN a=3839597 b=1500400272 c=1
V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status
```

`security::Error` 的 raw 6 为 **Unknown**。源码调用链与保存记录对应如下：

1. `media_staging::stage_with_policy()` 进入 `recover_resident_for_layout()`。
2. 块恢复调用 `RecoveryBatches::checkpoint_io()`；`next_operation()` 结算当前 Recovery turn，再通过 `reserve_recovery()` 等待下一窗口。
3. `Budget::idle_until()` 结束时的 `sample_gap()` 确认 Coordination 超额，产生原始 `Fault::Coordination`。
4. `RecoveryBatches::prepay()` 保存原始 fault，向介质接口返回 `SvcError::Unknown`；介质层因此较早打印 `BOOT_RECONCILE_REFUSED ... 6`。
5. `media.finish()` / `settle_checked()` 取回保存的原始 fault，打印 `COORD_OVERRUN` 并进入 SECURE_DEGRADED。

因此，**row 73 的原始 Coordination fault → SecurityError::Unknown 包装 → 取回原始 fault 并 fence**，是本次证据支持的传播链。较早出现的 Unknown 拒绝不构成独立的磁盘损坏证明。

## 2. 97.9% 的 CPU 成本在 phase0 之前

`guest/failure-startup-wait-trace.bin` 为 v2；发布序号 30 为偶数，等待计数为 15，最后记录与最大记录一致。phase0 定义为 timer arm 完成之后、进入 WFI 之前。

| 区间 | CPU 消耗 |
|---|---:|
| 起始样本 → phase0 | **3,758,851 ns** |
| phase0 → phase3，WFI 返回 | 63,143 ns |
| WFI 返回 → timer 去使能完成 | 10,935 ns |
| 去使能 → IRQ 重屏蔽后样本 | 2,093 ns |
| 重屏蔽 → 最终 timer disable 样本 | 2,263 ns |
| 最终 disable → 结算样本 | 2,312 ns |
| **合计** | **3,839,597 ns** |

**97.897%** 的 CPU 消耗在 phase0 前已发生。所有阶段 IRQ 计数为 0。这不支持把本次故障解释为整段睡眠墙钟被计费或 IRQ storm。

热点仍未精确定位。当前区间涵盖前一 `sample_gap()` 的结算尾部和 trace 写入、`WaitProbe` 初始化、deadline 换算、时钟读取、`timer::arm()`、phase0 采样。不能单凭这组样本把成本全部归给某一条计时器写指令。

关联代码位置为 `kernel/src/arch/aarch64/production/signed_resident.rs` 的 `sample_gap()`、`idle_until()`、`wait_until()`，以及 `crates/arch-aarch64/src/timer.rs` 的 `arm()`。锁定 PMU 补丁把 TB 内同步 helper 计入 CPU；CNTPCT 补丁仅改变 counter 读取路径，CVAL/CTL timer 写入仍经 ARM_CP_IO 与 timer 更新。同步 timer helper 是有源码依据的候选边界，尚未被当前样本确认为根因。本记录未增加任何采样或执行后续实验。

## 3. 预算原始记录

`guest/failure-cpu0-budget-trace.bin` 完整捕获，有 **74 个连续非零行**；header 尚未 seal，发布的正常记录计数不可用。这些行用于故障诊断，不能当作正常验收通过的 trace。

按照当前 ledger 规则重建，唯一 Coordination 违约位于 **零基 row 73**：

- 开始 wall：`1,409,531,136 ns`；结束 wall：`1,500,400,272 ns`。
- 跨窗口 14 → 15，实际 CPU：`3,839,597 ns`。
- 旧窗口保守检查上界：`4,717,534 ns`；后窗口上界：`3,839,597 ns`。
- 现有内核 Coordination 上限：`2,000,000 ns`。

所有已记录 Recovery grant 均未超过其各自的 8 ms CPU quota 或记录的截止期限。轨迹中没有 role/actor 执行记录。

串口 frame metadata 的 `20,996,952 ns` 是四个已分别准入批次的累计，分别为 `6,082,060 / 6,010,023 / 6,025,191 / 2,879,678 ns`。不能把累计总数与单批 8 ms quota 直接比较，误判成更早的超额。

## 4. 块 checkpoint 观察不能解释成设备传输成本

`guest/failure-block-budget-observation.bin` 的冻结记录为 `begin_after`，sector `33360`，checkpoint ordinal `3`，raw error `6 / SecurityError::Unknown`。记录的 sequence begin/end 均为 21592，clock/observation uncertain 均为 false。

| 观察区间 | CPU 消耗 |
|---|---:|
| 上一 checkpoint 后的工作 | 29,683 ns |
| 最后 outer operation | 27,621 ns |
| checkpoint callback | 4,279,173 ns |

该记录明确标记 **`callback_exit_follows_refusal=true`**。callback 的尾部包含预算拒绝及返回开销，也包含等待和结算，故 **4.279 ms 不能当作设备传输 CPU 时间**。driver stage 为 none，不构成 poll 阶段故障定位。

## 5. 已完成阶段与尚未进入的运行时

保存的串口记录支持平台初始化、高地址映射、时钟准备、4 CPU SMP bring-up、dense frame metadata 注册、resident Recovery、generation 1 的介质识别已经完成，随后进入 boot reconcile 并失败。

根据调用顺序，能够进入 `stage_with_policy()`，意味着此前 startup package、network、role-service 和 snapshot-authority qualification 已返回成功。这是源码顺序推论，不能扩展为角色已经运行或业务服务已启动。

以下文件全部为零：`report.bin`、`report-latest.bin`、`native-ipc.bin`、`native-runtime.bin`、`native-arena.bin`、`native-ipc-first-stop.bin`。runtime admission、runtime wait、arena progress、IPC first stop 观察均为未记录；CPU terminal 记录也未记录。stop record 只有初始化信息，缺少 owner token、开始/结束时间和确认掩码，不能作为成功的运行时停止收据。budget trace 的 media finish、boot epoch 亦未发布。

因此，**本地没有完成任何 epoll runtime phase**。Runner 的 `before_linux_retirement` 是当时的判定阶段名称，不证明 Linux 或 epoll 工作负载已经开始执行。

## 6. 当前签名镜像的元数据布局

直接读取本次签名 `kernel.elf`，其 SHA-256 为 `3c7387733c527d3baf786779e86047dccd8f651a990502694bf4bb53368b241a`，与 `guest/run.json` 绑定值相同：

- KernelMetadata：**515643 / 524288 bytes**，余量 **8645 bytes**。
- VM sparse rows：**2048**，未缩减。

该结果为当前签名镜像的静态布局核对。本次故障没有 metadata capacity 超额证据；静态布局也不证明后续运行时容量路径已经验证。

## 7. 证据状态及剩余问题

本地 UART 传输为 25 帧，lost 0、corrupt 0。guest 判定返回失败，QEMU 清理退出码 0 不改变 guest FAIL。原始预算 trace 为未 seal 诊断数据；startup wait 与块观察是非准入、非结算权威的诊断记录。结论由有效 UART 终止标记、保存样本及源码传播链交叉支持。

最小已确认故障范围是启动等待入口至 phase0 的 Coordination 开销，精确热点仍待定位。本次运行既没有证明 epoll 语义缺陷，也没有证明 epoll 运行时通过。独立 GitHub CI success 及其 artifact 重放应分别登记，不能将本地首轮 FAIL 改写为 PASS。

结构化细节、原始证据 SHA-256、最后预算行、等待分段和 metadata 值见同目录 `diagnosis.json`。原始来源为 `guest/run.json`、`guest/serial.txt`、`guest/failure-cpu0-budget-trace.bin`、`guest/failure-startup-wait-trace.bin`、`guest/failure-block-budget-observation.bin` 及本次签名 `kernel.elf`。
