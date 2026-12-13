# 固定源码原生 fork/VM 运行独立复核

## 结论

本次唯一原 60 秒 `runtime-fork-vm` 运行结果仍为 **FAIL**。它在启动期间触发原有 Coordination 跨窗口保守上界，输出 `SECURE_DEGRADED` 后被捕获器停止。没有进入本轮 fork supply 修复所针对的 child 执行、base retirement 或 Recovery drain 路径；不能据此宣布修复已通过 Guest，也不能把它解释为原 CEBB 业务超时的同一原因。

本复核只读取已有固定产物，未启动 Guest、构建、测试或修改输入。原 `fork-supply-fix/` 31 个历史文件未改动。

## 固定身份与原判据

| 项目 | 核对结果 |
|---|---|
| 源提交 | `835f607f095ee310e4e6429176bea29e46b4f3f9` |
| 源 tree | `dd78cab37153580ccf447ccd4181436496215085` |
| 记录源摘要 | 3,506 项，SHA-256 `7844ab3a3fc54f3229241994cd24cb74b07e8b6e2ae1d35434f51dc82e58de5b` |
| 实际签名内核 | `f46df83b6693200b617cb6ce92295c4e13793a85bf45929159ae2759a65252ab`，2,812,112 bytes |
| 实际应用 ELF | `0061ec475f831de86761f9aa85ad8813dfbbe2ee68417aba45a6e92a1bf5bbcb`，与旧 CEBB 相同 |
| 原捕获时限 | 60 秒；与旧 CEBB `run.json` 一致 |
| 原应用契约 | 与旧 CEBB 完全相同，含 14 phases、既有 child/VM/pipe/retirement 断言 |
| launch 总耗时 | 75.964 秒，包含 prepare/build；不是 Guest 的 60 秒时限被延长 |
| Guest 状态 | FAIL；QEMU 正常退出 0 是捕获后 quit，不是业务成功 |

本复核独立验证 11 个相关源码的固定 Git blob 与记录摘要一致；完整 3,506 项总表保留在原产物。本轮 ledger、timer、预算 trace 及 fork/VM assembly 与 CEBB 摘要相同。构建含 `cyxia_control_plane_disabled`，但 Guest 尚无 `CYXIA_CONTROL_PLANE` 里程碑，所以运行态仍如原结果记为 `UNVERIFIED`。

## 致命拒绝的最窄因果

原 UART 37 帧全部 CRC/顺序有效，零丢失、零损坏、零残留；从 `serial.bin` 重建的文本与 `serial.txt` 完全一致。最后两帧为：

```text
V020_SIGNED_RESIDENT_COORD_OVERRUN a=1588344 b=3007651488 c=1
V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status
```

`Budget::idle_until` 返回后，由 `sample_gap` 调用实际 `account_coordination_gap`，对同一 PMU delta 执行原双端点上界检查：

| 组成 | CPU ns |
|---|---:|
| window 28→29 前一跨界 gap，原样记入 window 29 | 1,503,780 |
| window 29 其余既记 Coordination gaps | 344,643 + 90,095 + 6,892 |
| window 29 已记总量 | **1,945,410** |
| 本次 window 29→30 gap | **1,588,344** |
| 旧端 window 29 保守上界 | **3,533,754** |
| 原 EL1 Coordination 上限 | **2,000,000** |
| 旧端上界超过原限额 | **1,533,754** |
| 新端 window 30 上界 | **1,588,344** |

因此，`a=1588344` 小于 2 ms 并不矛盾：拒绝的是旧端累计保守上界。原实现将真实 interval debit 只记一次到后窗，并对两端检查上界。**3,533,754 ns 不是实测 window 29 内精确执行量**，本复核没有插值、拆分、丢弃费用或改变阈值。

预算原始 header 的 magic/version/count 仍为零，尚未封存。本复核仅按实际编译布局读取 149 条非零诊断 prefix；最后一条与独立 CRC UART 和 wait trace 的 wall/delta 完全相符。它不是成功预算 verifier 的替代品。完整原字及分解见 `budget-prefix-diagnostic.json`。

## 等待边界与仍未确定的细分原因

WaitProbe V2 的 latest 与 max 都是第 30 次 wait，sequence=60，fault=1。deadline 为 3,000,000,000 ns；计费跨度为 2,919,514,080→3,007,651,488 ns，期间 IRQ 计数均为 0。

| 相邻观测点 | CPU delta ns |
|---|---:|
| 已计费起点→timer arm 后 | 480,896 |
| timer arm 后→quiescent WFI 返回 | 792,181 |
| WFI 返回→timer deassert 后 | 256,273 |
| timer deassert 后→IRQ unmask/remask 后 | 51,616 |
| remask 后→最终 timer disable 后 | 2,952 |
| timer disable 后→计费终点 | 4,426 |
| 合计 | **1,588,344** |

这些是包含观测代码及端点指令的区间；不能把某一段全部归因于 WFI、timer MMIO、IRQ handler、QMP 或宿主负载。当前证据明确到了原 gate 的拒绝路径，但没有证明更细的指令/设备根因，也没有证明可消除的重复工作。前序媒体拒绝/恢复日志是独立已记录事件，不能仅凭时间相邻认定其导致本次 fork 失败。

## 轮询 gate 与停止后诊断顺序

实际 QMP 原记录显示：停止前只有一次 `qmp_capabilities` 和 60 次 UART `ringbuf-read`，没有 active-memory/HMP report 读取。最后失败 UART 读取后，`stop` 为 id 62；收到 STOP 与 stop ACK 后，id 63 才开始 `pmemsave report.bin`，随后原 diagnostics/terminal/budget/startup 读回。共 19 次 `pmemsave` 全部在 stop ACK 后。

id 82 的 `query-status` 明确返回 `running=false/status=paused`；id 83/84/85 才分别读取 CPU1/2/3 的原始 `info registers`，然后最终 UART 与 quit。没有 `cont`。源码将所有停止后诊断放在原共享 5 秒 allowance 内，没有按 CPU 或文件刷新。原 QMP JSON 不含每命令计时，报告不虚构单次延迟。详细命令序列见 `qmp-order.json`。

CPU1/2/3 均停在 `0xffffffc0404d2bd8`，实际 ELF 对应 `signed_business::worker+0x1e4` 的分支，回到紧邻 `wfi`。固定源和实际反汇编对应初始 `EPOCH=CLOSED/PUBLISHED=0 -> park` 路径。原始寄存器只是停止后的观测；它们不是 fork 成功、退休完成或 CPU0 高成本原因的 oracle。

Linux process、D01 diagnostic、runtime、parallel、admission、wait、child-failure 七个报告原始 bytes 均全零，且没有控制面/metadata 启动里程碑。这支持“业务尚未发布”的有限结论，并不使本次原生修复路径获得覆盖。

## 最终实际 ELF metadata

两份实际签名 ELF 的 `V0303_KERNEL_METADATA_REPORT` 均为 32-byte GLOBAL OBJECT，section #4 `.rodata`。按真实 ELF section 与 symbol 求文件偏移后读取 `<4Q>`；结果分别与各自 signed-build SHA 一致。

| 项目 | 旧 CEBB | 最终 835f607f |
|---|---:|---:|
| 实际编译 charge | 516,714 | **516,770** |
| 原限额 | 524,288 | **524,288** |
| 剩余 | 7,574 | **7,518** |
| symbol file offset | `0x1785f0` | `0x17d648` |

增量为 **56 bytes**，限额未变。新原字：`314154454d5859430100000000000000a2e20700000000000000080000000000`；旧原字：`314154454d58594301000000000000006ae20700000000000000080000000000`。这为最终源提供直接编译产物证据，不再依赖格式化前 IR。旧 UART 的 actual/limit 与旧 ELF 一致；旧日志 `c=457306` 是 owner-context bytes，不能误作剩余预算。新 Guest 尚未执行运行时 metadata charge gate，因此不能把编译常量读回写成该运行门已通过。

## 复验与证据边界

`review.json` 记录输入 SHA、源码核对、原判据、具体观察及限制；`metadata-comparison.json` 保留新旧实际 ELF 定位与 32 bytes；`wait-diagnostic.json` 保留所有原观测点；`stopped-worker-pc.txt` 是新实际 ELF 的有限反汇编。`reproduce.py` 仅解码现存产物，不会执行 Guest、测试或构建。

当前结论必须保持：**本次原生 FAIL；fork supply 修复的行为证据仍来自已封存 HOST；实际 Guest 路径未覆盖；旧 CEBB 业务超时首因未确定。** 当前不足以从结果选择新的预算、放宽时限、忽略观测成本或主张性能改善。
