# V0.30.3 默认实时基础与正常任务接线

本变更把已有实时机制接入正常签名业务任务的授权、调度和 AArch64 执行链。AArch64 普通内核默认编译 `v0303-realtime`，具体任务通过独立签名合同取得 `RT_SOFT` 权利。正常启动不选择 `v0303-realtime-selftest` 或 `v0303-realtime-strict-selftest`。共享核心同时通过 x86 既有平台构建；本次没有新增 x86 原生任务 RT adapter。

实现基于 `3d2f35b40d1e32f5396dcdae1a8c90c47ce70108`，包含 PR #332 的已有机制。该基线上的 strict 试验仍是独立资格和执行路径；本文件只说明正常任务接线。

## 默认行为与适用范围

| 项目 | 行为 |
| --- | --- |
| `kernel` / `kernel-core` 默认 feature | 包含 `v0303-realtime` |
| 未提供实时合同 | 正常 GENERAL 任务；RT 扫描使用无实时任务的快速返回 |
| 提供完整有效的实时合同 | 对选中的正常原生根任务暂存 RT_SOFT 合同，业务开闸时统一激活 |
| 缺少配对签名、错误签名或错误映像绑定 | 拒绝该配置，不静默忽略或降为 GENERAL |
| 关闭控制面 | 实时授权、周期、预算和原调度器继续工作 |
| Linux 根任务被合同选中 | 当前明确拒绝；Linux 周期完成接口尚未接入 |
| Linux / 派生任务未被选中 | 保持原有授权及 GENERAL 行为，不继承父任务的 RT 权利 |
| RT_STRICT | 正常 sidecar 不接受该模式；已有分析和试验不能替代硬件资格 |

当前正常 signed-business 配置有三个根任务 selector（1..3）。这是沿用的启动任务清单，不增加 CPU 编号权限；任务的映像、代际、原 CPU 配额和正常上下文门仍必须全部成立。共享 Scheduler 的状态容量仍有固定上限。

## 授权合同

正常 `CYXIA_STARTUP_CATALOG_DIR` 可以额外提供两个文件：

| 文件 | 固定长度 | 用途 |
| --- | --- | --- |
| `business-realtime.bin` | 320 bytes | 32-byte 头与三个 96-byte 条目槽 |
| `business-realtime.sig` | 64 bytes | 独立 Ed25519 签名 |

条目绑定 selector、实际执行 ELF 的 SHA-256、相对相位、周期、期限、每作业 CPU 上限与固定优先级。版本 1 只接受 RT_SOFT；未知模式、非零保留字段、重复或无序 selector、越界长度和时间溢出均拒绝。基本关系为 `0 < Q <= D <= T`、`0 <= phase < T`、优先级非零；还受原线程预算以及原生退出余量限制。

签名消息是：

```text
"CYX/STARTUP-REALTIME-SOFT/v1" || config_digest || SHA256(manifest)
```

`PinnedStartupCatalog::qualify_realtime` 使用现有受保护的配置和签名根，产生不能由调用方直接构造的 `VerifiedRealtime`。随后 `contract_for` 再比对当前任务实际映像。CPU 编译选项、任务自己提交的数字以及试验输出均不能替代这一步。

`tools/v0303_realtime_catalog.py` 的 `encode_manifest` 和 `signature_message` 不使用任何密钥，可以交给既有离线签名流程。`write_fixture` 只允许已经绑定公开 RFC 8032 测试公钥的临时目录；它不能给生产密钥目录签名。生产部署应使用自己的已授权签名过程。

整个 sidecar 对可以不提供；只提供其中一个文件会导致构建失败。显式取消实时 feature 后仍提供 sidecar，也会拒绝构建。旧 ABI、syscall 编号、已有权限字段和保留字节未被挪用。

## 正常启动与执行

1. 原 `signed_business::authorize` 验证业务映像，并为新增的独立签名校验使用原有启动工作预算。
2. `prepare` 比对任务真实映像，暂存签名相位和合同。`Scheduler::stage_realtime` 只建立原来的线程/CPU 承诺；待激活合同不产生作业、期限或释放定时器。
3. 原控制面就绪检查完成后，`signed_business::open` 在发布业务 EPOCH 前，持有原 Scheduler 门调用 `activate_staged_realtime`。所有暂存任务共用一个受保护时间原点。
4. 激活先验证所有合同、代际、时间加法、隔离状态和全部活跃收据，再一次提交。失败不部分改写合同或额度；成功后不能再次暂存或重激活。启动等待不会消耗首个周期。
5. 原业务 worker 获取唯一 `Dispatch`，通过原入口进入 EL0。定时器同时受原预付 CPU 余量和 `Dispatch.stop_at_ns` 限制；GENERAL 工作也在最近 RT 事件前让出执行。
6. 原 PMU 计量取得实际成本，回到同一 Scheduler 结算。每作业 Q 是原 CPU 账本上的附加上限，没有另一份可以重复消费的供给。

`PeriodicContract` 的纯相位计算由原实时机制与正常调度器共用。RT_SOFT 按固定优先级选择，但不能消耗已有普通任务最低服务承诺需要的最后供给。可用供给不足可以导致软实时任务不能完成，不能用优先级覆盖既有资源承诺。

空闲 worker 根据下一次实时事件缩短原正常轮询睡眠。短事件只缩短当前收据，不使整颗 CPU 因统一 headroom 永久无供给。原网络 worker 的定时边界也采用相同的 `stop_at_ns`。

## 作业完成、异常与收据保留

正常原生任务通过既有的绝对时间 `Sleep` 明确结束本次周期：实际 syscall 必须成功产生 Blocked，所有已执行成本必须先结算，申请的唤醒时间不得早于下一名义周期。普通 I/O Blocked、同值 Linux syscall 或未进入执行的回执均不构成周期完成。

已经完成并仍处于 Sleep 的任务保持休眠。它由正常 owner 唤醒后，按原始相位选择当前周期，不补跑主动休眠期间的空闲周期。尚未完成而被 I/O 阻塞的任务继续持有旧作业、期限和已消费成本。

所有结算首先校验确切活跃 Dispatch。旧回执、重复回执不能关闭新作业或重复生成结算记录。故障退出先关闭 RT 权利，再完整计入真实成本；不会发出成功完成记录。执行后测得零 CPU（包括执行中发生故障）属于未知计量，保留原活跃收据和全部预付，禁止将其退回或认定成功。

预算或期限失败、撤销、代际变化、时钟异常及时间溢出均阻止后续 RT 选择。删除再准入或申请迁核不能重置已消费债务。可信未进入服务执行的部分预留仍按原 no-entry 结算方式返回，保留以前已消耗的成本。

## 内存与观察

实际 64-bit 布局测量中，Scheduler 从 41,680 bytes 增至 52,432 bytes，增加 10,752 bytes：64 个 RT 槽共 8,704、64 个身份保留槽共 1,536、64 个活跃 Dispatch 的绝对停止时间共 512。一次性激活标志利用已有对齐空间。编译期及单测保留固定总上限和各成分上限。

正常 resident 现在把完整 `size_of::<Scheduler>()` 计入 `Row::KernelMetadata`，有 sidecar 时还计入所有实时观察静态状态。原 512 KiB 配额不变。

worker 只向本 CPU 的固定容量队列复制记录；CPU0 通过已有计费控制台通路输出。`RT_ADMIT`、`RT_LIMIT`、`RT_ANCHOR`、`RT_RELEASE`、`RT_SETTLE`、`RT_COMPLETE`、`RT_STOP` 描述实际正常路径。记录丢失产生 `RT_TRACE_LOST` 并使验证拒绝；观察队列不授予资源或改变任务权利。

## 验证与复现

### 本次验证状态

当前结论为 **`HOST_PASS_NATIVE_BLOCKED_PRE_RT`**。代码与默认配置接线已实现；尚未取得正常原生 RT 作业完成或预算停止的通过证据，不能据此宣称该默认运行路径已经验收或合入主线。

| 检查 | 实际结果 |
| --- | --- |
| contracts、kernel-core、prototype 默认配置 Rust 回归 | 2,201 通过，0 失败；1 个既有导出辅助测试忽略 |
| 开发分支要求的完整工作区 Rust 回归 | CI 格式修正后重跑，3,484 通过，0 失败；1 个既有辅助测试忽略 |
| 选定 Python 主机回归 | 42 项通过，含真实 Scheduler 与原生结算包装的 Rust harness |
| 开发分支 Python gate / Chromium source gate | CI 修正后分别 219 / 130 项通过 |
| 最后更新后的默认路径验证器测试 | 11 项通过；包含生产 QEMU 身份拒绝及暂停后有界诊断读回 |
| Chromium 源码绑定回归 | 53 项通过，仍保留原运行时资格状态 |
| 格式修正后的源码绑定与 CDCF 合并回归 | 87 项通过，真实编译输入校验保留 |
| AArch64 正常默认 release 构建 | 通过 |
| x86 既有 `smp-selftest` 平台 release 构建 | 通过；没有据此宣称 x86 原生 RT 运行通过 |
| 正常原生执行 | 两轮三用例均在 RT 准入之前失败；另有两次只读诊断启动，亦未进入 RT 准入 |
| 原基线启动对照 | 无本次实时接线、无实时 sidecar 的 `3d2f35b4` 也触发原协调预算保护，未发布业务启动 |

第一轮使用了独立实时试验的 PMU-only QEMU。核对后，第二轮改用既有正常生产路径要求的 PMU + CNTPCT 双补丁工具，三组内核 ELF、初始目录和磁盘字节均保持相同，启动仍被媒体恢复或协调预算保护关闭。这个工具资格修正是必要的，但没有解决本次启动阻断。后续 tmpfs 单变量诊断同样失败，不能把失败归因为某一种磁盘介质。

另外执行了一次预先固定的原基线对照：使用 clean `3d2f35b4` 源码、原默认 feature、相同业务映像、配置和初始磁盘，以及同一生产 QEMU。启动目录仅删除新增实时 sidecar，并按原流程重新生成对应原基线内核的 lifecycle 签名；完整源码与本次第二轮存在 30 项编译输入差异，已在对照清单逐项记录，因此整个对照并非只删除 sidecar 的单变量实验。它在 11.263 秒时也产生 `V020_SIGNED_RESIDENT_COORD_OVERRUN` 和 `signed_roles_fenced`，29 帧 UART 完整，未观察到业务推进。该结果说明本次启动阻断在原基线也可复现；它不能证明新实时执行链无回归，也不构成实时验收通过。

所有已执行用例及失败 UART、停止后的已有预算观察记录均保留在 [证据索引](evidence/v0303-realtime-default-20261213/validation.json)。原预算、退出余量、固定用例合同和保护逻辑没有为获得通过结果而放宽。CI 继续执行相同的正常路径验证；只有取得实际 `RT_RELEASE`、成本结算、周期完成或预算停止证据后，才能更新这项结论。

首次 PR CI 找到两个模块声明顺序和一个旧默认 feature 测试预期需要同步。本次补充按 rustfmt 排序，使用实际 TOML feature 图检查默认能力，并保留 RT selftest 不进入默认闭包的检查；随后刷新对应源码摘要。完整回归和原失败日志见 [CI 修正记录](evidence/v0303-realtime-default-ci-20261213/validation.json)。该补充没有修改 RT 调度、预算或原生执行算法。另一个 SDK 作业的 HTTP 429 已保留为取源失败，不当作 RT 运行结果。

### 可复现命令与证据要求

验证工具 `tools/verify_v0303_realtime_default.py` 在执行前写入固定计划，构建正常默认内核、真实原生 ELF、公开测试签名目录与新磁盘。它检查 Cargo 实际产物、cfg、源码摘要、签名清单以及正常生产 QEMU 身份，不接受 RT selftest 镜像。QEMU 必须通过已有 `linux_process_native_ci.qemu_identity` 校验：精确上游版本、per-vCPU PMU 补丁和 MTTCG CNTPCT 补丁必须全部匹配；仅有 PMU 的独立实时试验工具不能用于此正常媒体启动验证。

固定原生计划包含三次冷启动：默认控制面 ON、控制面 OFF 的周期完成，以及 OFF 下预算耗尽。三组均使用 `T=500ms, D=400ms, Q=30ms, phase=0, priority=10`；周期程序执行实际整数运算后通过正常 Clock/Sleep，至少完成三次；超预算程序执行长循环。验证同时读取原始 UART 和真实 EL0 栈中的计算状态，核对普通任务继续推进。超预算任务必须在原 100µs 退出保留范围内耗尽可用预算并停止，不能完成后再给一个成功标签。

```bash
cargo test --locked --offline -p cyxia-contracts -p cyxia-kernel-core -p cyxia-prototype
python3 -B -m unittest tests.host.test_realtime_catalog_inputs \
  tests.host.test_realtime_worker_settlement tests.host.test_v0303_realtime_default
python3 -B tools/verify_v0303_realtime_default.py run \
  --qemu /absolute/path/to/qemu-system-aarch64 \
  --qemu-source /absolute/path/to/attested-qemu \
  --output /absolute/path/outside/checkout/rt-default-evidence
```

原始结果回放使用 `replay --input <case>/capture --case periodic|budget --control-plane on|off`。原生运行的 CPU/响应时间是该次 QEMU 条件下的观测，不能推导硬件 WCET 或 RT_STRICT 保证。验证后的摘要及所有失败尝试列于同目录的证据索引。

已有实时 workflow 继续保留 soft/strict 独立试验，并增加正常默认路径的三组验证与单独证据 artifact。源码摘要绑定同步了新增子模块，Chromium 的未完成运行时状态及冻结设计值不因本变更改变。
