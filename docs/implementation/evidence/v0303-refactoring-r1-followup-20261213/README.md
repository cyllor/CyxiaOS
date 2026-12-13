# R1 后续修复与复核证据（2026-12-13）

**最新已执行组合为 e775，CI 全部执行项通过（dynamic-sdk skipped），见第 6 节。** 第 1～5 节保留 b763 及更早运行的固定快照，原失败不会被后续成功覆盖。

本页记录发布源码 `b7632052e2ccb84df541cf953db5072b10e66d8d` 的实际结果，以及随后两项 host harness 和 RT workflow 触发路径修复的本地支持证据。**b763 的默认 RT 三例与 10 个原生 owner case 已通过；整个 native-owner 和 Chromium foundation 工作流仍因同一测试提取问题失败。** 后续提交的 CI 应以其自己的 head / merge checkout 为准，不继承为已执行结果。

观察截止：2026-12-13 14:30:34（Asia/Shanghai）。这是固定证据快照，不是 PR 实时状态。

## 1. 源码身份与证据包

| 对象 | 固定身份 |
| --- | --- |
| 本地原生验证提交 | `ee2883292f2ca485bca06a8c6ceb97342eb7fa9a` |
| 对应发布提交 | `b7632052e2ccb84df541cf953db5072b10e66d8d` |
| 两者相同 Git tree | `69ebfff8692a239193bd3484e932a4fa3ec5ddb6` |
| RT CI 实际 merge checkout | `39c7236c304b21b53777e232da6456c840099444`，tree 与上述发布提交相同 |
| 本轮原始记录压缩包 | [records.zip](records.zip)，254 个记录，未压缩共 12,824,159 字节 |
| 压缩包 SHA-256 | `935b9c61d15cd689c5c3856a9a10d7bfa9b147de5fcbc87c3e6e1f94036fcfd2` |
| 每个成员的路径、大小与 SHA-256 | [manifest.json](manifest.json) |

[source-provenance-r2.json](source-provenance-r2.json) 分别核对本地 RT 的 3,023 项、arena 的 3,473 项源清单与固定提交。RT CI 源清单的 3,023 项又对不可变 b763 Git blob 独立核验；没有依赖后来修改中的工作树。

压缩包只保存原日志、小型报告、串口/QMP 字节、输入清单、生成的 host 夹具及复核结果；不包含 ELF、QEMU/编译器可执行文件、构建缓存或大磁盘。ZIP CRC 及逐成员摘要已验证。完整性验证本身不授予测试通过或正式验收状态。

## 2. b763 的 CI 结果

| 工作流 | 实际结果及边界 |
| --- | --- |
| [默认 RT 与独立实时试验](https://github.com/cyllor/CyxiaOS/actions/runs/49075747142) | **success**；默认 `periodic-on`、`periodic-off`、`budget-off` 三例 PASS，并独立重放原判定器 |
| [Native owner executors](https://github.com/cyllor/CyxiaOS/actions/runs/49075747185) | **failure**；native-inputs 和全部 10 个 native-executors success，host-contracts 因 fault-cost 提取夹具编译失败 |
| [Chromium port foundation](https://github.com/cyllor/CyxiaOS/actions/runs/49075747192) | **failure**；native-build success，source-and-host 因相同的三个包装测试失败 |
| [V0.30.2 development checks](https://github.com/cyllor/CyxiaOS/actions/runs/49075747182) | **success**；各自的 host、reference-registers、native-builds、app/net 与控制面运行检查通过 |
| [Linux process native trial](https://github.com/cyllor/CyxiaOS/actions/runs/49075747166) | **success**，仅其声明的 trial 配置 |
| [Chromium target SDK/runtime closure](https://github.com/cyllor/CyxiaOS/actions/runs/49075747174) | **success**，不等于完整 Chromium 已运行 |
| [LAC security host](https://github.com/cyllor/CyxiaOS/actions/runs/49075747176) / [design/skills](https://github.com/cyllor/CyxiaOS/actions/runs/49075747147) | **success**，分别保留宿主与设计检查的范围 |
| [Native dynamic SDK](https://github.com/cyllor/CyxiaOS/actions/runs/49075747221) | **skipped**，不计通过 |

10 个 native case 是 jit、jit-tombstone、runtime-thread、runtime-continuation、runtime-parallel、runtime-fork、runtime-fork-vm、runtime-arena、provider、provider-dynamic。它们不是 10 个完整应用，也不能替代 RF、LAC 或 Browser 原测试分母。

### 2.1 默认 RT 的原始证据

默认 job `150959245571` / artifact `16660287938` 的原始 ZIP SHA-256 为 `05a33ab2b6cad938d0008facc41cf9ff90bc8db9263f48875b38b57007d6e791`。包内 `ci-b763/rt/` 保存选取的 39 个小证据文件、源核验、原 judge 重放及日志。

| 场景 | 实际结果 |
| --- | --- |
| periodic-on | 3 个作业完成，最高作业 CPU 4,628,833 ns、最大响应 68,458,752 ns；控制面 READY，GENERAL 持续推进 |
| periodic-off | 3 个作业完成，最高作业 CPU 5,094,042 ns、最大响应 64,784,272 ns；冷 OFF 下正常准入与执行 |
| budget-off | StopReserve，消耗 26,565,009 ns + 取消尾额 3,434,991 ns = 原 30,000,000 ns；停止后 GENERAL 持续推进 |

三例原判定器独立重放均返回 0，verdict/probes 与 CI 一致；QEMU 均正常退出。UART 分别 84/83/91 帧，丢失、损坏及残留字节均为 0。T=500 ms、D=400 ms、Q=30 ms、单次 native turn=4 ms 保持。

Controller Decision 500,000 ns、snapshot TTL 100,000,000 ns 未放宽。成功 capture 没有记录 Resolve/控制器整 turn 的精确耗时，不能给出优化百分比或拿作业 CPU 时间代替控制器成本。`formal_verdict=false`、`hardware_qualification=false`：这是默认 RT_SOFT 的 QEMU 集成结果。

### 2.2 Arena 原始证据与清理余额

Arena job `150960308674` / artifact `16660431798` 的原 ZIP SHA-256 为 `10586bba883b515990bb3411ed4c83d4e79e7c6248053dc0f275df540041c13b`。包内 `ci-b763/arena/` 保存 29 个小型原记录及本地只读复验。

原 CI prepare/build/sign/guest/recheck 均返回 0；原 report 判定器再次读取下载的二进制报告，结果与 CI 相同。实际发布 3 个进程、3 个互异地址空间；第三角色实际入口时三者同时存活；2 次成功 wait、3 个进程退休。最终 `vm_live_pages`、`reservations`、`pending_resumes`、`live_ofd_refs`、`pending_waits` 均为 0。56 帧 UART 无丢失、损坏或残留字节。

夹具保留 processes=3、contexts=3、threads_per_process=1、fds_per_process=16、shared_ofds=32、physical_pages=57、table_pages=128、sparse_pages=2048、regions=64，和旧 `4a0181d` 的 limits/supply 一致。

此结果仅覆盖 `v0303-group-arena-trial` 的控制面 OFF 三角色 fixture。`production_acceptance=false`、`native_ready=false`、`browser_execution=NOT_RUN` 仍保持。

## 3. 本地失败及旧失败继续保留

相同源码树的本地 ee288 RT `periodic-on` 在业务前发生 Coordination 5,884,539 / 2,000,000 ns；启动等待中的 arm→post-WFI/IRQ 区间为 5,871,230 ns。Arena 本地在业务前发生 FrameMeta 启动步骤 16,056,108 / 8,000,000 ns，随后 Coordination 保护触发。它们均为 FAIL，分别在 `rt-periodic-on-evidence/`、`arena-local/` 保留原记录。

旧 `4a0181d` / merge `86eaf…` CI 的 Resolve 554,535 ns、控制器 turn 575,428 ns 也保留。没有重试到绿、调整时间阈值、删去失败或将环境差异直接认定为根因。相同 Git tree 证明来源等价，不证明本地失败已通过或实体时间资格成立。

## 4. 实现修复与支持检查

Arena pending frame 使用现有自包含 StoredHandle，完整保留 table/index/owner slot/owner generation/frame generation，2,048 行容量未减少。每行 120→96 字节，节省 49,152 字节。实际旧 ELF charge 为 562,411 / 524,288，新 ELF 为 513,259 / 524,288，余量 11,029；[旧链接报告](arena-baseline-metadata.json)与[新链接报告](arena-linked-metadata.json)分别保留。编译期检查和原运行时检查调用同一总额函数与 512 KiB 上限。

控制面使用不可变 typed single-action token 复用规范编码/解析结果；原 wire 入口及实时 ABI/主体/能力/代际/hash/TTL 检查保持，精确重试和不匹配有效计划仍由原规则处理。17 类无效/等价变体及相关回归已执行，kernel-core control_plane 227 项通过；精确命令与来源在 `rt-typed-plan-report.json` 及对应日志。

原生池、fork budget、完整 FrameMeta 身份、Chromium source-binding 与原 V0302 host 检查各保留自己的时间点和文件摘要。581 个早期 Python 测试与冻结源码的 175 个 Chromium source/host 检查不能混称为最终全 workspace 重跑，也不与内部 Rust 用例相加。

### 4.1 b763 CI 暴露的测试提取遗漏

两条失败 CI 的共同根因是 shared harness 未在 arena 配置导出真实 StoredHandle，fault-cost fixture 又将 PendingFrame 当旧 Frame 读取。后续仅修改 `chromium_native_vm_harness.rs.in` 和 `test_native_vm_fault_cost.py`：使用真实 `PendingFrames::handle` 及 `From<Frame>`，保留原页数、工作量、额度、提交、发布与回收断言。

3 个包装用例先重现 E0425/E0308，再全部通过；正例编译/运行返回 0，9 个 Rust case 通过；两个负控均编译成功、运行退出 101，并命中预期的实际行为断言。负控编译失败始终算测试失败。默认共享 VM 185 项及 browser-runtime/segmented/browser-image 的 6/6/8 项通过。12 个相关提取消费模块静态复核未见第二处相同遗漏；未将静态复核写成全套执行。

这些记录位于 `host-fixes/vm-fault/`，绑定 b763 加两文件补丁及逐文件摘要。提交前复核还检查了清单之外通过 module alias 导入的 `test_lac_gap3_linux_vm.py`；其两处 source factory 调用均为默认特性，不进入新增 arena 条件，未见同类失配。两修改文件及 7 份 receipt 涉及的 29 个输入文件与 GREEN 摘要一致。上述检查不冒充后续远端 CI 已完成。

### 4.2 工作流依赖

RT 工作流的 PR/push paths 分别增加 `plan_wire_v2.rs`、`svc_bridge_v3.rs`、`signed_control/native.rs`、`signed_d01.rs`。[8 个单文件选择检查](rt-workflow-selection.json)通过，所有非 paths 字段与原工作流相同。该检查证明触发选择，不证明一次新的 CI 运行。

## 5. 复核范围与下一出口

[缺口复核](../../v0303-refactoring-r1-reaudit-20261213.md)记录方案待绑定项、四项实现缺口、全部 11 个 WP 和配置/回退/观测成本的出口。三个独立复核的原记录保留在包内 `refactor-plan-reaudit/`。较早复核的“等待 CI”描述仅表示其观察时点，最新实际结果以上述固定 CI 快照为准。

当前下一出口是发布本地 harness/paths 修复并取得对应新 head 与实际集成基线的 CI。后续 target 移动必须核对差异和实际 merge source；b763×旧基线的成功不自动证明新的组合。正式 Profile、原测试分母、实体实时资格、完整 content_shell/Chromium 以及活对象回退都保持各自验收边界。

提交前的平台必需检查与目标移动复核另见 [integration-gates-review.md](integration-gates-review.md) 和 [机器记录](integration-gates-review.json)。这两份后续读数不属于上面 254 个历史 ZIP 成员；它们由本次 Git 提交独立保存。

## 6. 当前集成组合 e775：CI 全部执行项通过

发布提交 `e775fc94d1101cd8fb884d03bd3d465a1ac25633` 已包含集成基线 `0deb5db067f82a639ce289f71502c5a8d73c3d3f`。PR 实际 checkout `98f2924b0046d9c0ad042dc9a05c9a4cdf8f1051` 与该 head 具有相同 tree `5a7d3c6052362b11e52f298d6b6116d74273820a`；Native owner 直接 checkout e775，其余具体身份见各日志。

[完整 CI 快照](ci-e775-snapshot.json)保存原 run/check ID、结果、源码与时间。8 条 PR 工作流成功、1 条 Native dynamic SDK 按既定条件跳过；另两条 push 工作流成功。Checks 总数包含 PR/push 重叠，不能作为独立用例数。

| 范围 | e775 自身结果 |
| --- | --- |
| 平台必需检查 | `host`、`native-builds`、`reference-registers` 全部 success；app_id 均为 15368 |
| #349 新增覆盖 | native_ipc_abi 7/0/0、native_stream 7/0/0，FILE 两模块 15 个 Python 包装用例 OK；两个实际退出码均为 0 |
| Native owner | host-contracts、native-inputs 和全部 10 个 native case success；每个 case 的六条执行命令均返回 0，guest 实际执行 |
| Chromium foundation | source-and-host、native-build、native-window 全部 success；原三个 fault-cost 用例在两条 host 门中均为 ok |
| 默认 RT | periodic-on/off 各完成 3 作业；budget-off 正确 StopReserve；三份新 capture 均通过相同原 judge 的独立重放 |
| 隔离实时试验 | cold OFF 5/5、strict trial 5/5；两者的单 PMU 配置与默认 PMU+CNTPCT 配置分别登记 |
| 其他工作流 | Linux process native、target SDK/runtime closure、LAC host、design/skills success；dynamic-sdk skipped 不计 PASS |

准确的 native case 名为 `jit`、`jit-tombstone`、`runtime-fork`、`runtime-fork-vm`、`runtime-arena`、`runtime-thread`、`runtime-continuation`、`runtime-parallel`、`provider`、`provider-dynamic`。本文及机器映射已更正两个 provider 标签，原 CI 字节和历史归档均未修改。

默认 ON 的最大作业 CPU / 响应为 6.031547 / 83.303280 ms，OFF 为 5.153361 / 84.316928 ms；budget-off 为 26.839445 + 3.160555 = 原 30 ms。3,023 项源 SHA-256 与 e775 不可变 Git blob 匹配。上述作业度量不能当作 Resolve 耗时；成功 capture 仍未记录该细分。

本轮新增 [ci-e775-records.zip](ci-e775-records.zip)，包含 173 个记录，未压缩 6,438,648 字节；SHA-256 为 `d2eb825ea9583a4f44a6b983f57a297621cc39ab3feab6a7d72a3fc12c150286`。[逐成员清单](ci-e775-manifest.json)保持实际文件大小和摘要。三个独立复核目录分别包含原始日志、来源核对和原判定器只读重放结果，未再次运行 guest 或重试 CI。

这是 e775 的固定验收记录。后续仅追加文档/证据的提交仍保留自己的 Git 身份和 CI 状态，不将 e775 的运行改名到其他提交。`formal_verdict`、hardware qualification、production/native-ready 及完整 Browser 状态继续遵循各原报告；首批工程门通过不关闭全部 WP/RF 或实体实时资格。
