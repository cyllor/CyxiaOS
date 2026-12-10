# PR #285 首次 munmap 的有界阶段诊断

## 问题与用途

2026-12-10 的 native run `48426992695` / job `148743139977` / artifact
`16344652486` 在进程第 12 次 SVC、第 6 个 VM 请求、首次 `munmap` 的继续执行后
保守关闭。原 72 字节诊断为 VM resume/Complete，调度预留 `2,000,000 ns`，
实际 `2,262,751 ns`，`settled=2`；进程最终 `exit125`，VM 页与预留均为零。
这证明 D01 按原预算拒绝了该 turn，不能仅凭现有计时区分数据回收与页表清理。

本变更只为下一次实际 Actions 运行提供判别证据。它不改变任何 VM 阶段、返回值、
请求、目标 CPU、TLB ACK、fence、上下文保管或退役责任；不修改 2 ms、累计计费、
调度结算、`exit125` 或 fixture 的 27 SVC / 20 VM 请求 / 11 次必需首次触页要求。
此前 run `48423736503` 的启动媒体超时仍是独立开放问题。

## 固定选择与资源归属

只有已有且默认关闭的 `v0303-linux-process-trial` feature 编译观察代码。
`V0303_LINUX_UNMAP_DIAGNOSTIC` 是 `40 × AtomicU64 = 320` 字节的单槽静态区。
这些 320 字节加入已有 `CONTINUATION_BYTES`，在容量绑定、运行用量和编译期大小检查中
继续受原 `VM_METADATA_LIMIT_BYTES = 64 KiB` 约束；未扩大任何池、上限或栈。
每次调用的临时 `Turn` 含固定 40 字记录和一个布尔值，编译期验证对象布局为 328 字节；
这不是对编译后完整 EL1 栈帧峰值的测量声明。

首次实际进入 `advance_unmap` 的 Linux `Munmap` 固定 request、fence、完整
`OwnerBinding`、seen mask 和四个原始 CPU incarnation。当前签名 fixture 的目标请求是
request 6。后续其他请求、不同 owner/root/ASID 或不同原始目标集合不覆盖该槽。
同一请求的继续执行逐 turn 使用固定局部记录，返回时仅在 CPU 耗时更大时替换已选记录；
等耗时保留先前记录。即使整段 fixture 恰好成功，后续 `munmap` 也不能覆盖目标请求。
`observed_turns` 是该请求进入观察的 turn 数，`selected_turn` 指向被保留的 turn。
原生退役路径不参与观察，因此故障后的资源回收不覆盖失败前的记录。

一个 turn 内绑定实际执行 CPU 及 owner-context incarnation；原始目标 CPU 集合独立保存，
不能用执行 CPU 替代其他 CPU 的 ACK。所有新增计时和发布工作均发生在原调度计量内，
不取得新 credit，不重置原 `started`，也不从实际结算中扣除诊断开销。

## 计时与进度解释

计时使用与 D01 相同的 per-vCPU PMU 来源。时间戳是**选中 turn 内自观察入口起的累计
CPU 纳秒**，不是壁钟、独立阶段预算或额外 credit。仅对同一记录内实际经过的相邻阶段
作差。`data_retired_at_entry=1` 时跳过的 verify/data/prune 字段保持零，不能解释为零成本。

| 阶段 | 累计采样边界 | 此前的主要工作 |
| --- | --- | --- |
| ACK | `acknowledge_targets` 返回后 | 观察初始化及真实目标 ACK 服务 |
| verify | 整批无效叶校验之后 | ledger/transition 入场、请求与 PTE 校验 |
| data | 所有本轮数据页完成之后 | `drop_page`、transition finish、稀疏状态移除 |
| prune | 空页表路径回收之后 | 保留路径扫描、`prune_empty` 与真实表页回收 |
| backing | backing 责任处理之后 | lease 释放、无引用对象回收或保留权限发布 |
| finalize | 完成 receipt 发布之后 | ledger 离场、洞发布、fence 收口和 receipt |
| exit | 观察对象析构开始时 | 返回前的累计成本；后续固定槽发布仍由 D01 全额计量 |

`completed_data_pages` 只在真实 `states.remove` 之后增加。`return_state=1` 表示选中 turn
在完成 receipt 前返回；`2` 表示完成，均不是 errno 或 guest 成功判据。`0` 表示尚无已返回
turn 或槽发布中。未返回的 turn 不替换已有最大耗时记录，因此本观察不用于定位卡死在
某条指令的现场。若 PMU 倒退，保留 `counter_regressed=1` 和最大无符号值，观察本身
不引入新的授权/致命错误分支，D01 原有计量拒绝仍生效。

## Wire 与采集

Wire 为小端 `<40Q>`，magic 为 `0x435958554e4d5031`，version 为 1。
完整字段顺序由 `tools/v0303_linux_process_fixture.py` 的
`UNMAP_DIAGNOSTIC_FIELDS` 固定，布局如下：

| 字索引 | 内容 |
| --- | --- |
| 0–10 | magic/version、request/fence、主体/帧 owner、root/ASID 与代际 |
| 11–19 | 实际执行 CPU/context、seen/pending mask、四个原始目标代际 |
| 20–28 | 原范围、进入时数据进度、总 turn 数、最后阶段、已移除页、退出进度、PMU 起点 |
| 29–35 | ACK/verify/data/prune/backing/finalize/exit 累计 CPU 时间 |
| 36–39 | return state、倒退标记、选中 turn 序号、完成后的保留页数 |

fixture 只在现有 `snapshot()` 的 QMP `stop` 之后读该区，另存
`unmap-diagnostic.bin`，并将原始字段附入运行 JSON。原 `report.bin`、
`report-latest.bin` 和 72 字节 `diagnostic.bin` 的布局与判断不变。
观察解析失败单独记录，不据其改变原 guest verdict。新的 ELF 符号及 320 字节 extent
必须存在，以确保下一轮实际读取的是这版构建的观察区。

解析器测试覆盖未访问/截断/错误版本、完整 owner/CPU 身份、最大耗时 turn 序号、
Pending/跳过阶段及 PMU 倒退值。它们是 host wire 检查；Rust 编译、原生运行、阶段热点
以及任何后续修复的 2 ms 内实际表现仍必须由当前提交的 Actions 证据确认。
