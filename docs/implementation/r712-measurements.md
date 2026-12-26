# R7.12 混跑计量与诊断

`tools/r712_measurements.py` 按 [16 §19.3](../design/v0.4/r7.12/16_Integration.md) 读取固定设计目录。一次调用处理一个变体、一次运行、一个测量窗口。工具只读输入，输出 JSON。退出码 0 表示完成解析，2 表示输入非法。使用方还须读取 `status` 和 `missing`。

* `OBSERVED_ONLY` 表示已按声明汇总本窗口的观测。未验证供给证明、采集者身份、校准过程或硬件。
* `NOT_MEASURABLE` 表示缺测点或质量不足。保留能解释的记录、失败和分母。软统计不得用作严格界。
* `INVALID_INPUT` 包括身份冲突、事件重复、时间倒置和原件与摘要不符。

所有路径保留 `runtime=NOT_RUN`、`thresholds=UNBOUND` 和 `formal_verdict=false`。下列命令从仓库根目录执行。

```sh
python3 -B -m unittest tests.host.test_r712_measurements
python3 -B tools/r712_measurements.py --uart "$RUN/uart.bin"
python3 -B tools/r712_measurements.py --periodic "$PERIODIC_RUN"
python3 -B tools/r712_measurements.py --m1 "$M1_RUN/result.json"
python3 -B tools/r712_measurements.py --plan "$RUN/plan.json" --capture "$RUN/capture.json"
```

## 原始采集

`--uart` 解码 CYX1 原帧，复用现有周期作业重放器。按作业保留实际结算 CPU、释放至完成的响应时间、丢失、尾帧残片及故障行。业务进度计数单列，无法由此推出正确吞吐。没有周期锚点就不归集作业 CPU。

`--periodic` 读取 [本地 Darwin 冷 OFF 同次混跑](../../tools/r712_periodic.py)。根目录存放 `plan.json`、`business.rs`、`business-package.elf`、`kernel.elf`，`capture/` 存放 `run.json`、`serial.bin`、`qmp.jsonl`、`darwin-threads.json` 及三个 `probe-*.bin`。工具核对独立重建的固定求和源码和 ELF 摘要、内核嵌入和采集摘要。重放停止时的 QMP CPU 清单，检查两次 Darwin 快照中的四个工作线程和客体启动名单。按串口核对 RT 锚点后的并发执行和关闭的作业边界。用 1 至 1,000,000 的整数和独立检查槽 1、3 的普通求和结果及槽 2 的 RT 结果。每槽仅保留最后一个和及累计完成计数，无法逐次重验此前结果，正确吞吐留空。可重建 RT 作业数与槽读回计数分列，硬件和调度保障仍待独立核查。

`--m1` 读取 G04 当前版本冷 OFF 的结果和同目录 `root-0.bin` 至 `root-3.bin`。按当前模型重新校验每个已报告根的原始回读、推理结果及终态。报告推理与等待的客体墙钟时长，单位 ns。四个根的正确数只用于本轮功能诊断。失败轮可能留下停机确认前的临时样本，归入 `unconfirmed_readbacks`，不计入已确认结果。三种原始输入均缺完整混跑观测，不能跨启动拼接。

## 同次运行的归一化输入

字段示例见 [sample()](../../tests/host/test_r712_measurements.py)。该样例为合成数据。采用实际采集前，需由测点所有者提供同一次运行的原件和转换依据，独立复核测点语义、误差与身份。工具对归一化事件做结构和算术检查，无法证明上游实际发生或时间基已经校准。

1. 运行前冻结 `plan.json`。声明 `run_id`、`profile`、`variant`、`stage`、RT `model`、`kernel_sha256`、`workload_sha256`、`quality_rule`、`output` 和交付合同来源 `output_source`。负载摘要应绑定运行时、模型、输入、真实到达序列、样本范围及判定器。冻结普通请求 `requests` 和 RT 作业 `jobs` 的唯一键列表。键须区分代际。另给出 `clock`、`max_error_ns`、`warmup_ns`、`minimum_samples` 和 `max_overhead_cpu_ns`。在 `probes` 中分别具名 `ordinary`、`window` 和变体的六个探针来源。
2. `capture.json` 携带同一 `run_id` 和按计划文件原始字节计算的 `plan_sha256`。给出 `start_ns`、`end_ns`、`clock`、`error_ns`、`warmup_ns`、`overhead_cpu_ns`、`lost`、`ordinary`、`rt`、`supply` 和 `window`。所有事件采用同一时钟域和代际。误差为端点相对截止的合成误差上界。丢样或时钟不可信时不报分位数和吞吐率。
3. `ordinary` 每项包含 `id`、`outcome`、`quality`、`arrival_ns`、实际受理时的 `admitted_ns`、有效输出交付序列 `output_ns` 及已终结时的 `terminal_ns`。质量独立记录 PASS、FAIL、UNKNOWN、UNJUDGED。CORRECT 需要通过判定并有有效输出。吞吐按正确终态数除以整个观测时长计算。拒绝、失败、取消、超时、部分结果、UNKNOWN、截尾与零输出分别计数。
4. `rt` 按 `id` 与 `outcome` 记录名义 `release_ns`、`ready_ns`、绝对 `deadline_ns`、绑定终点 `finished_ns` 和逐段已结算 `cpu_ns` 数组。显式 MISSED 表示未派发错过释放，完成端点落在误差带内时截止结果为 UNKNOWN。供给 `supply` 同窗记录 `domain`、`available_cpu_ns`、`consumed_cpu_ns`、`debt_cpu_ns`、`lower_bound_cpu_ns`。目前只汇总串行作业，DAG 缺工作线程区间，保持不可测。

## 变体窗口

| 变体 | 选中窗口要提供的观测 |
| --- | --- |
| B02:CPU | 逐作业 `cpu`、`dispatch_ns`，迁核数、实际待处理入队时刻、逐窗后台正确数 |
| B02:STOP | 同上保留原 B02 后三项，另给停止请求、停止确认、截止及保管数量 |
| B06:IO_DEVICE | 设备域、提交、实际启动、物理完成、确认、忙碌与可用时间，总 CPU 及失败工作 CPU |
| B06:STOP_DEVICE | 同一设备观测，另给实际停止与未关闭保管记录 |
| EB03:MEM | 驻留、未释放工作集、缺页、回收、分向有效字节、逐状态存量快照和后台正确数 |
| EB04:THERMAL | 传感器、逐样本时刻和毫摄氏度、过渡次数、整机积分能量、误差与空载基线，能量单位 µJ |
| EB09:CPU_DESKTOP | 实际输入、首有效帧和呈现时刻、后台正确数、同负载同窗长冷 OFF 对照身份及控制 CPU |
| EB09:IO_DESKTOP | 同一桌面观测，另给提交、首有效字节及完成时刻 |

设备和桌面各处理单个配对操作。停止延迟只使用已确认的实际终点。未确认时保留 UNKNOWN 及保管数量。EB04 只汇总所给时间窗，热稳态仍需独立多窗判定。

分布使用最近秩法计算 p50、p95、p99、p99.9，未达计划样本门时只保留样本数与观测最大值。总时延按终态分组。仅 `output=token` 时按到达与受理分别计算 TTFT，逐请求 TPOT 与逐间隔 ITL 分列。单个有效 token 不产生间隔。`byte` 或 `frame` 只记录各自首个有效交付。零分母结果为 null。扩展量置于 `supplemental`，保留原基准指标 ID。

移除本离线工具及其测试即可撤回分析路径，无需修改内核、原始证据或正式验收目录。
