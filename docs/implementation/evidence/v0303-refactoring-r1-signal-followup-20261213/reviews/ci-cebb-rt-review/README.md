# CEBB 默认实时门禁复核

日期：2026-12-13（Asia/Shanghai）。只读复核，无 Guest 重跑。实际 CI 来源为 merge `9e1b56e7c540637cb1e15253caa38d99485bd0d6`，其 3,035 项捕获输入均与本地固定 a68 内容一致。

原三个 case 仍为 **periodic-on FAIL、periodic-off PASS、budget-off PASS**。原始判定器对 ON 再次报 `guest reported failure`；两个 OFF 的 verdict/probes 与原 capture 逐值相等。ON 的 UART 为 `CONTROL_UNREADY`、`RESIDENT_FAULT a=6`，即原 2 秒控制决策准备期限内未 ready；尚未 RT_ADMIT。

未封口 CPU trace 仅用于诊断，不能授予 ledger/性能资格。本次 Publisher 7 个 grant 最大 350,474 ns，Controller 28 个 grant 最大 244,323 ns，均未发现单 grant CPU 或 wall deadline 超限。最后一次 wait 的请求截止为 23,403,939,696 ns，实际返回 23,404,036,016 ns；由原源码 min(next-window-boundary, startup-deadline) 路径和后续 NotReady 可定位到 2 秒 readiness 期限。请求起点为推断值，不冒充单独捕获字段。

本次没有捕获内部 ServiceCall phase/errno、snapshot age 或最终 Controller plan 状态，readiness 的内部原因仍未知。旧 f308 Controller Resolve 超额与后续 fd159/CEBB readiness 到期按各自来源保留，不能互相替换。

已核验三份 kernel SHA、原始 UART CRC/序列、probe 实际 ELF 地址和内容摘要、catalog 内容摘要、故障观测 ELF 地址与 bytes。UART 丢失/损坏/残留全部为 0。QMP 的 HMP 读取均在 stop 之后；这里运行的是独立 RT capture，Linux process 的启动 report gate 不构成本次耗时原因。

原配置仍为 90 秒捕获、500 ms period、400 ms deadline、30 ms CPU budget、默认 ON。OFF 周期例完成三作业，budget-off 按 StopReserve 保管：26,166,858 + 3,833,142 = 30,000,000 ns；不提升 ON 状态，不声称实体硬实时资格。

[结构化复核](review.json) · [只读重放脚本](recheck.py)
