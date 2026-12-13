# 干净旧基线的单次启动诊断

本项是第 9 次 guest 执行，**仅诊断，不产生实时验收 PASS**。源为干净提交 `3d2f35b40d1e32f5396dcdae1a8c90c47ce70108`，tree 为 `cad378d757139277faa731e5b01f965ec038487d`。默认 `v020-production` 构建不含新增 `v0303-realtime` 接线；控制面保持 OFF。

使用第二轮 `periodic-off` 的公开签名业务包、普通 catalog 和完全相同的初始 genesis。删除 `business-realtime.bin` / `.sig`，按旧基线编译产生的生命周期清单重新公开签名；精确 catalog 差异见 `build.json`。相对第二轮冻结编译输入的 30 项源码差异见 `source-diff-local2.json`，完整旧基线 tracked 输入摘要见 `source.json.gz`。

预登记限制为单次冷启动、90 秒客体上限、首个有效失败后停止，并在同一个 5 秒停止后额度内读取既有两个对象。实际观察 11.263 秒，QMP 确认暂停后读取，正常退出码 0。29 个 UART 完整帧，无丢帧、损坏或未完成帧；未出现 `BUSINESS_PROGRESS`。

`V020_SIGNED_RESIDENT_COORD_OVERRUN a=172286 b=11200583440 c=1` 随后出现 `SECURE_DEGRADED reason=signed_roles_fenced`。此处 `c=1` 表示既有 Coordination 窗口跨越，不能称为 CPU 配额耗尽。WAIT 最新记录目标为 11,200,000,000 ns，结算时刻为 11,200,583,440 ns，跨窗 583,440 ns；对应真实 CPU 差额 172,286 ns。两份 trace 的完整字节与非权威解释均保留。

源、ELF、初始 seed、QEMU 的运行前后摘要均保持不变。QEMU 是已核验生产 PMU+CNTPCT 工具，初始 seed 与第二轮一致。旧基线也出现前置保护关闭，说明这一启动症状并非新增 RT 源码独有；此次诊断不能证明所有失败拥有同一根因，也不验证新路径的周期完成、预算拒绝或普通任务并存。

本目录保留完整计划、输入与源摘要、两个真实构建 pass 的 Cargo 原始记录、构建日志、生命周期待签名消息、两个 scratch helper、UART/QMP 原始记录（可读串口文本为 `serial.txt.gz`），以及预算/WAIT 原始压缩副本。内核 ELF、target 与 512 MiB 临时盘按目录统一规则省略。
