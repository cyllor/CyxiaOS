# F02 默认实时三场景 HEAD 取证报告（L9，2026-12-16）

**结论：本次三场景 Guest 取证未执行（NOT_RUN）。** 当前 HEAD（含 PR#362）的
默认 RT 三场景原生运行被两类宿主级环境故障阻断，四次固定运行尝试均在启动任何
Guest 之前失败（认证/构建阶段）。QEMU 工具已修复并恢复到仓库固定双补丁认证
身份；三场景的启动/协调超支取证需在宿主环境恢复后重跑。未伪造任何 Guest 结果，
未改动阈值/判据/重试计划，历史失败记录原身份保留。`formal_verdict=false`。

## 1. 运行身份

| 项 | 值 |
| --- | --- |
| 分支 | `work/f02-l9-rt-default` |
| HEAD | `58448207e3a717a8840534f4f48f69b36a0b0118`（含 PR#362，merge `08d316fe`） |
| Git tree | `d192a3410559d8babf646a620e7f5ae7c0643fa4` |
| PR#362 实施提交 | `ca2fc673`（reserve full publisher input turns / reduce CPU0 settlement work）、`4ea55931`（bound snapshot work / notify CPU0 of stopped dispatches） |
| 判定器 | `tools/verify_v0303_realtime_default.py`，SHA-256 `c2b36db7debdeb6fb676ec09057a8defdfae6781da5fb824db4565a86176bae2` |
| QEMU 二进制（最终） | SHA-256 `a06346b96784fcb8989dd71f772d0a3d4b4cd5bbe162c923adb5de5d66058eb1` |
| QEMU 上游 | `f8ed81651e61d9c2166df6121ce2af0f44f06b3e` + 双补丁（per-vCPU PMU `b92d2ce1…`、MTTCG CNTPCT `9c9afb39…`），`qemu_identity` 通过 |
| QEMU 版本 | `QEMU emulator version 10.2.2 (v10.2.2-dirty)`（精确匹配认证要求） |
| 工具链 | rustc 1.95.0 (59807616e)、Python 3.15.2、Darwin arm64（macOS 26.5.2）、8 核、16 GiB |
| 预登记 | 每次运行 plan.json 于构建/启动前写入；`runs_per_case=1`；三场景 periodic-on/periodic-off/budget-off |

PR#362 提交说明自述："Ordinary cold boot and the default signed matrix still
fail locally"（ca2fc673）、"intermittent startup and coordination overruns on
the Darwin host"（4ea55931）。仓库内无 PR#362 之后的新原生 PASS 证据。

## 2. 四次固定运行尝试（均未启动 Guest）

| 尝试 | OUT（缓存卷 lane-9） | 失败阶段 | guest_execution | cases | 原因 |
| --- | --- | --- | --- | --- | --- |
| run1 | rt-default-head-20261216 | QEMU 认证 | false | {} | CNTPCT 补丁未应用，`git apply --reverse --check` 失败（旧工具缺补丁） |
| run2 | rt-default-head-20261216-run2 | periodic-on 签名构建 | false | {} | kernel LTO rustc 缓存卷 I/O 停滞，600 s 构建超时 |
| run3 | rt-default-head-20261216-run3 | periodic-on 无符号构建 | false | {} | 同上，600 s 构建超时；AMFI 新二进制 exec 阻塞 |
| run4 | rt-default-head-20261216-run4 | prepare 阶段 security-profile 辅助二进制 | false | {} | 就绪探针 16:05 达标后启动，但 prepare 新编译辅助二进制运行 10 s 超时（AMFI 校验 >10 s，窗口复闭） |

四次均 `guest_execution=false`、`cases={}`——**没有消耗任何场景的冷启动**。
run4 的 security-profile 辅助二进制由 `canonical_security` 每次新编译于临时目录
（调试信息含临时路径，CDHash 逐次不同，无法预验证缓存），其运行限期 10 s 被
AMFI 慢校验击穿。窗口闪烁（仅 15:17–15:25、15:50、16:05 前后短暂开放），
无 root 干预 syspolicyd 无法稳定开放，完整三场景运行（约 25 min）难以穿越。
按 F02/判定器语义，环境预检/构建失败不计为行为 RED，也不构成"为通过重试"。
run1 记录见 [precheck-fail](precheck-fail/)，run2 见 [run2-build-fail](run2-build-fail/)，
run3 原始 OUT 保留在缓存卷（source.json SHA-256
`7dd81f2d3e3fe4a4835a3b8ec072899cff1f875b7868b043b7b0790abae513d1`）。

## 3. 环境故障诊断（两类，均需 root/用户干预）

### 3.1 AMFI/syspolicyd 新二进制 exec 阻塞（间歇，持久）

自约 14:55 起，宿主拒绝或挂起所有**新 ad-hoc 签名二进制**的代码签名校验：
统一日志 34 条 "Unrecoverable CT signature issue, bailing out" / "code signature
validation failed"，跨多个 lane（lane-3/5/6 build-script、cyx-settlement-wake、
cyx-zero-batch）。本 lane 对照：新 QEMU、旧 QEMU 副本、最小 C 二进制（含清
xattr+重签）exec 均挂起，sample 停在 `dyld4::Loader::mapSegments → fcntl`。
syspolicyd（pid 536）uninterruptible、反复 "Error checking with notarization
daemon: 3" 并对同一主机名循环 getaddrinfo；trustd 大量 SecKeyVerifySignature。
**即使并行构建归零（parallel_builds=0）exec 仍关闭**，证明非负载驱动，而是
syspolicyd 在线校验状态卡死。已验证二进制（rustc/cargo/python3/QEMU a06346b9）
缓存校验持续有效。窗口仅在 15:17–15:25、15:50 前后短暂开放。详见
[host-blocker.md](host-blocker.md) 与 host-blocker-evidence/。

### 3.2 缓存卷 I/O 退化（构建超时根因）

缓存卷 `/Volumes/CyxiaOS-v0303-Cache` 是 sparsebundle disk image，后端
`/Volumes/VirtualHost/CyxiaOS/build-cache/v0.30.3/CargoCache.sparsebundle`
位于 **ExFAT over USB** 分区，**95% 满**（511/541 GiB）。ExFAT 近满 +
sparsebundle + 并行 I/O 使冷读崩塌至 1.95–4.5 MB/s（同物理盘 MacData APFS
缓存读 431 MB/s）。停滞 rustc 采样显示工作线程在 rlib archive parse 的 mmap
页错误上等待（0% CPU）。低 contention 时构建可完成（预构建 6m47s、run2 无符号
4m41s），高 contention 时 LTO 读 rlib 超过判定器 600 s 构建期限。

### 3.3 叠加因素

16 GiB 内存下约 10 lane 并发冷编译触发 jetsam SIGKILL（信号 9，见项目记忆），
与 quarantine SIGTERM（信号 15）为不同故障；随其他 lane 完成逐步缓解。

## 4. QEMU 工具修复（Guest 启动前完成，已验证）

旧工具（11-06 二进制 e5be7d6a…）只含 PMU 补丁、缺 CNTPCT（该补丁 11-27 才引入
仓库），且 build 目录与 subprojects 在 11-11 被清残、v10.2.2 标签对象丢失。
修复：快照旧状态 → 应用 CNTPCT 补丁（双补丁反向校验通过、7 文件 diff 干净）→
清理悬空符号链接与残损 subproject（meson 按 wrap 重新拉取）→ configure
（aarch64-softmmu）→ ninja 重建 → 恢复 v10.2.2 annotated 标签于固定发布提交 →
重新生成版本头并重链接 → xattr -c + 重签。最终二进制 a06346b9… 反汇编确认
CNTPCT 掩码（`and #0xff8003ff; cmp #0x200`）与 PMU 符号均在，版本字符串精确
匹配，`qemu_identity` 通过。详见 [qemu-environment-repair.md](qemu-environment-repair.md)。
**此为恢复工具真实身份，非伪造版本/阈值。**

## 5. 三场景当前结论与历史对照

**本次三场景均 NOT_RUN（未启动 Guest），无本次 PMU 增量/超支/UART/EL0 实测。**
下表历史数据只读引用自既有证据，原身份保留，本次未改动：

| 运行 | 源身份 | periodic-on | periodic-off | budget-off |
| --- | --- | --- | --- | --- |
| final-5（2026-12-13） | 8c79a07a+工作区 | PASS：3 作业，最长响应 108.904 ms，单作业最高 CPU 1.995498 ms | PASS：4 作业，最长响应 62.097008 ms，最高 CPU 6.002964 ms | PASS：扣账 26,669,424 ns + 尾额 3,330,576 ns = 30 ms |
| 70e44793 | 70e4479307c4… | FAIL：Ready 前 SECURE_DEGRADED；末次 Recovery PMU 9,020,286 ns > 预付 8,000,000（超 1,020,286） | FAIL：Coordination 前窗保守上界 2,810,148 ns > 2,000,000（超 810,148）；第 7 次等待全增量 1,298,662 ns | FAIL：末次 Recovery PMU 18,834,243 ns > 8,000,000（超 10,834,243） |
| 8b56105b | 8b56105b59ee… | FAIL：Ready 前 SECURE_DEGRADED；等待 #15 CPU 2,201,761 ns，结算报错；COORD 结束墙钟 1,528,509,648 ns | FAIL：等待 #38 CPU 8,228,126 ns，报错；结束墙钟 3,821,678,176 ns | FAIL：等待 #3 CPU 1,007,919 ns 未报错；UART OVERRUN 实耗 8,876,640 > 8,000,000 |
| b65c4602（CI） | b65c460219cd… | FAIL：到 BUSINESS_READY 后 Coordination fence；COORD a=34,731 b=13,558,516,416 c=0 | FAIL：Ready 后 fence；a=19,071 b=13,266,876,000 c=0 | FAIL：Ready 后 fence；a=19,470 b=13,274,816,432 c=0 |

注：b65 的 COORD a 是触发段 actual，非整窗累计；19f6 末窗分析表明累计越限发生在
最后一段 scope0 gap（2,002,059–2,016,754 ns 量级）。

### PR#362 效果判定

**本次无法从原生运行评估 PR#362 是否改善启动/协调超支**——三场景未执行。
不将构建成功冒充业务 PASS，不以历史数据冒充本次实测。PR#362 提交说明自述
本地仍失败、Darwin 宿主间歇超支；仓库内无其后新原生 PASS 证据。改善/不变/恶化
的逐项对照须待环境恢复后以本次 HEAD 实际冷启动数据填写。

## 6. 宿主负载 caveat

运行期间宿主有约 10 lane 并行构建/QEMU，负载曲线见 host-load.jsonl（每 5 s
采样 loadavg、cargo/rustc/QEMU 进程数、最高 CPU 进程）。并行负载污染时序、
加剧间歇超支与 I/O  contention；本次结果（含未执行）受此影响，不能单独归因
PR#362 或宿主。QEMU 费用只描述模拟运行，不外推硬件 WCET，不提升任何 G 门。

## 7. 未尽事项与恢复建议

1. **需 root/用户干预宿主**：检查/重启 syspolicyd 与 amfid、排查 notarization
   daemon 错误（"Error checking with notarization daemon: 3"）；必要时重启。
2. **缓存卷容量/性能**：VirtualHost ExFAT 已 95% 满，建议清理或扩容；或将
   CargoCache.sparsebundle 迁至 APFS 卷以恢复 I/O（需用户决策，本 lane 未擅自
   改卷，遵守"勿放 MacData/勿回退系统盘"约定）。
3. 环境恢复后重跑：`git cyx-run python3 -B tools/verify_v0303_realtime_default.py
   run --qemu $HOME/cyxia-native/qemu-exact-20261106/build/qemu-system-aarch64
   --qemu-source $HOME/cyxia-native/qemu-exact-20261106 --output <新OUT>`，
   三场景各冷启动一次；再用 replay 独立重算。QEMU 工具已就绪，无需再修。
4. 诊断解码脚本 analyze.py、负载统计 load-summary.py 已备于本目录，运行成功后
   可直接产出逐场景 PMU/超支/UART/EL0 对照。

## 8. 证据边界

- `formal_verdict=false`、`hardware_qualification=false`；未封存 trace 仅作诊断。
- 2 ms 协调子额、8 ms Recovery 预付、捕获期限与判据均未改动。
- 失败记录原样保留，不为通过重试；四次尝试均未消耗 Guest。
- 历史失败（70e44793/8b56105b/b65）原身份保留，本次未改写。
- 证据文件清单与 SHA-256 见 [manifest.json](manifest.json)。