# fd159 默认 RT CI 只读复核

日期：2026-12-13（Asia/Shanghai）。实际执行来源为 PR merge **`640c6ecf0d1faee832d3d545dde098152e835cd4`**，source status 为空。此次只读复核已解压证据并用原版本判据重放 UART/probe，没有修改 CyxiaOS 仓库，没有重新运行 Guest。

## 结论

默认 RT 总结果仍是 **FAIL**：periodic-on 失败，periodic-off 与 budget-off 通过。**本次 periodic-on 不是旧 f308 的 Controller 612,448 > 500,000 ns Resolve 超额。** 本次原始首拒绝为：

```text
V020_SIGNED_CONTROL_UNREADY a=1 b=0 c=0
V020_SIGNED_RESIDENT_FAULT a=6 b=0 c=0
V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status
```

`fence()` 将 `Fault::Operation(error)` 输出为 RESIDENT_FAULT；匹配实际源码中 `control_plane::Error::NotReady` 的判别值是 6。这里的 a=6 是错误码，不能当作 actor 6。

连续 trace 与最后一次 wait 支持：**原 2 秒 deterministic-control readiness 等待到期，仍没有可用启动决策，因此在 RT_ADMIT 之前 fail closed。** 目前不能进一步证明为何 Controller 注册未完成；没有沿用上一轮 Resolve 内部热点结论，也没有修复声明。

## 1. 三个实际 case 与原判据重放

| Case | 实际结果 | 只读核对 |
| --- | --- | --- |
| periodic-on | FAIL | 原 replay 再次拒绝 `guest reported failure`；未出现 CONTROL_READY、CYXIA_CONTROL_PLANE 或 RT_ADMIT；业务 probes 均为零 |
| periodic-off | PASS | 原 replay 的 verdict 和三份 probes 与 run.json 完全一致；完成 3 个 RT_SOFT job |
| budget-off | PASS | 原 replay 一致；按原 StopReserve 负控停止，未完成工作负载 |

periodic-off 三个 job 的实际 CPU 为 **6,779,186 / 3,522,552 / 3,653,413 ns**，response 为 **106,068,112 / 109,810,800 / 113,668,576 ns**，均满足原 30 ms CPU budget / 400 ms deadline。任务 period 仍为 500 ms。budget-off 的停止前 CPU **26,472,567 ns**，cancelled tail **3,527,433 ns**，二者恰为原 30,000,000 ns；stop reason 仍为 StopReserve。

三项 `guest_execution=true`、`qemu_exit=0`；原始 UART SHA 匹配 run.json，lost/corrupt/pending_bytes 均为 0。三个 kernel ELF 都逐项匹配 signed build 与 run.json。此处是实际执行失败，不是环境阻塞或 NOT_RUN。OFF 的通过不提升 ON，也不构成实体硬实时资格。

## 2. 新 periodic-on 时序与原 2 秒门限

默认构建没有 prototype-memory，预算 trace 使用 **20-word header**。捕获的 1,555 行是未封口连续前缀，余下存储为零，wall/CPU 样本单调。对记录的逐 grant CPU 与 wall deadline 检查，未发现超限候选；不能将该未封口前缀提升为完整 ledger 验收。

| 主体 | generation | grant 数 | 最大单 grant CPU | 该 grant 原额度 |
| --- | ---: | ---: | ---: | ---: |
| Publisher actor 8 | 1 | 8 | 483,277 ns | 500,000 ns |
| Controller actor 2 | 1 | 25 | 303,289 ns | 500,000 ns |

Publisher 最后一个 grant 结束于 29,102,477,280 ns；Controller 首个 grant 从 29,200,366,752 ns 开始，最终一个 grant 结束于 30,600,615,376 ns。按原 await_deterministic_control 的选择逻辑，转向 Controller 说明 Publisher readiness 曾满足；不能据此声称最终 Controller plan 已经登记。

最后一次 wait 的原始值：

| 字段 | 值 |
| --- | ---: |
| requested deadline | 30,603,896,944 ns |
| wait 开始 | 30,600,633,168 ns |
| wait 结束 | 30,604,097,152 ns |
| 超过 requested deadline | 200,208 ns |
| 该 wait CPU | 71,095 ns |
| wait fault | 0 |

这个非窗口边界 deadline 与源码中 `min(next_boundary, original_startup_deadline)` 路径相符。按原 CONTROL_STARTUP_NS = 2,000,000,000 ns 推得起点为 28,603,896,944 ns，落在安装后的 Recovery 结束与首个 Publisher grant 之间；起点是源码/trace 联合推断，不是单独导出的时间字段。到期后的下一次循环正是 `now >= deadline → Error::NotReady`。

本次没有 RESIDENT_OVERRUN、SERVICE_PHASE=2 或 599,873 ns 标记。原 trace 中 Controller 最大单 grant 是 303,289 ns，因此不能把旧 612,448 ns 超额复制为新原因。

## 3. 原时限、门限与身份均保留

| 项目 | 原值 |
| --- | ---: |
| Host/Guest capture 总 deadline | 90 秒 |
| Control startup readiness deadline | 2 秒 |
| CPU0 window | 100 ms |
| Decision domain 每窗口额度 | 500,000 ns |
| role wall deadline | 50 ms |
| RT period / deadline / CPU budget | 500 / 400 / 30 ms |
| RT native turn / exit margin | 4 ms / 0.1 ms |
| 最少周期 job / progress samples | 3 / 3 |

periodic-on 保留默认 ON，构建环境中的 CYXIA_CONTROL_PLANE 为 UNSET，signed cfg 有 cyxia_role_services；两个 OFF case 的环境和 cfg 与原登记一致。三项均满足原 required feature 集、未包含 forbidden feature 集，没有切换到 realtime selftest 代替原正常内核路径。三份 catalog 的 12 个内容 SHA 全部匹配 prepare.json，ON 的 8 个控制角色 ELF SHA 也全部匹配。

三项 QMP 在 stop 前均无 human-monitor-command / pmemsave，ON 的 5 次内存保存与 OFF 各 3 次保存都在停止后。默认 RT 仍使用自己的 capture()；Linux process 启动 report gate 不能解释本次 readiness 到期。

## 4. 关键符号与证据完整性

三个 case 的 signed business backing 推导出的 probe-1/2/3 地址和 64-byte 长度全部匹配 run.json，probe 文件 SHA 也匹配。

| periodic-on 关键符号 | PA | 字节数 | 核对范围 |
| --- | ---: | ---: | --- |
| `V020_SIGNED_CPU_BUDGET_TRACE` | 1079504896 | 266240 | 已捕获；地址、长度和 SHA 匹配 |
| `V020_SIGNED_STARTUP_WAIT_TRACE` | 1081849704 | 424 | 已捕获；地址、长度和 SHA 匹配 |
| `V0301_SIGNED_ORDINARY_START_NS` | 1081847880 | 8 | 仅确认 ELF 中存在；未捕获 live 值 |
| `V0301_SIGNED_PUBLISHER_STARTUP_PHASES` | 1079416112 | 120 | 仅确认 ELF 中存在；未捕获 live 值 |
| `V0301_SIGNED_DECISION_TOTALS` | 1079416000 | 112 | 仅确认 ELF 中存在；未捕获 live 值 |

最后三个符号虽已存在于实际 kernel ELF，原 capture 未保存它们的运行时内容；不得把 ELF 中的 BSS 初始化值当作运行结果。当前证据也没有正常 grant 的 SVC 号码、continuation phase、返回 errno、Controller snapshot expiry 或 commit 状态，故未完成 readiness 的内部细因仍开放。

最小下一观测应在原失败/停止边界保留原 startup deadline、selected actor、stopped phase/SVC/last errno、snapshot sampled/expiry、readiness/commit flags；可补充停止后的现有 Publisher phase 符号读回。保持原预算、expiry、计费与判据，不延长 deadline，不以 OFF 代替 ON。

## 5. 来源与摘要

原 artifact 根目录：

`/workspace/scratch/4f7e794cfa2e/continuation-input/fd159-rt`

父任务已经核验原 ZIP SHA-256：`94ccc6c5365617d5c63dba58ab248e7f55c00c01c7cc4afbfe3b9c751454da38`。本次沿用该已验证 archive 身份，未重复读取整个 ZIP。特意没有解压 .raw；UART、probe、kernel、trace、source/build/prepare 元数据均在本次核对范围内。

| 原始元数据（相对 artifact 根） | SHA-256 |
| --- | --- |
| `_temp/rt-default-evidence/source.json` | `eee82e01382166f83693719877bfcf0b2b12fef093a6e28944348f17eb2147bb` |
| `_temp/rt-default-evidence/plan.json` | `93e3b8b7d5cb09ea27aeeb55fb5d969b99163eb38a9d1f6a7d723e32eeab06df` |
| `_temp/rt-default-evidence/result.json` | `91f760d9b94e194c171e9136520532597f76548764add1238fe7d24918131f8c` |

| Case | 原结果 | run.json SHA-256 | kernel ELF SHA-256 |
| --- | --- | --- | --- |
| periodic-on | FAIL | `6bdf207087f113519ffee3efd8365594b4e6248d38c138f8fc5f57cc497da1ae` | `9511d18cdda91754fa3ec4a4141807e5ef94b0cfeacd733a9284befc2417c651` |
| periodic-off | PASS | `40fa3b801a10cbfc549928547e380e3f8bda3d9ab036443b04f9ade4cd6a32d7` | `e6844da01b6f9e373ee1c7c66e0746dc9f7ae3a1559c5e3f1c8312a665687c8f` |
| budget-off | PASS | `07e6612f216b3486ede58b26425f6c2cfc211fc8ff72ecc4b72579c2aaa5d6fe` | `6c9fa65a0c297f4393f04c7be54d3ebca2cd72b6d26014f46f74dd4ebfbbcaef` |

下列 16 个实际读取源码的 SHA 全部与新 capture 的 source.json 一致，包括判据及两个 replay 依赖文件；JSON 内保留各绝对路径、字节数和所有原始 UART/probe/QMP/trace 摘要。

| 源码 | SHA-256 |
| --- | --- |
| `tools/verify_v0303_realtime_default.py` | `ad65008dd032c6063800d6e14950186fe3cf0bb21ca78a1b6430f51a69266e94` |
| `tools/elf64.py` | `3b88aae8100d8232950dee77dc6c96e8f1e7c22e4abfc9a2c982f81d34864e9e` |
| `tools/transport.py` | `4f17133307b73751e0f0f2c26009b68813327998fff9ee70d2397117f2dde9ba` |
| `kernel/src/arch/aarch64/production/signed_resident.rs` | `5c717e7fed3d23a9d876e04031465cdfc8d3e65eec434fbe6746b055e84b0909` |
| `kernel/src/arch/aarch64/production/signed_budget_trace.rs` | `e1374dc255825686f4d6114b2421220fb4aa9e38c22d6c30e8960e9acc8b92d8` |
| `kernel/src/arch/aarch64/production/signed_control.rs` | `5ddb1f9b10e4bc4aef488a0e3dc8a03db23343d87cc37768c720b8886b3590a8` |
| `kernel/src/arch/aarch64/production/signed_control/native.rs` | `2fee04de09ba260b9e9d696de01218b8b7069883a04749d3e5215f897a541933` |
| `user/v0199-control/sec_s_control.rs` | `d1ac24ab80916026fc05bee3d380dd48fd6f2896dcfe344b981cbd8849a6c022` |
| `crates/kernel-core/src/control_plane/mod.rs` | `4c67246f94a019fe63a1fc26409568adb4add82c3497d21f6ce04f59d87bbcee` |
| `crates/kernel-core/src/control_plane/role_budget_v0199.rs` | `6fd65a1b443766504171491de7d78d9b800e4f041e9e7e70b1f27bfb395c3b37` |
| `crates/kernel-core/src/control_plane/svc_bridge_v3.rs` | `dac1b94e454680f14f8b2bf0cef38a8d87b87a01915168c3297e82921d5f8b2b` |
| `crates/kernel-core/src/control_plane/registered_gate_v3.rs` | `36ef7d8a190cfbc38beeee3f0935c4a13d7c592ab92724ed4c0c95d13c827b72` |
| `crates/kernel-core/src/control_plane/rule_profile_v2.rs` | `145c81a0168cf3e0b0a4845aeec5610ab84449057fadb68aa779b96e951bd539` |
| `crates/kernel-core/src/control_plane/candidate_registry_v0199.rs` | `389c69dd65e4db4fe864888cce8db83c11fdd92bd973fa57c579fa174dd08bb9` |
| `crates/kernel-core/src/control_plane/plan_wire_v2.rs` | `449b96c3a3e6504925bf4857dd01e68c7b92ef84f598025bfbddaeb20f8ee17a` |
| `crates/arch-aarch64/src/timer.rs` | `a25c5099f2337150e2a65ea099489a5a49eba21204c28a9b13405b2444a3f9ad` |

## 6. 与旧轮的有限比较

三份 kernel ELF 的 SHA 与旧 f308 captures 各自一致；新的 QEMU binary SHA 是 `38e8d99bee552e1a32095f3a6fab0c95b4e37cf31b12966c149b9e123f68fa4d`，旧值是 `d4461fd2f248f8db84ffda272f0cf1caf81049e12da78b982738e631748473dc`。attested upstream、两份 patch 摘要、版本和生产 PMU/CNTPCT profile 均一致，但 binary SHA 不同。

这只能说明新旧 capture 不是同一次运行、不是同一 emulator binary；不能据此指定波动根因或宣布性能改善。新失败依据本轮 UART、trace、源码时序独立判断为 readiness 到期，旧 Resolve 超额仍是另一个历史观察。总门仍为 FAIL，没有最终细分根因或修复声明。
