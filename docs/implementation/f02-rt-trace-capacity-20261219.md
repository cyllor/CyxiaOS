# OW02：RT 有界观测容量 RECORDS 128→192 与元数据账核算（2026-12-19）

工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-v0303-f02-ow02-trace-capacity`
分支：`work/v0303-f02-ow02-trace-capacity`；起点：`cc8e3ceb6bbb0ace95566d9b0694400343fea114`。
Owner 已批准把 `RECORDS` 从 128 提升到 192（覆盖 D3 实测总事件 ≈175 / D4 ≈128），先尝试 192。
本 lane 只改该容量常量与对应 host 测试；trace 事件/帧格式、verifier、阈值与
“丢失观测必须 fail-closed”的语义均未改。

## 合同映射与边界

- `docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md:149` 目前写“启用实时目录时额外计入每 CPU
  128 条的有界观测队列；丢失观测会使验证失败”。**设计册/manifest 不由本 lane 修改**；集成时需把
  `128` 更新为 `192`（本报告末尾列出全部待更新位置）。
- `03_需求与验收追溯矩阵.md:1646`（RT-T36）保持“热路径有界并报告丢失；不完整轨迹不得验收通过；
  关键义务不覆盖”。`RT_TRACE_LOST` 仍是硬 FAIL，`try_deliver` 的 loss 路径、失败入队保留记录/
  水位、`pending` 语义都未改；verifier 未改。
- `realtime/observation.rs:12-17` 的 `Event{kind,a,b,c}` 仍为四个 `u64`（32 B）；`realtime.rs`
  的 kind 映射、字符标签与帧格式均未改。
- 未改 `RECORDS` 之外任何生产语义、未新增 `unsafe`、未放宽任何阈值或预算。

## 精确布局与账本

`Trace<N>`（`realtime/observation.rs:28-35`）字段：`events: [Event; N]`（32N B）+
`written`/`read: AtomicUsize`（16 B）+ `lost`/`reported_loss: AtomicU64`（16 B）+
`last_was_loss: AtomicBool`（1 B）+ 对齐（7 B）= **32N + 40 B**。

| 项 | RECORDS=128 | RECORDS=192 | 差 |
| --- | ---: | ---: | ---: |
| `Event` | 32 B | 32 B | 0 |
| `Trace<N>` | 4,136 B | 6,184 B | +2,048 B |
| `TRACES: [Trace<N>; CPUS]`（CPUS=4） | 16,544 B | 24,736 B | **+8,192 B** |
| 适配器原子字段（76 B） | 76 B | 76 B | 0 |
| `TRACE_BYTES` | 16,620 B | **24,812 B** | **+8,192 B** |

- `CPUS = BUSINESS_CORES + 1 = 4`（`realtime.rs:25,33`；`signed_business.rs:313` 的
  `BUSINESS_CORES = 3`）。
- 原子字段明细：`NEXT_QUEUE: AtomicUsize` 8 B；`LAST_RELEASE: [AtomicU64; 4]` 32 B；
  `STOPPED: [AtomicBool; 4]` 4 B；`NEXT_EVENT: [AtomicU64; 4]` 32 B；共 76 B。
- `REALTIME_METADATA_BYTES = realtime::TRACE_BYTES`（`signed_business.rs:57`），仅
  `#[cfg(cyxia_business_realtime)]` 时由 `kernel_metadata_charge()` 计入
  （`signed_resident.rs:95-96`）。
- 另注意 `kernel_metadata_charge()` 在 `not(cyxia_business_realtime)` 时额外加一个 8 B
  `AtomicU64`（`DYNAMIC_DISPATCH_RESUME_NS`，`signed_resident.rs:109-110`）。因此同一 feature
  集合下 RT 对非 RT 的净差是 `TRACE_BYTES − 8 B`；RECORDS 128→192 的差仍是纯 +8,192 B。

## 实际编译与元数据账（aarch64，dev，unsigned）

构建命令均为：

```sh
CYXIA_CONTROL_PLANE=off CYXIA_STARTUP_CATALOG_DIR=<catalog> \
git cyx-run cargo build --locked --offline -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat [--features <features>]
```

这些是带测试签名 catalog 的 **unsigned dev 构建**（未做 lifecycle 签名，未跑 Guest）；charge 来自
编译期 `kernel_metadata_charge()`，与优化级别/LTO 无关。`V0303_KERNEL_METADATA_REPORT`
由 `tests.host.test_metadata_gate.report_from_elf` 读取，并在宿主执行生产 `check_charges`。

| 配置 | feature | 使用 catalog | `kernel_metadata_charge` | 余量（≤524,288） | `const assert` / 门 | ELF SHA-256 |
| --- | --- | --- | ---: | ---: | --- | --- |
| 默认 signed RT 内核 | `default` | `df04-fixture-on/catalog`（RT） | **105,412** | 418,876 | 此 cfg 不编译聚合 assert（无 task_services）；`check_charges` 路径按上限核对 | `93c0eabe…`（最终无 report 构建） |
| browser-capacity + RT | `v0303-browser-capacity-trial` | `ow02-trace-fixture/browser-capacity-rt/catalog` | **513,462** | 10,826 | **assert 通过**；metadata gate 通过 | `380d2edb…` |
| jit-tombstone + RT | `v0303-jit-tombstone-trial` | 同上 | **517,254** | 7,034 | **assert 通过**；metadata gate 通过 | `b60b2adf…` |
| group-parallel + RT | `v0303-group-parallel-trial` | 同上 | **366,022** | 158,266 | 该 feature 不在聚合 assert 列表；report 已导出、metadata gate 通过 | `d30b9e5c…` |
| native-fork-vm（无 RT 资产，CI 形态） | `v0303-native-fork-vm-trial` | `ow02-trace-fixture/no-rt-browser-capacity/catalog` | **502,346** | 21,942 | **assert 通过**；metadata gate 通过 | `5fa1cd15…` |
| group-arena（无 RT 资产，CI 形态） | `v0303-group-arena-trial` | `ow02-trace-fixture/no-rt-group-arena/catalog` | **513,227** | 11,061 | **assert 通过**；metadata gate 通过 | `65444987…` |

完整 SHA-256 与宿主 metadata-gate receipt 见
`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow02-trace-evidence/` 与
`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/ow02-metadata-gate-<name>/`。
默认 RT 的 report 符号平时不导出（`signed_resident.rs:143` 的 cfg 仅含 group-parallel /
browser-capacity）。为读取默认 RT 的精确 charge，临时把该 report 的 cfg 扩到
`cyxia_business_realtime` 后构建（读出 105,412；该次 ELF sha256
`3c2dac3d7779527e182449d080de9f67332d09080f59cfe9a80514399a230534`），读取后已恢复；
最终源码不含该临时改动。默认 RT 在 128 时的 charge 按精确布局差推算为 97,220。

五份带 report 的最终 ELF 均通过
`tests.host.test_metadata_gate.KernelMetadataGateTests.test_signed_elf_aggregate_passes_frozen_startup_gate`
（宿主退出码 0，生产 `check_charges` 接受）。`v0303-browser-capacity-trial` 与
`v0303-jit-tombstone-trial` 的实际 cargo build 也在编译期通过了
`const _: () = assert!(kernel_metadata_charge() <= Row::KernelMetadata.limit_bytes());`。

### 混合组合边界（residual，owner 注意）

把 RT 资产合成进 native-owner trial catalog 后，192 并非对所有理论组合都可容纳：

| 理论混合组合（合成 catalog） | 192 charge | 对 524,288 | 128 charge（推导） | 说明 |
| --- | ---: | ---: | ---: | --- |
| `v0303-native-fork-vm-trial` + RT | **527,150** | **超 2,862** | 518,958（可容纳） | 192 触发 `E0080` 聚合 assert；这是唯一由本改动翻转的混合组合 |
| `v0303-group-arena-trial` + RT | 538,031 | 超 13,743 | 529,839（已超 5,551） | 128 时已不可容纳，不是本改动回归 |

- 对 native-fork-vm + RT，`kernel_metadata_charge(N) = 502,346 + (128N + 236) − 8`。
  `N=169` 时 `TRACE_BYTES=21,868`、charge=`524,206`（余量 82 B）；`N=170` 时
  charge=`524,334`（超 46 B）。**169 覆盖不了 D3 实测 ≈175**，因此没有静默降级；
  按 owner 批准保留 192，并在此登记边界。
- 当前所有 CI/RT fixture 都不把 `business-realtime.bin/sig` 与 native-owner trial catalog
  组合：RT 资产只由 `tools/verify_v0303_realtime_default.py:prepare`（经
  `tools/v0303_realtime_catalog.py:write_fixture`）写入；`tools/native_owner_native_ci.py`、
  `tools/native_dynamic_sdk_ci.py`、`tools/native_owner_arena_fixture.py` 的 catalog 都没有
  `business-realtime.*`。因此默认 RT 构建与既有 native-owner signed 构建均不受影响；若以后
  要让 RT 与 `v0303-native-fork-vm-trial` 共存，须先处理 2,862 B 的缺口（或重新裁决容量），
  不能只改 `RECORDS`。编译期 assert 会直接拒绝该混合组合，不会静默准入。
- 未测 `v0303-browser-profile` / dynamic-runtime 与 RT 的混合组合；这些组合的 `V0303_*`
  report 与 charge 不包含在本报告的实测结论中。

## 改动与测试

- `kernel/src/arch/aarch64/production/signed_business/realtime.rs:26`：`RECORDS 128 → 192`；
  其他行未动（`TRACE_BYTES` 表达式、`emit`/`queue_trace`/loss 路径原样）。
- `tests/host/test_realtime_observation.py`：把容量相关循环从字面 128 改为从实际
  `RECORDS` 派生的 `adapter::CAPACITY`；新增直接读取生产常量/`size_of` 的布局 pin 与容量行为
  回归（见下）。`OutputQueue<128>` 是 128 **字节**帧队列，与 RT `RECORDS` 无关，保持不变。
- 新布局 pin 均来自真实被抽出的生产源码/结构：`EVENT_BYTES=32`、`CAPACITY=192`、
  `RECORD_BYTES=6,184`、`RING_BYTES=24,736`、`TRACE_BYTES=24,812`、`TRACE_BYTES−RING_BYTES=76`。
- 新行为：
  - 恰好 192 条入队再排空：192 条 `RT_SETTLE` 全部按序保留、无 `RT_TRACE_LOST`、`pending==false`；
  - 第 193 条：先报告 `RT_TRACE_LOST a=1 b=1 c=0`，随后仍按序保留 0..191 的 192 条；溢出的
    b=999 不出现（fail-closed 报告，不覆盖/不逆转保留前缀）；
  - 192+8 条：loss 累计为精确 `b=8`，保留 192 条原序记录后 `pending==false`（sticky loss 不丢）；
  - 原有“溢出不饿死已记录事件”“满 CPU 不饿死另一生产者”两用例改为使用 `CAPACITY` 边界后仍通过。

| 命令（工作树内） | 退出码 | 结果摘要 |
| --- | ---: | --- |
| `git cyx-run python3 -B -m unittest -v tests.host.test_realtime_observation` | 0 | 2 passed（9 个 production case + 3 个 observation 单测） |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v tests.host.test_v0303_realtime_default` | 0 | 34 passed |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v tests.host.test_v0303_realtime tests.host.test_v0303_realtime_strict tests.host.test_realtime_publication tests.host.test_realtime_worker_settlement tests.host.test_realtime_catalog_inputs tests.host.test_f02_rt_evidence_drain tests.host.test_f02_rt_default_capture_replay tests.host.test_f02_rt_media_topup_recovery tests.host.test_rt_default_media_topup_replay` | 0 | 45 passed |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v tests.host.test_signed_resident_fence tests.host.test_signed_startup_wait tests.host.test_signed_scheduler_settlement tests.host.test_process_vm_owner` | 0 | 16 passed |
| `git cyx-run cargo test --locked --offline -p cyxia-kernel-core --features v0303-realtime-trial --test realtime` | 0 | 17 passed |
| `CYX_METADATA_GATE_ELF=<elf> ... python3 -B -m unittest tests.host.test_metadata_gate...test_signed_elf_aggregate_passes_frozen_startup_gate` | 0 | 5 份带 report ELF 都通过 `check_charges`（513,462 / 517,254 / 502,346 / 513,227 / 366,022） |
| `git cyx-run cargo fmt --all -- --check`；`git cyx-run cargo fmt --all` | 0 | clean，无额外格式化改动 |
| `git cyx-run env PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v tests.host.test_chromium_binding_freshness` | 1 | **预期未通过**：`Native reference changed: kernel/src/arch/aarch64/production/signed_business/realtime.rs`（见下 SG-1） |

## 设计 / SG-1 待办（本 lane 未改）

1. `docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md:149`：`每 CPU 128 条` → `每 CPU 192 条`。
   这是设计册中唯一带该容量数字的条目；`03_需求与验收追溯矩阵.md:1646`（RT-T36）文字不含量，
   语义保持；修改后需按既有流程重新生成 `manifest.json` / `SHA256SUMS.txt`（owner/lead）。
   另外 `docs/implementation/v0303-realtime-default.md:59` 逐字重复了同一句“每 CPU 128 条”
   （引用 F02 的实现说明），应随 F02:149 一并于集成时改为 192。
2. 历史实现报告 `docs/implementation/f02-rt-default-diagnosis-fixes-20261219.md:24,192,196,235`
   记录的是 O2 owner 选项与旧 128 事实；保留原文作为历史，在集成报告注明 O2(b) 已批准并按
   本报告实施，旧失败记录不删。`docs/implementation/f02-rt-default-a3-qmp-timeout-triage-20261219.md:262-266,324`
   的 `RECORDS=128`/`Trace<128>` 是旧 artifact 的实测记录，同样保留为历史，不重写。
3. SG-1 来源绑定：`ports/chromium/sandbox_profiles.json` 仍绑定 `realtime.rs` 旧 sha256
   `5333d6945975b3076135c3394f5b17945f75eb4361ea5efdeee1830b0f2df3b5`；新 sha256 为
   `fe61adb054e3431434a2be6ff927dc715c72d81f889190a8b1dd0f2620f4e040`。
   按既有 SG-1 提交链需重绑并同步：`ports/chromium/sandbox_profiles.json`、
   `ports/chromium/upstream.lock.json`、`ports/chromium/profile_binding_candidates.json`、
   `docs/design/v0.30.3/verification/browser/profile_binding_candidates.json`、`manifest.json`、
   `SHA256SUMS.txt`。本 lane 按授权范围未改这些文件；因此 `test_chromium_binding_freshness`
   在 rebind 前会按上述错误失败。
4. 未改 `docs/design/v0.30.3/verification/rt/` 或 verifier；无 manifest/门状态提升。

## 未运行项 / 残余

- 未做 lifecycle 签名、未跑 QEMU Guest/native RT 重跑、未做 release/LTO 构建；本证据是编译期
  布局/账本与宿主测试证据，不是 Guest 通过或 RT-P2/RT-P3 证据。
- 未重跑全量 host suite；只运行了上表相关模块与 metadata gate。
- RT + `v0303-native-fork-vm-trial` 的理论混合组合在 192 下编译期被拒绝（527,150 > 524,288）；
  当前 CI/RT catalog 不组合这两类资产。若要支持该组合，需 owner 另行裁决（≤169 或回收字节）。
- 所有本地证据与日志位于 `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/`（`ow02-trace-evidence/`、
  `ow02-metadata-gate-*/`、`ow02-build-*.log`、`ow02-host-*.log`、`ow02-test-*.log`）。
