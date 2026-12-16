# F02 原生 RT 重跑新失败模式取证诊断（2026-12-16）

**对象**：本地主线 `work/v0303-unified-integration` @ `243fe78e4d8a2259897e7c1fcb0cb48e253d9f4b`
（系统盘 `/Users/robin/CyxiaOS-V0.30.3-Code`，含 10 个 F02 lane + chromium 重绑），
重跑证据 `/Volumes/CyxiaOS-v0303-Cache/rt-rerun-20261216/`（三场景均 FAIL，Guest 实际运行）。

**结论摘要**：

1. **失败模式 1（`duplicate CPU or shared MTTCG thread`）根因 = 上游 QEMU 在 macOS 的
   thread-id 报告缺陷 × 2026-12-15 新增的 verifier 拓扑门**，不是 MTTCG 失效、不是 L9
   QEMU 重建回归、不是内核回归、不是宿主争用。`qemu_get_thread_id()`（QEMU
   `util/oslib-posix.c:97`）在 `__APPLE__` 落入 `#else → return getpid()` 分支，所有线程
   报告同一 PID；MTTCG 本身经实验证实正常工作（4 个独立 vCPU 线程）。该拓扑门
   （dd0d8381，12-15）在 Darwin 上用认证 QEMU **结构性不可满足**；仓库与缓存卷中
   **没有任何捕获曾通过该门**（任何宿主）。历史 PASS（final-5，12-13）使用的 judge
   （ad65008d）尚无此检查。
2. **失败模式 2（periodic-on Decision 500μs 超支）根因 = 当前内核启动期 Decision 服务
   turn 在本 Darwin 宿主 TCG 执行速度下 CPU 成本超过 500μs 全域授权**，可复现
   （3 次运行、2 种 QEMU 构建：518503 / 629001 / 620291 ns），**L9 重建计量因素已实证
   排除**（PMU 补丁修复前后逐字一致；CI 构建 2b2212ff 同样超支）。超支 turn 成本构成
   随运行变化（enter/return、ReadSnapshot SVC、ServiceCall-Ingress SVC），是宿主速度
   敏感的整体 turn 成本问题，不是单一固定热点。**同一字节能否在安静/Linux 宿主下通过
   为 UNKNOWN**（PR#362 之后任何宿主均无原生 PASS 证据），环境/代码归因边界见 §4.6。
3. **scratch-first-error.bin 全零 = 红鲱鱼确认**：三场景 LAST_ERROR_CODE/SITE/SECTOR
   均为 0，scratch 错误从未触发，非 L2 media 回归。
4. **off 场景 Guest 侧完全健康**：periodic-off / budget-off 均 BUSINESS_READY 并完成
   注册工作负载（3×RT_COMPLETE / RT_STOP），无任何超支/fence，唯一失败即拓扑门。

**未改任何内核源码、QEMU 源码、verifier、预算/阈值/判据/计费类别；未 push；未以
构建/宿主冒充原生 PASS。三场景原 FAIL 记录原身份保留。**

## 1. 身份绑定（manifest.json 含全部 SHA-256）

| 项 | 值 |
| --- | --- |
| 源 HEAD / 分支 | `243fe78e…` / `work/v0303-unified-integration`（诊断期间 live 复查未移动，工作树干净） |
| 判定器 | `tools/verify_v0303_realtime_default.py` SHA-256 `c2b36db7debdeb6f…`（= ef46e41f 版本） |
| 认证 QEMU（L9 重建） | `a06346b96784fcb8…`，upstream `f8ed8165…` + 双补丁，`PRODUCTION_PMU_CNTPCT` attested，v10.2.2-dirty |
| periodic-on kernel | `43111684b1ed399d…`（原重跑与诊断重跑字节一致） |
| 修复前 QEMU 原件 | `e5be7d6a2383d7ba…`（lane-9/qemu-pre-repair/，仅 PMU 补丁） |
| CI / final-5 QEMU 原件 | `2b2212ff132655c3…`（target/qemu-f8ed8165-18ae-ci-apple-arm64/，双补丁） |
| 宿主 | Darwin arm64（macOS 26.5.2），8 核 / 16 GiB；实验期间 load 2.1–3.2，无并行 lane 编译，桌面进程活跃（WindowServer 31–43%、Edge、VS Code 等） |

历史对照身份（只读引用）：final-5（12-13，judge `ad65008d…` = 8a473615，QEMU
`2b2212ff…`，三场景 PASS）；rt-meter 70e44793 / rt-startup-wait 8b56105b（QEMU
`d80cd6a3…`，agent 沙箱 `/workspace/scratch`，宿主 OS 未记录）；b65c4602 CI（Linux
runner）。详见 f02-cross-host-20261216/report.md 与 f02-rt-default-head-20261216/report.md。

## 2. 失败模式 1：`duplicate CPU or shared MTTCG thread`

### 2.1 检查逻辑

`reference_topology()`（verifier 132–170 行）在最终 stop 后解析 QMP transcript：
`stop → query-status(paused) → query-cpus-fast`，要求 4 个 vCPU 满足
`target=aarch64`、`qom-type=cortex-a53-arm-cpu`、`cpu-index∈[0,4)`、`thread-id>0`，
且 **`len(indices) == len(threads) == 4`**（cpu-index 与 thread-id 各自互异）。
periodic-on 在 guest 失败检查处先行中止（transcript 中 0 次 query-cpus-fast），
periodic-off / budget-off 到达该门并失败。

### 2.2 实际拓扑（原重跑 qmp.jsonl）

- periodic-off：4 个 vCPU `thread-id` 全为 **16165**；budget-off 全为 **16754**。
- cpu-index 0..3 互异、类型正确——失败仅在 thread-id 互异性。

### 2.3 根因：macOS 上 `qemu_get_thread_id()` 返回 PID

QEMU 源树 `util/oslib-posix.c:97–112`（基础提交 f8ed8165 即如此，非补丁引入）：

```c
int qemu_get_thread_id(void)
{
#if defined(__linux__)
    return syscall(SYS_gettid);
#elif defined(__FreeBSD__) ... __NetBSD__ ... __OpenBSD__ ...
#else
    return getpid();      /* macOS(__APPLE__) 落入此分支 */
#endif
}
```

`qmp_query_cpus_fast`（hw/core/machine-qmp-cmds.c:61）直接报告 `cpu->thread_id`；
MTTCG 下每个 vCPU 线程在 `mttcg_cpu_thread_fn`（accel/tcg/tcg-accel-ops-mttcg.c:81）
调用 `qemu_get_thread_id()` 赋值——在 macOS 上全部等于进程 PID。

**直接验证**：运行态 QEMU（pid=17749）query-cpus-fast 返回
`[17749,17749,17749,17749]`，`all == pid → True`。

### 2.4 隔离实验（topo-probe-results.json / sample-multi-excerpt.txt）

最小探针（`-S` 无 kernel 预启动拓扑**不具判别力**——vCPU 线程在首次 cont 才创建；
探针改为与 verifier 一致的 cont→stop→query-cpus-fast）：

| 二进制 | thread=multi | thread=single |
| --- | --- | --- |
| Homebrew 上游 10.2.2（未补丁） | 1 个互异 thread-id | 1 |
| 当前 a06346b9（L9 重建） | 1 | 1 |
| 修复前 e5be7d6a（重签副本） | 1 | 1 |
| CI 2b2212ff（重签副本） | 1 | 1 |

**包括未补丁上游在内全部共享 thread-id** → 非 L9 重建问题，是 macOS 平台共性。

**MTTCG 本身正常**（同一 kernel、运行 3s 后）：
- `ps -M`：thread=multi **9 线程** vs thread=single **6 线程**（差 3 = 4 个独立 vCPU
  线程 vs 1 个 rr TCG 线程）；
- `sample` 调用栈含 `mttcg_cpu_thread_fn`（4 个 vCPU 线程栈）；
- `-accel tcg,thread=multi` 被接受（无 icount、无 "MTTCG not supported" 警告，
  qemu-stderr.log 0 字节）；tcg-all.c 的 ON_OFF_AUTO_ON 路径选择 mttcg ops。

### 2.5 时间线：拓扑门是新增判据，从未在任何宿主通过

- `8a473615`（12-13）judge `ad65008d…`：**无 reference_topology**；final-5 三场景
  PASS 即此版本（QEMU 2b2212ff，macOS 构建）。
- `dd0d8381`（12-15，"test(E02-02): cross-check the signed reference boot against
  stopped QMP topology"）：**引入** thread-id 互异要求。
- 当前 judge `c2b36db7…`（ef46e41f 合并）继承该门。
- 全仓证据目录 + 缓存卷 lane-* 搜索 `"vcpu_indices"`：**0 命中**——没有任何捕获
  （任何宿主）曾通过该门。12-15 之后的捕获要么在 Linux 沙箱先因 guest 失败中止
  （r3/rt-meter/rt-wait/CI 均 topology=null），要么被宿主环境阻断（L9 四次 NOT_RUN），
  本次重跑是该门首次在 Darwin 实际执行。

### 2.6 归因结论与修复建议

**归因：环境/平台工具缺陷（上游 QEMU macOS thread-id 报告）× 新增 verifier 判据的
平台隐含假设（Linux gettid 语义）。** 排除：L9 重建（上游同样行为）、内核回归
（off 场景 guest 完全健康）、宿主争用/亲和（thread-id==PID 与负载无关，MTTCG 线程
真实存在）。

修复**需设计所有者裁定**（诊断 agent 不单方面改动认证身份或判据）：

1. **QEMU 侧（推荐）**：在认证补丁集中增加 macOS 分支
   `#elif defined(__APPLE__) return (int)pthread_mach_thread_np(pthread_self());`
   （util/oslib-posix.c）。注意 `qemu_identity`（tools/linux_process_native_ci.py:164）
   要求工作树 diff **恰为双补丁 7 文件**——新增第 8 文件必须同步更新
   `QEMU_PATCHES` 固定摘要并重新认证，属生产工具身份变更。
2. **或 Linux 执行**：在 Linux 宿主（CI）运行同一固定工作负载，gettid 语义下该门
   可满足；这也是全部历史捕获的执行路径。
3. 不建议削弱 thread-id 互异判据来"适应" Darwin——那会改变判据语义（红线）。

**在任一修复落地前，Darwin 本机无法产生该 verifier 的正式 PASS（拓扑门结构性阻断），
与 guest 行为无关。**

## 3. scratch-first-error 红鲱鱼确认

三场景 `scratch-first-error.bin`（24B）全零（code/site/sector=0，sha256
`9d908ecfb6b256de…` 三场景相同）。verifier 将其标为 `authoritative:false` 诊断量；
全零 = scratch_blk 从未记录错误，**不是 L2 media 回归**。原重跑 serial 的 media 路径
（W11_MEDIA_STEP/IO/QUEUE）正常推进至 BUSINESS_ENTROPY。

## 4. 失败模式 2：periodic-on Decision 500μs 超支

### 4.1 失败语义与定位

`Fault::Budget{actor,used,prepaid}`（signed_resident.rs:1319）在
**单 turn 实际 CPU（receipt.actual_ns）> 该 turn 授权（grant.reserved_ns()）** 时触发；
`V020_SIGNED_RESIDENT_OVERRUN a=2 b=518503 c=500000` 即 actor.id=2
（**DeterministicController**，role_manifest_v0199.rs:87）、实际 518503ns、授权 500000ns
（`DECISION_DOMAIN_LIMIT_NS`，role_budget_v0199.rs:14，全域授权来自
minimum_decision_grant 的 staged 启动服务路径）。

预算 trace 解码（decode_budget_trace.py，20 字头 + 8 字行，未 sealed 诊断前缀）：
原重跑 **row 1574**（末行）：Decision、slot=3、domain=1、quota=500000、
actual=518503、wall=22504415008（window 225）、dwall=1702992、ret=1。
此前同角色 turn：`[202040, 303537, 396456, 247835, 306662]`；Publisher(id=8) turn：
`[224754, 306452, 176706, 359827, 307042, 270874]`。scope0（kernel Coordination）
最大单段 391795ns，远低于 2ms 上限——**历史 Coordination 签名已消失**。
启动等待探针（226 次等待）latest CPU 335956ns / max 444377ns，无 gap_fault——
等待路径健康，超支发生在**活跃 Decision 服务 turn**。

### 4.2 可复现性隔离实验（3 次运行、2 种 QEMU 构建）

| 运行 | QEMU | kernel | OVERRUN b | 超支幅度 | turn 成本构成 |
| --- | --- | --- | --- | --- | --- |
| 原重跑 18:10 | a06346b9（L9 重建） | 43111684 | **518503** | +3.7% | TURN_PHASE enter/return=263584、syscall=0（该 turn 无 SVC） |
| 诊断重跑 18:27（新 OUT、无并行 lane 构建） | a06346b9 | 43111684（字节一致） | **629001** | +25.8% | SLOWEST_SVC **0x40 ReadSnapshot**=530292；TURN_PHASE syscall=530292 |
| 跨二进制 18:31 | 2b2212ff CI 构建（重签副本 1766d97d） | 43111684 | **620291** | +24.1% | SLOWEST_SVC **0x50 ServiceCall**=530081；SERVICE_PHASE=**1 Ingress** |

- 诊断重跑为**正式 verifier run**（新 OUT、plan/source/attestation/build/run 全绑定，
  53s 完成）；跨二进制为**诊断性 capture()**（刻意绕过 attestation——执行的不是
  源树构建而是 CI 二进制重签副本，run.json 记录执行副本哈希，原件哈希见 manifest）。
- 诊断重跑 DC turn 共 14 个（222498–629001），超支仍是**最后一个 turn**（ret=0）；
  原重跑 6 个 DC turn。启动所需 turn 数随宿主速度变化。
- **结论：超支可复现，且与 QEMU 构建无关**——final-5 曾用的 CI 构建同样超支。

### 4.3 QEMU 重建计量因素排除（双重证据）

1. **源码级**：L9 修复前后 PMU 计量部分（cpu-exec.c / cpu-common.c / cpu.h /
   cpregs-pmu.c 的 +/- 行）**逐字一致**（diff 比对通过）；L9 新增的 CNTPCT 补丁只
   移除 CNTPCT_EL0 读的 BQL 串行化（ARM_CP_IO_READ_NO_BQL），影响 wall 读延迟，
   **不影响 PMU CPU 计量**（cycles_get_count → cyxia_exec_ns，CLOCK_THREAD_CPUTIME_ID
   包裹 tcg_qemu_tb_exec）。
2. **实证级**：§4.2 跨二进制实验——不同构建、相同补丁源，同样超支。

### 4.4 历史对照（无可比包络）

- **70e44793（rt-meter）**：trace 323 行**无 Decision 行**，4.6s 时 Recovery
  9,020,286>8,000,000 fence——旧树在到达 staged Decision 服务前已失败。
- **8b56105b（rt-startup-wait）**：1.5s 时 COORD_OVERRUN 2,201,761 fence——同样未到达。
- **b65c4602（CI Linux）**：Ready 后 Coordination fence（a=34,731/19,071/19,470）。
- **final-5（12-13，PASS）**：judge 无拓扑门；kernel 8dfd36c9（PR#362 之前），
  Decision 授权逻辑此后被 8a473615/86f00291/ca2fc673 修改——非受控对照。
- **PR#362 之后任何宿主均无原生 PASS**（L9 报告已确认）。staged Decision 服务本身
  引入于 11-29（58a5f719），但全域 500μs 授权与快照工作拆分是 PR#362
  （ca2fc673 "reserve full publisher input turns / reduce CPU0 settlement work"、
  4ea55931 "bound snapshot work / notify CPU0 of stopped dispatches"）的改动范围；
  两提交自述 "Ordinary cold boot and the default signed matrix still fail locally" /
  "intermittent startup and coordination overruns on the Darwin host"。

### 4.5 宿主条件（描述性，非归因遥测）

- 实验期间无并行 lane 编译，但桌面活跃（WindowServer 31–43%、Edge/VS Code/WeChat），
  load 2.1–3.2；8 核（4P+4E 类 Apple Silicon）上 TCG vCPU 线程可能落在 E 核或受争用
  P 核——CLOCK_THREAD_CPUTIME_ID 计时间不计周期，**同量 guest 工作在慢核上 = 更多 ns**。
  这是 sibling turn 2–2.6x 方差（202k–629k）的合理机制，但无逐线程核 placement 遥测，
  不作为已证归因。
- 原重跑期间缓存卷 I/O 退化显著：serial `V020_W11_MEDIA_IO_SLOW_50MS a=1373`、
  `MAX_LATENCY_US a=101313`（1373 次 >50ms IO，最大 101ms）；缓存卷后端 ExFAT over
  USB 95% 满（L9 §3.2）。IO 延迟主要影响 wall，但伴随的宿主争用会膨胀线程 CPU 时间。
- 两次主导 SVC 类型不同（ReadSnapshot vs ServiceCall-Ingress）而量级相近（~530μs），
  提示共同成本因子（大块拷贝+认证在 TCG 下的执行速度），而非某一新增固定热点。

### 4.6 归因结论与修复建议

**归因：当前内核（PR#362 时代）启动期 Decision 服务 turn 的 CPU 成本在本 Darwin 宿主
TCG 执行速度下超过 500μs 全域授权；可复现、宿主速度敏感、非 QEMU 重建计量伪影。**
区分边界：

- **已排除**：QEMU 重建（§4.3 双重证据）、PMU 计量机制变更、等待路径故障、
  Recovery/Coordination 旧签名（本运行均健康）。
- **未定（UNKNOWN）**：同一字节在安静/Linux 宿主是否 ≤500μs。若 Linux 也超支 →
  PR#362 时代 turn 工作量相对授权偏紧，属 L1 内核设计问题；若 Linux 通过 → Darwin
  宿主速度边界。**现有证据不能区分**，不做超出证据的断言。

建议（按序）：

1. **受控 Linux 对照捕获**（CI，同一 kernel/QEMU 补丁源字节，记录宿主负载）——这是
   分离宿主速度 vs 代码成本的唯一决定性实验；同时 Linux 下拓扑门可满足，一次捕获
   可同时回答两个失败模式。
2. 若 Linux 也超支：由 L1（内核 lane 所有者）在**不改预算/阈值/判据**前提下评估
   staged Decision turn 工作拆分（快照拷贝/认证的分窗继续），属设计变更需裁定。
3. 若仅 Darwin 超支：记录 Darwin 为该门的非合格宿主（叠加 §2 拓扑门阻断），给出
   可靠重跑条件（见 §6）。
4. 不建议单方面提高 500μs 授权或改判（红线）。

## 5. off 场景 Guest 健康度（佐证模式 1 非内核回归）

- periodic-off：`BUSINESS_READY a=1 b=14`、`CYXIA_CONTROL_PLANE 0,0,epoch1`、
  3×RT_COMPLETE + 第 4 RT_RELEASE，到达注册捕获边界；trace 1708 行**无任何
  actual>quota**。
- budget-off：`BUSINESS_READY`、`RT_STOP a=2 b=7 c=26461342`；trace 2328 行无超支。
- 两者唯一失败 = 拓扑门（§2）。Guest 行为侧无回归证据。

## 6. 可靠重跑条件（本机，供后续受控捕获）

1. 并行 lane 编译归零（`ps` 确认无 rustc/cargo 活动）、桌面负载最小化；记录捕获期间
   load/内存压力/并行状态（本目录 host-*.txt 为模板）。
2. 缓存卷健康：ExFAT 后端 95% 满是 I/O 退化根因，清理或迁移后再跑；避免冷读崩塌
   污染 wall 与伴随争用。
3. 新二进制 AMFI 窗口：xattr -c + codesign -f -s - 后验证可执行（L9 §3.1 窗口闪烁
   风险）；认证 QEMU a06346b9 已在缓存校验白名单。
4. **即使宿主安静，Darwin 本机仍被拓扑门结构性阻断（§2）**——正式 PASS 需先落地
   §2.6 的 QEMU 身份裁定或改在 Linux 执行。本机重跑只能用于行为侧取证（如本次
   Decision 复现实验），不得冒充正式 PASS。

## 7. 隔离实验清单

| # | 实验 | 结果 | 排除/确认 |
| --- | --- | --- | --- |
| 1 | 原重跑 qmp.jsonl 拓扑解析 | 4 vCPU 共享 thread-id（16165/16754） | 失败签名定位 |
| 2 | thread-id == PID 验证（pid 17749） | 全等 | getpid() 报告缺陷 |
| 3 | 4 二进制 × multi/single 探针（含未补丁上游） | 全部 1 个互异 id | 非 L9 重建；macOS 平台共性 |
| 4 | ps -M 线程计数 multi=9 / single=6 + sample | 4 独立 vCPU 线程，mttcg_cpu_thread_fn | MTTCG 正常，非 rr 回退 |
| 5 | judge 版本史 + 全证据搜索 vcpu_indices | 门 12-15 新增；0 捕获通过 | 新判据 × 平台假设 |
| 6 | PMU 补丁修复前后 diff 比对 | 逐字一致 | 重建计量因素（源码级） |
| 7 | 诊断重跑（正式 run，新 OUT，安静宿主） | 629001>500000 复现 | 非单次抖动 |
| 8 | 跨二进制 capture（CI 2b2212ff + 同 kernel） | 620291>500000 复现 | 重建计量因素（实证级） |
| 9 | 三场景 scratch-first-error 解码 | 全零 | 红鲱鱼确认 |
| 10 | 历史 trace 解码（rt-meter/rt-wait/final-5） | 旧树无 Decision 行/先失败；final-5 无拓扑门 | 无可比包络；时间线 |

## 8. 红线遵守

- 未改预算/阈值/捕获期限/判据（Decision 500μs、Coordination 2ms、Recovery 8ms 等
  全部原样）；未重分类计费；未提升工程门。
- 未改内核源码（系统盘工作树源码零改动，诊断期间 HEAD 未移动）；未改 QEMU 源码
  （a06346b9 身份不变）；未改 verifier。
- 未以构建/宿主冒充原生 PASS：诊断重跑与跨二进制捕获均如实记 FAIL；跨二进制实验
  明确标注 attestation 绕过与执行副本身份。
- QEMU 不外推硬件；历史失败记录原身份保留；原重跑证据目录只读未写入。
- 不 push；证据新目录仅落系统盘 docs/implementation/evidence/（未提交，提交/集成
  由派发方按主线纪律决定）；大输出留缓存卷 rt-diag-20261216/。

## 9. 未尽事项

1. **Linux 受控对照捕获**（§4.6 建议 1）——分离 Decision 超支的宿主速度 vs 代码成本，
   并首次实际验证拓扑门在 Linux 的可满足性。需 CI 派发，本轮未做。
2. **QEMU macOS thread-id 补丁的身份裁定**（§2.6）——需设计所有者批准扩展认证补丁集
   （7→8 文件）并重新认证；本轮仅给出补丁位置与代码建议，未实施。
3. Decision 超支 turn 的指令级归因（哪个拷贝/认证步骤主导 ~530μs SVC）需成对同时
   采样探针（f02-cross-host §5 规格）+ 安静宿主捕获；现有 trace 粒度不足以定位。
4. E/P 核 placement 遥测缺失——宿主速度机制为合理推断而非已证归因。
5. 缓存卷 ExFAT 95% 满的清理/迁移（宿主运维，超出本诊断范围）。

## 10. 复现

```sh
# 拓扑探针（任一 QEMU 二进制；cont→stop→query-cpus-fast）
python3 docs/implementation/evidence/f02-rt-rerun-diagnosis-20261216/topo_probe.py \
  /Users/robin/cyxia-native/qemu-exact-20261106/build/qemu-system-aarch64 multi

# 预算 trace 离线解码（只读）
python3 docs/implementation/evidence/f02-rt-rerun-diagnosis-20261216/decode_budget_trace.py \
  /Volumes/CyxiaOS-v0303-Cache/rt-rerun-20261216/periodic-on/capture/V020_SIGNED_CPU_BUDGET_TRACE.bin

# 诊断重跑（正式 verifier，新 OUT；本机仍会 FAIL 于拓扑门/guest 超支，如实记录）
git cyx-run python3 -B tools/verify_v0303_realtime_default.py run \
  --qemu /Users/robin/cyxia-native/qemu-exact-20261106/build/qemu-system-aarch64 \
  --qemu-source /Users/robin/cyxia-native/qemu-exact-20261106 \
  --output /Volumes/CyxiaOS-v0303-Cache/rt-diag-20261216/rerun-periodic-on-2 \
  --rustc /Volumes/CyxiaOS-v0303-Cache/lane-1/rustc-wrap-bin --case periodic-on

# 跨二进制诊断捕获（非正式；attestation 刻意绕过，见脚本头注）
git cyx-run python3 -B docs/implementation/evidence/f02-rt-rerun-diagnosis-20261216/cross_binary_capture.py
```

大输出（不入树）：`/Volumes/CyxiaOS-v0303-Cache/rt-diag-20261216/`
（rerun-periodic-on/ 正式诊断重跑全量、cross-binary-2b2212ff/ 跨二进制捕获、
sample-multi.txt 全量采样、topo-probe-results.json、host-*.txt）。