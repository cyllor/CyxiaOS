# V0.30.3 重构 R1：默认 RT 原生失败与基线对照证据

日期：2026-12-13（Asia/Shanghai）。**三次官方尝试均为 FAIL。模块路径修复使后续签名构建成功，但没有使原生 RT 验收通过。** 本包保存首轮编译失败、修正后源码的三例 guest 运行，以及原始基线的三例 guest 对照；不改写此前宿主证据包，也不包含后续 native-owner 结果。

结构化汇总见 [native-evidence.json](native-evidence.json)。全部原始记录按字节保存，失败、警告、绝对路径及历史 HEAD 字段均保留。

## 源码与执行边界

| 尝试 | 捕获的源码 HEAD | 实际执行及官方结果 |
| --- | --- | --- |
| 首次默认 RT 验证 | `05db4694788436ab56d9318719d267328f036312` | 首个 `periodic-on` 在 unsigned 生产构建阶段报 E0583；没有启动 guest，官方 FAIL。 |
| 显式模块路径修正后 | `03813360f5a5dcf4ddce32801b5f1b22c565b30e` | 三例均完成 unsigned/signed release 构建并启动 guest；三例均在业务工作负载进入前失败，官方 FAIL。 |
| 原始基线对照 | `ed4bbb006c95f94fa69b3582e4372518fbc3383f` | 独立 checkout，三例均完成 unsigned/signed release 构建并启动 guest；三例均在业务工作负载进入前失败，官方 FAIL。 |

三次尝试均调用 `tools/verify_v0303_realtime_default.py run --case all`，完整命令、源码清单与计划保存在各自原始 runner 元数据及 `plan/source/result` 文件中。成功进入 guest 的两组都预先登记 `periodic-on`、`periodic-off`、`budget-off`，**每个源码版本每例只启动一次，没有重试或修改阈值**。首轮因编译失败而没有 guest，不能算作三个已执行失败用例；两组的六次 guest 运行也不是六项不同正式需求。

判定器 SHA-256 在三组记录中相同，为 `ad65008dd032c6063800d6e14950186fe3cf0bb21ca78a1b6430f51a69266e94`。QEMU 二进制 SHA-256 相同，为 `52dc6839868ef14f7caba125d1024ad6824ddb5daea4744b3a2cfea3850fc97c`；原始结果同时保留 PMU/CNTPCT 补丁资格记录。基线使用相同显式 Rust/Cargo 1.95、QEMU 与 libfdt 路径，运行前后 HEAD 不变且工作区 clean。这些相同项不构成宿主运行噪声或全部时间条件一致的证明。

[第一份源码等价记录](records/source-equivalence.json) 保留本地 `9cad3a5…` 与发布 `05db469…` 的相同 tree `72f28c159c961f7cd32d9c60e03c933e953530cb`；[路径修正等价记录](records/source-equivalence-path-fix.json) 保留本地 `fcec89a…` 与发布 `0381336…` 的相同 tree `205d54287d6f88893d05cf77e92e33d60f2e858d`。这些是历史源码身份记录，不是后来 HEAD 的测试声明。[基线准备记录](records/baseline-refactor-prepare.json) 保存独立 Git checkout、只读对象 alternates、shallow 边界和 sparse 路径的实际准备方式。

## 模块路径失败及修正的作用

[首轮编译日志](records/rt-default-native/periodic-on/unsigned-build.log.gz) 明确报出 `error[E0583]: file not found for module observation`。真实生产模块装配从 `signed_business` 路径寻找子模块，而新增实现位于 `signed_business/realtime/observation.rs`。修正增加显式子模块路径，并同步宿主 harness 的导入方式。它是首批重构代码中的生产编译失败，不是故意执行的 RED，也不是环境覆盖被拒绝。

修正前后捕获的编译源码 map 只有 `kernel/src/arch/aarch64/production/signed_business/realtime.rs` 的哈希发生变化；Git tree 修正还包括 `tests/host/test_realtime_observation.py`，测试目录不在该编译源码 map 中。修正后的三例 signed release 构建成功，只能说明该编译阻塞已解除。

[observation-path-host 元数据](records/observation-path-host.json) 和 [日志](records/observation-path-host.log.gz) 保留修复工作树上的 20 个 Python 包装测试通过。元数据中 HEAD 仍为 `05db469…`，因为当时修正尚未提交；本包保留原值，**不凭该 HEAD 字段单独把这次宿主运行绑定到完整 `0381336…` 源码树**。日志中的 `historical RED` 属于包装测试明确执行的历史负向控制；包装层、内部 Rust 用例及此前宿主包中的同类重跑不能相加为独立用例数。

## 六次 guest 的实际失败

所有六次 guest 都输出 `SECURE_DEGRADED reason=signed_roles_fenced`，捕获的业务 probe 字节全为零，预算 trace 已填入的前缀中没有 role-grant 行。它们没有进入要验收的 RT 周期或预算业务阶段。原始 UART、probe 和预算快照均保留。

| 源码 / 用例 | UART 标记 | 对应诊断区间 |
| --- | --- | --- |
| 修正后 / `periodic-on` | `COORD_OVERRUN a=4522868 b=1615974768 c=0` | 第 79 行（0 基）：单个 Coordination gap 4,522,868 ns；本窗口累计 5,100,642 ns。 |
| 修正后 / `periodic-off` | `COORD_OVERRUN a=1475136 b=1712659888 c=1` | 第 83 行：跨窗口 gap 1,475,136 ns；旧窗口保守上界 2,253,327 ns。 |
| 修正后 / `budget-off` | `COORD_OVERRUN a=67168 b=4120189296 c=0` | 第 206 行：最后 gap 67,168 ns；本窗口累计 2,005,549 ns。 |
| 基线 / `periodic-on` | `COORD_OVERRUN a=1078707 b=1219610304 c=0` | 第 62 行：gap 1,078,707 ns；本窗口累计 2,464,701 ns。 |
| 基线 / `periodic-off` | `COORD_OVERRUN a=728199 b=1212036640 c=0` | 第 62 行：gap 728,199 ns；本窗口累计 2,258,844 ns。 |
| 基线 / `budget-off` | `RESIDENT_OVERRUN a=0 b=16262509 c=8000000` | 第 15 行：`scope=5` 的 Recovery grant 使用 16,262,509 ns，预付 8,000,000 ns。它不是 Coordination 标记。 |

Coordination 的现有 EL1 子限额是每窗口 2,000,000 ns。跨窗口 gap 要检查两个端点窗口的保守上界，所以修正后 `periodic-off` 的单次 gap 小于 2 ms 仍可能触发原检查。表中的数值来自 [详细对照记录](records/rt-baseline-comparison.json.gz)，该记录保存原始快照哈希、行号、区间、scope、累计上界与对应 UART 数值；完整性脚本会从包内原始字节重新核对这些诊断值。

对于修正后 `periodic-on`，过限 gap 是 `1,611,349,648 → 1,615,974,768 ns`，位于上一段 quiescent wait 已结算之后。该 wait 的 CPU 量为 577,774 ns，`fault=0`、IRQ 计数为 0；下一次 gap 采样报告过限。捕获不含 PC 或调用点，不能进一步把成本归到某条原子写、时钟读取、宿主调度或单条指令。

## 预算 trace 与基线对照的限制

**六份预算 trace 均未封口：magic/version/count 仍为零。官方预算 verifier 会拒绝 `unsealed signed CPU0 trace`。** 按已编译布局解读已填入前缀，只提供停止 guest 后的故障诊断；它不是官方预算回放 PASS，不证明完整账本、窗口或业务验收通过。QMP 捕获本身也将故障观察标为 `authoritative=false`。

两组捕获的源码清单表明，`signed_resident.rs`、`signed_budget_trace.rs`、`role_budget_v0199.rs`、`v0199_budget_trace.py` 与默认 RT 判定器的字节相同，具体哈希保存在汇总和对照记录。基线中也出现启动预算失败，但第三例与修正后的失败类型不同，发生区间和费用也不同。**这些单次对照不能确定根因，不能建立统计等价，也不能排除重构引入的时序回归。** 不得据此把当前原生失败改写为通过或宣布 R1 原生验收完成。

## 原始记录、压缩与完整性

本包保存 **127 份原始文件**，包括：三次 runner 元数据与日志；官方 `result/plan/source`；各已发生构建的日志与 Cargo JSON 消息；小型 fixture `prepare/lifecycle` 元数据；六组 capture 的 `run.json`、原始及文本 UART、三份 probe、两类预算/等待快照、QMP 日志和 QEMU stderr；对照、源码等价及基线准备记录；路径修正的宿主日志与元数据。

日志、Cargo 消息、二进制快照和较大 JSON 以 gzip level 9、`mtime=0` 保存。每份原始字节数、SHA-256、原始绝对路径、包内路径、保存字节数与 SHA-256 都登记于 [native-evidence.json](native-evidence.json)。解压后的内容与原始记录一致，未删改失败或警告。

本包排除 `target/`、编译缓存、`kernel.elf`、其他 ELF/object/package 制品、`disposable.raw`、seed 磁盘和 fixture 构建文件/测试私钥。原始 build/result 元数据仍保留相关制品或输入哈希。未保存的二进制和磁盘不能由这个证据包本身重新验证。

运行以下命令只验证包内记录完整性、原始元数据关联、构建结果、诊断数值和失败汇总；**不执行编译、QEMU、产品测试或远端提交读取**：

```sh
python verify_native_evidence.py
```

`SHA256SUMS` 覆盖记录、README、汇总与校验脚本，不包含自身。校验成功表示这个失败证据包保持完整，不改变任何官方 FAIL。
