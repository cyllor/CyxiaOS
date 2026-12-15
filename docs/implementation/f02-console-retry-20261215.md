# F02：控制台同窗拒绝重试修复

日期：2026-12-15（Asia/Shanghai）。本项是 CPU0 resident 协调开销的有限修复，不关闭 F02 原生验收缺口。

## 结果

已消除控制台固定 1 ms grant 被 `Exhausted` 拒绝后，在同一 100 ms 记账窗口内反复申请的行为。新增的 12 个宿主行为场景通过；相关控制台、Recovery、启动和故障封闭回归通过；CI 已接入新测试。独立审阅在本项范围内未发现阻断问题。

最终候选 `e973b3122847387f30a870c76ce583596aaf37fd` 的 AArch64 unsigned 和完整 signed 构建均通过。其唯一一次 JIT Guest 运行在启动阶段以 `SECURE_DEGRADED` 失败：Recovery 实际用量 **9,043,493 ns**，原 grant 为 **8,000,000 ns**。没有到达 `BUSINESS_READY` 或本项修改的控制台运行循环；原生效果、WCET 和浏览器运行均未得到本次验证。

## 问题与修改

`run_tasks` 可能因业务 settlement 的 2 ms 兜底反复醒来。在还有 ready、待输出 suffix 或 evidence frame 时，原控制台分支每次都会重新执行采样和准入。一次固定请求已经因当前窗口额度或剩余墙钟不足被拒绝后，同窗重复申请不能成功，却仍增加协调工作。

`Cpu0BudgetLedger::reserve` 首先处理 active grant，存在未结算 grant 时返回 `Busy`。因此到达 `Exhausted` 分支时，没有可随后结算而释放保留额度的 live grant。该可信 console 调用没有角色或域配额变更；同窗实际支出只增、剩余墙钟只减，原固定请求不会自行重新满足准入条件。

修改仅增加一个 `run_tasks` 局部截止时间：

- 仅 `Err(Error::Exhausted)` 将截止时间设为 `next_boundary(start.wall)`。
- console 资格判断使用新读取的 `now_ns()`；前面的付费工作可能已跨过循环开始时的窗口。
- 截止时间到达后，再次执行原完整 ledger 准入，不发放缓存 grant。
- 准入返回已跨界时，仍使用原 `start.wall`，避免再多等待一个完整窗口。

相对已发布父分支 `7bb6a02dc3f0a6786dc0f98390f8b216ce1aec20`，生产修改为 **11 行新增、3 行删除**。待输出队列、ready index、command 和 evidence frame 保留；其他错误继续传播；control、business settlement、FILE/recovery 及 idle/gap 计账仍执行原路径。所有原预算、容量、console 成功重试、2 ms settlement polling、运行期 WFI/IRQ 和 SEV 行为保持原值。

## 源版本与集成

| 记录 | 完整提交 | 含义 |
| --- | --- | --- |
| 原基线 | `b65c460219cdc3845d19cc5f3068c8fdc91b52fc` | 首次恢复时的 F02 工作分支；旧行为 RED 与首个 Guest 的来源 |
| 本项实现 | `95dab6ad5cbf1dd1609a55090b52544b4de51d52` | console 修复、新 Python 入口及 Rust harness |
| 同期已发布父分支 | `7bb6a02dc3f0a6786dc0f98390f8b216ce1aec20` | 另一工作流完成的动态 VM metadata 修复；在独立分支合入 |
| 最终运行候选 | `e973b3122847387f30a870c76ce583596aaf37fd` | 包含上述父分支、CI 接线及源码哈希绑定；原生运行精确固定于此提交 |

最终候选 tree 为 `6e60cc16093860acf275e38830bdea726b9b4eab`，signed ELF SHA-256 为 `7a7a9afb3846c566c23f6c08dcb7a424017eda7649bd8b87fa33f1efab754b43`。

最终 `signed_resident.rs` SHA-256 为 `ad661228b106fd3f51c51ccc1659c772e5307748650675b91c98351d85c63eda`。父分支在该文件顶部扩展 metadata 构建断言，未改变本项所测 console 分支。独立复核确认集成后提取的宿主程序与原 GREEN 程序逐字节一致；主代理又在集成源上实际重跑了新增 12 个场景。原先的 GREEN 日志及其旧整文件摘要仍保留，不改写成新的运行。

随后新增的实施记录和证据不改变这个原生运行的源身份。不得把它们的后续提交号替换成该 Guest 的执行提交。

上述实现、审阅和运行身份是本地原始 Git 提交。直接 Git 推送没有可用的终端认证，本项通过已连接的 GitHub Git Data API 发布相同文件字节；GitHub 生成的发布提交与原运行提交分别记录。`local-snapshots.bundle` 保留从已发布父分支到本地交付快照 `15a2a12f73b7491779fa2748a53c527ca8e1eeeb` 的原始提交对象及源 tree，可恢复 `95dab6ad`、`f891f710`、`e973b312` 等精确身份。发布时逐一核对远端 blob 和最终 tree 与本地对象一致；远端提交号见对应 PR，不回填为旧测试执行身份。

## 行为与回归证据

| 验证 | 原始结果 | 范围 |
| --- | --- | --- |
| 修改前 RED | Rust 编译成功，11 场景中 5 通过、6 按预期失败 | 直接观察旧分支同窗申请 3 次，预期为 1 次；不是编译错误代替反例 |
| 最小 GREEN | 原 11 场景全通过 | 保留相同原始断言 |
| 最终新增测试 | 12/12 通过 | 补充准入返回跨界；最终集成源再次执行同组通过 |
| console/Recovery 关联回归 | 5 个 Python 入口通过；54 个正向 Rust 场景通过；1 个历史负控按预期失败 | 54 已包含新增 12 项，不重复相加 |
| 启动等待与故障封闭 | 5 个 Python 入口通过 | 原运行期中断等待、启动等待、SGI 与 terminal handoff 行为 |
| Chromium 绑定 | 55 个 Python 方法与 `chromium_profile_bindings.py check` 通过 | 159 项生产源清单、级联摘要及候选状态；不是 Chromium 运行测试 |
| 格式和 CI 接线 | `cargo fmt --all -- --check`、`git diff --check`、YAML 解析通过 | push/PR path filters 和现有 host job 纳入新测试及其提取依赖 |
| 独立审阅 | 本项范围内无阻断 | 账本单调性、实际采样窗口、状态保留、错误传播和其他 owner；审阅者未独立执行 Guest |

宿主程序使用实际 console/settlement 分支、`ConsoleTurn`、`OutputQueue` 及真实账本的 reservation、gap debit、settlement。时间、UART 寄存器和外围 worker 是明确列出的宿主 seam。测试证明路径与保管行为，不能量化 QEMU 或物理 CPU 的节省。

覆盖包括：同窗只拒绝一次；其他 owner 继续执行并完成原计费；下一窗口排空原 suffix；前序工作跨窗；准入返回跨窗；剩余墙钟不足；正常 partial turn 重试；非 `Exhausted` 错误；未知业务完成保管；跳过 console 后真实协调超额仍收费并拒绝。用于隔离溢出分支的 fault-seeded ledger 状态不声称可由正常原生路径产生。

## 原生运行与未通过项

预先限定每个源版本执行一次现有 `jit` 用例，保留原 60 秒窗口与判定器。两次使用相同 Rust 1.95.0 和锁定 QEMU 10.2.2 构建身份；QEMU SHA-256 为 `ae9a0e3dfd8fcb19de0f6c590c4ab35c286a59b4e1637dcb3c88514a54bc2823`。

| 源 | 完整签名构建 | Guest | 观察 |
| --- | --- | --- | --- |
| `b65c4602` | 通过 | **FAIL** | 启动 Coordination 跨窗累计拒绝；最后一段 CPU 用量 1,463,814 ns；未到 BUSINESS_READY |
| `e973b312` | 通过 | **FAIL** | 启动媒体 Recovery 超额：9,043,493 / 8,000,000 ns；未到 BUSINESS_READY |

基线的最后一段 1,463,814 ns 不是整个窗口的累计值。两个失败位置不同，不能据此归因于 console 修改。候选还合入了同期 metadata 父分支，因此它们也不是隔离的 console 性能 A/B。两份未封存 budget trace 仅用于停止后的诊断，不提升为正式验收证据。

Guest 前的原始环境预检也独立保留：一次 shell wrapper 调用方式错误、一次 QEMU 路径身份不符、一次 provider 缺少显式 SDK/C++ 输入。均未执行 Guest；未将其计为行为 RED。核对现有 QEMU 规范构建路径后，在首次 Guest 之前选定静态 JIT 用例。候选执行前另记录了父分支集成调整；原计划和原基线均保留。没有重复执行以筛选通过结果。

F02 原生启动、运行期协调累计、正常统一执行及原有生命周期缺口仍由现有门限判定。本项不提升任何正式门、`native_ready`、浏览器接受状态或 PR 合并结论。

## 源码绑定与复现材料

仅定向刷新 `sandbox_profiles.json` 中本生产文件摘要、`upstream.lock.json` 的 sandbox 摘要及 16 条活动候选引用，并追加一条 rebinding 历史。旧历史、候选值、容量和冻结设计保留；状态仍为 **9 CANDIDATE / 29 STILL_UNBOUND**、`runtime_validation=NOT_RUN`、`gate_claims=NONE`。

完整原件位于 [evidence/f02-console-retry-20261215](evidence/f02-console-retry-20261215/)：

- `validation.json`：源身份、执行结果、范围与未通过项。
- `validation-evidence.tar.gz`：RED/GREEN/集成测试源码和日志、独立审阅、命令、计划版本、两次 native fixture/ELF/串口/QMP/内存原件，以及环境预检原日志。
- `archive.json`：每个归档成员的字节数、SHA-256 及归档摘要。
- `local-snapshots.bundle`、`provenance.json`：原始本地提交、恢复所需的已发布父提交、bundle 核验和 SHA-256；在含这些前置提交的仓库中可用 `git bundle verify` 核查，再从 bundle 导入原工作分支。

两次 native 的初始和失败磁盘镜像均作无损 gzip 保留；每个文件同时登记解压后的字节数和原 SHA-256。原 `serial.bin` 保留真实帧字节；`serial.txt` 是驱动生成的显示副本，二者不混用。

复现新行为入口：`python3 -B -m unittest -v tests.host.test_signed_console_retry`，需相同可用 Rust 编译器及 `PYTHONPATH=tools:tests/host:.`。原生复现使用归档 `summary.json` 中的实际命令及各自源提交，不能复用旧日志替代新执行。所有准入门限与判定器保持原版本。
