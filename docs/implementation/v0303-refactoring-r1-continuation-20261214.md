# CyxiaOS V0.30.3 R1：持续实施与证据核对

日期：2026-12-14（Asia/Shanghai）

工作分支：`work/v0303-refactor-r1-20261213`；[PR #350](https://github.com/cyllor/CyxiaOS/pull/350)。

## 结论与来源

本轮补齐了当前源码与候选证据的摘要链、开发 CI 的依赖源隔离、静态 fork 执行器首次退休触发记录，以及 arena 构造回退字段的阶段解释。原始失败、原预算和原生判定均保留。整个 R1、任何完整工作包和正式浏览器门禁均未宣布完成。

主实现与实际本地原生运行使用同一个提交 [`2f4f0c0f`](https://github.com/cyllor/CyxiaOS/commit/2f4f0c0f0e0ff85b89f5d3185ad0fafab447ac42)，完整树为 `8443879aef2e54617c9b4b21d65f098e638627a3`。初始核对源为 `34b53a8c`；实施期间并发提交 `44eeacd6` 仅修正 FILE ACK 的 profile/lock 摘要，已原样接续。随后并发提交 [`8418030d`](https://github.com/cyllor/CyxiaOS/commit/8418030d3de7c96d46d469dfeaf58149eb2f40ec) 的13个 CI 并行化相关文件也已保留，并在其上完成41项定向宿主测试。最终交付另包含两个 arena 观察解释文件及文档，其实际摘要写在 [验证记录](evidence/v0303-refactoring-r1-continuation-20261214/validation-report.json)；不把旧运行改写为后续提交的运行。

本轮依据代码目录的 [V0.30.3 R1 方案](../design/v0.30.3-refactoring/r1/CyxiaOS_V0303_Refactoring_Plan_R1_20261213.md) 和当前 V0.30.3 主包。随项目提供的 V0.30.1 附件没有覆盖当前统一 CPU 设计。原设计快照、11 个工作包、18 个 RF 候选组以及原始验收分母保持各自来源与状态。

发布前又接续了 [`fc1dd4c7`](https://github.com/cyllor/CyxiaOS/commit/fc1dd4c7edc172a20711ce3d23bf9a2d0d8ad38b) 的两文件 x86 shard 修正：只为对应分片创建 payload 目录，原严格 seal 检查未放松。在该源码上新增执行18项定向测试通过；[接续记录与原始测试输出](evidence/v0303-refactoring-r1-continuation-20261214/delivery-integration.json) 单独保存，已冻结的两份 ZIP 保持原字节。

## 实际改动

| 切片 | 落点与行为 | R1 对应 |
| --- | --- | --- |
| 源码及候选证据闭包 | `sandbox_profiles.json`、`upstream.lock.json`、`profile_binding_candidates.json` 与检查器保持一致；原 143 个源路径全部保留，新增 fork 观察子文件后为 144 个；107 个活动 evidence refs 全部匹配。前 65 条 rebinding 不变，第 66 条保留原测试摘要并记录并发对齐，第 67 条追加本轮来源。 | WP00 / WP10 |
| 静态 fork 首次退场原因 | 新增固定 192B 预分配槽，首次 CAS 取得写权，完成后 Release 发布；中断的首次写入不被后续事件覆盖。捕获任务和代际、实际 CPU、原始错误、原 dispatch 数值及具有匹配身份的 Context。 | WP01 / WP02 |
| CI 安装输入 | 四处 development apt 路径使用现有签名 Ubuntu 源助手，增加明确的 compiler / build-network 包 profile；保留原包集合、Signed-By 和更新失败停止行为。 | WP00 / WP08 / WP10 |
| arena 观察解释 | 原 `failure` 值保留；仅 Abort 标作待返回失败，Root / Install / Memory / Admit / Ready 标作未生效回退值；未知阶段和是否交付 errno 继续 UNKNOWN。没有修改 owner 续作或回收算法。 | WP01 / WP10 |

静态 fork 观察仅在 `v0303-native-fork-vm-trial && !v0303-group-arena-trial && !v0303-dynamic-runtime-trial` 下启用，不取得执行、回收或完成判定权。CPU3 的实际终止路径和 CPU2 的 parallel settlement failure 可记录；普通父进程退休不能抢占首因。child dispatch 不借用外层 worker 的 Context。缺失、畸形或未发布记录保持 UNKNOWN，不改变原 `verify_report` / `verify_extra` 等六个保护判定器。

元数据 ELF 符号实读为 **516,962 / 524,288 B**，余量 **7,326 B**，包含新 192B。这个值是实际目标编译布局证据；本地运行未到运行时元数据 admission gate。报告中的 dispatch actual 是已有采样成本；新诊断末端成本未独立测量，因此 RF-T15 完整成本验收仍为 NOT_RUN。

## 验证结果及限制

| 验证 | 结果 | 证据范围 |
| --- | --- | --- |
| 绑定与 fork 观察 | 94 个 Python 测试通过 | 153 个输入与 `2f4f0c0f` 字节一致；含 9 个真实源码 Rust 行为场景和两个编译成功后被行为断言拒绝的 mutation。 |
| fork supply / recovery | 3 个 Python wrapper 通过 | 原 3 个 supply 场景、19 个 recovery 场景与 3 个原 recovery mutation；不增加原生通过计数。 |
| POSIX native IPC feature | 351 个 Rust 测试通过 | 宿主库验证，相关生产源在本轮未改变。 |
| CI 依赖与输入交接 | 17 个 Python 测试通过 | 绑定2f4；源隔离、精确包集合、已有工具跳过、更新失败不安装、keyring 与无效 profile 拒绝。 |
| 并发 CI 接续 | 41 个 Python 测试通过 | 绑定841；四个定向模块验证 build shard、dynamic、RT 编排与签名依赖助手，保留原观察器入口和 guest 判定器。 |
| x86 shard 修正接续 | 18 个 Python 测试通过 | 绑定fc1；实际 shell 路由、目录归属、下游 manifest 验证及未登记空目录拒绝均通过；与上行集合有重叠。 |
| arena 观察修正 | 105 个定向 Python 测试通过 | 新阶段测试在旧 decoder 上先失败；现有实际观察源码 harness 通过；不将其当作完整 RootLease 续作运行证明。 |
| 格式 / 差异检查 | 通过 | 固定 Rust 1.95.0；`cargo fmt --all -- --check` 与 `git diff --check`。 |
| 本地 AArch64 原生 fork/VM | **执行后失败** | unsigned/signed release 构建和公开测试签名均通过；按原 60 秒运行，业务发布前安全降级。 |

上述测试集合及 wrapper/Rust 场景有重叠，不能相加作为总独立用例数或 R1 完成率。最终代码仍保留 9 个 CANDIDATE、29 个 STILL_UNBOUND，未提升生产批准或浏览器运行状态。

### 本地失败已定位到启动 Coordination 等待

本地签名内核 SHA256 为 `38ff2adc3ac522b156c37896fadba67821ac768d61bfede0e3ddad561f97fb44`。UART 和 459 条未封口但连续完整的预算前缀一致：上一 Recovery grant 使用 **4,506,129 / 8,000,000 ns**，处于原限额与 deadline 内；随后等待下一窗口的 Coordination gap 使用 **2,090,221 ns**，超过原 **2,000,000 ns** 上界，最终进入 `SECURE_DEGRADED`。对齐窗口为 **100 ms**，不是 10 ms。

block checkpoint 观察的 **2,537,915 ns** 覆盖多个计费阶段，不能当作同一 grant 的超支或设备操作耗时。其 CPU 时间分解是 3,645 + 9,044 + 5,999 + 2,090,221 + 429,006 ns。实际 ELF 中，WFI 返回采样至 timer deassert 后采样的约 14 条指令区间使用了 **1,117,548 ns**；没有队列扫描或分配。现有证据尚不能把整个区间归给单条 MSR，也没有证明 QEMU 的具体缺陷。后续应核对该窄计时器路径，原费用和失败不能直接删除或放宽。

CPU1/2/3 停在尚未发布业务 epoch 的 park 路径，Linux report、runtime 和新 fork 首因槽均为空。因此，这次没有重现或解释旧 `34b53a8c` 的退出码 125，也没有验证业务路径中的诊断成本。

### 已有 ppoll 原生证据得到恢复核对

固定 `34b53a8c` 的原 CI artifact 通过原判定器重放。核对 3,508 个源摘要、原 source tree、实际签名内核、fixture 编译图、生命周期签名与原始回执：epoll 为 **24 calls / 24 terminals / 1 EINTR**，三个独立进程 root 已退休。已有 ppoll 用例确实包含“预先 pending 自发信号 → 临时掩码 → EINTR → 真正 handler → rt_sigreturn”，并验证原 mask、SP、x26 与 v0 两半恢复。

ppoll 的 1 次调用 / EINTR / handler 是受精确编译图与最终成功退休约束的 guest 断言，不是独立保护内核计数器。IPC completed-poll 仍为 4。本次为历史运行的只读复核，不是新 guest 运行；信号在 park 之后到达、copy-busy 注入、并发 epfd close、network/nested epoll 不在该 PASS 范围。

## 固定 CI 快照

下表关联 `2f4f0c0f` 的 PR attempt 1，时间和实际源码身份见 [workflow-snapshot.json](evidence/v0303-refactoring-r1-continuation-20261214/workflow-snapshot.json)。Native owner 实际 checkout 为该 head；默认 RT 实际 checkout 为 PR 测试 merge `e6d65f753df6faaa6b12a53c0f04d374787d235d`，与该 head 的完整 tree 同为 `8443879aef2e54617c9b4b21d65f098e638627a3`。完整树等价不改写执行身份。

| Workflow | Run | 快照状态 |
| --- | ---: | --- |
| [Chromium port foundation](https://github.com/cyllor/CyxiaOS/actions/runs/49164821196) | 49164821196 | 通过 |
| [V0.30.2 development checks](https://github.com/cyllor/CyxiaOS/actions/runs/49164821189) | 49164821189 | 通过 |
| [Native owner executors](https://github.com/cyllor/CyxiaOS/actions/runs/49164821209) | 49164821209 | 失败 |
| [Linux process native trial](https://github.com/cyllor/CyxiaOS/actions/runs/49164821179) | 49164821179 | 通过 |
| [Native dynamic SDK](https://github.com/cyllor/CyxiaOS/actions/runs/49164821162) | 49164821162 | 取消 |
| [V0.30.3 design and skills preparation](https://github.com/cyllor/CyxiaOS/actions/runs/49164821267) | 49164821267 | 通过 |
| [Chromium target SDK and runtime closure](https://github.com/cyllor/CyxiaOS/actions/runs/49164821203) | 49164821203 | 通过 |
| [V0.30.3 default realtime integration and isolated trial](https://github.com/cyllor/CyxiaOS/actions/runs/49164821245) | 49164821245 | 失败 |
| [V0.30.3 opt-in LAC security host checks](https://github.com/cyllor/CyxiaOS/actions/runs/49164821159) | 49164821159 | 通过 |

Native owner 的 11 个原生 case 为 **10 通过、1 失败**；两个 host/input job 另外通过。fork/VM、arena、parallel 均通过本次原判定器；fork 新首因槽没有事件，不能说已捕获过真实退休故障首因。epoll 的实际失败为退出 125，首次 IPC stop 记录 CPU3 worker retirement，随后 parent258 terminal125；缺少同一事件的 D01 grant/actual 拒绝证据，不能直接归因预算。

默认 RT 的 `periodic-on` 在原 **2 秒控制就绪期限**耗尽后返回 `control_plane::Error::NotReady`，尚未发生 RT_ADMIT/RT_RELEASE。该次最后 wait CPU 为 41,720 ns、fault=0，所有 wait 的最大 CPU 为 96,704 ns，与本地 fork 的 Coordination 超限是不同路径。Controller 的 EL0 probe 记录 -4/E_STALE、phase/sequence 为0，只是非权威线索。`periodic-off` 完成3jobs；`budget-off` 通过 StopReserve，已用26,065,842 ns、取消尾额3,934,158 ns；两者仍为 RT_SOFT。

动态 SDK 的两个标准步骤 `dynamic-sdk` 和 `dynamic-epoll` 均为 **实际 guest 执行后的 FAIL**，各自命令已 COMPLETED、returncode=1，原错误同为 `protected Linux process did not retire before the capture deadline`。SDK 显式使用原 `--timeout 120`，两项外层 guest 命令期限均为180秒。单独的360秒 extended diagnostic 随后被取消，日志没有最终 context/receipt，因此其 guest 终态保持 UNKNOWN。整个 workflow 的 cancelled 不能覆盖此前已完成的两次标准失败。动态闭包使用自己的 source manifest `1574eac1b7b46bcdd879af87e3f9f166ee8a206f03824b8588caa836f0cecbe9`，没有借用 native-owner 的清单。

工作分支在上述运行期间前进到并发提交 `8418030d3de7c96d46d469dfeaf58149eb2f40ec`，其13个 CI 并行化相关文件已原样保留。接续后本轮新增执行的41项定向宿主测试全部通过，观察器入口、签名依赖助手、包集合、QEMU pins/patches 与原 guest 判定器均保留；记录为 ci-records.zip 内的 `integration-8418030-review.json`。原17项依赖测试仍绑定2f4，41项接续测试绑定841，两者不混记。后续文档与 decoder 提交的 CI 按新 head 单列，不能继承本表执行结论。

原 `34b`、`44ee` 与本地 `2f4` 失败均保留。`44ee` 仅修改两个 JSON，fork/parallel 通过而 arena/tombstone 失败，一次后续 PASS 不证明此前运行问题已修复。arena 的 `phase=root / failure=-12` 是续作中的预置值；Busy 保留原请求、reservation 和 lease，不能误写成已经返回 ENOMEM。Busy 更细来源仍为 UNKNOWN。

最新 CI 原始日志与精选回执另保存在 [ci-records.zip](evidence/v0303-refactoring-r1-continuation-20261214/ci-records.zip)，其 [逐成员摘要](evidence/v0303-refactoring-r1-continuation-20261214/ci-manifest.json) 独立于此前冻结的 records.zip。包内保留旧 partial 与后续终态，不用终态覆盖原读取时刻。

## 证据与尚未关闭项

完整小型证据包：[records.zip](evidence/v0303-refactoring-r1-continuation-20261214/records.zip)；[成员与摘要](evidence/v0303-refactoring-r1-continuation-20261214/manifest.json)；[结构化验证](evidence/v0303-refactoring-r1-continuation-20261214/validation-report.json)。包内保留三个实际运行身份、签名 ELF、源清单、构建日志、QMP/UART、原始回执、宿主源码 harness、负对照、工具来源和离线分析脚本。大 QEMU 可执行文件与一次性 512 MiB 磁盘未重复入库，其来源与摘要仍保留。

尚未关闭：原预算下的启动稳定性及计时器窄区间成本；历史 fork 退出125及本次 epoll worker retirement 的各自首因；默认 RT 开启时 admission 前的控制就绪超时；arena root Busy 到最终退出的完整因果链；RF-T15 各追踪模式成本与丢失；信号 park 后竞争及目标 copy-busy；两项动态标准用例的退休超时、完整 V8/content_shell/Chromium 工作流、回退和硬件验收。新的实现说明与 [R1 实施映射](refactoring-r1-map.json) 仅更新本轮切片，不改写历史快照的原始结论。
