# CyxiaOS 问题定位接手说明

保存日期：2026-12-12，Asia/Shanghai。用户最新指令：**保存信息，等其他 agent 接手**。

## 1. 接手时首先知道的事情

1. 本轮 CPU3 分段观测代码已经发布到 GitHub：[`9b65de7e5a5a648b5df78ef5943c378879388f6d`](https://github.com/cyllor/CyxiaOS/commit/9b65de7e5a5a648b5df78ef5943c378879388f6d)。[PR #316](https://github.com/cyllor/CyxiaOS/pull/316) 仍为 open / draft / unmerged。
2. 最新主动态 CI **R11 已结束且 workflow 为 FAIL**。SDK、QEMU、host 检查通过；标准执行步骤失败，独立 extended 诊断步骤完成并上传了产物。**extended 步骤 success 仅说明诊断流程完成，不代表 guest PASS。**
3. **R11 原始 dynamic artifact 尚未在本地落地，也尚未解析。** 下载在用户中断时终止，没有保留文件引用；下一 agent 的第一项是取回 artifact `16610821692`，读取标准及 extended 的原始 `run.json` 和 CPU3 v2 记录。不要把 R10 的结论自动当作 R11 的结果。
4. R10 已确认一次 CPU3 基础 actor 的整段 dispatch 超预算，随后的整 worker 退休带走 FILE owner；v2 是为了把成本划分为 setup、turn body 和 settlement phase。**尚未确认哪一段造成真实超额，尚未形成该根因的修复。**
5. 当前活跃代码工作树干净。另有四个早期隔离工作树保留历史修改，已开始检查其是否被已发布提交吸收；检查进度另见状态文件和旧工作树审计收据。不要直接把旧树整文件覆盖到当前版本。

## 2. 任务、授权和边界

原任务是 `@CyxDiag 继续推进问题定位`，重点为真实 AArch64 `ld.so + libc → main` 及 CPU3 停滞。用户多次要求继续，并明确允许把代码/证据发布到公开仓库 `cyllor/CyxiaOS` 的当前诊断分支、更新 PR #316、运行必要 Actions。随后用户要求“提交本地代码到 github”，最后要求保存并交接。

本轮结束时冻结工作，不新增开发或 native 运行。已有授权可供接手 agent 按任务范围继续使用；没有合并 PR 的授权。PR 保持草稿。

必须保留：

- 基础 worker / CPU2 dispatch 配额 **2,000,000 ns**；Recovery 配额 **8,000,000 ns**。
- 标准动态测试 **120 秒**；只有干净标准超时才允许另起一次 **360 秒**诊断，它不能替代标准验收。
- native-owner 各 case 原 **60 秒** deadline；不因失败延长或改为 PASS。
- 固定真实 C / loader / libc 输入，stdout 必须为 `cyxiaos-sdk:7\n`（14 字节）、exit 0、完整资源退休和正常授权路径。
- 不通过移动收费端点、免计等待、扩大 margin/预算、伪造成功或弱化沙箱获得通过。

## 3. 代码与提交身份

仓库：<https://github.com/cyllor/CyxiaOS>

分支：`work/v0303-ldso-main-diagnosis-20261212`

| 对象 | 精确身份 |
| --- | --- |
| 当前远端 head | `9b65de7e5a5a648b5df78ef5943c378879388f6d` |
| 对应本地提交 | `71c92f4650cdc29d9db9478740d02f215f0f15b3` |
| 完全相同的 Git tree | `28fe0d3d09aa16502fccce726bab5e42bba1cb44` |
| 两者 parent | `3927876e09ddbd9978d0c17d94048b9ce8157c73` |
| PR base | `3d694279935ca95bd19c6c737695d00a75ddc588` |
| R11 PR synthetic merge | `dbb3388729ccb29561239881bb3c6cab58dde6d7`，tree 同上 |

CLI GitHub 写入没有可用登录状态，因此使用已连接的 GitHub Git-data API。API 生成新的 commit metadata，提交 SHA 不同，但完整 Git tree 已严格比对相同；并有独立复核。不要把本地 71c9 与远端 9b65 的 SHA 不同误判为源文件不同。

已发布的前两轮映射：

| 本地提交 | 远端提交 | 相同 tree |
| --- | --- | --- |
| `8ea223ae9d74915aadf060a701a6c7b156a19afc` | `6630408281d1aefb74bd0b3b4a7a3d34cadf130e` | `6e903dc143ad0f72eafba391e81f6716cfa896ab` |
| `1f53134e83cde64aa2491ed1db5c903cbca742e4` | `3927876e09ddbd9978d0c17d94048b9ce8157c73` | `76589121e1a837550ac3ae2cbdefe7007d80ec27` |

### 本地路径

- 活跃工作树：`/workspace/scratch/dab3c6bfbb1d/worktrees/cpu3-cost-breakdown`。HEAD 为本地 71c9、detached、干净。一次按 API 元数据重建远端 commit 的尝试在 SHA 断言处停止，**没有切换 HEAD 或修改源码**；远端 tree 校验不受影响。
- R10 冻结工作树：`/workspace/scratch/dab3c6bfbb1d/CyxiaOS`，HEAD `3927876e`，干净。
- 原始工作树：`/workspace/scratch/a31a9061ea46/CyxiaOS`，其本地分支仍停在 `1fef266a`，干净但落后。**不能把这个本地分支头当作当前远端版本。**
- 新发布收据、plan 和独立复核：`/workspace/scratch/dab3c6bfbb1d/evidence/api-publication-r11/`。

仓库中的主要说明：

- `docs/implementation/v0303-cpu3-cost-breakdown.md`
- `docs/implementation/evidence/v0303-cpu3-cost-20261212/`
- 较早的 `docs/implementation/v0303-cpu3-stop-diagnosis.md`

以上代码和已提交文档直接从 GitHub 恢复；交接包不重复保存整个仓库。

## 4. 已完成的 v2 诊断实现

CPU3 first-stop record 升级为 **37 个 u64 / 296 字节 / version 2**。原 0–31 词位置保留，31 仍为 reserved 0，追加：

| 索引 | 字段 |
| --- | --- |
| 32 | `setup_cpu_ns`，复用现有 `linux_setup_ns` |
| 33 | `before_settlement_cpu_ns`，复用现有 `linux_before_settle_ns` |
| 34 | `turn_path`，实际分支或 `returned.event` |
| 35 | `wall_budget_ns`，实际已有 entry envelope |
| 36 | `exit_margin_ns`，实际采用的 margin |

相位在同一记录满足 `0 ≤ S ≤ B ≤ A` 时为：setup=S、turn_body=B−S、settlement_phase=A−B。若字段缺失、未知路径或逆序，不编造相位，也不丢弃原始首停证据。兼容 256 字节 v1，明确返回 `NOT_RECORDED_IN_V1`。

路径：1 NotEntered，2 FileOwner，3 GroupChild，4 LinuxContinuation，5 Timer，6 Yield，7 Emulated，8 TerminateTask，9 Syscall，10 EntryRefused，11 FailStop（不承诺普通记录发布）。

没有新增时钟读取、改变计费端点或预算。保留样本和路径标记仍可能改变寄存器活跃、spill、代码生成和执行成本，不能说零扰动。记录只在失败后采集，六份 optional raw 合计 **12,128 字节**，仍用原 stopped-diagnostic allowance。

验证：143 项 combined Python host gates、74 项 binding/profile/layout gates 通过；CPU3 实际源码 Rust 14 case 通过，9 个成功编译后的负控触发目标运行时断言；CPU2 原 12 case 和 Busy 负控保留。格式和差异检查通过。102 个 source pin 匹配，9 candidate / 29 unbound 及门禁状态不变。两个 layout 仍为预期 `BLOCKED_NATIVE_RUNTIME / NOT_RUN`。

## 5. R10 已确认的原生故障

[Dynamic run 48955209683](https://github.com/cyllor/CyxiaOS/actions/runs/48955209683) 使用 source `3927876e`，kernel SHA-256：

`66892f03d84b6078edfc165835ad417ac7f95f53f92fffb0344c4833e63f1072`

标准 120 秒与独立 extended 360 秒均 FAIL。标准仍有 CPU3 活动、首停为空；不能把后一个独立 boot 的故障倒推到前一个 boot。

Extended 捕获完整首停：CPU3，epoch 1，origin 5 `settlement_failed`，raw Error 5 = prototype `Budget`，**不是 errno 5**。base 与 dispatch 都是 `259/1`，并非 FILE owner `12/1`。

- reservation 2,000,000 ns；actual **2,255,015 ns**；超额 255,015 ns。
- start 151,674,659,920 ns；finish 151,676,981,184 ns；wall 2,321,264 ns。
- completion 在 window 1516 内，距离窗口结束还有 23,018,816 ns；支持 CPU 超额，不支持跨窗结算失败。
- quarantine mask 8、retired mask 8，FILE owner retired=1；CPU3 停机 PC `0xffffffc0404e0ed8` 对应精确 ELF 的最终 `retire()` WFI park。
- 独立 FILE contexts/admissions/terminals/ACKs 均为 13,315；最终又有 pending read，但没有新 admission。
- CPU1 业务和 CPU0 控制报告继续，CPU3 base turns 固定在 508,355；不额外声明 CPU2 业务继续。

这解释了该次“基础 worker 超预算 → quarantine → 整 worker 退休 → FILE owner 消失 → 动态任务等待读取”的链路，**尚未拆出超额内部成本**。

FILE WINDOWS 的 invalid 包含多种 tracker 拒绝，不是 Budget 错误次数；last_finish 是 tracker 最后接受时间，不是调度器最后成功结算时间。v1 保存的 ESR/PC 也不能唯一证明最后一次返回类型。

R6 曾达到真实 main 和 14 字节 stdout，随后 exit_group 2,391,796>2,000,000 ns、forced exit125、退休不完整。对应条件候选 `c5790a52061039320022fce132fab226c5fe1583` 在 `/workspace/scratch/b89bff2bfdb0/worktrees/dynamic-exit-boundary`，尚未纳入当前诊断分支；其独立远端发布状态未在这次交接前重新核查，不能自动合入。

## 6. 最新 R11 CI：已知结果与尚缺内容

### 主动态测试：下一 agent 首先处理

- Run：[48958835397](https://github.com/cyllor/CyxiaOS/actions/runs/48958835397)
- Job：`150583060649`；source `9b65de7e`。
- Workflow 最终 FAIL；host、SDK、QEMU success；标准 step7 failure；extended step8 success；artifact upload success。
- Step7：09:45:28–09:48:16 UTC；step8：09:48:16–09:51:06 UTC。约 170 秒的 step8 **不是 guest 运行时长的证明**；必须读 run.json。
- Artifact：`16610821692`，47,964,723 B。
- GitHub digest：`a36f1aeee5b21fcc0e277e71015eae23b58e93ca4923ad305e90787af0be242b`。
- 名称：`native-dynamic-sdk-9b65de7e5a5a648b5df78ef5943c378879388f6d-1`。
- API 显示 2026-12-26 到期。**本地未落地，raw 结果未解释。**

先验证 ZIP digest、source-inputs 和 kernel identity，再分别读 `trial/guest/run.json` 与 `extended-diagnostic/run.json`。保留原始 bytes，使用当前 v2 decoder。若首次 fault 在 CPU0/CPU2 或更早阶段，优先保留该事实，不强行把结果归到 CPU3。

### 其它 R11 workflows

| Workflow | Run | 结果 |
| --- | ---: | --- |
| Foundation push | 48958831773 | 3/3 success |
| Foundation PR | 48958835471 | 3/3 success |
| Target SDK | 48958835421 | success |
| Linux process native | 48958835415 | success |
| Native owner | 48958835436 | 7 success、4 failure |

四个 owner failure 都是构建/签名后原 60 秒 capture deadline；仅错误字符串不能说明业务是否已开始或已退休。

| Case | Job | Artifact | ZIP SHA-256 |
| --- | ---: | ---: | --- |
| runtime-continuation | 150583061291 | 16610358599 | `4cb8a1804527e6ffd6671df4a1f03777bfaf36c6e44cc6b95174dd7bf218a29f` |
| runtime-thread | 150583061297 | 16610546851 | `599e9282daa7998919791971ed028e9cf6b9eb913debcfdab61195dcc7f98c19` |
| runtime-arena | 150583061303 | 16609534719 | `0698754b4a375980fb47a40bc9439f10f9cf4d1019f26e4fb7021db58bb6e80b` |
| runtime-fork-vm | 150583061383 | 16610068718 | `3dfb78069cdfe530b1e8b48359e596b5e1428722b47cff3091165be47d7d42f0` |

全部次要 CI 日志与身份收据在 `evidence/api-publication-r11/secondary-ci/`。Foundation PR 和 Linux 检出 synthetic merge，但 tree 与发布 head 一致。

runtime-continuation 的已核对初步结果：1158 次活动 report 为零，目标 owner 未发布；停在启动 media，未封口 Recovery trace 600 个已完成 grant 均未超过8ms，最大6,018,023ns。末 block begin 已返回，不能据此称 driver 挂死。其它个案按包内独立 checkpoint 的完成状态使用，未完成分析不提升为确认结论。

## 7. 成本判读规则

- S>R：setup 阶段已超过配额；S≤R<B：turn body 内已经越界；B≤R<A：取得结算锁及最终采样前阶段越界。不能仅凭哪一段最大就指定根因。
- settlement phase 不含 `settle_dispatch` 本身，也不是纯锁等待。当前 SCHEDULER_GATE 只有 held 位和当前等待者数，没有 holder CPU/操作类别/重试次数。active_mask 也不是 holder 身份。
- CPU3 base 的 `.Lidle` 实际反复执行 SVC Yield，正常 typed path 为9 Syscall；不是6 WFI/WFE trap Yield。
- path5 表示现有 lower-EL IRQ 的 Timer 分类，还可能含 VM-stop/TLB IRQ；要结合 IRQ id、timer_compare 和本 dispatch 时间区间才可判私有 timer。
- IRQ 最后行可能在退休后被覆盖，没有 dispatch sequence 绑定。completed 采样早于观测聚合发布和完整返回尾部，不能用短 IRQ 行排除这些成本。
- IRQ 使用 wall ticks，S/B/A 使用每 vCPU PMU CPU ns，不能直接相减。entry envelope 基于更早的样本，不能强设 `S+wall+margin=R`。
- 固定 QEMU PMU 只累计 tcg_qemu_tb_exec 内的线程 CPU 与同步 helper，排除代码翻译、JIT setup、TB 退出后的 event loop；不能用“TCG JIT编译耗时”解释 actual。它也不是物理 A53 时延测量。

## 8. 接手操作顺序

1. 先读机器状态 JSON 和 evidence ZIP 的 manifest，核对当前 GitHub head；以 9b65/tree28fe 为本轮基准。
2. 下载并解析 R11 主 dynamic artifact，确认 first fault、真实阶段、stdout/exit/retirement，以及 v2 的S/B/A、path、实际 actor 和 stopped PC。
3. 阅读已经保存的四个 owner case checkpoint，完成剩余 raw 分类；各自保留60秒 FAIL，不与主 dynamic boot 混为一轮。
4. 只有取得分段证据后才决定是否需要更小的观测或修复。保持原预算、收费、真实 runtime 和成功判据。
5. 如需继续发布，先获取远端新 head，使用非强制更新及 expected SHA；当前 CLI 无登录结果，使用已连接 GitHub API。已验证的树身份与 API 新 commit metadata 分开记录。

本次没有启动新的长期任务或合并 PR。最后请求是保存并移交；由接手 agent 根据用户安排继续。

## 9. 保存时各子任务最终断点

四个 owner case 均已保存 `HANDOFF_CHECKPOINT.md/json` 并停止。continuation、thread、arena 已有选择性原始证据；三者当前支持 owner 进入前的 media 阶段超时，具体根因未定。thread/arena 的未封口 trace 持续到约59.907秒，最后 block 为 active、未冻结、无记录错误；不能把正在进行的 turn 当作已成功结算。fork-vm 仅完成 ZIP 身份校验，尚未列成员、提取或解释。

旧工作树检查中，journal-zero 的生产改变和测试已被 `fa456db4` 吸收，测试差异仅为 rustfmt；leaf-coverage 的改变已被 `f01c8253` 吸收，当前 task_vm 还包含之后的 unmap 观测。`linux-vm-svc-boundary-review` 与 `lease-digest` 两树的吸收审计在用户要求交接时 **NOT_STARTED**；不能据此声称所有历史未提交代码都已核清。活跃 CPU3 v2 工作树本身干净且已完整发布。
