# V0.30.3 实时专项 R1.2 并行作业原型

2026-12-12 · `RT_SOFT` · 默认关闭 · 代码基线 `90981489e99b849447cd7c916066ccfb93aa9350`

本次把 R1.2 主设计第 15 节的 **WP-10 并行预算与执行** 拆成下表 10 项。范围包含 WP-09 的静态图检查和原生执行所需的基础机制。当前仅提供 RT-PAR0 与 RT-PAR1 的部分证据，WP-01 至 WP-10 的整体交付、生产启用和严格实时资格均未验收。

设计来源为提交 `9277fc98139ba4196b86e775a112e63625ab9830` 的 `docs/design/v0.30.3-realtime/r1.2/`。已通过该目录的 `SHA256SUMS.txt` 校验，主设计与并行合同摘要随下方原始记录中的 `plan.json` 保存。设计仍为 Proposed，候选 Profile 保持 NOT_ACTIVE。

## 10 项实现与验证范围

| 项 | 实现 | 已验证行为 | 设计用例 |
|---|---|---|---|
| [1](../../crates/kernel-core/src/v0302/scheduling/realtime/contract.rs#L9) | 串行及静态 DAG 合同 | 串行单节点，图最多 64 节点，拒绝重复主体、环、越界边、非法宽度及溢出 | RT-T01–02、51–53 |
| [2](../../crates/kernel-core/src/v0302/scheduling/realtime/contract.rs#L60) | 固定放置和供给预检 | 分别计算总工作量和关键路径，拒绝单核超载以及前驱完成后已无供给的反例 | RT-T54–55 |
| [3](../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L215) | 周期释放和截止期 | 以原相位计算绝对期限，跳过过期时隙，每份合同最多一个未完成作业 | RT-T04、06、53 |
| [4](../../crates/kernel-core/src/v0302/budget/realtime.rs#L111) | F12 唯一父预算 | 普通授权和实时授权共享登记表。预留先于派发，核数不扩大正常预算 | RT-T56 |
| [5](../../kernel/src/arch/aarch64/smp/realtime.rs#L98) | 逐核计量和抢占恢复 | 定时器打断 EL0 计算，从保存的寄存器恢复。用各核计数器结算，等待不扣任务 CPU | RT-T09–10、56–57 |
| [6](../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L267) | F02 就绪和前驱结果 | 高优先级优先，同级按索引。只允许后继读取已发布的直接前驱结果 | RT-T08、59 |
| [7](../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L312) | 入核与关闭握手 | 入核重新检查 CPU 资格、代际和供给。关闭后拒绝新入核，封存未用票据和全部在途执行 | RT-T58 |
| [8](../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L405) | 全体停止和未知执行 | 没有停止证明、计量丢失或计数器停滞均保留原预留。部分确认无法释放远端额度 | RT-T12–13、57–58、60 |
| [9](../../crates/kernel-core/src/v0302/scheduling/realtime.rs#L415) | 可信汇合和发布 | 只有所有必需节点完成才可读取整图输出。等于期限算按时，时间误差跨界返回 UNKNOWN，超租约禁止发布 | RT-T59–60 |
| [10](../../tools/verify_v0303_realtime.py#L75) | 冷 OFF 原生运行和独立回放 | 同一镜像运行新 DAG、受控停止及等价串行计算，记录原始帧、输入和统计量。回放不授予正式结论 | RT-T63、65–66 |

表中编号用于追溯已覆盖的行为。每个设计用例还有独立的平台、分析或组合负载义务。

## 实现边界

- [F02 调度](../../crates/kernel-core/src/v0302/scheduling/realtime.rs) 使用受保护的独占 `Task` 和现有 `TaskPlacement`。图与权限由启动时的可信调用方提供。配置代际绑定未变，运行中禁止改图或迁核。每个节点一个独立的 `u64` 输出，禁止隐式读写其他节点内存。
- [静态图检查](../../crates/kernel-core/src/v0302/scheduling/realtime/contract.rs) 使用固定数组和 64 位依赖集合。图检查为 O(N²)，派发、结算与停止在图上的扫描为 O(N)，另有现成的拓扑和登记表检查。热路径无动态分配。这里的供给检查只能排除部分不可行配置，无法证明最坏响应时间。
- [F12 记账](../../crates/kernel-core/src/v0302/budget/realtime.rs) 维持正常结算量 + 未决租约完整上限 + 可用余额 = Q。另以 `u128` 累计尾差。只有可靠的未入核证明允许零扣费。停止预留为试验配置的上限，尚无独立平台停止供给证明。
- [AArch64 自测](../../kernel/src/arch/aarch64/smp/realtime.rs) 复用预建的独立地址空间、栈和 EL0 上下文。CPU0 管理派发并执行左分支与汇合，CPU1 经单槽邮箱执行右分支，另两核空闲。请求与已退出上下文的应答按 Release/Acquire 发布和获取。CPU1 的等待、CPU0 的协调与 UART 成本不计入节点预算。仅此试验使用固定核号。
- 两个 Cargo 清单和 SMP 入口文件受 Chromium 源码摘要约束。同步更新了 `ports/chromium/` 的三个绑定文件，保留原有配置值、容量、历史和验收状态。浏览器未参与本次运行。

## 五轮冷启动

测试基于 Rust 1.95.0、AArch64 裸机发布构建、QEMU 10.2.2、每 vCPU 计量补丁、Cortex-A53 × 4、GICv2、MTTCG、256 MiB 内存及关闭的可选控制面。每轮以相同 ELF 独立启动。正式取样前固定了 5 轮、每轮 12 秒宿主超时和正 CPU 重叠要求，无加速比阈值。开发期的调试镜像不合并到这组结果中。

每轮第一次释放让两个分支各自累加 1 到 8,000,000，汇合求和再加 1。第二次释放同一张图，在一个本地票据已发出且远端入核握手已提交时关闭派发，取消本地票据后仍须保留 100 ms，收到远端匹配应答才允许进入失败终态。随后独立串行授权在同一镜像中连续执行两次累加，初值为 1。两种成功路径都须得到 `64000008000001`。

T = D = 500 ms，释放抖动上限 100 ms，Q = 300 ms。图宽度为 2，每节点最多 100 ms。串行任务独占自己的 300 ms。单次定时片最长 4 ms，每作业最多 64 份租约，每份尾差上限 1 ms，合计停止预留 64 ms。试验中背景计算依靠定时中断返回。

| 轮次 | 并行响应 ms | 串行响应 ms | 并行任务 CPU ms | 串行任务 CPU ms | 停止确认 ms | 同时执行下界 ms |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 21.605 | 26.374 | 19.362 | 18.622 | 5.242 | 4.714 |
| 2 | 19.716 | 22.432 | 20.513 | 18.609 | 5.250 | 4.667 |
| 3 | 43.684 | 26.289 | 40.959 | 18.762 | 5.149 | 4.733 |
| 4 | 23.150 | 26.174 | 21.180 | 18.646 | 5.098 | 4.827 |
| 5 | 19.571 | 34.684 | 20.701 | 25.019 | 5.191 | 4.655 |

15 次释放中，10 次按时完成，5 次按计划中止并确认停止。未观测到意外失败、过期、未决或丢帧。并行响应中位数为 21.605 ms，串行为 26.289 ms。第 3 轮并行更慢。样本和执行顺序固定，未消除模拟器、宿主调度与观测开销，不能据此承诺稳定加速。

响应从名义释放算到内核结算并读回输出后的 `RT_SEAL`。停止确认从关闭开始算到原预留全部解除。实际任务 CPU 取各段 PMU 差值之和，计入 EL0 入口封装及向量前导，定时 IRQ 在 Rust 服务前采样。CPU0 在释放到确认区间内的其他开销单列为 `cpu0_aux_ns`，包括观测开销。每批双分支各自的 CPU 消费之和减去两者共用的墙钟跨度，取本轮最大正值，得到至少一批确实同时执行的下界。该值不能外推到实机。

[逐轮结果](evidence/v0303-realtime-r12-20261212/validation.json) 和 [原始试验记录](evidence/v0303-realtime-r12-20261212/raw-evidence.zip) 包含配置、构建及计量身份、原始 UART 和每轮结论。公开包将启动命令中的 QEMU 与内核路径替换为 `${QEMU_SOURCE}/build/qemu-system-aarch64` 和 `${RT_ELF}`，并重算对应的输入及归档摘要。结果索引保留原始输入摘要。UART 字节和所有计量值保持不变。离线回放仅读取数据。

## 验证与复现

在仓库根目录执行。下列命令使用已经安装的锁定工具链和已打补丁的本地 QEMU 源码树。原始试验使用 `rustc 1.95.0`、`CARGO_INCREMENTAL=0` 和 `CARGO_PROFILE_TEST_DEBUG=0`。

```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
cargo test --locked --offline -p cyxia-kernel-core --features v0303-realtime-trial
python3 -B -m unittest tests.host.test_v0303_realtime \
  tests.host.test_chromium_binding_freshness tests.host.test_chromium_profile_bindings \
  tests.host.test_chromium_va_layout tests.host.test_chromium_b1_judges \
  tests.host.test_signed_startup_wait

export CARGO_TARGET_DIR="$(mktemp -d)"
CYXIA_CONTROL_PLANE=off cargo build --locked --offline --release \
  --target aarch64-unknown-none-softfloat -p cyxia-kernel \
  --no-default-features --features v0303-realtime-selftest
cp "$CARGO_TARGET_DIR/aarch64-unknown-none-softfloat/release/cyxia-kernel" "$CARGO_TARGET_DIR/rt.elf"
for i in 1 2 3 4 5
do
  python3 -B tools/verify_v0303_realtime.py --elf "$CARGO_TARGET_DIR/rt.elf" \
    --qemu-source "$HOME/cyxia-native/qemu-exact-20261106" --output "$CARGO_TARGET_DIR/run-$i"
done
cargo build --locked --offline --release --target aarch64-unknown-none-softfloat -p cyxia-kernel
```

离线核对归档无需启动虚拟机。目录回放比较输入、校验器、相关源码摘要和独立重算值。仅传入 `uart.bin` 可以检查事件语义，无法核验构建身份。SHA-256 用于识别数据变化，不能替代签名或证明镜像来源。

```sh
records="$(mktemp -d)"
unzip -q docs/implementation/evidence/v0303-realtime-r12-20261212/raw-evidence.zip -d "$records"
for i in 1 2 3 4 5
do
  python3 -B tools/verify_v0303_realtime.py --replay "$records/run-$i"
done
```

| 验证层 | 本地结果 | 限制 |
|---|---|---|
| [内核核心测试](../../crates/kernel-core/tests/realtime.rs) | 1,284 通过，0 失败，包含新增 17 项 | 仓库默认忽略一次性冷启动数据导出 `export_native_power_cases` |
| [轨迹负例](../../tests/host/test_v0303_realtime.py)、启动等待、Chromium 绑定和判定器 | 共 100 项通过 | 合成帧只用于验证校验器 |
| AArch64 构建 | 自测与默认发布构建均成功。仅自测 ELF 包含 `smp_rt_sum`、`RT_JOIN` 和 `RT_SERIAL` | 未执行默认镜像的全系统验收 |
| 原始记录回放 | 5 轮一致。另行替换运行轨迹、并行度、完成数、消费顺序和正式结论均被拒绝 | 本地 QEMU 诊断证据 |

额外回归单独计数。macOS arm64 上运行 `python3 -B -m unittest tests.host.test_process_vm_owner` 时，原版的 10 个子场景编译失败。基线提交也能复现。原因是 [owner_context.rs 第 94 行](../../kernel/src/arch/aarch64/production/signed_business/task_services/owner_context.rs#L94) 使用 ELF 段名 `.bss.sec_n`，Mach-O 要求同时指定段和节。仅在临时副本把该属性的值改成 `__DATA,__sec_n` 后，5 个测试方法全部通过。仓库里的该文件未改，临时副本结果只用于区分平台兼容问题。

新增 Rust 文件通过 rustfmt 检查。Clippy 未报告新增实时文件的警告，核心库原有警告仍在。保留了新增测试在实现前识别出的边界条件，包括跨节点旧计数器重放、撤权后已封存结果丢失、超租约发布及零增量计费。

## 回退与后续验证

保持默认构建即可停用试验。仅使用内核核心库时不启用 `v0303-realtime-trial`，镜像不启用 `v0303-realtime-selftest`。无需迁移 ABI、磁盘或用户配置。回退源文件时应一并还原对应 Chromium 源码摘要和历史记录。

试验只覆盖可信内核建立的固定 CPU 计算。尚未接入生产任务授权、跨任务抢占、在线重配置、持续工作集与恢复资源证明、设备工作流或 Linux 实时接口。共享负载、实机时间上界、最坏停止延迟及严格准入充分性仍待验证。所有记录保持 `formal_verdict=false`。
