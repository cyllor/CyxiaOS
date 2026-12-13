# V0.30.3 十任务固定优先级调度与严格实时准入

2026-12-13 · 实现提交 `3cab84f85f66eacd6038f97039327e465838606f` · 默认关闭

本次实现 R1.2 的 `RT_STRICT` 准入和运行时约束，范围为一颗指定 CPU 上的独立周期任务集（`SERIAL_V1`）。AArch64 自检以 `Mode::Trial` 执行十个任务，先验证缺少硬件证据的严格请求被拒绝。**实体硬件的 RT-P3 资格仍未验收**。已有 [RT_SOFT 并行原型](v0303-realtime-r12.md) 继续独立运行。

[设计原文](https://github.com/cyllor/CyxiaOS/tree/9277fc98139ba4196b86e775a112e63625ab9830/docs/design/v0.30.3-realtime/r1.2) 第 7.1、7.2、7.4 和 16 节分别规定准入、响应时间分析、在线切换和验收条件。复核过该版本的 `SHA256SUMS.txt`。此处只记录覆盖到的行为，不给整个验证矩阵判定通过。

## 十项实现

| 项 | 入口 | 约束与验证 |
|---|---|---|
| 1 | [任务合同](../../crates/kernel-core/src/v0302/scheduling/realtime/strict/analysis.rs) | 1 至 64 个串行任务，同核、固定相位、唯一优先级和身份，要求直接供给及已绑定的 WCET 和阻塞界。拒绝多节点、未知供给和额外节流。 |
| 2 | [响应时间分析](../../crates/kernel-core/src/v0302/scheduling/realtime/strict/analysis.rs#L139) | 按纳秒计算逐任务不动点。拒绝溢出、超期、租约不足或 256 轮内未收敛的配置。 |
| 3 | [证据校验](../../crates/kernel-core/src/v0302/scheduling/realtime/strict/certificate.rs) | 受保护的平台调用方提供受信公钥及实测的构建、平台、工作负载身份。Ed25519 签名覆盖带域标识的 SHA-256 摘要，绑定时间和分析证据、任务参数、响应界以及各项代际。试验授权无法开启严格模式。 |
| 4 | [整组准入](../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L139) | F02 复用原有任务和放置机制。F12 仅从空登记表暂存整组授权，预检全部结果槽和活跃代际，全部成功后一次提交。禁止运行中替换。 |
| 5 | [释放和选取](../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L277) | 绝对相位加周期确定每次释放和期限。位图选择最高优先级，跨期、漏放、时钟回退或抖动超界时关闭整组。 |
| 6 | [抢占和预算](../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L293) | 在下次释放、所有在途期限、本次剩余额度减提前量三者中取最早时刻。恢复沿用原作业、期限和剩余额度，按 PMU 实耗结算。 |
| 7 | [停止和发布](../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs#L377) | 验证对应执行的停止证明、跨授权计数器单调性和结算后时间。确知等于期限可通过，跨界未知、超限或资格变化时禁止发布。缺失计量或停止证明时保留原预留，迟到的有效证明只允许结清。 |
| 8 | [十任务 AArch64 自检](../../kernel/src/arch/aarch64/smp/realtime/strict.rs) | CPU0 上十个独立的 EL0 上下文、页表根和栈。空闲时另跑忙循环，定时器 IRQ 抢占，结束后才输出串口记录。 |
| 9 | [独立回放](../../tools/verify_v0303_realtime_strict.py) | 从 UART 帧重建释放、就绪、选择、计量、停止和结果。对本组同周期任务枚举干扰区间，独立复算响应界。 |
| 10 | [回归与 CI](../../.github/workflows/v0303-realtime-trial.yml) | [内核测试](../../crates/kernel-core/tests/realtime_strict.rs) 覆盖边界和撤销，[宿主测试](../../tests/host/test_v0303_realtime_strict.py) 注入错误记录。软实时和严格实时试验各固定冷启动五轮，分别保存产物。 |

## 分析的前提与数值

每个作业最多取得 `L` 次执行租约。将每次派发和结算费用合并计入该作业的干扰量，维护项仅含未归属到作业的费用。高优先级任务按全部可用预算计算。对任务 i 的每个高优先级任务 h，使用以下递推。

```text
A_i = Q_i + E_stop_i + L_i × dispatch
W_i(0) = A_i + B_i
W_i(n+1) = W_i(0) + Σ_h ceil((W_i(n) + J_h) / T_h) × A_h
           + IRQ(W_i(n)) + maintenance(W_i(n))
R_i = J_i + W_i(收敛) ≤ D_i ≤ T_i
```

准入分析最坏工作量为 `O(256 × N²)`。存储按任务数 N 和全周期内的结果槽数 S 静态分配。每轮扫描 N 个任务，位图选取为常数时间，另行校验 CPU 拓扑。调用方须保证独占、受保护的准入与结算过程。模型不覆盖自挂起、锁依赖、在线迁移、任意父级供给间隙或外设完成期限。

| 任务 | 优先级 | 首次释放偏移 | 求和项数 | 假定 WCET | CPU 预算 Q | 停止提前量 |
|---|---|---|---|---|---|---|
| 1 至 9 | 10 至 2 | 14 ms | 120,000 至 200,000，步长 10,000 | 30 ms | 35 ms | 4 ms |
| 10 | 1 | 0 ms | 22,000,000 | 225 ms | 250 ms | 20 ms |

- 周期 1,600 ms，期限 1,300 ms，释放抖动界 80 ms，阻塞界 5 ms。每作业最多 12 次租约，每次派发费用和停止超额上限各 1 ms，停止墙钟延迟上限 30 ms。中断和维护各按每 100 ms 最多 1 ms、无额外抖动建模。
- 在这些假设下，任务 1 至 10 的条件响应上界依次为 **146、207、266、327、388、447、508、567、628、908 ms**。以上参数用于试验，尚无实体平台证明。
- 前两周期各产生十个正常作业。每次输出为任务编号减一、周期序号从零起乘十、以及从 1 到指定项数之和三者相加。第三周期只释放任务 10，注入极大循环上限。必须触发预算停止、结清实耗、关闭整组，并保留且仅保留前 20 份结果。

开发时，未提前设置预算闹钟的两次探测分别消耗 251.618873 和 254.959914 ms，超过原定的 250 ms 预算和 1 ms 单次停止余量。修正后从原额度内预留提前量，准入要求 `WCET + 提前量 + 派发费用 ≤ Q`。未放宽预算和单次停止余量，仍记录完整实耗。下表只列修正后按固定计划运行的全部五轮。

## 本地验证

Rust 1.95.0，QEMU 10.2.2 加项目逐核 PMU 补丁，virt-10.2、GICv2、Cortex-A53 × 4、256 MiB、MTTCG，控制面关闭。严格试验将所有实时任务固定在 CPU0。最大响应从名义释放算至结算后封存。表内时间单位为 ms。

| 冷启动 | 正常按时完成 | 抢占后恢复 | 最大响应 | 故障作业 CPU 实耗 | 故障作业发布 |
|---|---|---|---|---|---|
| 1 | 20 | 2 | 36.648000 | 234.427583 | 0 |
| 2 | 20 | 2 | 37.482000 | 234.822711 | 0 |
| 3 | 20 | 2 | 35.165008 | 234.962539 | 0 |
| 4 | 20 | 2 | 36.528000 | 233.104541 | 0 |
| 5 | 20 | 2 | 35.273008 | 234.996461 | 0 |

原软实时自检另跑五轮，全部通过。内核核心测试 1,303 项通过，1 项导出工具按原设置忽略，其中新增严格实时测试 19 项。选定的 Python 宿主测试 104 项通过。默认内核、软实时和严格实时自检镜像均构建成功。默认镜像未检出两种自检的标识。新增内核 feature 改变了 `kernel/Cargo.toml` 的摘要，随附更新了 Chromium 绑定记录，未改变运行阈值。

[验证索引](evidence/v0303-realtime-strict-20261213/validation.json) 与 [原始记录](evidence/v0303-realtime-strict-20261213/raw-evidence.zip) 保存计划、构建摘要、逐轮退出状态、输入和 UART。归档仅将命令参数中的 QEMU 和内核路径换为占位符，并重算输入摘要。索引保留原始摘要。全部十轮已解压回放并与原始 UART 逐字节比对。

## 复现与退出

在仓库根目录使用与实现提交相同的代码回放。下面的命令不启动 QEMU，也不执行记录中的命令。

```sh
set -eu
records=$(mktemp -d)
unzip -q docs/implementation/evidence/v0303-realtime-strict-20261213/raw-evidence.zip -d "$records"
for i in 1 2 3 4 5
do
  python3 -B tools/verify_v0303_realtime_strict.py --replay "$records/strict-$i"
  python3 -B tools/verify_v0303_realtime.py --replay "$records/soft-$i"
done
```

重新采集时先按工作流构建绑定版本并应用唯一的 PMU 补丁。将 `QEMU_SOURCE` 指向其源码目录，安装 Rust 1.95.0 及 `aarch64-unknown-none-softfloat` 目标。

```sh
set -eu
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo fetch --locked
cargo test --locked --offline -p cyxia-kernel-core --features v0303-realtime-trial
python3 -B -m unittest tests.host.test_v0303_realtime tests.host.test_v0303_realtime_strict \
  tests.host.test_chromium_binding_freshness tests.host.test_chromium_profile_bindings \
  tests.host.test_chromium_va_layout tests.host.test_chromium_b1_judges \
  tests.host.test_signed_startup_wait
CYXIA_CONTROL_PLANE=off cargo build --locked --offline --release \
  --target aarch64-unknown-none-softfloat -p cyxia-kernel \
  --no-default-features --features v0303-realtime-strict-selftest
elf="$CARGO_TARGET_DIR/aarch64-unknown-none-softfloat/release/cyxia-kernel"
failed=0
for i in 1 2 3 4 5
do
  python3 -B tools/verify_v0303_realtime_strict.py --elf "$elf" \
    --qemu-source "$QEMU_SOURCE" --output "$CARGO_TARGET_DIR/strict-$i" || failed=1
done
test "$failed" = 0
```

移除自检 feature 并恢复默认构建即可退出。未新增用户 ABI、生产签发密钥或默认启动路径。单元测试仅用合成密钥检验验签逻辑。实体启用仍需平台权威绑定确切的构建、设备和任务集，提供可复核的 WCET、阻塞、供给、调度与计量开销、IRQ、停止和共享资源干扰上界，完成匹配硬件与混合负载测试并签发证据。五轮 QEMU 观测不能替代这些义务。
