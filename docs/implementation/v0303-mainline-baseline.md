# V0.30.3 主线验收基线（集成前）

本文件记录验收编排脚本 `tools/verify_v0303_mainline.py` 在 **集成前** 的 v0.30.2
主线快照上的真实运行结果，作为 10 路并行集成完成后的对照基线；并记录协调者对
x86 步的裁定与据此修正后的结果。所有结论均来自实际命令退出码与输出尾部，未做任何
推断性 PASS。

- 首次运行时间（UTC）：2026-12-09T06:16:54+00:00
- x86 修正重跑时间（UTC）：2026-12-09T06:23:25+00:00（仅重跑 x86 步）
- 提交：`7b708213eee7cbb70d2abb6a535f380c805d3bd0`（`docs(app-net): adopt the integrated slice-1 plan with preflight rulings P1-P7`）
- 工作树：`.qwen/worktrees/agent-46c12ef`（分支 `worktree-agent-46c12ef`）
- 工具链：cargo/rustc 1.95.0（stable），Python 3.15.2
- 首次运行证据：`target/v0303-mainline-acceptance/`（每步 `<step>.log` + `summary.json`）
- x86 修正重跑证据：`target/v0303-mainline-acceptance-corrected/kernel-check-x86_64.log`

## 运行方式

```bash
. "$HOME/.cargo/env"
python3 tools/verify_v0303_mainline.py
# 可选：--log-dir <evidence-dir>
```

脚本仅用标准库；cargo 不在 PATH 时自动补 `~/.cargo/bin`。任一步 FAIL 即退出非零；
输入（工具脚本 / cargo feature / 回归测试）缺失的步报告 `NOT_RUN`，绝不报告 PASS。

## 协调者裁定（x86 步）与修正

首次运行中 `kernel-check-x86_64` 按任务原指定命令（默认 features）失败。协调者裁定：
`kernel/build/x86_64.rs` 的 feature 守卫是 **按设计（BY DESIGN）**，**不得放宽**；
应修正验收脚本而非改动内核守卫。据此本 lane 将 x86 步改为仓库约定的 base profile：

```
cargo check -p cyxia-kernel --target x86_64-unknown-none --no-default-features
```

与 `tools/x86_64.py`（`--no-default-features --features <mechanism>`）一致。
**仅重跑该步**确认结果（经脚本自身 `step_kernel_x86_64` 判定逻辑）：

```
kernel-check-x86_64  PASS  exit 0   （Finished `dev` profile ... in 0.03s）
```

其余 8 步沿用首次运行的真实结果（未改动）。修正后基线合计：
**6 PASS / 0 FAIL / 3 NOT_RUN**，编排脚本退出码 **0**。
原始 FAIL 观察作为裁定依据完整保留于下文「x86 原始 FAIL 观察」。

## 结果表（修正后，真实输出）

```
STEP                         RESULT   EXIT  DETAIL
posix-host-tests             PASS     0     311 passed
net-transport-host-tests     NOT_RUN  -     feature(s) absent from cyxia-net-transport: dhcpv4
kernel-core-lib-tests        PASS     0     771 passed
kernel-check-aarch64         PASS     0     exit 0
kernel-check-x86_64          PASS     0     exit 0   （--no-default-features，base profile；裁定后重跑）
native-security-guards       PASS     0     exit 0
app-net-optin-check          NOT_RUN  -     tools/net_profile.py absent
app-net-qemu-functional      NOT_RUN  -     tools/verify_app_net.py absent
spawn-ofd-r244-regression    PASS     0     1 passed; mixed_new_descriptions_use_distinct_slots_or_reject_before_commit ok
TOTAL 9 steps: 6 PASS, 0 FAIL, 3 NOT_RUN
```

（`native-security-guards` 输出尾部为 `Ran 58 tests ... OK`。首次运行权威数值见
`target/v0303-mainline-acceptance/summary.json`；x86 修正重跑见 corrected 目录日志。）

### 首次运行结果表（裁定前，历史记录）

```
kernel-check-x86_64          FAIL     101   exit 101   （默认 features，触发 build script 守卫）
TOTAL 9 steps: 5 PASS, 1 FAIL, 3 NOT_RUN   （编排脚本退出码 1）
```

其余各步与修正后表一致。

## 逐步说明

| 步 | 命令 | 结果 | 事实依据 |
| --- | --- | --- | --- |
| posix-host-tests | `cargo test -p cyxia-posix` | PASS | 合计 311 passed（lib + 集成 + doc-tests），0 failed |
| net-transport-host-tests | `cargo test -p cyxia-net-transport --features smoltcp,dhcpv4` | NOT_RUN | 主线 `crates/net-transport/Cargo.toml` 仅有 `default/tls/smoltcp`，无 `dhcpv4`；输入缺失 |
| kernel-core-lib-tests | `cargo test -p cyxia-kernel-core --lib` | PASS | `test result: ok. 771 passed; 0 failed` |
| kernel-check-aarch64 | `cargo check -p cyxia-kernel --target aarch64-unknown-none-softfloat`（默认 features） | PASS | exit 0，19 条 dead-code warning，无 error |
| kernel-check-x86_64 | `cargo check -p cyxia-kernel --target x86_64-unknown-none --no-default-features`（base profile，裁定后） | PASS | exit 0（修正重跑）；原默认 features 命令 FAIL，见下 |
| native-security-guards | `python3 tools/test_v19_native_security_source.py` | PASS | `Ran 58 tests ... OK` |
| app-net-optin-check | `net_profile.py` 生成 64B profile + `CYXIA_NET_PROFILE_FILE=... cargo check -p cyxia-kernel --target aarch64-... --features v0303-app-net` | NOT_RUN | 主线无 `tools/net_profile.py`，且 kernel 无 `v0303-app-net` feature |
| app-net-qemu-functional | `python3 tools/verify_app_net.py` | NOT_RUN | 主线无 `tools/verify_app_net.py` |
| spawn-ofd-r244-regression | `cargo test -p cyxia-posix --lib spawn::tests::mixed_new_descriptions_use_distinct_slots_or_reject_before_commit -- --exact` | PASS | `1 passed; 224 filtered out`，命名测试 `... ok` |

## NOT_RUN 说明（集成前预期）

`net-transport-host-tests`、`app-net-optin-check`、`app-net-qemu-functional` 三步的输入
（`dhcpv4` feature、`v0303-app-net` feature、`tools/net_profile.py`、`tools/verify_app_net.py`）
都属于 app-net Slice 1 交付物，尚未进入 v0.30.2 主线，因此报告 NOT_RUN 是**预期且正确**的。
集成完成后这三步应转为真实运行（PASS/FAIL），不再 NOT_RUN。

## x86 原始 FAIL 观察（裁定依据，保留）

任务原指定命令为默认 features 的 `cargo check -p cyxia-kernel --target x86_64-unknown-none`。
主线 `kernel/build/x86_64.rs` 的 build script 断言：x86-64 仅允许
`base/selftest/smp-selftest`（即 `CARGO_FEATURE_SELFTEST` / `SMP_SELFTEST` / `LEGACY_DESKTOP`，
或 `OS_RUNTIME`）这几类 feature 环境变量。默认 features 会启用
`v0199-local-native` 与 `v020-production`，触发断言：

```
thread 'main' panicked at kernel/build/x86_64.rs:6:9:
x86-64 currently supports only the base/selftest/smp-selftest platform profiles: CARGO_FEATURE_DEFAULT
```

因此该步在主线**按设计**失败（exit 101），并非代码回归。日志中的 jobserver
`Bad file descriptor` 仅为 warning，真正失败原因是上述 panic。

**裁定结论：** 守卫按设计、不得放宽；验收脚本 x86 步改用 base profile
（`--no-default-features`），与 `tools/x86_64.py` 一致。修正后该步 PASS（exit 0），
证据见 `target/v0303-mainline-acceptance-corrected/kernel-check-x86_64.log`。
（先前「放宽守卫使默认 profile 在 x86 可编译」的备选方案已被协调者明确否决。）

## 复现

```bash
. "$HOME/.cargo/env"
python3 -m py_compile tools/verify_v0303_mainline.py
python3 tools/verify_v0303_mainline.py --log-dir target/v0303-mainline-acceptance
```

首次运行权威机器可读结果见 `target/v0303-mainline-acceptance/summary.json`（含每步命令、
退出码、输出尾部与日志路径）；x86 步裁定后以 base profile 重跑为 PASS。
