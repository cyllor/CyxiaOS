# V0.4.0 F09 `TimeRead` quality — `read_clock_v3` 候选适配（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed；正式门与运行仍 NOT_RUN；未新增 syscall 号，未改默认 syscall 返回类型。

## 结论

`read_clock_v3` 仍只返回 `Result<i64, Error>`（v3 x0 纳秒）。新增默认关闭的 feature
`v040-time-quality-candidate` 和内部 helper `role_loader::read_clock_quality_v3()`：把同一条
AArch64 generic timer 读路径的真实事实 `(timer::ticks(), timer::frequency())` 转成
`F09.TimeRead`（domain / generation / ns / quality）。当前平台只给 ticks/frequency，没有
任何已测误差界或校准有效跨度，所以 quality 诚实地是 `TimeQuality::Unknown`，没有把频率换算
量化冒称 `Bounded`；该读数不会被 `compare_same_domain` / `AbsoluteDeadline::status` 当成
可排序或可判到期。三条 signed `Syscall::Clock` 分支未改；没有任何 syscall 消费该 helper。

## 改动

| 文件:行 | 改动 |
|---|---|
| `crates/kernel-core/src/v0302/time_quality_v040.rs:245-286` | 新增 `CLOCK_V3_DOMAIN` / `CLOCK_V3_GENERATION`（候选占位，不是冻结 F09 clock_id/epoch）、`clock_v3_domain(frequency_hz)`、`read_clock_quality_v3(ticks, frequency_hz)`。换算与 `read_clock_result` 一样用 checked floor 算术；零频率 `ClockError::Invalid`，不可表示 `Overflow`；quality 恒 `Unknown`。 |
| `kernel/src/arch/aarch64/production/role_loader.rs:122-137` | feature-gated `read_clock_quality_v3() -> Result<TimeRead, Error>`：读 `timer::ticks()` / `timer::frequency()` 后交给上述 adapter；`#[allow(dead_code)]` 明确无 caller。 |
| `kernel/Cargo.toml:336-339` | 新默认关闭 feature `v040-time-quality-candidate = []`。 |
| `crates/kernel-core/tests/time_quality_v040.rs:480-530` | 2 个 host 测试：与 `time::ticks_to_ns` 在多种 freq/tick 向量上一致；quality Unknown 且不产生排序/到期判断；Invalid/Overflow 边界。 |

契约依据：`docs/design/v0.4/r7.10/modules/F09_Time_Deadline.md:23`（合法时钟域 → 时间值及可用
误差信息；异常显式报告），同册 44-49 行（无误差模型时 UNKNOWN，不能造精确）。

## 验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test time_quality_v040 --locked --offline` | 0 | 12 passed（原 10 + 新 2） |
| `git cyx-run cargo test -p cyxia-kernel-core --test read_clock_v3 --locked --offline` | 0 | 1 passed（v3 向量回归） |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1026 passed |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | 46 条既有 warning |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features v040-time-quality-candidate --locked --offline` | 0 | 46 条 warning；另以 `cargo rustc ... -- --print cfg` 确认 cfg 含该 feature |
| `rustfmt --edition 2024 --check` 三个改动 `.rs` 文件 | 0 | 通过 |

注：`git cyx-run cargo fmt --all -- --check` 当前退出码 1，唯一 diff 来自其它并行改动的
`crates/kernel-core/src/security/cap_record_v3.rs` import 顺序，不是本切片文件；未动该文件。

## 仍缺 / blocker

- D09-1 未裁：真实 clock domain id、boot epoch / generation 来源未定。`CLOCK_V3_DOMAIN=0`、
  `CLOCK_V3_GENERATION=0` 只是候选占位，不能进入冻结 ABI、跨 boot/挂起关联或代际比较。
- 没有已测量的 worst-case error / validity span（F01/F09 owner 未给），quality 只能 Unknown。
  仅凭 frequency 推不出误差界：tick 量化不是已校准误差，也没有有效期证据。
- 默认 ABI 的 Clock x0 仍是 u64 纳秒；把 quality 暴露给用户态需 owner 修改 interface
  contract / syscall ABI（本切片按要求未动）。内部 helper 目前无 caller。
- 未建模 suspend/steal/skew、频率变化、read barrier、跨核；未做 QEMU/native 运行或测量。

## 未运行

- QEMU / 实体 aarch64 运行与 Clock 端到端验证（本切片只做 typecheck 与 host 模型测试）。
- `cargo test --workspace`（本轮只跑 F09 相关测试与 kernel-core lib）。
- 正式 MODEL_CHECK / 任何 F15 注册表门。
