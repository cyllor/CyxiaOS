# F02：已知控制超支的跨窗费用保留

日期：2026-12-15（Asia/Shanghai）。本项接续 PR #359，修复真实 Scheduler
的控制回执结算，不改变预算、CPU 资格、停止证明或正式验收状态。

## 问题及适用范围

公开基线 `19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a` 的
`Scheduler::complete_control` 在已知超支后，先返回 `Error::Budget`，
没有登记晚到回执的跨窗费用。隔离仍然阻止新的控制授权；问题在于随后合法
记入已发生费用时，`record_control_cost` 的窗口滚动可能清掉原有实耗。

公开 API 的反例：在第一个 100 ms 窗口末尾预留 10 ns，实际使用 11 ns，
于下一窗口返回；结算正确报告 Budget 并隔离 CPU。再记入该新窗口已经发生的
1 ns 费用，原代码仅保留 1 ns，正确结果应为 12 ns。原超支不是未执行，
错误返回也不能终结实际记账责任。第二类反例覆盖超出控制和物理总额度的
真实费用，确认不会截断到原预留或在下一次滚动时变成可忽略的费用。

## 修复

先保存原窗口的超支结论，再无条件保留适用的晚窗费用，最后统一执行一次
隔离和 Budget 返回。这样 carry 引起的窗口滚动不会改变已经确认的超支事实。
费用仍按完整 actual 结算，原回执仅消费一次；错误身份和反向时间继续保留
原预留。后续记录费用不授予新的执行权，也不解除隔离。

变更仅涉及 `crates/prototype/src/domains/tasks/scheduler.rs` 的
`complete_control`；新行为回归位于
`crates/prototype/tests/control_overrun_carry.rs`。对应融合要求为 F02
“统一调度、层次预算与迁移契约”和 F12 §3.6 的原义务、实际计费与恢复连续性。
这是 F02 调度结算修复的后续切片，不等同于关闭整个 F02-02 或 F02-01。

## 已执行验证

| 检查 | 实际结果 |
| --- | --- |
| 当前原始生产代码 + 新增 4 个行为测试 | 2 失败、2 通过，exit 101；两处丢账均由执行断言复现 |
| 修复后 4 个新增行为测试 | 4 通过 |
| stopped_completion_supply | 14 通过 |
| native_control_settlement | 3 通过 |
| control_extra_budget | 3 通过 |

上述 GREEN 共 24 个不同 Rust 测试。使用 Rust 1.95.0，locked/offline；
范围为实际 Scheduler 的宿主行为。首次测试夹具误把 WINDOW_NS 从 tasks
导入导致编译失败，修正为公开 domains 常量后才取得行为 RED；该初始日志
单独保存，不计为产品行为反例。

证据在 `evidence/f02-control-overrun-carry-20261215/`，包括原始日志的
无损 gzip、命令与退出码、原始/修复源码及测试摘要。后续组合提交需要在其
真实源码上验证；本项没有新的 Guest、严格实时或实体时序通过结论。

回退使用该提交的逆向修改，恢复旧实现也会恢复上述丢账反例；不改变任何
已冻结预算或以回退清理仍未结算的责任。

## 交付前回归

整个 `cyxia-prototype` crate（含文档测试）实际 909 通过、0 失败、0 忽略；与上表为包含关系，不能相加。AArch64 softfloat 与 x86_64 bare-metal 的该 crate 检查、workspace 格式与差异空白检查均通过。当前源码绑定仅刷新 Scheduler 的摘要及其现有传递引用，不改变浏览器能力或验收级别。
