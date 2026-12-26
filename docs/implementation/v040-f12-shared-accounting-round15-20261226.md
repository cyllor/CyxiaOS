# V0.4.0 F12 共享物理资源账本身份候选（第 15 轮，2026-12-26）

> **Owner 接受（2026-12-26）**：owner 决策 D3 仅把 `DeploymentSchedulingBudget` 的
> 100 ms window / 10 ms reserve / 90 ms per-CPU ceiling / 70 ms control / 360 ms parent
> 接受为**本分支参考部署候选**（经 checked 构造；不是正式冻结、不是 REF-A53 唯一值）；
> **不关闭 R-02/R-03、不提升门**。见 [owner 决策 D3](v040-owner-decisions-20261226.md)、
> [round16 记录](v040-f12-owner-acceptance-round16-20261226.md)。

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。保留已有未提交改动，未
revert、未 commit。设计仍是 Proposed / NOT_RUN；未改设计文档，未新增
syscall/ABI。本文件只是候选模型边界说明，不是正式账本或运行证据。

## 针对的审计缺口

第 14 轮审计 R-03 指出 F12 候选账本没有共享物理页只计一次的机制/测试，也没有
`(resource_kind, instance, unit, item_key)` 账本身份
（`v040-closure-audit-02-03-20261226.md:112-117`）。对应设计要求：
F12 `:89`/`:95` 共享 backing 只计一次、去重；F12 `:161` 的 `item_key` 唯一且
不因业务重试换键；F12 `:232` 的“同一物理资源一次计量”；F03 `:40` 的
“共享页只扣一次物理量，每映射/引用独立费用”。

## 新增候选模型

新文件 `crates/kernel-core/src/v0302/budget/shared_item_v040.rs`（`no_std`、
无堆、固定大小数组；`budget.rs:18` 只新增一行 `pub mod shared_item_v040;`）：

- `:47-72` `SharedBackingKey { resource_kind, instance, unit }`：物理去重键。
  `unit` 必须等于 `resource_kind.unit()`，`instance` 非零。
- `:78-119` `ResourceItemKey { resource_kind, instance, unit, item_key }`：题述
  四元组账本身份；`validate` 校验 unit/kind 和非零，`backing()` 投影到物理
  去重键。`item_key` 是账本内唯一、不可重绑定的逻辑 item 键。
- `:127-138` `SharedItemRequest { key, scope, generation, owner, digest,
  amount }`：调用方给的引用；`owner` 是 scope 内归属；`digest` 是 backing
  内容摘要（模型不验真）。
- `:247-252` `SharedItemLedger<const ITEMS: usize>`：一个 ledger 只覆盖一个
  精确 `(domain, ancestor)` scope 和一个 generation。`accounting()`（`:277`）
  给出 `charged: ResourceVector`、`item_count`、`backing_count`；
  `item(item_key)`（`:300`）与 `backing(key)`（`:307`）只读拷贝。
- `:320-418` `reference(request)`：
  - 首次出现的物理 backing `(resource_kind, instance, unit)` 只把 `amount`
    加到 `charged` 一次（`:401-407` 的 `add_charge`，逐维 `checked_add`）。
  - 同一 backing 上的第二个 `item_key`（可以是同 scope 的另一 `owner`）只
    增加 `backing.references`（`:380-394`），不再收费；`newly_charged=false`。
  - 同一 `item_key` 的完全相同请求回放幂等（`:335-353`），不新增 item/引用/
    金额。
  - 同 `item_key` 换 owner/digest/amount/instance/kind，或同 backing 换
    digest/amount，均 `Conflict`（`:356-363`），且全部检查在写入之前。
  - 请求 scope 不同 → `ScopeMismatch`；generation 不同 → `Stale`；两条检查
    先于任何写入（`:330-334`），因此另一个 scope/generation 不能复用本账的
    去重状态。
  - 越界/溢出 → `Exhausted` / `Overflow`，所有失败均不留下半笔 item 或
    backing（写入只在最后）。

## 新增测试（6 个，均为 host 算术向量）

`crates/kernel-core/tests/shared_item_v040.rs`：

- `:47-93` 两个 owner + 两个 item_key 引用同一 backing：charged 只加一次、
  引用数 2；完全相同回放幂等。
- `:96-158` 同 item_key 重绑定（digest/owner/amount/instance/kind）与同
  backing 异 digest/异 amount 都 `Conflict`；不产生 item/引用/金额；随后合法
  第二引用仍不重复收费。
- `:161-214` 异 scope/异 generation 请求被拒且账不变；另一个 scope ledger 与
  下一个 generation ledger 各自重新计价，不共享上一账的 charged。
- `:217-257` 错 unit、零 instance/item/owner/digest/amount、非法 ledger 身份
  都被拒，账仍全零。
- `:260-297` 固定数组 `Exhausted` 与逐维 `Overflow` 均无部分写入；溢出后
  另一维度仍可正常收费。
- `:300-334` `resource_kind`/`unit` 属于 backing 身份：同数值 instance 的
  Pages 与 Queues 是两笔独立收费，不互相吞并。

## 仍未接入 / 残余

本模型是**新增的独立候选类型**：没有改 `BundleLedger`、`WindowLedger` 或它们
的接口，也没有任何 scheduler、signed_business、admission、accounting、syscall
调用它；它不验证 digest 真实性，没有真实 clock/supply/proof，没有释放/引用
回收生命周期，也没有跨 ledger（跨 scope 切片/跨 generation）的全局
canonical 去重映射。因此它只覆盖“单个 ledger 内同一物理 backing 只计一次”
的机制与负例，**仍不是 F12 唯一多维账本**；设计仍 Proposed、证据仍
NOT_RUN。跨 scope 的语义在本模型中是各自独立收费（不泄漏，也不宣称全局
只计一次），真正的跨分片唯一账仍需 owner/canonical ledger 设计。

## 验证

cwd = `/Volumes/MacData/CyxiaOS/v0.4.0`（除 rustfmt 外均 `git cyx-run`）：

| 命令 | exit | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test shared_item_v040 --locked --offline` | 0 | **6 passed** |
| `git cyx-run cargo test -p cyxia-kernel-core --test resource_bundle_v040 --test window_ledger --test shared_item_v040 --locked --offline` | 0 | 16 + 6 + 13 passed（原 16 与原 13 未改） |
| `git cyx-run cargo check -p cyxia-kernel-core --locked --offline` | 0 | check 通过 |
| `rustfmt --edition 2024 --check crates/kernel-core/src/v0302/budget/shared_item_v040.rs crates/kernel-core/tests/shared_item_v040.rs crates/kernel-core/src/v0302/budget.rs` | 0 | fmt 通过 |
| `git diff --check` | 0 | 通过 |

未运行：AArch64/QEMU/EL0 真实执行、全 workspace 回归、真实 page-table/TLB/
F03 映射路径；没有 formal gate 提升，没有改设计或 ledger。未提交 commit。
