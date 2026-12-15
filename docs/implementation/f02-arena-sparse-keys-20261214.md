# F02 集成补充：arena sparse 键表示与完整元数据计量

## 结论和范围

将已有 browser sparse 行的 checked 键表示应用到 `v0303-group-arena-trial`。
当前完整 D02 Owner 计量输入下，真实 AArch64 `KernelMetadata` 从 **528,611 B**
降至 **512,227 B**，节省 **16,384 B**，原 **524,288 B** 门保留，余量 **12,061 B**。
移除仅用于量数的诊断常量后，生产 `cargo check` 通过原编译门。

这项修改仅关闭此次 arena 元数据超限。未运行新 Guest，不声称通过进程生命周期、
PTE/TLB、启动 Recovery 8 ms 或 Coordination 预算验收。以前的 Guest 失败仍有效。

## 约束与表示证明

`VmPool` 仍使用三个地址空间、64 个共享 region 槽和 2,048 个共享 sparse 行。
每个地址空间的 namespace 仍由原 `SparsePageScope` 编码，因此最大编码 region
为 `3 * 64 - 1 = 191`。当前 arena Profile 每个空间允许 256 GiB 虚拟范围；
与 browser runtime 组合时对应实现 Profile 为 352 GiB。4 KiB 页下分别为
67,108,864 和 92,274,688 页，均能完整表示在 `u32` 中。

生产编译断言同时验证最窄的 image region 表示能够容纳全部 scope，以及
`VmPool::implementation_profile()` 的完整虚拟页数上界能够容纳在该键表示中。
Profile、物理池、历史行、CPU grant、Context、VM receipt 和所有者 generation
均未调整。`FrameMeta` 文件和 `vm_capacity.rs` 与输入快照逐字节相同。

| 生产类型或计量项 | 修改前 | 修改后 |
| --- | ---: | ---: |
| `PageState`，含保留帧、映射及清理责任 | 64 B | 64 B |
| `Option<PageEntry<PageState>>` | 80 B | 72 B |
| 全部 2,048 个 sparse 行 | 163,840 B | 147,456 B |
| `VmPool` | 279,240 B | 262,856 B |
| `KernelMetadata` 完整聚合 | 528,611 B | 512,227 B |
| 原 KernelMetadata 限额 | 524,288 B | 524,288 B |

上述类型大小来自真实生产目录、固定 Rust 1.95.0、AArch64 target 的编译器诊断。
量数常量故意声明不匹配的数组长度，产生预期 E0308；它们没有替换或删除原容量门。
修改前还触发原 E0080 容量失败；修改后的诊断只有预期量数错误。最后删除这些
诊断常量，再执行同一生产构建，通过原门。完整日志见下方证据目录。

## 每条操作的语义

- `can_insert_range` 先验证非空半开区间，再对 region 和最后一个 page 使用
  `try_from`。因此最后可表示的 page 能入列，越界在任何行写入之前返回 `Capacity`。
- `insert` 保留重复键与无空位的原错误顺序；两个 checked 转换都成功后才写入行。
  `upsert` 仍返回被明确替换的旧值，新键经过同一个 `insert`。
- `get`、`get_mut`、`remove` 以及迭代器只将已保管的键扩大到原接口类型。
  查找输入没有截断，因此高位越界键不能与另一个空间或低位页形成别名。
- `SparsePageScope` 的 `checked_mul`、`checked_add` 和 namespace 边界保持原样。
  编码后的值进入同一 checked 插入路径；slot-window 仍按实际物理行计数，包含
  空行及其他空间的行，不新增扫描或第二份存储。
- 两个 compact feature 共用一份表示。启用 browser image 时保留原 `u16` region；
  其余 arena/browser runtime 使用 `u32` region。普通配置继续保留完整
  `usize` region 与 `u64` page。所有 FrameMeta handle、owner 和 generation
  都留在未改变的 64 B `PageState` 内。

该表示仅用于内部 Rust 元数据。原原位初始化按真实 `Option<PageEntry<PageState>>`
类型写入 `None`，没有固定为 80 B 的步幅；页复制和 fork 继续保管完整值。
新增行大小断言将后续布局增长变为编译失败。扩大 Profile 时必须继续满足真实
字段范围与容量门，不能依靠截断转换。

## 验证

新增 `tests.host.test_native_arena_sparse_layout` 从当前源提取实际布局声明，并
执行真实 `virtual_ranges.rs` 及其 Rust 用例。它只对测试模块的文件位置作重定位；
不替换 sparse 算法、返回值或生产字段。初次 harness 定位错误及修正记录一并保留，
不把该编译失败计为行为 RED。

正确 harness 在原 arena 代码上得到四个预期 RED：80 B 行布局、字段越界拒绝、
encoded scope 越界拒绝、compact 键边界契约。修复后四组全部通过：

| 配置 | Rust 用例运行 |
| --- | ---: |
| 普通配置 | 26 / 26 |
| arena | 30 / 30 |
| arena + browser runtime | 30 / 30 |
| arena + browser runtime + browser image | 31 / 31 |

合计为 117 次用例运行，包含重复执行的共用用例，并非 117 个独立方法。
新增行为覆盖两个字段的最后可表示值及越界、预检与实际写入的一致性、查找/修改/
移除/迭代、scope 溢出、预留容量投影、三个空间的全部 2,048 行、完整高位 opaque
值、满池替换与拒绝。普通配置另保留 `usize::MAX` / `u64::MAX` 的行为。

生产检查使用 `/workspace/scratch/267b16a8f356/evidence/f02-06-arena-fixture/catalog`，
`CYXIA_CONTROL_PLANE=off`，执行：

```sh
cargo check --locked --offline --release \
  --target aarch64-unknown-none-softfloat -p cyxia-kernel \
  --features v0303-group-arena-trial

PYTHONPATH=tools:tests/host:. python3 -B -m unittest \
  tests.host.test_native_arena_sparse_layout -v

cargo fmt --all -- --check
git diff --check
```

新模块已加入 `.github/workflows/native-owner-executors.yml` 的 host gate。
该 workflow 的 push / pull_request 现有 `tests/host/*native*arena*`、`crates/**`
和 `kernel/**` filters 覆盖本项；常规全量 host discovery 也会执行它。

## 输入身份与证据

证据目录：`docs/implementation/evidence/f02-arena-sparse-keys-20261214/`。
`validation.json` 记录命令、结果、源码和制品散列。

生产验证使用完整 Owner charge 的未发布 F07 集成快照，实际输入树为
`202ce2225ef82a7c8793b23a8f346f961ed556a6`。其本地 checkpoint 是
`db9210584918d186990476b5f9558055b388e6e7`；不将该本地 SHA 当成 GitHub 上的基线。
可从已公开 `96cb23c0785ea2fc5d3959d2e1a0376c8000bf66` 应用
`root-input.patch.gz` 重建精确输入，再应用 `change.patch.gz` 得到本项源码与用例。
这些补丁仅用于证据重建；本项实际提交只包含压缩修改、用例、CI 入口和本文档证据，
不重复提交其他任务的 F07 或 binding 修改。

`before-layout.log.gz` 和 `after-layout.log.gz` 保留完整量数输出；
`sizeof-probe.patch` 保留仅用于观察的失败常量；`arena-check.log.gz` 是删除探针后
的真实生产编译结果。`red-sources-and-logs.tar.gz` 与
`green-sources-and-logs.tar.gz` 保留生成的 harness、测试源及各配置原始输出。
`catalog-inputs.json` 绑定使用的真实 catalog 文件，不将 host 模拟输入充作原生构建。

## 发布分支组合

在 `fea8cb95827ec428f072a200035551340842d0fa` 之后独立组合本项，刷新两份变更生产源的 Chromium 绑定链；新 sparse 模块、实际 storage 模块与绑定校验共 61 个 Python 方法通过。日志和来源散列见 `integration-host.log.gz`、`integration.json`。本次发布仅含键表示修复；完整 D02 Owner 收费和已确认回执退休将在后续独立提交中组合，前述 512,227 B 数值对应已明示的完整收费输入树。
