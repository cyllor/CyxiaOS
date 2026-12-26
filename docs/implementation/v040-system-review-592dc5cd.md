# CyxiaOS v0.4 系统代码审核与优化

2026-12-26 · CyxReview 1.6.0 · 开发线 `work/v0.4.0-20261225`

审核从干净的 `592dc5cdc95d23dd447249b726a4572f31b778f2` 开始，基准树为 `93801a58eadfd3170f096ce1a0b1f0b98a0f0bec`。修复后的代码树为 `08f01aada18d64cb295b757a847ecb485fa3b2a6`，对应提交 `576abd1c`。版本文件仍为 `0.20.0-dev`。这是跨系统抽查，覆盖工作区构建、关键调用链和近期 Fusion 变更，未逐行审阅全部 1,608 个非 vendor Rust 文件。未改 ABI、磁盘格式、运行配额、CI 阈值或分支规则。

## 发现和处理

| 级别 | 证据及可达条件 | 影响、修复与复查 |
| --- | --- | --- |
| P1 · 已证实 · 高置信 | `kernel/src/arch/aarch64/production/copy_window.rs:106` 的 `verify_signed_ipc` 缺少与调用方一致的编译条件。[基线构建日志](https://github.com/cyllor/CyxiaOS/actions/runs/51954255358/job/160632883355) 报 E0425 和 E0599。 | 无启动目录的 app-net 组合引用了仅签名路径存在的类型和函数。恢复 `cyxia_startup_catalog` 条件，复查诊断及 app-net 两种组合。签名调用的函数体保持原样。 |
| P2 · 已证实 · 高置信 | `crates/ai-fs/src/lib.rs:367` 原先允许新 inode 使用最大序号。修订号为 MAX−1 时，新建返回成功，而 `Node::identity` 无法再加一，`checkpoint.rs:61` 拒绝编码。新增用例在旧代码得到 Ok(())。 | 此极端边界会中断日志和快照。在准入前仅拒绝需要新身份的创建。验证文件、目录、链接失败不改计数、观察游标和快照绑定，既有文件仍能完成最后一次更新并恢复。另合并两次容量扫描，保留未链接且仍被引用的节点费用。 |
| P2 · 已证实 · 高置信 | `crates/posix/src/shared_memory.rs:319` 每轮增长从槽 0 重新扫描。Fusion 最多有 32,768 个槽。另见 `kernel/src/desktop/memory/shared_memory.rs:94`，新页兑现时已整页清零，扩容又重复清零。 | 私有 VM 与 memfd 分别持有独立位图，复用 `page_slots.rs` 的最低空槽选择算法。先选后提交，释放可重开低位字。内核只补清旧页新增的可见尾部。复查非整字上限、碎片、回收、失败原子性及非零底页。 |
| P2 · 已证实 · 高置信 | `crates/kernel-core/tests/r12_control_cpu_membership.rs:107` 和 `tools/test_v19_native_security_source.py:901` 仍匹配旧的 cfg、捕获标记与调用形参。`tests/host/test_page_map_batch.py` 提取撤销流程时缺其调用的 `clear_entries` 和 Mapping 类型。 | 原检查误报或无法编译。绑定实际条件和调用次序，覆盖两种执行配置、当前写者与映射撤销。复用 [PR #455](https://github.com/cyllor/CyxiaOS/pull/455) 的 267bcc94、21d02d05、d3570e51，另接入位图模块。未合并该 PR 其余内容。 |

## 覆盖和证据边界

| 范围 | 已检查的路径 | 仍需独立证据 |
| --- | --- | --- |
| F01、F03、F04 · 正确性与内存 | AArch64 `mmu.rs`、x86 `space.rs::map_pages`、私有 VM、memfd、OFD 保留与 `unmap_with_revoke` | 实机跨核 TLB、JIT 完整退休和全部浏览器工作流 |
| F02、F09、F12 · 并发与实时 | `v0302/scheduling.rs` 的未知执行、停止及迁移，`time_quality_v040.rs` 的校准有效期，`window_ledger.rs::with_promise` 的供给下界与保管量 | 实际四核交错、供给 Profile、实体最坏时延。候选模型只证明相应逻辑 |
| F05、F06 · 存储恢复 | RAMFS 准入、孤儿节点费用、快照预检和恢复，身份耗尽前后的正负例 | 介质掉电、端到端耐久性 |
| F07、F08 · 网络和设备 | `net-transport/src/admission.rs::settle` 的变速计量，`driver-virtio/src/queue.rs` 的完成、同步和回收 | 物理 DMA 停止、真实网络及驱动全矩阵 |
| F10、F11、F13、F14 · 架构和职责 | 可选预算、`attachment.rs` 的本地职责和撤离、角色交接源码契约、`ownership_evidence.rs` 的有界记录 | 冷 OFF 原生新业务、全链路恢复及独立权限评估。部分驻留表仍保留 CPU0 写者约束，不据此宣布统一调度完成 |
| F15 · 测试与回归 | R7.12 分域索引、原义务桥、宿主回归和配置编译 | 未自行授予正式 G 门。PR 的运行结果按实际合并树和各 job 日志单列 |

R7.12 插件原件 49/49 匹配来源摘要。仓库镜像有 32 个字节相同文件，16 个 Markdown 文件仅硬换行表示不同，manifest 单独计。代码树上 `verify_r712_consumer.py` 返回 STATIC_INDEX_CHECKED，`verify_r712_implementation_binding.py` 返回 STATIC_BRIDGE_OK。527 项验证中 461 非 RT、66 RT，原 278 义务保持独立。89 项当前接口映射仍为 UNBOUND，正式运行 NOT_RUN。历史窄绑定不提升状态。

## 宿主测量及复验

Apple M3，aarch64-apple-darwin，Rust 1.95.0，release。将同一份 `crates/posix/examples/memfd_growth.rs` 放入基线与修改版本，运行 `cargo run --locked --offline --release -p cyxia-posix --example memfd_growth`，Fusion 追加 `--features fusion-chromium-internet`。预填到只剩一个对象的容量，连续增长 2,048 次，每次一页并核对槽号。每个进程测 9 轮，交替运行基线与新版本 3 对，表中给出三次进程中位数的中位数及范围。初次构建后试跑单列，未作为门限。

| 配置 | 基线 ns | 修改后 ns | Backings 元数据字节 |
| --- | --- | --- | --- |
| 默认 | 2,524,167（2,523,083–2,548,167） | 13,959（13,833–14,000） | 70,168 → 66,592 |
| Fusion | 26,296,709（25,978,334–26,324,041） | 13,416（13,416–13,458） | 215,072 → 186,408 |

首跑默认 3,418,375 → 15,500 ns，Fusion 27,611,167 → 43,333 ns。仅测密集占用下元数据选槽，未含物理清零、授权、页表、整机吞吐与尾延迟。未固定频率或独占 CPU。碎片场景仍可能扫描多个字。

建议按代码提交分开回退并冷启动匹配的内核和用户态。内存优化可单独撤回，RAMFS 边界修复独立。合入判断以当前分支实测和 PR 检查为准，未执行的实体、生产与长期压力场景保留待验。

## PR #461 复验记录

- 在上述代码树上对默认工作区成员执行 `cargo test --locked --offline --no-fail-fast --features cyxia-kernel-core/v0301-candidate,cyxia-kernel-core/v0302-candidate,cyxia-net-transport/tls`，4,622 通过，0 失败，1 忽略。另以已有 R7.12 本地测试目录的启动配置和独立临时输出目录运行 `export_native_power_cases`，改用绝对路径后通过。它只导出用例，未做实体掉电试验。
- Fusion POSIX 库 403 项、R7.12 宿主 73 项通过。AArch64 默认、v0302-candidate、附加 v020-production-diagnostic、v0303-app-net 以及 x86_64 os-runtime 的内核交叉检查均通过。编译检查不证明原生运行成功。
- [首轮 Chromium 检查](https://github.com/cyllor/CyxiaOS/actions/runs/51962252211/job/160657938574) 检出了旧源码摘要。同步 RAMFS 与 POSIX 两个入口摘要、上游锁、候选记录和设计镜像，不变更验收状态。复跑 Chromium 相关测试 257 项和交叉回归 126 项，均通过，两组有重叠。配置仍为 CANDIDATE，38 项中 29 项未绑定。
- 首轮原生执行出现超时，基线也存在同类记录。不同任务间的同类报错不足以判定有相同根因。以 [PR #461](https://github.com/cyllor/CyxiaOS/pull/461) 最新提交的独立检查和原始记录为准。

## 集成基线变更

验证期间 [PR #460](https://github.com/cyllor/CyxiaOS/pull/460) 合入开发线，基线移至 `06702fe38d91393a4385b17030b94e9eab81121c`。该版本已含相同的 AArch64 条件修复和部分测试修复，不能再把这些计为本 PR 相对新基线的新增修复。保留新基线的 VIRTUAL_PAGES 映射边界、角色加载器条件和浏览器资源变动，叠加调用顺序、撤销夹具和位图验证。Chromium 候选历史以该基线为准追加两份入口源码变动，同时刷新两处 IF-01 清单引用，保持资格状态。前述测量和测试计数对应初始比较。新版合并树与 CI 结果单列在 PR 中。

旧候选合并树 `2db207bf` 的原生用例出现并行与 epoll 超时、vfork-exec 停止、动态提供方降级及寄存器终止来源不符，见[原生执行记录](https://github.com/cyllor/CyxiaOS/actions/runs/51963217133/attempts/1)和[寄存器记录](https://github.com/cyllor/CyxiaOS/actions/runs/51963217152/attempts/1)。保留这些观测，不跨树转移结论。
