# V0.30.3 Chromium 移植第九批：有界 ASID 退休与规范帧复用

日期：2026-12-09（登记）。设计基线：V0.30.3 浏览器源码移植修订 0.2。实现提交：`1e76faa54b43aa3c23efa5278ad3fa67566d7fab`（提交信息明示 "Documentation and generated evidence are excluded"）。首次登记基线：`0152c8ac5182c526ae0bd000dc6faee253bedbbf`（tree `edb7958e9438326758965307f7913909dae95eed`）；WP-09 中间重绑基线：v0303 主线 tip `d987a566`（已合入 WP-01/02/04/06/07/10）上的 WP-09 合并提交 `4efa0d386da40e8aaf2853ba876a1c72e704b51c`（tree `083683d188a0e77c1c2f41cffbce7d29a28b0644`）。**最终集成重绑（末尾串行点，已执行）**：WP-03/05/08/09 全部合入主线（`03f735e9`）后，WP-08 追加了 transitions/asid_retirement 协议候选与 JIT 消费端对齐（`bbe6c606`），末尾综合重绑（`52a53d87bc83c2cd75962e4dac69bfb178d3cf7b`，tree `e398c7e7183d1ea13e617ad663ab18988f2040bb`）刷新全部摘要；r8/r9 矩阵已在该精确 tip 整体重跑重绑（r9 绑定源 asid_retirement.rs 等因 WP-08 增量变化）。15 份运行回执的 `jit_inventory_binding` 全部为 CANDIDATE（WP-03 真实盘点 140/140 接点映射），取代中间基线时的 BLOCKED。

本篇是 [缺口登记册](v0303-chromium-gap-register.md) SG-2 要求的补登记，接续[第八批窗口/VM 试验](v0303-chromium-window-vm-trials.md)。r9 交付一个非遗忘的有界 ASID 退休账本对象、一个使用真实 canonical FrameMeta owner 的目标侧诊断夹具（5 场景 × 1/2/4 CPU，共 15 次 QEMU 运行，`proof_class=RUNTIME_QEMU`），以及独立检查器与矩阵驱动。生产 Linux 退休、真实 shootdown 服务、实体硬件缓存证据与浏览器运行仍为 `NOT_RUN`；本批不新增物理分配权威、第二账本或默认闭包改动。

## 1. 非遗忘退休账本对象

[asid_retirement.rs](../../crates/kernel-core/src/security/memory/asid_retirement.rs) 记录由可信原生适配器提供的证据，本身不停 CPU、不改页表、不执行 TLBI、不认证消息、不分配 ASID/物理帧。`Binding` 绑定一个已准入地址空间/ASID 化身的完整身份（space_id/space_generation/root_pa/asid/asid_generation 均非零，根页对齐）。`Retirement<N>`（N  checked 1..=64，O(N) 存储、O(1) 证据操作）的状态机是单向的：

1. `begin(request_id, target_generations)` 原子冻结目标 CPU 化身集合并永久关闭未来入场（`permits_entry` 单调）；重复 begin → Busy，零目标 → Invalid。
2. `record_stopped` 只接受精确 request/binding/CPU 代际；同一化身重复幂等，但不能顶替同伴。
3. `mark_disconnected` 要求全部目标 CPU 已停止，且适配器回读的根链接精确为 0；否则 Busy/Conflict。
4. `ack_invalidated` 要求已断链且全停；停止本身永不构成 ACK，断链前的 ACK 失败。
5. `may_reclaim`/`ensure_reclaim` 仅在全部目标停止＋断链＋全部 ACK 后成立，且仍须精确代际。

对象**没有** timeout、cancel、reset 或绑定替换操作；缺失证据在整个对象生命周期内保留义务，新请求不得覆盖未完成或已完成的请求。FrameMeta 的 Mapping/Pin、DMA、共享与清零义务独立于本对象清退。宿主单测证明的是这些记账规则，不是硬件强制。

## 2. 目标侧夹具与真实帧回收

[dense/retirement.rs](../../kernel/src/arch/aarch64/production/frames/dense/retirement.rs) 与 [retirement.S](../../kernel/src/arch/aarch64/production/frames/dense/retirement.S) 在隔离无签名诊断 profile（`v0303-asid-retire-selftest` 及四个负例 feature，互斥）中运行；任何生产准入 cfg、signed-resident、KASLR、窗口 selftest、panic-stop 等组合触发 `compile_error!`。夹具要求 1 GiB RAM，CPU0 从 canonical FrameMeta ledger 动态分配并提交 4 帧，构造三级用户根＋隔离只读 EL0 代码页/数据页，ASID 0xd0 启动唯一、用户叶 nG。

每个参与 CPU 恰好进入同一不可变根一次（`enter_once`），EL0 执行 read/SVC 探针后回到 EL1；捕获的用户根必须精确等于 `root | asid<<48`。CPU0 在所有入场返回后 `begin` 冻结代际，经真实 table window 租约（`with_entry` compare_replace＋DSB）把根链接清零，回读 0 后 `mark_disconnected`。各 CPU 的 `invalidate` 在 DAIF 全掩码下执行 21 条闭合探针指令：`tlbi aside1is`＋DSB/ISB，临时切换 TTBR0/TTBR1/TCR 后以 `at s1e0r` 探测已断链根，要求 PAR 报 level-1 翻译 fault，随后完整恢复上下文；探针期间无栈/数据访问。ACK 以身份绑定证据词发布，CPU0 `consume_ack` 逐词核对（request、operand、捕获根、停止上下文、代际）后才喂给账本。最后一个 CPU 被故意延迟：即使他核广播失效，也不能发明其本地同步回执。等待超时是终端收容，绝不是退休完成。

五个场景的终止事实：

| 场景 | 预期事实 |
| --- | --- |
| complete | 全 ACK 后 `ensure_reclaim` 成立；逐帧经 `finish_page`（再次核对退休门）恢复直映 RW、清零、回收；同 PA 以新 owner（slot+1/generation+1）重发，旧 handle 立即 Stale；新帧内容先验证全零再 commit；四个后继帧 quarantine/reclaim 后库存精确回到初始值 |
| missing-ack | 最后 CPU 拒不失效；`ensure_reclaim` Busy；quarantine/release_ref/reclaim 全部 Busy，清零调用计数为 0，帧义务保留 |
| stale-request | 最后 CPU 以 REQUEST-1 发布 ACK → Stale；回收保持 Busy |
| stale-generation | 最后 CPU 以错误 CPU 代际发布 ACK → Stale；回收保持 Busy |
| retained-pin | CPU 退休完整成立，但第 4 帧 Pin 保留 → 该帧 reclaim Busy、不清零；CPU ACK 不能替代引用清退 |

所有场景经既有 panic-stop 终止；终端 CPU 停止回执由检查器独立核对，**永不**授权帧回收或冒充 ASID ACK。

## 3. 独立检查器与矩阵驱动

[verify_chromium_retirement_native.py](../../tools/verify_chromium_retirement_native.py) 逐词核对探针机器码与 EL0 read/SVC 探针指令、隔离代码页布局、证据页/scratch 的精确 ELF 预留；经自有 QMP stdio 传输只读 guest 内存（不写内存/寄存器、不暂停 guest），独立读取真实页描述符与 canonical 40 字节 FrameMeta 行，而非镜像 guest 自述。[chromium_retirement_native_ci.py](../../tools/chromium_retirement_native_ci.py) 驱动 5×3 矩阵：绑定 rustc/cargo/QEMU 身份与完整源码清单（kernel/crates/tools/user/vendor＋Cargo 配置），禁止生产准入 cfg，构建并归档既有 Echo guest 依赖（`include_bytes` 需要，**不执行**），每次运行后复核源码、guest、编译器、QEMU 与 HEAD 均未变化。

## 4. 验证、负控与证据边界

机器可读清单见 [validation.json](evidence/chromium-asid-retirement-r9/validation.json)，原始矩阵回执、QMP 转录、宿主日志与归档清单见 [raw-evidence.zip](evidence/chromium-asid-retirement-r9/raw-evidence.zip)（ELF 不入档，sha256 绑定）。全部结果在最终集成重绑基线 `52a53d87`（10 车道主线 `03f735e9` + 接口对齐 `bbe6c606` + 综合重绑）重跑取得：

| 验证 | 本轮结果 | 证据范围 |
| --- | --- | --- |
| QEMU 退休矩阵 | 15/15 PASS（5 配置 × 1/2/4 CPU），inputs_unchanged | RUNTIME_QEMU；诊断前台 mailbox，非生产 shootdown |
| 退休/窗口 oracle 与 QMP 单测 | 51 项通过（与 r8 共享套件；含 JIT 消费端对齐后的 39 项退休 oracle） | 检查器自身负控 |
| 退休/发布协议定向单测 | asid_retirement 17 项、transitions 14 项通过 | 记账规则；非硬件强制 |
| JIT 盘点绑定（WP-03→WP-08） | 15/15 回执 jit_inventory_binding=CANDIDATE，140/140 接点映射 | 宿主盘点消费；target_jit_run=false |
| kernel-core 回归 | 1,166 通过／0 失败／1 既有忽略 | 含 asid_retirement 记账规则与 WP-08 协议候选单测 |
| 嵌入 Echo 依赖 | 构建退出 0，未执行 | 仅 include_bytes 构建依赖 |
| 页表/维护宿主套件 | 本机 NOT_RUN（Linux 接缝环境失败） | harness 接缝要求 Linux/x86_64；CI ubuntu job 覆盖 |
| port/va_layout 等 | 129 项全部通过 | SG-1 已由末尾综合重绑解决；详见 r8 记录 §5 |
| 设计同步 | checks_passed=true，17+36 自测 | 门状态不变 |
| cargo fmt / git diff --check | 通过 | 交付时复核 |

QEMU 身份边界与 r8 相同：本机 Homebrew QEMU 10.2.2（sha256 `391e2408…`）与 CI 固定源码重建分别绑定，版本相同、二进制身份不同。同提交 CI 由交付收据在发布后单独绑定。

本批结论仅限隔离诊断：`production_linux_retirement_proven=false`、`cpu_stop_used_as_asid_ack=false`、浏览器/实体硬件/完整 V8 构建 `NOT_RUN`。账本对象与 `transitions.rs` 的发布/退休协议候选映射、缺 ACK/并发改写/过早回收的协议级负例扩展归 WP-08；本批不提升 G0/G1/B 阶段，也不得从工作流存在推定通过。

## 5. 复现与剩余范围

```sh
RUSTC="$(rustup which rustc)" python3 -B tools/chromium_retirement_native_ci.py \
  --output artifacts/chromium/retirement-native --qemu-sha256 "$(shasum -a 256 "$(which qemu-system-aarch64)" | cut -d' ' -f1)"
PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v tools.test_verify_chromium_retirement_native
cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate --lib security::memory::asid_retirement
```

CI 的固定 QEMU 源码构建与 15 运行断言见 [工作流](../../.github/workflows/chromium-port-foundation.yml)。剩余范围：生产 Linux 进程退休接线、真实跨 CPU shootdown 服务与硬件 TLB/walk-cache 实测、renderer/network/graphics 重建契约（BR-23）、迁核 ACK 与累计预算不重置证据（BR-26）。256 GiB 容量冲突与完整 BrowserProfile 准入仍是设计级决策，本批不扩大任何容量。