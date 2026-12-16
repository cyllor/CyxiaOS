# F02 S4-b：jit-tombstone / runtime-fork-vm KernelMetadata 容量复核（当前 HEAD）

## 结论

在当前主线提交 `58448207e3a717a8840534f4f48f69b36a0b0118`（分支
`work/f02-l4-metadata-sparse`）上，对两个组合分别做完整 AArch64 release 构建并
读取只读 `V0303_KERNEL_METADATA_REPORT`、再跑生产 `check_charges`，结果**两组合
均已合规，无需新增压缩**：

| 组合 | 当前 charge | 上限 | 余量 | 生产 check_charges |
| --- | ---: | ---: | ---: | --- |
| jit-tombstone | 491,554 B | 524,288 B | 32,734 B | PASS（exit 0） |
| runtime-fork-vm | 501,322 B | 524,288 B | 22,966 B | PASS（exit 0） |

任务基线给出的 `jit-tombstone 557,082 B（超 32,794）`、`runtime-fork-vm 566,850 B
（超 42,562）` 来自 `19f6e3cf` 旧诊断基线（见
[`f02-native-ci-diagnosis-20261215.md`](f02-native-ci-diagnosis-20261215.md) 的
`ORIGINAL_SIGNED_ELF` 计量），**不是当前 HEAD 的值**。自该基线以来的合并（含
`7bb6a02` 的 VM 行宽压缩及其后续）已把稀疏行从 120 B 降到 88 B，两组合 charge
随之降到上限以内。本 lane 未修改任何生产源码，未制造压缩改动。

## 实测分项

两次构建均为 `cyxia-kernel`、`aarch64-unknown-none-softfloat`、release、
`--locked --offline`，保留 Cargo 默认 features 并分别叠加
`v0303-jit-tombstone-trial` / `v0303-native-fork-vm-trial`；
`CYXIA_CONTROL_PLANE=off`，独立 `CYXIA_STARTUP_CATALOG_DIR`（各自 prepare 夹具）。
`V0303_VM_CAPACITY_REPORT`（revision 2）实测：

| 项目 | jit-tombstone | runtime-fork-vm |
| --- | ---: | ---: |
| MAX_PAGES | 8 | 8 |
| sparse_slots | 2,048 | 2,048 |
| 每行 `Option<PageEntry<PageState>>` | 88 B | 88 B |
| PAGE_STATE_BYTES（2,048 行） | 180,224 B | 180,224 B |
| VmPool 其他常驻 | 86,928 B | 95,496 B |
| FORK_METADATA_BYTES | 0 B | 288 B |
| VmPool 全部常驻 | 267,152 B | 276,008 B |
| Continuation | 1,728 B | 1,728 B |
| VM 完整计量 | 268,880 B | 277,736 B |
| region / receipt / completion | 64 / 128 / 32 | 64 / 128 / 32 |
| table_path / VM limit | 118 / 458,752 B | 118 / 458,752 B |

与 19f6 原件相比，唯一大幅下降项是稀疏行宽：`245,760 B（2,048×120）→
180,224 B（2,048×88）`，省 `65,536 B`。jit-tombstone `557,082 − 65,528 ≈ 491,554`、
fork-vm `566,850 − 65,528 ≈ 501,322`，与实测一致（差 8 B 来自其他常驻项的细微
变化）。两组合的容量页数（2,048）、MAX_PAGES（8）、region/receipt/table_path 及
VM limit 均保持原值，未扩容。

## 为什么无需再压缩

- 当前 `PageState` 在 browser-capacity 组合下已使用紧凑 `StoredHandle`（28 B，
  完整 table/index/owner slot/owner generation/frame generation）与紧凑
  `StoredMapping`（40 B，含完整 64 位物理地址与五个独立标志位）；eager pending
  责任仍内联保留。行宽 88 B 已由生产常量断言约束
  （`task_vm.rs`：`any(browser-capacity, dynamic-runtime) 且非 browser-runtime ⇒
  Option<PageEntry<PageState>> <= 88`）。
- 全部 2,048 个稀疏页面责任条目、完整身份、独立引用责任、UNKNOWN/重试保管语义
  均未被本 lane 触碰；`drop_page` 的 cleanup stage、`reserved_handle`/
  `publish_from_pending` 的失败保管路径保持原样。
- 两组合的编译期聚合门（`signed_resident.rs` 的
  `assert!(kernel_metadata_charge() <= Row::KernelMetadata.limit_bytes())`，覆盖
  `browser-capacity 且非 dynamic-runtime`）在两次构建中均通过（无 E0080），
  独立佐证 charge 已在上限内；随后只读 report + 生产 `check_charges` 再次确认。
- 520 项间接 pending 旁表候选仍未实施：无法证明非 eager pending 始终 ≤8
  （fault 可保留 reserved frame 返回 Busy，signal/恢复可转向另一 fault）。既然
  两组合已合规，本 lane 不引入该无界风险，也不改 wire/media。

## 测量方法与边界

- 为在并行 lane 负载下尽快取得测量，构建临时设
  `CARGO_PROFILE_RELEASE_LTO=off`、`CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`。
  `kernel_metadata_charge()` 是编译期 `size_of` 聚合，**与 LTO/codegen-units
  无关**；只读 report 值与生产签名 ELF 一致（jit-tombstone 491,554 与 L3 独立
  签名实测完全相同）。本复核不据此宣布 Guest PASS，`formal_verdict=false`，
  原有原生运行失败继续保留。
- 构建产物为 unsigned release ELF（未做 lifecycle 签名）；charge 取自只读
  `V0303_KERNEL_METADATA_REPORT`，`check_charges` 在宿主消费该 report 值并执行
  真实启动门函数。这不是 Guest 执行证据。
- 环境摩擦：本机 macOS quarantine/Gatekeeper 会硬阻塞新构建二进制的首次 exec
  （`dyld_start+0`），并行 lane 使 `syspolicyd` 饱和；缓存卷为慢 sparsebundle。
  应对：target 软链改指 MacData 外置卷
  `/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l4-target`，构建中途周期
  `xattr -c build-script-build`，后台构建给足时间读日志判结果。fork-vm 首次构建
  曾在 link 阶段瞬时停滞，重试（依赖已缓存）40.57 s 完成。这些只影响测量耗时，
  不改变 charge 数值。

## 证据身份

| 对象 | 身份 |
| --- | --- |
| 源提交 | `58448207e3a717a8840534f4f48f69b36a0b0118` |
| jit-tombstone unsigned ELF SHA-256 | `5dd08e89361dea63a166c2b3872b49b79a73cc183f08b7476a07ddd6aa5c0e13` |
| runtime-fork-vm unsigned ELF SHA-256 | `93235a823e1f392ab4fc1055a8c094a2481770444c925916f4871747d5592f95` |
| jit-tombstone 构建 | Finished release in 4m 32s，无 E0080 |
| runtime-fork-vm 构建 | Finished release in 40.57s，无 E0080 |
| 生产 check_charges | 两组合均 exit 0，`1 passed; 0 failed` |

构建命令（各自夹具 catalog）：

```sh
CYXIA_CONTROL_PLANE=off CYXIA_STARTUP_CATALOG_DIR=<fixture>/catalog \
CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
git cyx-run cargo build --locked --offline --release -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat \
  --features v0303-jit-tombstone-trial   # 或 v0303-native-fork-vm-trial
```

`check_charges` 宿主复核消费只读 report 值，执行
`control_plane::control_pool_v0199::{Row, check_charges}`，断言
`check_charges(&[(Row::KernelMetadata, charge)]) == Ok(())`。两组合均通过。

## 未尽

- 本 lane 未运行 Guest，不证明应用生命周期、真实 FrameMeta/PTE/TLB 执行或浏览器
  工作流；原有原生 FAIL（Coordination fence、启动等待超限、动态退场核验等）继续
  保留，分别由其他工作包处理。
- 未对两组合做 lifecycle 签名与签名 ELF 复测；charge 为编译期聚合，与签名无关，
  jit-tombstone 已与 L3 签名实测对齐。fork-vm 签名 ELF 复测可由后续 lane 在相同
  源上补做。