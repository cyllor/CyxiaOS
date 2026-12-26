# V0.4.0 / R7.10 F03 共享只读 → native MapOwned 候选 helper（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 **Proposed / NOT_RUN**；未改 `docs/design`，未新增 syscall 号、wire 字段或 ABI flag。
本文件是候选实现记录，不是门提升或 native 运行证据。

## 结论

只做了一步**默认关闭**的纯 helper：把已经验证的共享 `MappingLease` + 只读 page set
翻译成现有 `Mapping` 的五位形状 `owned:false, shared:true, write:false, execute:false, present:true`。
没有 caller；默认 `MapOwned` 路径一行未动。**不能据此称为 native v3 共享只读映射已接通。**

完整接入仍有 blocker：

1. `MapOwned` 0x21 的 `flags` 仅允许 1=RO / 2=RW，无 shared 位；`page_set_cap` 在
   `task_vm.rs:1879` 被绑定到 `OWNED_PAGE_SLOT`，页集来自 `header.owned`
   （`:1944-1949` 只构造 `owned:true, shared:false`）。六个参数里没有对象/共享 lease 入口。
2. 现有 `MappingLease.shared()` 与新的 `lease_generation()` 只在 Linux `Mmap` 的
   `NativeBackings` 路径产生（`task_vm/linux.rs:264-330`）；`MapOwned` 区域没有
   `regions.backing`，且已有 permission contract 的区域会被 `map()` 以 Auth 拒绝
   （`task_vm.rs:1874-1877`）。不能从 native v3 参数复用它。
3. `Mapping` 只有五个 bool，没有 version / digest / map_generation / lease。要加
   `u64` 元数据会扩大 `Mapping`（`Mapping == 48 B`，host harness 断言）与
   `Option<StoredMapping>`（40 B）、`Option<PageEntry<PageState>>` 等 sizes；对应断言见
   `tests/host/chromium_native_vm_harness.rs.in:660-694`、`task_vm.rs:521-547` 的
   ≤80/88/72/44 字节限制，必须重算 `VM_METADATA_LIMIT_BYTES`/`METADATA_BYTES`。
   `MappingLease.serial` 只能作一次 alias 的 lease generation，仍没有 per-region
   `map_generation` 的 owner；`MapOwned` 也没有回传 map_generation 的 reply 字段。
4. native `MapOwned` 不查 ACL/版本；`memory::authorize_mapping` 的 `SharedGrant` 也没有
   生产调用者。没有共享对象能力/版本来源和 `MemoryDescribe` 查询面。

## 改动

| 文件 | 内容 |
|---|---|
| `crates/kernel-core/src/security/memory/shared_readonly_v040.rs` | 新候选纯模型：`SharedReadOnlyShape::ALIAS`、`stored_bits()`（与 `mapping_storage` flags 同位）、`shared_read_only_alias(lease, flags, frames)`。检查 flags 只准 1；必须 `lease.shared()`；lease_generation 非 0；页数 1..=8、长度等于 lease、地址对齐、无重复。不做授权。 |
| `crates/kernel-core/src/security/memory.rs` | 注册 `pub mod shared_readonly_v040;` |
| `kernel/src/arch/aarch64/production/signed_business/task_vm.rs:174-197` | 新 feature-gated 纯 helper `shared_read_only_mapping(frame, lease, flags, frames) -> Result<Mapping, _>`，复用 kernel-core 的 shape；`#[allow(dead_code)]`，无 caller。 |
| `kernel/Cargo.toml:340-343` | 新增默认关闭 `v040-f03-shared-ro-map-trial = []`。 |
| `crates/kernel-core/tests/v040_f03_shared_ro_mapping.rs` | 3 个 host 测试：形状/位布局；RW/非共享 lease/错误页集拒绝；release 后 lease Stale 且新 lease 的 generation 增大。 |

## 验证（cwd=/Volumes/MacData/CyxiaOS/v0.4.0）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test v040_f03_shared_ro_mapping --locked --offline` | 0 | 3 passed |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1026 passed（含 frozen 19 syscall 测试） |
| `CYXIA_STARTUP_CATALOG_DIR=$PWD/target/tmp/ipc-check-catalog git cyx-run cargo check --locked --offline -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --features v040-f03-shared-ro-map-trial` | 0 | Finished，23 warnings |
| 同上，去掉 `--features ...` | 0 | Finished，23 warnings；默认路径不变 |
| `git cyx-run cargo test -p cyxia-prototype --test f03_shared_memory_model --locked --offline` | 0 | 3 passed（原 host 模型回归） |
| `python3 tests/host/test_mapped_backing.py -q` | 0 | 1 passed |
| `python3 tests/host/test_mapped_backing_native.py -q` | 0 | 1 passed |
| `rustfmt --edition 2024 --check <新 helper 与测试>` | 0 | 通过 |

未运行：AArch64/QEMU/EL0、真实页表/TLB/cache invalidation、native shared alias 路径、
设计门校验。**仍缺**：上述 1–4 的 owner 裁决与完整 native 接线。
