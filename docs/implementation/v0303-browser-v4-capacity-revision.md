# CyxiaOS V4 BrowserProfile 容量修订 — T13 选项 A 第一切片（2026-12-22）

- 基线：`2bd3f18e8dce495fe63e9c7bf63c73a702dac7a2`（`f8331418` + 集成：576 KiB `Row::KernelMetadata`、V5 绑定、T09 seal、T10 缺口登记）
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-l1chrom-t13-v4-capacity-20261222`（branch `work/l1chrom-t13-v4-capacity-20261222`，**未 commit / 未 push**）
- 性质：**容量修订的模型与表示前提切片**。不改 V4 四项上限、不改 validator、不改 `layout-check` 的任何 blocker、不提升任何设计门；设计包仍 `Proposed / G0 REVIEW_PENDING / G1 NOT_READY / formal MODEL_CHECK NOT_RUN`。
- 输入：`lanes/T07/report.md`（V4 容量裁决材料）；实测 `content_shell` 下限来自 `/Volumes/MacData/CyxiaOS/v0.30.3/artifacts/chromium-L1-f8331418-ntQphL/measurements.json`（closure `516200a8…`）。
- **完整 `chrome` 仍未测量**：本文所有"必须值"都只是 `content_shell` 的下限，不是新产品上限。

## 1. 本切片做了什么 / 没做什么

### 1.1 已实现：`sparse_pages` 从 `u16` 拓宽到 `u32`（表示层前提）

T07 §1.3 的硬约束：`DeploymentProfile.sparse_pages` / `ImplementationLimits.sparse_pages` 是 `u16`，而实测 V4 `content_shell` 入口跨度 **86,987 页**、启动闭包跨度和 **93,803 页**、全部 ELF 跨度和 **99,218 页**，全部大于 `u16::MAX = 65,535`。连"只把 3,584 改成实测需要的数"都写不进字段。

改动（纯表示拓宽，**不改任何既有取值**）：

| 文件 | 改动 |
| --- | --- |
| `crates/kernel-core/src/security/memory/vm_capacity.rs` | `ImplementationLimits.sparse_pages: u16 → u32`；`DeploymentProfile.sparse_pages: u16 → u32`；`transition_pages > sparse_pages` 比较加 `u32::from`；新增 u32 边界 host 单测（65,536 / 86,987 / 93,803 / 99,152 / 99,218 可表达、+1 页仍拒、硬件供给仍拒） |
| `kernel/src/arch/aarch64/production/signed_business/task_vm/pool.rs` | `SPARSE_PAGE_SLOTS as u16 → as u32`（2 处）、`profile.sparse_pages.min(u32::from(quota.sparse_pages()))`、`usize::from(...sparse_pages)` → `as usize` |
| `tests/host/chromium_native_vm_harness.rs.in` | `sparse_pages: SPARSE_PAGE_SLOTS as u16 → as u32` |
| `tests/host/native_vm_pool_harness.rs.in` | `fixture(..., page_slots: u16 → u32)` |
| `tools/chromium_va_layout.py` | `evaluate_capacity` 的 `sparse_pages` 上限由 `65535` 改为 `2^32−1`；其余五个结构字段仍 `u16` 上限（与 Rust 类型一致） |
| `tests/host/test_chromium_vm_capacity.py` | 新增 >u16 的 JSON 合同正控（65,536 / 86,987 / 93,803 / 99,218）与 `2^32` 拒绝负控 |
| 证据重绑 | `vm_capacity.rs`、`pool.rs` 是 `REFERENCE_SOURCES`；更新 `sandbox_profiles.json` source_evidence 摘要与 drift_reason、`upstream.lock.json`、两份 `profile_binding_candidates.json` evidence_refs 与 `source_rebindings`；`manifest.json`/`SHA256SUMS.txt` 经 `verify_v0303_consolidated.py --refresh` 刷新 |

**代价为零**：`sparse_pages` 只是 profile 的准入字段；编译后的静态槽数仍由 `CAPACITY_PROFILE.sparse_pages`（3,584）决定。重建 `--features v0303-browser-profile` 内核后：

| 观测 | 改动前（2bd3f18e 集成） | 改动后 |
| --- | ---: | ---: |
| `V0303_KERNEL_METADATA_REPORT` used / limit | 576,613 / 589,824 | **576,613 / 589,824**（不变） |
| `V0303_VM_CAPACITY_REPORT` sparse / region / receipts / paths | 3,584 / 64 / 128 / 118 | **3,584 / 64 / 128 / 118**（不变） |
| `pool_bytes / page_states / continuation` | 101,896 / 157,696 / 1,728 | **101,896 / 157,696 / 1,728**（不变） |
| `layout-check` | exit 2，4 个 NATIVE blocker | **exit 2，同一 4 个 NATIVE blocker** |
| 内核 SHA-256 | `cce05a9b…` | `b9266412…`（rustfmt 后最终；只有 source fingerprint 随源字节改变） |

### 1.2 新增：容量修订算术模型（离线、无准入权威）

- `tools/chromium_v4_capacity.py`：读入 pinned 下限（`ports/chromium/v4_lower_bound_content_shell.json`）与编译基线，输出每层"最小需要 / 当前值 / 缺口"，以及**每个结构上限提高的真实元数据代价**。`status=MODEL_ONLY_NOT_ADMISSION`、`authority=NONE`。
- `ports/chromium/v4_lower_bound_content_shell.json`：把 T07/measurements 的 `content_shell` 下限与本次编译探针量到的结构体大小钉死，便于复算与负控。
- `tests/host/test_chromium_v4_capacity.py`：14 个用例——下限一致性、容器/清单/页表下限、T07 页态算术复现、当前余量、结构上限代价、组合场景、临时包络未生效、4 个 NATIVE 仍为 residual、输入篡改/类型混淆负控、CLI 无副作用。
- 输出示例：`lanes/T13/capacity-model.json`。

### 1.3 明确未做（不可用常量绕过）

- **未改** `tools/chromium_browser_image.py` 的 4 个 V4 上限（0 资产 / 8 ELF / 256 MiB / 3,584 页）；未改 `chromium_segmented_runtime.py` 的资产拒绝与 `MAX_FILE_PARTS=32`。
- **未改** `TABLE_PATH_SLOTS=118`、`page_table_pages=123`、`PAGE_TABLE_PAGES_PER_GROUP=128`、`REGION_SLOTS=64`、`ACTIVE_OBJECTS=8`、`Leases` 8 槽、`ACTIVE_FDS=128`：见 §2 的代价——任何有意义的提高都超过当前 13,211 B 聚合元数据余量，或需要重签 SecurityProfile / 重排 8 MiB 控制池。
- **未改** V4 manifest 标签、资产记录表示、入口路径、`MAX_MANIFEST_BYTES`、每段 64 B 的 `file-client` 授权份数；未动 `browser_profile.py` 的 4 个 blocker。
- **未跑** 任何 Chromium 全量构建；未跑 guest/QEMU；未把 `content_shell` 数值写成新上限。

## 2. 重算：每个结构上限的实测元数据代价

编译探针（临时 `#[used]` `size_of` 导出，测后已删）在 2bd3f18e 的 browser-profile 内核上量到：

| 对象 | 字节 | 备注 |
| --- | ---: | --- |
| `Option<PageEntry<PageState>>`（每 sparse 页行） | **44** | `page_states = 3,584 × 44 = 157,696` |
| `NodeRow`（每动态页表节点） | **160** | `Nodes = 118 × 160 = 18,880` |
| `RegionRow`（每 region 槽） | **528** | `Regions = 64 × 528 = 33,792` |
| `dynamic_runtime::State`（`OBJECTS=8`） | 35,088 | 每多一个 object：tokens 256 + mappings 24 + plans 1,096 + reservations 224 + requests 8 = **1,608** |
| `execution_lease::Slot` | **440** | `Leases = 8 × 440 + 8 = 3,528`；`METADATA_BYTES` 硬上限 4,096 |
| `execution_bridge::ACTIVE`（每槽） | **8** | `[AtomicU64; SLOTS]` 计入 bridge `METADATA_BYTES` |
| 合计每 object | **2,056** | State + lease slot + bridge word |
| `VmPool` | 259,592 | `= pool 101,896 + page_states 157,696`；`+ continuation 1,728 = vm 261,320` |

当前账：`kernel_metadata_used = 576,613`，`limit = 589,824`（576 KiB），**余量只剩 13,211 B**；`vm_used = 261,320 / 458,752`（余 197,432 B）。

### 2.1 页态（`sparse_pages × 44 B`）——选项 A 的真正主体

| 目标 | slots | 新增页态字节 | 新 VM used / 458,752 | 新内核 used / 589,824 | 超限 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 入口跨度 | 86,987 | +3,669,732 | 3,931,052 | **4,246,345** | +3,656,521（7.20×） |
| 启动跨度和 | 93,803 | +3,969,636 | 4,230,956 | **4,546,249** | +3,956,425（7.71×） |
| 全部 ELF 跨度和 | 99,218 | +4,207,896 | 4,469,216 | **4,784,509** | +4,194,685（8.11×） |

> 与 T07 §1.3 的绝对总量一致（T07 表按旧 524,288 上限算 8.10×/8.67×/9.13×；集成已把上限提到 589,824 B，倍数变为 7.20×/7.71×/8.11×，超限字节不变）。

### 2.2 结构上限（不含页态）的代价

| 提高 | 目标 | 新增字节 | 新内核 used | 相对 589,824 |
| --- | ---: | ---: | ---: | ---: |
| `TABLE_PATH_SLOTS` 仅到入口节点下限 | 118→171 | +8,480 | 585,093 | 余 4,731（**单看能进**） |
| `TABLE_PATH_SLOTS` 到全 ELF 节点下限 | 118→247 | +20,640 | 597,253 | **超 7,429** |
| `REGION_SLOTS` 到下限 | 64→69 | +2,640 | 579,253 | 余 10,571 |
| `REGION_SLOTS` 到临时候选 | 64→128 | +33,792 | 610,405 | **超 20,581** |
| `ACTIVE_OBJECTS` 到下限 | 8→67 | +121,304 | 697,917 | **超 108,093** |
| 结构 + 对象（不动页态） | 节点 313 / region 128 / objects 80 | +213,024 | 789,637 | **超 199,813** |

注意 `TABLE_PATH_SLOTS` 只到 171 时虽然占 8,480 B 仍在余量内，但**不可用**：签名的 `PAGE_TABLE_PAGES_PER_GROUP=128`（owner 限 123）仍低于入口下限要求的组预算 **181**（owner 176）——`NODES <= 118` 的 118 本来就是 `128 − 2×5` 固定表页推出来的；必须一起改安全 Profile 并重签启动目录。故本切片没有做一个"看着有进展、实则拒绝"的半截提升。

### 2.3 组合场景

| 场景 | 新增总量 | 新内核 used | 超限 | 需要从控制池其它行挪出 |
| --- | ---: | ---: | ---: | ---: |
| 入口跨度页态 + 节点 320 + region 128 + objects 67 | +3,857,148 | **4,433,761** | +3,843,937 | **≥3,754 KiB** |
| 启动跨度和页态 + 同上结构 | +4,157,052 | 4,733,665 | +4,143,841 | ≥4,047 KiB |
| 全部 ELF 跨度和页态 + 同上结构 | +4,395,312 | 4,971,925 | +4,382,101 | ≥4,280 KiB |

控制池总量 8,192 KiB，当前 `Row::KernelMetadata` 只占 576 KiB、其余 17 行合计 7,616 KiB。**把 KernelMetadata 提到 ~4.33–4.86 MiB 需要把其它行合计压到 ~3.3–3.9 MiB**——这是所有者级预算重排，不是改一个常量。另一条路是 T07 §A.3 的"解耦/分页稀疏页态"（按实际提交/驻留计费，VA 跨度不再等于静态槽位），同样需要设计裁决与实现。

### 2.4 其它层的最低要求（尚未实现，供设计修订定量）

| 层 | `content_shell` 下限 | 当前 | 说明 |
| --- | ---: | ---: | --- |
| 非 ELF 资产 | 10（23,230,975 B） | 0 | 需 V4 Data 记录或独立受权 FILE 路径 |
| 不同启动 ELF（`ACTIVE_OBJECTS`） | 62（包内 ELF 路径 67） | 8 | 每次 8→67 增 **121,304 B** 元数据；`Leases` 守卫 4,096 → ≥29,488 B |
| 启动 ELF 总字节 | 554,507,128 B | 268,435,456 B | 需 ≥576 MiB 级单对象容量 |
| 入口跨度 | 86,987 页（170 个 2 MiB 叶） | 3,584 页 | 页态见 §2.1 |
| manifest `vm_pages` | ≥93,803（全 ELF 99,218） | 3,584 | 与页态槽位当前耦合 |
| 容器段（8 MiB/段） | entry 64；启动 67；全 ELF 70；含资产 73 | 32 | `MAX_FILE_PARTS` ≥73 |
| `file-client` 每段 64 B 授权 | ≥73×64 = 4,672 B | 32×64 = 2,048 B（构建上限） | 需扩授权份数并重签 |
| manifest 字节 | 62 对象 10,048；67 对象 10,848；含 10 资产记录 12,448 | 1,408 | `MAX_MANIFEST_BYTES = 128 + ACTIVE_OBJECTS×160`；签名消息缓冲随之变大 |
| 页表节点 / 表页 / 组预算 | 入口 171 / 176 / 181；全 ELF 247 / 252 / 257（最坏 313 / 318 / 323） | 118 / 123 / 128 | 三处必须同步；`PAGE_TABLE_PAGES_PER_GROUP` 在签名 SecurityProfile wire |
| region 槽 | ≥69（67 镜像 + 栈/匿名余量） | 64 | 每槽 528 B；64→128 需 +33,792 B |
| `ACTIVE_FDS` | 未测 | 128 | 真实 `chrome` 需按运行期 open/OFD 峰值实测；`OpenDescriptions` 在 128 槽时 55,744 B |

## 3. 模型给出的临时包络（**未生效、不可准入**）

`tools/chromium_v4_capacity.py` 的 `provisional_envelope` 只是把实测下限按固定取整规则机械上取整（bytes→64 MiB、span→512 页、节点→在"全 ELF 最坏"上取 64 倍数、region→64 倍数、object→16 倍数），**不是**所有者认可的上限，也**不是**真实 chrome 的测量：

```
assets 10→16; objects 67→80; startup bytes →576 MiB (603,979,776);
entry span 86,987→87,040; manifest vm_pages 93,803→94,208;
all-object span 99,218→99,328; max_file_parts 73;
table_path_slots 320; group_table_pages 330; page_table_pages 325;
region_slots 128; manifest_bytes 12,512
```

模型显式输出 `status=PROVISIONAL_ROUNDED_LOWER_BOUND_NOT_ADMITTED` / `admissible=false` / `not_a_substitute_for_full_chrome_measurement=true`；这些数没有写进任何校验器或编译常量。

## 4. 仍待所有者决定（承接 T07 §5，并补上本次实测的预算数字）

1. **预算口径**：静态页态按入口跨度需要 4,246,345 B（含结构/对象约 4,433,761 B），是当前 589,824 B 的 7.2–7.5×。二选一：
   - (a) 提高 `Row::KernelMetadata` 到 ≥4.25–4.97 MiB，并从 8 MiB 控制池其它行挪出 ≥3,754–4,280 KiB（需要逐行审查、重排）；
   - (b) 把 image VA 跨度与稀疏页态解耦，做"按提交/驻留"的分页或动态存储（改 F03/F12 容量与回收语义）。
2. **是否批准结构性上限**：`TABLE_PATH_SLOTS`/`page_table_pages`/`PAGE_TABLE_PAGES_PER_GROUP`（签名 wire，需要重签启动目录）、`region_slots`、`ACTIVE_OBJECTS`/`Leases`/`ACTIVE_FDS`。
3. **资产表示与交付**：内嵌 V4 Data 记录 + 受权只读 FD/路径视图，或独立受权只读 FILE 路径（T07 A-asset-1/A-asset-2）。
4. **新签名域/修订**：新 label、`MAX_MANIFEST_BYTES`、入口 `chrome`、每段授权 ≥parts、生产离线签名/安装授权。
5. **先测量真实 `chrome`**：本模型只给 `content_shell` 下限；最终上限与余量策略必须在经批准的真实 `chrome` 闭包上重测后冻结。

## 5. 复现

```sh
# 0) 基线（已在本工作树执行；exit 0）
CYXIA_CONTROL_PLANE=off \
CYXIA_STARTUP_CATALOG_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/cosmic-ci-A9Ru2L/l1-profile-fixture/catalog \
CARGO_TARGET_DIR=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/l1chrom-t13-target \
cargo build --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat \
  --release --features v0303-browser-profile

# 1) layout-check：exit 2，4 个 NATIVE blocker，capacity 仍为 revision 6 / 3584 / 118 / 123
python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va \
  --browser-kernel /Volumes/MacData/CyxiaOS/v0.30.3/tmp/l1chrom-t13-target/aarch64-unknown-none-softfloat/release/cyxia-kernel

# 2) 容量模型
python3 -B tools/chromium_v4_capacity.py --output lanes/T13/capacity-model.json

# 3) host 测试
RUSTC=$(rustup which rustc) TMPDIR=/private/tmp python3 -B -m unittest \
  tests.host.test_chromium_v4_capacity tests.host.test_chromium_vm_capacity \
  tests.host.test_chromium_browser_profile tests.host.test_chromium_profile_bindings \
  tests.host.test_chromium_binding_freshness tests.host.test_chromium_va_layout
```
