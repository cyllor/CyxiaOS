# V0.30.3 Chromium 第三批实施：原生 VM 区间与稀疏页状态

日期：2026-12-08。实现父提交：`22ec64fb7e47daee98d1237b7f470e76a69d2415`。本轮继续执行 [V0.30.3 浏览器移植方案](../design/v0.30.3/05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md) 和 [F03 内存设计](../design/v0.30.3/01_功能设计/F03_内存管理与地址空间.md)，沿用第二批固定的 Chromium/V8 来源及 256 GiB 完整虚拟预留候选。

**本轮把有界区间和稀疏 backing 状态接入真实的原生 VM owner，完成后续大地址空间实现所需的元数据拆分。当前硬件仍只支持既有的 2 MiB aperture、最多 8 页 VM grant；完整 V8/Chromium 目标构建和浏览器运行均未执行。** 冻结设计包、Native ABI、旧 bootstrap/wire 和正式验收状态没有因宿主测试而升级。

## 1. 为什么先拆分元数据

原实现将一个 region 的位置、尺寸、逐页占用位图和逐页物理状态放在同一结构中。当前 8 页限制下可以工作，但不能把该结构的页数直接扩大到浏览器预留规模：纯虚拟预留不应要求与虚拟页数成比例的 backing 记录，更不能因此预先申请对应数量的物理帧。

[virtual_ranges.rs](../../crates/kernel-core/src/security/memory/virtual_ranges.rs) 提供两个固定容量、无堆分配的内部类型，由既有 [task_vm.rs](../../kernel/src/arch/aarch64/production/signed_business/task_vm.rs) 直接使用：

| 类型 | 保存的事实 | 容量与错误行为 |
| --- | --- | --- |
| `VirtualReservation<RUNS>` | 原始起点和尺寸、剩余 live 区间、活动页数 | 区间按相对 anchor 的半开页范围保存；拆分前检查容量，失败不改变原对象 |
| `SparsePages<T, N>` | `(region slot, relative page)` 对应的实际 backing 职责 | 只为有物理承诺或映射状态的页保存条目；插入不会静默覆盖旧值 |

生产 owner 仍使用 16 个 region slot、每 region 最多 8 个 live 区间、全 VM 最多 8 个 sparse 条目，以及 64 个旧 receipt slot。全 VM 的活动页配额仍为 8，因此每个活动页最多一条 backing 记录的转换没有缩减既有可表达状态。一个条目内部允许同时保有匿名物理承诺与 owned-page 映射，不将二者变成互斥状态。

空预留只新增区间描述，不新增 sparse 条目。`first_fit` 遇到冲突时跳到已保存区间的末端，搜索工作量由描述符和区间容量约束，不逐个扫描巨大的虚拟页范围。它保持当前 owner 的首次适配行为，不构成未来 BrowserProfile 的 ASLR 策略。

核心测试可用固定容量结构表达一个 256 GiB 空预留，并检查首末页、对齐、溢出和孔洞。这只证明数据结构的表达和运算；没有创建该范围的页表或 PTE，也没有测量目标机物理占用。

## 2. 接入生产路径的行为

| 真实路径 | 本轮变化 | 保留的原生责任 |
| --- | --- | --- |
| `reserve` | 保存独立区间；显式物理承诺模式先预检 sparse 容量，再记录 FrameMeta 返回的帧 | 原 grant、admission、代际、receipt、用户回复预检和重放 |
| `map` | 在现有条目上增加 owned mapping，保留已经存在的 reserved frame | 真实 PTE、直接别名、FrameMeta mapping 引用和原权限检查 |
| `fault` | 先取得元数据槽；无帧的 Busy/拒绝不遗留空条目；已取得的 reserved frame 保留到成功或退休 | 原 L3 translation abort 判定、实际 reserve/commit、清零、引用和发布 |
| `unmap` | 在清 PTE 之前预计算完整的区间删除候选；ticket 使用批内索引，页位置使用原 region-relative offset | BBM、TLBI、ACK、Pin/Mapping 引用和 FrameMeta 回收 |
| `advance_unmap` | 完成原生释放后才发布空洞并删除 sparse 状态 | pending 期间的区域占用、原 receipt 和错误处理 |
| `retire` | 对现有有界范围检查每个 live 页，再移除对应条目 | 即使没有 backing 行也要求真实 PTE 为零；owned 集合最后回收 |

### 区域身份与重放

完全解除映射后保留原 region descriptor 的起点、尺寸和 slot。之后相同 VA 可由新的 region 占用，但新 region 使用另一个未用 slot。旧 capability 的新请求不能获得新 region 的 backing；旧成功请求的同 id、同 payload 重放仍返回原成功 receipt，保持既有语义。

这也是 sparse key 必须包含 region slot 的原因。只使用虚拟页号作 key，会把 VA 复用误当成同一资源身份。

### 物理承诺与映射是两项责任

既有 `COMMIT_RESERVE → MapOwned` 允许同一虚拟页同时对应一个尚待使用/回收的匿名承诺帧和一个 owned mapping。新实现复制原 `PageState` 后只更新 mapping，因此不会丢失前一个句柄。解除映射仍分别处理两项责任。测试另将这段生产代码变异为默认空状态，确认会被“丢失 reserved frame”的行为断言拒绝。

### 延迟释放不是任意失败回滚

`removed()` 只构造候选区间，不证明硬件已经撤销。原区间直到对应 PTE、引用和回收操作完成才释放。取得 ledger 之前的 Busy 可以重试；进入回收闭包后的不一致仍沿用 fatal 处理，不能描述成每一步都支持失败恢复的完整事务。

## 3. 本轮没有扩大的硬件和授权边界

| 边界 | 当前实际状态 |
| --- | --- |
| 原生页表 | 静态 `VM_MIDDLE` / `VM_LEAF`，一个 2 MiB aperture |
| 活动虚页 grant | 最多 8 页，4 KiB/页 |
| 匿名物理承诺 | 结构上限 8 页；实际占用另测 |
| owned frame set | 独立最多 8 页；不包含页表、元数据、image 和 stack |
| 执行 owner | 当前 signed-task 路径仍为 CPU2 和固定 ASID；未接通统一可迁 Linux 进程 |
| Linux ABI 后端 | 沿用前批内部类型化选择和拒绝路径；Linux 包加载、mmap 等仍未接通 |
| V8 完整预留候选 | 256 GiB；当前后端仍返回 `BLOCKED_NATIVE_RUNTIME` |
| 原生 guest / QEMU / 浏览器执行 | 本轮 `NOT_RUN` |

新版元数据只持有本地描述和 FrameMeta 句柄，不分配第二份物理账本，也不签发 capability、CPU 授权或 TLB 完成证明。v0.30.3 的统一调度、可选控制平面和唯一 FrameMeta 权威继续作为目标约束；现有 CPU2 实现只代表迁移中的旧 owner。

`sandbox_profiles.json` 的参考来源现在绑定 **8 份**生产文件，包含实际消费的 `memory.rs` 和 `virtual_ranges.rs`。更新摘要后重新执行布局检查，两种 V8 profile 均保持退出码 2 和 `native_ready=false`。扩大 JSON 中的几何窗口也不会清除原生 VM、完整布局、预算、进程沙箱或 JIT 的阻塞项。

## 4. 验证及证据

完整结果、命令、源码身份、原始输出和独立复核收据见 [validation.json](evidence/chromium-native-vm-r3/validation.json) 及 [raw-evidence.zip](evidence/chromium-native-vm-r3/raw-evidence.zip)。正式 CI 在发布后的精确提交重新执行；交付记录绑定该提交及 Actions 结果。

| 验证 | 实际结果 | 证据边界 |
| --- | --- | --- |
| 新 core 行为测试 | 16 项通过；包含 256 GiB 空预留、拆分容量、孔洞、溢出和 sparse 身份 | 宿主元数据，不是目标映射 |
| 完整 kernel-core 回归 | 1,038 通过、0 失败、1 既有忽略；已包含上行 16 项 | `v0302-candidate`，locked/offline；忽略项为需显式目录的 power fixture 导出 |
| 真实生产 VM 方法 | 22 项通过；同 harness 另重复运行 16 项 core，共 38 项 | 逐字方法体，物理和硬件效果使用有界接缝 |
| 测试判定器负控 | 丢失 reserved frame、遗留 fault 空条目均编译成功后运行 101，命中指定断言；Python 入口共 3 项通过 | 证明对应回归可被检测，不是任意缺陷保证 |
| 来源、VA、既有原生接线 | 97 项通过：23 + 16 + 58 | 既有输入及接线回归 |
| 独立有限状态探测 | 6,084 个 reservation 状态；497,181 个删除/范围候选、479,068 个 overlap、597,856 个 first-fit 对照、918,064 个 sparse 预检通过 | 小规模穷举参考模型及 `u64::MAX` 边界，不是形式化全域证明或性能测量 |
| 普通 AArch64 内核 | 编译链接通过 | 目标二进制构建，无 guest 执行 |
| 签名目录 + 控制面 OFF + task services | 编译链接通过，并检查实际 cfg 覆盖 | 真实生产调用者编译，测试目录不获启动授权 |
| 两种 V8 profile 布局检查 | 均退出 2，`BLOCKED_NATIVE_RUNTIME` | 8 份来源绑定，保持运行阻塞 |
| 格式与独立复核 | Rust 格式检查通过；核心算法和生产接线未发现新增可达 P0/P1/P2 | 独立实施复核，未提升正式 CyxAudit/G0/G1/B1 状态 |

新的核心测试首先在缺少模块时取得实际 RED；第一轮实现出现整数类型歧义，明确为 `u64` 后取得 GREEN。该 RED 表示新功能尚不存在，不是声称旧 guest 已经重现浏览器大 VA 故障。旧生产元数据的 6 项基线行为先实际执行，再在新表示上复测。

宿主方法 harness 每次逐字提取生产代码，而非维护一份手写替代实现。FrameMeta、用户复制、PTE 和 admission 接缝是明确的受控边界，不能证明真实硬件缓存、TLB、并发或安全隔离。真实 `unmap/advance_unmap/retire` 的硬件执行尚未完成；本轮针对这些路径的证据为源码复核和目标编译。

签名目录来自 `chromium_native_compile_fixture.py --with-task-services`，四份签名实际核验，状态为 `COMPILE_ONLY_NOT_BOOT_AUTHORIZED`。实际构建 cfg 覆盖 `cyxia_startup_catalog`、`cyxia_signed_resident`、`cyxia_business_package`、`cyxia_business_task_services` 和控制平面关闭分支。它证明包含本次 VM 改动的真实调用者已编译链接，不能将该测试目录当成可启动生产包。

## 5. 复现

安装并使用仓库 CI 固定的 Rust 1.95.0，提前准备 `Cargo.lock` 依赖和 `aarch64-unknown-none-softfloat` target。从仓库根目录执行：

```sh
cargo test --locked --offline -p cyxia-kernel-core --lib security::memory::virtual_ranges
cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate
RUSTC="$(rustup which rustc)" CYX_NATIVE_VM_EVIDENCE_DIR="$PWD/artifacts/chromium/native-vm-host" \
  python3 -B -m unittest -v tests.host.test_chromium_native_vm
PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v \
  tests.host.test_chromium_port tests.host.test_chromium_va_layout \
  tools.test_v19_native_security_source
cargo build --locked --offline -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat --features v0302-candidate
python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va
```

最后一条应返回退出码 2，表示当前原生运行仍阻塞。编译签名目录路径及受保护消费者的完整命令保留在 [Chromium CI](../../.github/workflows/chromium-port-foundation.yml)，使用新的输出目录即可复现。

## 6. 下一项实施与回退

下一项应把页表页的身份、预算与回收接入同一内存 owner，再实现按需 L1/L2/L3 页表。当前 `commit_frame` 是普通数据帧路径，会撤销高地址可写别名；不能直接当作页表写入接口。F03 要求的受保护临时写窗口、PXN、撤窗、TLBI，以及父表链接、walk/reference 和退休证明必须一起建立。

在这些机制和目标证据齐备之前，保留现有 aperture/grant，不能只放大常量。随后通过显式版本化内部试验配置验证跨表边界、首末页、碰撞、稀疏提交、耗尽、保护切换和表页回收，再绑定浏览器布局。旧 bootstrap、reserved 位和 Native ABI 原义不承担新 Linux personality。

本轮为内部状态表示变更，没有持久介质迁移。回退时将 owner、core 模块、测试和对应来源摘要作为一组回退到父提交，再重跑内核和布局验证；不要只回退摘要而保留不同的生产源码。
