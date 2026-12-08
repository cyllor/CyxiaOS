# V0.30.3 Chromium 第五批实施：按需多级页表与组预算

日期：2026-12-08。实现父提交：`5596ff6d552b0f0c6e849f56cb0d0684e38605c9`。本批继续执行 [浏览器移植方案](../design/v0.30.3/05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md) 和 [F03 内存设计](../design/v0.30.3/01_功能设计/F03_内存管理与地址空间.md)，承接 [第四批动态表页和写窗口](v0303-chromium-table-pages.md)。冻结设计的需求、wire、候选测试和运行门槛保持原义；本文件记录当前实现与证据。

**匿名树改为按需建立 L2/L3 路径，`COMMIT_RESERVE` 将表页与数据页放进同一次 canonical 物理预检，空表在引用和失效职责结束后回收。** 新增 `v0303-vm-table-trial` 内核特性，用 2 GiB 内部区域验证同一 VM 跨表边界；默认区域仍为 2 MiB，VM grant 仍最多 8 页。完整 Chromium/V8 目标构建、Linux mmap 后端和浏览器运行尚未完成。

## 1. 实际接入范围

| 接点 | 本批实现 | 界限 |
| --- | --- | --- |
| 地址区域 | `AnonymousRegion` 保存经过校验的 geometry/base，完整范围落在既有 64–256 GiB 匿名选址窗口；Layout、Space、Vm、Tables 使用同一值 | 2 GiB 特性是内部试验，不是 BrowserProfile；image/stack 的 `EL0_LEAF_BYTES` 仍为 2 MiB |
| 空树 | `Tables::prepare` 只绑定准确 root、owner/generation、region 和预算 account | 不分配动态表；owned page set 仍由既有 Vm 准备路径注册 |
| 按需路径 | 明确 `Middle` / `Leaf` 角色和父身份，managed parent 保留完整 FrameMeta Handle；重复路径复用 | 固定 16 个 node slot；每次最多处理 8 个连续 VA 页、最多 4 张新表 |
| eager 预留 | 在 region/receipt 发布前，一次预检所需表页与全部承诺数据帧；返回的数据帧保留 RESERVED 职责 | 元数据、逻辑表预算、物理池、admission 全部成功才发布；不能只预扣数据而忽略后续表页 |
| owned map | 完整目的区检查后，一次备齐所有路径，再发布首个数据 PTE | owned set 仍最多 8 页，不能逐页分配表后出现半批 OOM |
| lazy fault | 仅接受下级 EL 的 Data Abort，并要求 DFSC 5/6/7 与本 root 的首个缺失层级一致；新路径和一个数据帧一起准备 | permission/fetch/错误 root/错误层级均不转为新分配；已有 eager reserved frame 必须已有完整表路径 |
| unmap / retire | 完成数据 Mapping、Pin、ACK、transition 后，按真实 state 保留承诺路径，再回收空 L3/L2 | retained page 列表由实际 reserved/mapping 职责生成；不是调用者给一个“可以回收”的布尔值 |

[Tables 源码](../../kernel/src/arch/aarch64/production/signed_business/task_vm/tables.rs)、[实际 Vm 调用者](../../kernel/src/arch/aarch64/production/signed_business/task_vm.rs)、[地址区域](../../crates/kernel-core/src/control_plane/pie_image_v0199/placement.rs) 和 [构建特性](../../kernel/Cargo.toml) 是对应的实现入口。

基址仍按 2 MiB 对齐，不能假定按 1 GiB 对齐，因此一个 2 GiB 试验区域可能覆盖三张 L2。8 个实际 backing 页散布在不同 L3 时最多需要 8 张 L3 与 3 张 L2；16 个 node slot 是保守的元数据上限，不能据此增加 8 页 VM grant。一次 8 页连续请求跨 1 GiB 边界时最多新增 2 张 L2、2 张 L3；物理 batch 容量为 8 个数据帧加 4 个表帧。

Arm [ESR_EL1 定义](https://support.arm.com/documentation/111107/2026-09/AArch64-Registers/ESR-EL1--Exception-Syndrome-Register--EL1-)将 DFSC `000101`、`000110`、`000111` 分别定义为 level 1、2、3 translation fault。软件同时核对实际缺失路径，不能只扩大允许的错误码集合。该架构定义不代替本项目的目标缺页执行证据。

## 2. 页表预算的实际来源与归属

[TableBudget](../../crates/kernel-core/src/security/memory/table_budget.rs) 只计算逻辑责任，FrameMeta 仍是唯一物理分配、引用及回收权威。预算拥有者、account 和单页 charge 绑定独立且不回绕的注册代际；TableBudget 和 Charge 不可复制。来自其他实例、旧主体代际、重复退还以及主体额度之和超出组额度均被拒绝。

使用已经认证的 SecurityProfile v3 offset 66 的 128 页常量；本批将原来的 literal 导出为 `PAGE_TABLE_PAGES_PER_GROUP`，序列化字节和精确 profile 校验保持不变。当前 group 内的实际分配如下。

| 主体 | 委派额度 | 固定表责任 | 可供动态表使用的额度 |
| --- | ---: | ---: | ---: |
| owner | 123 页 | 5 页 | 118 页 |
| child | 5 页 | 5 页 | 0 页 |
| 组总计 | 128 页 | 10 页 | 118 页 |

owner/child 的 Backing 各包含 root、image_middle、stack_middle、image_leaf、stack_leaf 共 5 张固定表，已通过结构尺寸断言约束。它们原本属于永久 Arena，不能再次从普通池扣物理页；逻辑组预算仍必须计入这 10 页。child 退出后固定 Backing 没有释放，故其 5 页不能退还。委派额度之和先受组上限约束，避免同一余额既授予 child 又留作 owner 的可用额度。

当前实现覆盖这个实际任务家庭的任务→组两级。它不代表任意祖先链、其他组的固定表、整个内核表页写保护或完整 BrowserProfile 页表/元数据预算已经实现。组额度、16-node registry、8-page grant 和实际普通池容量是同时生效的不同约束；118 页额度不表示本路径能分配 118 张表。

## 3. 分配、发布与失败处理

`prepare_range` 在任何新表发布前完成全范围路径检查，按层级去重并检查 node slot 与逻辑额度。所缺表页和 `reserve_data` 指定的数据页使用同一次 `reserve_batch_after`。物理预检不足时不产生部分分配，不推进 FrameMeta 行、游标或帧代际，不执行 admission。

已经取得的表帧先清零、建立 RO/NX 别名，再通过临时写窗口连接尚不可达的子树。窗口或初始化发生普通错误时，完整清理新表、保留的数据帧和相应逻辑 charge；已经实际分配过的帧代际不回滚。所有 node 职责在可达父链接发布前纳入 owner，避免出现已链接却没有句柄保管者的页。

开始修改可达父链接后，意外身份或硬件不变量错误进入 fail-stop，不能作为普通失败丢弃已经发布的责任。之后的数据 PTE 发布仍通过 FrameMeta Mapping 与表页编辑 Pin；窗口关闭后才释放 Pin。原来的 CLOSED 未发布清理条件保留，新 prepare 仍要求未关闭的 staging 状态。

已存在路径的请求也必须执行 admission，不能因为没有新表就跳过权限、期限与恢复状态检查。eager reserved frame 的 fault 复用承诺路径；如果实际缺失的是 L1/L2，则拒绝继续而不是临时补分配。

## 4. 空表回收与承诺保护

`advance_unmap` 先完成原 BBM/ACK 协议并删除已结束职责的 sparse rows，再收集其他实际 reserved/mapped 页。无数据 PTE 的表也可能承载 eager commitment，因此不能仅凭 512 项为空就回收。

允许回收时，L3 先断开准确父项，完成用户 ASID 失效，再释放真实父 Mapping，交由 FrameMeta 证明引用结束并清零回收，最后退还单页 charge。随后检查并回收空 L2。还有数据 PTE 或 retained commitment 的兄弟路径保持。退还逻辑预算先于物理回收会造成同一额度重复使用，因此顺序受到测试观察。

[ASIDE1IS 的架构定义](https://support.arm.com/documentation/ddi0601/2024-06/AArch64-Instructions/TLBI-ASIDE1IS--TLB-Invalidate-by-ASID--EL1--Inner-Shareable)覆盖对应 ASID 的非最终转换缓存与最终非全局条目。当前 owner 仍受既有 CPU2 执行域约束，未将这条失效序列描述为可迁移进程的完整跨 CPU 代际 ACK 协议。

本批动态表沿用上一批 RO/NX 高直映、临时 slot 1、双向嵌套拒绝和 EL0 重入前撤窗检查。固定 root、image/stack 和 bootstrap 窗口控制表的旧 RW 别名仍待迁移。

## 5. 验证与证据

验证收据与源码摘要见 [validation.json](evidence/chromium-demand-tables-r5/validation.json)，原始日志、测试输入与故障负控见 [raw-evidence.zip](evidence/chromium-demand-tables-r5/raw-evidence.zip)。精确发布 commit/tree 和其 CI 结果在交付收据中绑定，避免提交自引用。

| 验证 | 结果 | 实际覆盖 |
| --- | --- | --- |
| core 新增预算/geometry | 17 项通过 | 11 个真实 TableBudget 用例、6 个完整区域/选址用例；另外复验 4 个旧 placement 与 1 个 profile wire 用例 |
| Tables / Ledger / TableBudget | 19 项通过 | 完整生产 Tables、真实 canonical Ledger 和预算；同 owner 跨 L3/L2、合并物理预检、清理、身份及空表回收 |
| 窗口纯逻辑 | 3 项通过 | 真实 descriptor/context/Entry 方法；不执行窗口汇编 |
| Vm 方法 | 44 项通过 | 28 个实际方法行为（含 6 个本批用例）及 16 个重复 core 用例；Tables/物理/用户复制仍为明确接缝 |
| 运行负控 | 4 个均编译成功并以 101 命中指定断言 | 缺失 ASID 退休、提前释放表 Pin、丢失已有承诺、遗留空 fault row |
| Entry 借用逃逸 | rustc 拒绝编译，退出 1 | 生命周期诊断符合预期 |
| Python 行为入口 | 7 项通过 | 两套宿主入口；不与内部 Rust 数量重复相加 |
| kernel-core 完整回归 | 1,055 通过、0 失败、1 既有忽略 | 固定工具链、locked/offline；显式 power fixture 导出仍被忽略 |
| 现有 MMU 测试 | 3 项通过 | 真实 descriptor 与 user-leaf 检查 |
| 来源、布局与原生接线 | 97 项通过 | 23 + 16 + 58 个既有回归 |
| AArch64 编译 | 3 种配置编译链接成功 | 默认；签名目录/OFF/task-services；同目录的显式 2 GiB trial；后两者实际 cfg 与 trial feature 均核验 |
| 格式与设计同步 | 通过 | cargo fmt、设计同步静态检查及其 17 个自测；正式门槛未提升 |
| 两种 V8 profile | 均退出 2 | 17 份原生参考源码绑定；`BLOCKED_NATIVE_RUNTIME`、`native_ready=false` |
| 独立交叉复核 | 已完成 | root调用者、Tables/预算衔接和测试接缝；没有升级正式 CyxAudit 或运行验收 |


空 prepare 的行为 RED 使用上一批实际 Tables 与真实 canonical Ledger：编译成功，运行时 allocated 从 0 增至 2，与新要求冲突。新 core API 先取得明确缺少类型/接口的编译 RED，随后对实际 geometry/budget 实现执行测试；两者的 RED 类型分开记录。

Tables harness 编译完整生产模块和真实 Ledger、MMU、平台库，仅对 CPU、寄存器、窗口、别名和 TLBI 效果使用明确接缝。Vm harness 执行生产 reserve/map/fault 等方法，Tables、物理 Ledger、用户复制和 admission 是受控接缝；它证明调用顺序及状态保管，不证明硬件隔离或完整 native unmap。相关重复 core 测试不与全量 kernel-core 的通过数再次相加。

编译专用签名目录保持 `COMPILE_ONLY_NOT_BOOT_AUTHORIZED`。未执行 QEMU/guest、硬件 RO 拒绝、真实 walk-cache/TLB 完成、完整 V8/Chromium 目标构建或浏览器；没有提升 G0/G1/B1 等正式门槛。

## 6. 复现与下一项

固定 Rust 1.95.0、已缓存 Cargo.lock 依赖及 AArch64 target 后，可运行：

```sh
cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate
RUSTC="$(rustup which rustc)" CYX_PAGE_TABLE_EVIDENCE_DIR="$PWD/artifacts/chromium/demand-tables-host" \
  python3 -B -m unittest -v tests.host.test_chromium_page_tables
RUSTC="$(rustup which rustc)" CYX_NATIVE_VM_EVIDENCE_DIR="$PWD/artifacts/chromium/native-vm-host" \
  python3 -B -m unittest -v tests.host.test_chromium_native_vm
cargo build --locked --offline -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat --features v0303-vm-table-trial
python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va
```

实际 task-services 分支需要相应签名目录；三种编译配置、fixture 生成和 cfg/feature 核验见 [Chromium CI](../../.github/workflows/chromium-port-foundation.yml)。单独通过无目录的内核编译不能证明该消费路径已编译。最后一条 layout-check 仍退出 2：256 GiB 候选超出 192 GiB 选址窗口、默认和试验区域以及 8 页 VM grant，状态为 `BLOCKED_NATIVE_RUNTIME`。

下一项是迁移固定根与窗口控制表的写保护，并为已实现的多级路径取得授权目标执行证据。再结合完整进程布局和祖先预算设计扩大浏览器预留能力，接通 Linux mmap/mprotect/munmap 与目标 SDK。回退以本批内核特性、geometry、预算、Tables/VM、测试、CI、来源摘要和文档为一组回到父提交；没有持久介质格式迁移。
