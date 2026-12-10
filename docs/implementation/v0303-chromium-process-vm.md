# 受保护进程 VM：权限、映射、owner、执行核与容量

本轮从 `bba1b224fa0d241b567e97601d2aa2396d1e9e77` 的受保护 Linux 进程链继续实施，工作分支为 `work/process-vm-completion-20261209`。沿用 V0.30.3 设计及现有默认关闭的 `v0303-linux-process-trial`。不改变 Native ABI、旧媒体格式、设计冻结状态或正式工程门。

本文件描述可执行代码与验证边界。旧版进程链记录中的 15 次 SVC、8 个 VM 请求和 3 次缺页属于原 fixture；本轮扩展 fixture 的独立契约为 27 次 SVC、20 个已解码 VM 请求和至少 11 次必要首次访问缺页。旧成功报告不能作为本轮运行成功证据。

## 1. 实施范围

| 工作项 | 本轮实现 | 主要源码 |
|---|---|---|
| 已提交页权限 | 原生 BBM、保持 backing 的 `PROT_NONE`、权限恢复、可续跑的原键/引用/回执、最终准入重验 | [`task_vm.rs`](../../kernel/src/arch/aarch64/production/signed_business/task_vm.rs)、[`protect.rs`](../../kernel/src/arch/aarch64/production/signed_business/task_vm/protect.rs) |
| 文件与共享映射 | 授权不可变文件快照的私有映射；匿名共享与导入共享对象；独立 FD/lease/物理引用；偏移、EOF 和尾页清零 | [`linux_vm.rs`](../../crates/kernel-core/src/security/linux_vm.rs)、[`mapped_backing.rs`](../../crates/kernel-core/src/security/memory/mapped_backing.rs)、[`backing.rs`](../../kernel/src/arch/aarch64/production/signed_business/task_vm/backing.rs) |
| 通用 owner | 逻辑主体、FrameMeta owner、根、ASID、ASID 代际和 CPU 执行上下文分别绑定；受保护前台借用与有限登记 | [`process_owner.rs`](../../crates/kernel-core/src/security/memory/process_owner.rs)、[`owner_context.rs`](../../kernel/src/arch/aarch64/production/signed_business/task_services/owner_context.rs) |
| 实际执行 CPU | 真实进入/停止钩子保留执行历史；冻结集合；每核 SGI 请求和精确代际 ACK；缺 ACK 不 make/free | [`tlb_requests.rs`](../../kernel/src/arch/aarch64/production/signed_business/task_services/tlb_requests.rs)、[`transitions.rs`](../../crates/kernel-core/src/security/memory/transitions.rs)、[`smp.rs`](../../kernel/src/arch/aarch64/smp.rs) |
| 浏览器容量配置 | 硬件、实现上限、部署参数三层绑定；VA、物理承诺、页表、元数据四维预算；普通准入与完成回执分开 | [`vm_capacity.rs`](../../crates/kernel-core/src/security/memory/vm_capacity.rs)、[`vm_capacity.json`](../../ports/chromium/vm_capacity.json)、[`chromium_va_layout.py`](../../tools/chromium_va_layout.py) |

## 2. 权限变更与退役协议

权限更新先验证整个范围、所有实际叶项以及成功和拒绝两种结果的有限权限区间表示，再预留 BBM 记录。随后固定原请求，保留每个受影响 frame 的 Pin，写入 invalid 描述符并执行发布屏障。实际执行集合在这一期间冻结，新的 EL0 进入被拒绝。

SGI14 仅负责通知。每个目标 CPU 根据自己的受保护请求，执行本地 `DSB ISHST; TLBI ASIDE1; DSB ISH; ISB`，然后发布绑定 owner、内部 fence 和 CPU 代际的 ACK。发送成功、在线状态、允许核掩码以及另一 CPU 的广播失效均不能替代目标核 ACK。缺失目标、通知暂时失败和错误代际保留原责任，返回 Pending。

BBM 的内部保护表示遵守既有 `Contract::Bbm` 的 4 KiB 限额：64 条 56 字节记录，加上 16 份各含四个完整 CPU 代际的共享快照，共 4096 字节。每 CPU 的 16 条记录、每批 16 条和全局 64 条容量保留；快照槽数覆盖实际的 16 个 owner 注册槽，同代际向量可共享，但最后一条引用记录结清前不可替换。预留在修改记录、序号和 PTE 之前完成，容量不足保持原状态；空批次没有效果。核心过渡 key 同时绑定完整地址空间身份和自身序号，因此允许调用者使用独立序号时，也不会把不同 owner 的同号 key 混用；当前原生入口继续使用全局过渡序号。该变化只涉及内部 EL1 内存布局，不改变 Native ABI 或媒体字段。

收齐 ACK 后，整个批次再次核对 invalid 叶项与 transition。最终 make 前重验 owner 的准入门及 backing 权限。授权仍有效才发布新权限；授权已关闭则只结束为 invalid，保留物理 backing 并记录可重播的拒绝。混合权限范围中未被本次操作改变的页保留真实旧权限，不能因失败结果把仍可写的 PTE 虚记为 `PROT_NONE` 或撤销其 writer 责任。

`PROT_NONE` 保持原 frame、内容、物理计费和 Mapping 引用。恢复访问使用同一 backing，不重新分配或清零。执行权限依旧需要独立可信装载/JIT 授权；Linux 的 `PROT_EXEC` 在本切片中被明确拒绝。

内部 TLB fence 序号与用户/进程请求回执 ID 分离。`u64::MAX` 请求 ID 不会使退出清理失去可用的内部序号。解映射及退役按 Mapping 引用、Pin、物理回收、预留数据回收保存逐页进度；某页暂时被外部引用保留时，后续重试不会重复扣减已释放引用或重复结束前一页的 transition。

## 3. 文件和共享对象的责任

本切片接受匿名 `MAP_PRIVATE`、匿名 `MAP_SHARED`、不可变文件快照的 `MAP_PRIVATE`，以及已导入共享对象的 `MAP_SHARED`。FD 只是受保护对象表的查询键，不会转换成原生 capability。描述符宽度、页对齐偏移和范围溢出在准入前检查；对象身份、代际、holder、当前授权和读写权限由可信绑定决定。`MAP_FIXED_NOREPLACE` 可用，破坏已有映射的 `MAP_FIXED`、未列出的 flags 和 `PROT_EXEC` 明确拒绝。

文件快照来自可信导入者提供的稳定不可变字节。私有页经唯一 FrameMeta 分配和清零，再通过受保护 copy window 复制有效范围；最后部分页保持尾部为零。整个访问页超出 EOF 时拒绝缺页，不把它替换成匿名零页。复制临时 Busy 保留“已提交但未发布”的阶段，重试不重复 commit。

共享对象每个数据页只分配和计费一份物理 frame，每个 VA alias 分别持 Mapping 引用，每个导入者另持有自己的 Share。解除一个 alias 不释放仍被另一 alias 或外部持有人使用的 frame。FD 关闭与映射 lease 分开，关闭描述符不撤销已建立的映射；一个 reservation 的最后 live extent 完成真实失效与引用清理后才释放其 lease。本地 FD 和 leases 全部结束后，来源才尝试物理退役。借方仍持合法引用时，源 frame 保持 ALLOCATED 状态和原 owner 计费，待全部引用消失后才 quarantine、清零并回收。

可信 `import_existing_shared` 接口仅能用于从未执行、没有 VM 请求效果、且没有待完成操作或退役的 staging owner。它要求完整 `ObjectBinding`、来源 `OwnerBinding` 和 canonical handles，核对 holder、授权代际、原始逻辑 owner 与独立 FrameMeta owner；同一次 canonical ledger 借用解析地址并核验 table/frame/owner 代际、取得 Share。可信生产者负责在源对象的授权与 seal 状态下批准这次导出。借方只释放自己持有的 Share/Mapping 引用，不改变来源物理 owner，也不替来源回收物理页。

每个 VM 最多保留 4 个来源对象、32 个 mapping leases，每个来源对象内容最多 8 个 4 KiB 页。文件映射的虚拟范围可以超过来源长度，但整页超 EOF 的访问仍会被拒绝。这些是实际有限存储约束，不因扩大浏览器 VA 保留范围而扩大。

试验启动把已通过独立签名验证的 Linux ELF 作为 FD3 私有快照，允许独立私有副本写入而不授予源文件写权限；另登记两页共享对象 FD4。这两个编号只是有限试验部署。没有读取文件服务的私有内存，没有建立兼容层私有物理页缓存。描述符关闭目前是可信后端生命周期接口；本轮没有新增 Linux `open`、`close`、memfd 或 frame 注入 syscall。

本轮提供共享内存与不可变文件私有映射的后端。共享内存对象的私有 COW、普通可写文件的 `MAP_SHARED` 脏页/截断/回写一致性、动态库执行映射、完整 memfd syscall 与跨持有人全局 seal 协调仍未启用。当前 seal 检查是同一受保护 registry 内的权限关闭，不能作为全局 memfd seal；跨 owner 导入不自动传播或替代来源的授权与 seal 协调。

## 4. Owner 与实际 CPU 集合

逻辑主体使用完整 `Identity`，FrameMeta 的有限 owner 槽由可信登记显式提供。逻辑 ID 不截断成物理槽，CPU 编号不提供主体权限。subject generation、物理 owner generation、ASID generation 和 CPU incarnation 各自保留含义。

注册路径验证实际根与 ASID；前台 activation 是排他的受保护借用。页表、物理账本和元数据门使用这份完整绑定。关闭新准入后，已持有责任的清理仍可继续。表封存槽只标识构造来源，不能决定当前执行 CPU。

只有真正的进入/停止钩子更新执行集合。迁移后旧 CPU 的历史责任不会被新亲和性覆盖。每个 fence 捕获全部实际执行过的 CPU 代际，完成 ACK 后才解除冻结。此部署的 VM 目标集合上限明确为四核；平台的八槽登记容量不是八核 VM 支持声明。代际来自本次启动登记，尚无运行期 CPU 热插拔或槽位重建协议；旧代际未确认时保留清理责任。

受保护进入与捕获路径已接通 CPU0–CPU3。CPU0 与其他核一样，必须验证实际 Context、EL0 捕获模式、根和 ASID 后才能记停止；不得拿预期根代替硬件捕获的根。宿主测试直接抽取生产函数，覆盖同一 Context 的 CPU0→CPU3 和 CPU2→CPU3 进入历史，并用删除 CPU0 路由、把实际根替换为预期根等负向变异核对拒绝行为。

本轮不替代通用调度器或进程迁移策略。主 EL0 fixture 仍由已有试验 worker 在 CPU2 调度。以上 CPU0 和迁移验证是宿主生产源码测试，不能代替真实跨核执行与 TLB 时序证据；目标编译、单 owner 原生执行和完整调度迁移分别记结果。

通用绑定覆盖进程 VM 的资源与执行路径。旧 Native task-services 的 `native_syscall` 及 Group 创建仍沿用原试验启动约定，尚不能据此宣称任意 subject generation 已贯通整个 Native 应用启动链。

## 5. 有限容量配置

| 维度 | 实现/试验配置上限 | 说明 |
|---|---:|---|
| 虚拟保留 | 256 GiB | 67,108,864 个 4 KiB 页，包含完整所选 reservation/guard |
| 已承诺数据 | 16 页 | 还必须与实际签名 grant 相交；本轮 fixture 保留原 1 owned + 4 VM 页配额 |
| Owner 页表预算 | 123 页 | 包含其固定页表责任；物理分配仍由 canonical ledger 决定 |
| Owner/continuation 元数据 | 64 KiB | 启动按实际 `size_of` 核对，不能只凭 JSON 常量准入 |
| 稳定 region / sparse mapping | 16 / 8 | VA 宽度不扩大实际稀疏责任数量 |
| 回执 | 64 | 普通准入最多 48，另保留 16 个完成槽 |
| Backing / mapping lease | 4 / 32 | 对象与映射引用是独立有限资源 |
| 单次 transition 页 | 8 | 与稀疏责任上限一致 |

硬件池容量读取实际 canonical pool 初始化值。绑定检查不能代替实时物理准入，也不承诺某一工作负载必然有可用物理页。JSON 中运行时池容量和实际元数据大小故意保持未绑定，分析器不会凭静态文件宣称它们已被测量。

39 位 VA 的参考 HAL 不能容纳完整 1,376 GiB V8 reservation（其中 sandbox 为 1 TiB）。分析器保留该阻断，不会把 reservation 静默缩小来制造通过。`native_ready=false`、完整 Chromium workload 的 `UNBOUND` 和既有正式门状态保持不变。

## 6. 验证和复现

核心语义、实际 native 方法配合显式硬件接缝、真实页表 owner + FrameMeta、目标编译及 QEMU 执行分开记录。宿主测试的计数接缝不能证明硬件 TLB 或真实跨核时序。

主要复现入口：

```bash
cargo test --locked --offline -p cyxia-kernel-core \
  --features v0302-candidate,v0303-linux-process-trial --lib security::

cargo test --locked --offline -p cyxia-kernel-core \
  --features v0302-candidate,v0303-linux-process-trial --lib \
  frame_meta_v0199::tests::shared_owner_retirement_preflight_preserves_live_borrower_admission

python3 -B -m unittest \
  tests.host.test_chromium_native_vm \
  tests.host.test_chromium_page_tables \
  tests.host.test_process_vm_owner \
  tests.host.test_mapped_backing \
  tests.host.test_mapped_backing_native \
  tests.host.test_mapped_backing_linux \
  tests.host.test_chromium_vm_capacity \
  tests.host.test_chromium_linux_vm \
  tests.host.test_chromium_browser_vm \
  tests.host.test_linux_process_owner \
  tests.host.test_linux_process_fixture \
  tests.host.test_chromium_va_layout \
  tests.host.test_chromium_port

python3 -B tools/chromium_port.py layout-check \
  --sandbox-profile cyxiaos-arm64-small-va
```

运行需要仓库锁定工具链与离线依赖，宿主抽取测试的 `RUSTC` 指定实际绝对路径。真实 native 构建、PUBLIC 测试签名和 QEMU 命令沿用 [`受保护 Linux 进程链`](v0303-protected-linux-process.md) 的步骤，先用本轮 fixture `prepare`，再对本次 build 的 lifecycle 消息签名并重建。

最终结果与输入摘要记录于 [`validation.json`](evidence/chromium-process-vm-completion/validation.json)。失败运行、对照运行与通过结果分别保存，预算失败不因后续成功而删除。PUBLIC fixture 不是生产签名授权，也不能使设计验收矩阵自动升级。

## 7. 最终验证结果（2026-12-09）

冻结后的实现通过标准 release AArch64 QEMU 严格进程判据。最终受保护报告为 `state=4`、`task_id=258`、`generation=1`、`syscalls=27`、`request_id=20`、`faults=13`、`pending_resumes=8`、`exit_code=0`、`vm_live_pages=0`、`reservations=0`。控制平面实际状态为 OFF；UART 捕获无丢帧或损坏。13次是实际处理的缺页陷入次数，其计数口径包含 Busy 重试；报告没有逐条归因额外两次观察，也不能解释为13份物理承诺。

| 验证层 | 最终结果 | 证据范围 |
|---|---|---|
| 默认核心配置 | 878项通过 | `v0302-candidate` 完整核心单测 |
| Linux 进程特性 | 570项通过 | 启用 `v0303-linux-process-trial` 的 security 单测 |
| 宿主集成入口 | 91项通过 | 实际 VM/页表函数、owner、TLB 请求、映射来源、容量、判据及负向变异 |
| 关闭 Linux 的签名 task-services | AArch64 构建通过 | 原 Native 路径与新增真实保护合同断言可同时编译 |
| 标准 release 签名进程镜像 | 构建、符号核验及严格原生运行通过 | 27次 SVC、20个 VM 请求；保留活映射退出后自动清理至零 |
| 浏览器布局分析 | 按预期阻断，退出码2 | 两个 profile 的源码绑定有效，完整浏览器仍为 `native_ready=false` |
| 格式及差异检查 | 通过 | 最终代码格式与交付补丁检查 |

各配置与宿主抽取测试有重复覆盖，表内计数不能相加为独立行为总数。宿主与目标构建均记录命令、工具和源码摘要；验证期间输入保持稳定。

最终通过镜像 SHA256：

```text
e57a46d747b452abfb3dfa2a0fea2616b8f036e20d6bc13d8ea0d9b096cbbec4
```

完整源码补丁位于 [`raw-evidence.zip`](evidence/chromium-process-vm-completion/raw-evidence.zip) 内的 `source/changes.patch`，基于本文件开头的提交；同包保留测试、构建、串口、受保护报告、只读预算采集器和失败记录。实际原生通过报告见 [`run.json`](evidence/chromium-process-vm-completion/native/native_release02-run_budget_trace01/run.json)。

### 7.1 运行验证中闭环的问题

初版为每条 transition 重复保存四核代际，令实体增长到8 KiB。宿主语义测试虽通过，实际 resident 的4 KiB BBM合同必然拒绝。标准 release 首次运行越过介质恢复后以 `Exhausted` 停止，随后真实合同 RED 测试复现了这个问题。最终使用4 KiB共享快照表示，并增加与生产 `Contract::Bbm` 直接相连的编译期断言和实际计费测试；合同表、8 MiB控制池总额和签名配额均未调整。

同一轮复核还复现了核心 API 的跨 owner 旧键问题：两个调用者的独立序号都从1开始、复用同一槽时，仅以槽号和序号识别不足。最终 key 同时核对地址空间 ID 与 generation。删除任一身份检查、恢复8 KiB实体、允许替换仍被引用的快照等负向变异都会使测试失败。

### 7.2 仍需区分的运行边界

此前开发 profile 的几次运行在进程启动前触发协调或 Recovery 预算拒绝。一次只读轨迹把 Recovery 拒绝定位到 snapshot slot store 第4163块读取，观察到8 ms预付区间实际使用10,569,130 ns；该证据属于当时的实现与镜像。最终通过证据来自仓库原有 release profile，不能据此宣称开发 profile 或长期运行已稳定。

排查发现既有 batched block adapter 未贯通 queue 内部 checkpoint 的计量颗粒度问题。本轮 release 已在原预算内越过该阶段，未扩大为块驱动状态机改造。所有旧失败均保留；没有更改预算、缩减 fixture 行为或用旧15次 syscall workload替代本轮判据。

停止后采集的预算轨迹尚未封存，只作为诊断前缀使用，不构成正式预算重放验收。当前原生 fixture 证明的是 CPU2 上有界进程 VM 的真实执行；跨 CPU 迁移、远端 TLB 时序和 CPU0 进程调度仍以宿主生产源码测试及目标编译为证据边界。文件写回、全局 memfd seal、执行/JIT 授权和完整 Chromium workload仍按前文保持未启用。
