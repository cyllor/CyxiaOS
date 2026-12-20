# F02 G7 与 G8 的签名组调度和创建策略

基线为 `1508a7a9`。截至 2026-12-20，[G7 和 G8](f02-gap-register-20261219.md) 均保留 OPEN。下面的证据覆盖受保护代码路径、宿主行为及交叉构建。完整验收仍需要对应签名部署的原生执行记录和独立复核。

## G7 移动根任务

[业务入口](../../kernel/src/arch/aarch64/production/signed_business.rs)在移动根任务持有执行许可、尚未派发且已取得调度锁时，读取完成退休的物理槽位集合。只有根页表清理、ASID 失效及调度器移除完成后，退休路径才以 Release 发布相应位。

[亲和性更新](../../kernel/src/arch/aarch64/production/signed_business/pool/affinity.rs)用任务代际和当前物理槽位验证原绑定，然后只从原亲和性中删除已退休槽位。它用包含 CPU0 的完整准入集合复核余下各位，再调用 `Scheduler::bind_affinity`。临时许可不足不会永久缩小集合。任务已经交换过 CPU 时也按物理槽位删除，保留实际持有的预算和地址空间。现有[双端交换](../../kernel/src/arch/aarch64/production/signed_business/pool.rs)仍须持有双方执行许可。

本次没有开启单向放置、RT 重准入、真实热插拔或故障后 CPU 重用。平台四核上限、稀疏或扩展拓扑、系统服务迁移和涉及 IRQ、定时器、TLB、DMA、预算的完整 DRAINING 对账仍待验证。

## G8 规则、采样与终态

1. [RuleProfile v2](../../crates/kernel-core/src/control_plane/rule_profile_v2.rs) 只从一条指定确切目标的普通规则提取替代范围。[启动选择](../../kernel/src/arch/aarch64/production/signed_control/native/observation.rs)还要求独立签名的任务服务授权、同组 ID 和本次启动代际。通配符、试验许可或多条规则不能选出替代组。没有替代范围时沿用原 D01 视图。每次启动选一个目标，额外观察者不能凭既有权限读取新组。
2. [D01](../../kernel/src/arch/aarch64/production/signed_d01.rs) 对选定组采样、核验调度器版本、设置权重并从实际派发回读版本。D02 读取同代调度组线程数和待准入数，缺少统计区间的请求速率和阻塞比例留空。候选来自实际使用量、健康状态、变化限制及 ActionSchema 的 1、2、4、8 四档。
3. 冷启动在前一窗中点执行 ReadSnapshot。EL0 计算摘要并提交输入后，Resolve 需要完整的新窗额度。延迟到 Resolve 才首次采样会改变已提交的摘要。[同源复采](../../crates/kernel-core/src/control_plane/d02_policy_origin.rs)只允许预开机样本跨到相邻下一窗，要求原样本未满 100 ms、创建序号与最近变更时钟都为零、复采后除窗口时钟外全部字段相同且合法候选一致。请求即使已取消，序号仍能阻止复用。运行期样本保留原跨窗拒绝。
4. [创建与退出](../../kernel/src/arch/aarch64/production/signed_business/task_services.rs)、分段退休和 CPU0 的 D02 访问共用调度锁。CPU0 只借用令牌所有者与调度器，不能借用正在运行的 Group。分段退休抢锁失败时保留 ChildD02 阶段，普通退出完成移除和令牌核销，待处理请求在确认取消后才清空。
5. [原生控制](../../kernel/src/arch/aarch64/production/signed_control/native.rs)用同一目标完成候选冻结、决策注册和发布。[APPLY](../../kernel/src/arch/aarch64/production/signed_control/native/apply.rs)按发布时绑定的组、执行者、控制器、版本和期限接收工作。D02 仅把[创建所有者](../../kernel/src/arch/aarch64/production/signed_d02.rs)产生的效果回执交给终态门。接受策略本身不能生成 Applied。租期届满仍需保留既有效果，有 UNKNOWN 创建时不得确认无效果。回执和期望槽位在同一终态保管操作中释放。
6. [EL0 角色](../../user/v0199-control/sec_s_control.rs)默认保持原 D01 目标。两个角色需使用相同的 `--cfg control_task_scope` 及十进制 `CYX_CONTROL_GROUP_ID` 选择任务组。再加 `--cfg control_spawn_tokens` 使用 D02 首轮模板，从初始 2 个令牌收紧至 1。实际使用量、候选或摘要有变化时，受保护注册门会拒绝不匹配的模板。

## 复测与记录

从工作树根执行。临时目录位于版本工作区，编译结果和测试日志留在该目录。

```sh
T="$PWD/../../tmp/f02-g3-g8-1508a7a9/g78"
mkdir -p "$T"
git cyx-run cargo test --locked --offline --target-dir "$T/target" -p cyxia-prototype --test cpu_pool_exchange
git cyx-run cargo test --locked --offline --target-dir "$T/target" -p cyxia-kernel-core --lib control_plane::rule_profile_v2
git cyx-run cargo test --locked --offline --target-dir "$T/target" -p cyxia-kernel-core \
  --test v0303_d02_policy_origin --test v0303_d02_policy_origin_candidate_bridge --test v0303_d02_profile_behavior
git cyx-run env CARGO_TARGET_DIR="$T/target" TMPDIR="$T" python3 -B -m unittest \
  tests.host.test_signed_control_token_route tests.host.test_signed_control_snapshot \
  tests.host.test_signed_d02_policy tests.host.test_signed_d01_observation \
  tests.host.test_signed_controller_record tests.host.test_native_legacy_drain \
  tests.host.test_native_fork_drain tests.host.test_native_owner_wait_custody
```

| 范围 | 结果与日志 |
| --- | --- |
| CPU 交换与退休 | 10 项通过，含两项真实调度器亲和性测试。新增模块前的编译失败保留在 `g7-red.log`，通过记录为 `g7-green.log`。 |
| 规则与授权 | 规则测试 5 项通过。新增 API 前的编译失败及通过记录见 `g8-rules-red.log` 与 `g8-rules-green.log`。 |
| D02 观测、候选与配置 | 3 个 Rust 集成测试套件共 19 项通过，含原始运行期跨窗拒绝，见 `g8-origin.log`。 |
| 退休锁竞争 | 原实现中两组抢锁失败用例都提前推进。修复后普通与 fork 分段退休分别通过 8 和 16 项，见 `g8-retire-red.log` 与 `g8-retire-green2.log`。 |
| 跨模块注册和执行 | 保留原跨窗逻辑的对照版本 4 项通过，1 项因 Stale 失败。修复后 5 项通过，见 `route-red.log` 与 `route-integration.log`。独立编码的规则和计划驱动实际注册门、`DesiredBank`、所有者和终态回读，覆盖第二次创建受限、抢锁失败重试、取消、复用冲突与权限拒绝。 |
| 宿主联测 | `g8-final.log` 记录 12 个 Python 测试方法全部通过，包含上述集成路径、19 项快照测试、14 项 D01 测试、13 项 D02 回执测试以及控制器和发布者独立向量。 |
| AArch64 | `mobile.log`、`sdk.log` 记录开发期间移动根与动态 SDK 两次 release 构建。该 SDK 构建早于跨窗复采修复，最终集成构建另行记录。`g8-native-roles.log` 记录 D02 控制器和发布者 ELF 交叉链接，命令保存在 `$T/roles.sh`。 |

本机保留了两份公开测试目录。复测内核交叉构建时可使用以下输入。两个目录没有新增 D02 角色签名，构建成功仅验证对应编译配置。

```sh
git cyx-run env CYXIA_CONTROL_PLANE=off \
  CYXIA_STARTUP_CATALOG_DIR="$PWD/../../tmp/cpu0-pool-d7427745/guest/migration/catalog" \
  cargo build --locked --offline --release --target aarch64-unknown-none-softfloat \
  -p cyxia-kernel --target-dir "$T/mobile-target"
git cyx-run env CYXIA_CONTROL_PLANE=off \
  CYXIA_STARTUP_CATALOG_DIR="$PWD/../../tmp/f02-p0-6cbf460b/build/fx-sdk/catalog" \
  cargo build --locked --offline --release --target aarch64-unknown-none-softfloat \
  -p cyxia-kernel --features v0303-dynamic-runtime-trial --target-dir "$T/sdk-target"
```

[集成测试](../../tests/host/test_signed_control_token_route.py)使用宿主时钟、启动身份、模拟地址空间和串行化原语。EL0 向量和内核组件分别执行，创建结果由宿主提供。实际签名包中 D01 替代组和 D02 的跨核执行、受限创建与原生回执、真实预算开销、同时多组、ASSISTED、模型切换及硬件热插拔均未据此验收。
