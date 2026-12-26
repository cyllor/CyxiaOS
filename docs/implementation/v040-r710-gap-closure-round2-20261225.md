# V0.4.0 / R7.10 缺口补齐 — 第二轮 8 路并行（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，
起点 `695dc371e8b98b13ff14e7531ee19feabd9ebafa`。设计仍为
Proposed / independent review pending；**本轮新增能力大多为候选/局部模型，未接默认入口。
本轮 8 路里，能进入真实 kernel 编译路径的只有 F04 阻塞 IPC 的 signed syscall 适配，而且它只在设置
`CYXIA_STARTUP_CATALOG_DIR` 产生 `cyxia_startup_catalog` 时经
`production/authorized.rs → signed_syscalls/signed_resident` 编译；未设该 env 的
AArch64 default-features check 走 `production/resident.rs`，不含该路径。
F09 timer 状态机只有 `crates/prototype` 的库模型；`kernel/src/platform/virt/domain_platform.rs`
不在默认/kernel 编译图，文件里的 `delivery_permitted`/`complete_fire` 接线未生效
（见 `v040-default-path-effect-audit-20261225.md`）。没有运行 PASS，没有提升正式门，
没有新增 syscall 号。**

第一轮见 `docs/implementation/v040-r710-gap-closure-20261225.md`。
（更正：上一版首段“所有新增能力都没有接入默认入口”与源码不符，见
`v040-candidate-model-audit-b-20261225.md` 的 B-01；默认编译图范围已由
`v040-default-path-effect-audit-20261225.md` 复核。）

## 8 路结果

| 路 | 结果（候选切片） | 主要文件 | 验证 |
|---|---|---|---|
| F12 CPU 父域预算 | 新增 `SchedulingProfile::new_with_parent_budget` / `parent_budget_ns()`；显式父域总额（非 `4×90ms` 推导）+ `f02_parent_budget` 4 测试：父域 300ms 限 4 核、换核/换窗不重置承诺。本轮时无 production caller；后续 signed business profile 已接此入口（仅 `cyxia_startup_catalog` + `cyxia_business_package`，值不变），见 `v040-f12-default-wiring-20261225.md`。 | `crates/prototype/src/domains/tasks/scheduler/profile.rs:165,208`；`crates/prototype/tests/f02_parent_budget.rs` | `cargo test -p cyxia-prototype --test f02_parent_budget` → 4 passed |
| F04 阻塞 IPC | `ipc_send`/`ipc_recv` 接受 `flags bit0=0`（阻塞）；队列满/无消息时 resident 把 `ctx.pc -= 4` 后 `EndTurn`，下一轮重执原 SVC；deadline 到期无消息 E_TIMEOUT；非阻塞/ACK 不变；内部 `BLOCKED` 标记永不写 x0。**非 WaitEnroll / 无事件驱动唤醒**，最多等一个 100ms 调度窗。 | `kernel/src/arch/aarch64/production/signed_syscalls.rs`；`signed_resident.rs:2064-2077`；`crates/kernel-core/src/security/ipc_receive_v3.rs`；`crates/kernel-core/tests/v040_ipc_blocking.rs` | `cargo test -p cyxia-kernel-core --test v040_ipc_blocking` → 5 passed；`v0301_ipc_notify` 15 passed |
| F13 能力委托 | 新增 `cap_family_v1` 纯模型：同对象类型/父链/rights ⊆ parent 的衰减委托、depth≤8、root revocation watermark、`admit_use` 复验 TOCTOU、generation wrap 拒绝。未接 `CapabilityValidate`/`StaticControlCaps`/默认门。 | `crates/kernel-core/src/security/cap_family_v1.rs:192,235,365`；`crates/kernel-core/tests/cap_family_v1.rs` | `cargo test -p cyxia-kernel-core --test cap_family_v1` → 10 passed |
| F03 共享只读内存 | host model：`Kind::SharedImmutable`、`publish_shared_read_only`、`map_shared_read_only`（version/digest/CAS/map_generation）、`check_shared_read_only`、release、共享页只计一次费；写入 Auth、旧 token/generation Stale、活 alias 不可匿名 unmap。**未接 native v3 MapOwned**。 | `crates/prototype/src/domains/tasks/memory.rs:516,564,653`；`crates/prototype/tests/f03_shared_memory_model.rs` | `cargo test -p cyxia-prototype --test f03_shared_memory_model` → 3 passed；旧 memory/domain tests 回归通过 |
| F05/F06 输出对象 | 新增 `ai-fs::output_object::OutputObjects` 纯模型：seal 版本（length/digest/partial）、同摘要幂等/异摘要 Conflict、pin 保留旧代、越界/溢出读拒绝、授权代失效、有界版本。未接默认 F05 owner 门，未做 EffectReceiptBind/WorkspaceFork/ModelCache。 | `crates/ai-fs/src/output_object.rs:163,201,355` | `cargo test -p cyxia-ai-fs --lib` → 42 passed |
| F07 连接池 | 新增 `net_transport::connection_pool` 纯模型：8 字段完整 key 复用、Const 容量、generation ticket 防 ABA、invalidate→Draining 保留在途、release zero 才释放。未接 socket Service/dial/F13 授权/F12 账。**“exec 丢 authority 但 fd 仍可读写”经查是 fd-as-capability 的既有设计，未改。** | `crates/net-transport/src/connection_pool.rs:88,160` | `cargo test -p cyxia-net-transport --lib` → 37 passed |
| F14/F15 绑定守卫 | 新增 `tools/verify_r710_implementation_binding.py` 与 89 行 binding ledger（初始全 UNBOUND）+ 18 个负向 unittest：UNBOUND 禁带 symbol/source/sha/evidence，PASS 声明必须指向 BOUND 接口，bound 行要 source sha/symbol 字面存在；已接入 CI r710 step。未实现 EventPublish/TraceQuery/F15 接口。 | `tools/verify_r710_implementation_binding.py`；`docs/implementation/r710_implementation_binding.csv`；`tests/host/test_r710_implementation_binding.py` | `python3 -B -m unittest tests.host.test_r710_implementation_binding` → 18 passed；guard exit 0（89 interface / 60 WP / 527 NOT_RUN） |
| F09 timer 状态机 | 在上轮 `arm_generation` 基础上：`TimerState{Idle,Armed,Firing,Pending,Terminal,Cancelled}`、`TimerClose{Closed,Draining}`、close 关闭 rearm→排空 Firing/Pending、`complete_fire` 校验 generation/退休、delivery_permitted 只放行当前代；`domain_platform` callback 后调用 complete_fire；测试新并/close/rearm/cancel/expiry-batch。**注意：`domain_platform.rs` 不在默认编译图，此接线未生效（见 default-path audit）。** | `crates/prototype/src/domains/platform/timer.rs:28,241,274,380`；`crates/prototype/tests/domain_platform.rs` | `cargo test -p cyxia-prototype --test domain_platform` → 25 passed |

## 本轮合并校验（均已执行，本工作树）

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-prototype --test domain_platform --test f02_parent_budget --test f03_shared_memory_model --test f02_pool_budget --test f02_scheduling_profile_validation --test f02_scheduling_profile_behavior --locked --offline` | 0 | 全部通过（domain_platform 25、parent budget 4、shared 3、pool 6、validation 8、behavior 8） |
| `git cyx-run cargo test -p cyxia-kernel-core --test cap_family_v1 --test v040_ipc_blocking --test v0301_ipc_notify --locked --offline` | 0 | all passed（10 / 5 / 15） |
| `git cyx-run cargo test -p cyxia-kernel-core --lib --locked --offline` | 0 | 1023 passed |
| `git cyx-run cargo test -p cyxia-net-transport --lib --locked --offline` | 0 | 37 passed |
| `git cyx-run cargo test -p cyxia-ai-fs --lib --locked --offline` | 0 | 42 passed |
| `git cyx-run cargo check -p cyxia-kernel --bin cyxia-kernel --target aarch64-unknown-none-softfloat --locked --offline` | 0 | Finished dev；46 pre-existing warnings |
| `git cyx-run cargo check ... --no-default-features --features v020-production,v0303-realtime,v0303-linux-process-trial` | 0 | Finished dev |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过 |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | STATIC_DESIGN_SELF_CHECK_PASS / NOT_RUN |
| `python3 -B -m unittest tests.host.test_r710_implementation_binding` | 0 | 18 passed |
| `python3 -B -m unittest tests.host.test_mapped_backing` | 0 | 1 test / 9 embedded cases OK |
| `python3 -B -m unittest tests.host.test_background_maintenance_progress` | 0 | 9 passed |

未运行：QEMU / 真实 EL0 / native 运行 / fuzzing。未产生任何 `R7-*` 正式 case 的 PASS。

## 仍 UNBOUND / 下一轮候选

- F12：本轮时 `new_with_parent_budget` 无 production caller；后续 signed business
  profile 已接此入口（仅 `cyxia_startup_catalog` + `cyxia_business_package`，值不变；
  见 `v040-f12-default-wiring-20261225.md`）。默认 `Scheduler::new()` 与
  `SchedulingProfile::REFERENCE` 仍保留固定 360ms pool / 每核 90ms 上限；
  `R_close=F+P+A+Q`、`S+U+F_new<=C_W^lo`、跨窗债务 / UNKNOWN 保管未做。
- F04：非 WaitEnroll/park-token；无 sender 显式唤醒与通知锁存、无
  WaitEnroll/CompletionPoll/CancelWait/ResultAck；等待靠下一个 100ms 调度窗重试，
  deadline 精度/预算成本未验；超时与有消息优先顺序需 owner 确认。
- F13：cap_family_v1 只是模型，未接入任何门；无跨 CPU 线性化/持久审计/
  AuthorizeCreation/AuditProjection/中间父撤销/义务收尾。
- F03：native v3 MapOwned 共享只读、KV 驻留、版本化 buffer、访问租约、冷匿名
  回填仍缺；共享模型仅同 owner、单页、opaque digest。
- F05/F06：output object 只是模型，未接 owner 门；EffectReceiptBind /
  WorkspaceFork / ModelCache / CutCollect / ReplayManifest / 电源转换仍缺。
- F07/F08：ConnectionPool 未接 Service/dial/授权/记账；无 per-stream window、
  StreamSubmit/Completion、DeviceQuery/媒体/设备电源/IOMMU/IRQ 仍未做。
- F09/F10/F11：timer 状态机仅在 host 模型，无真实 IRQ/min-heap/跨核/close 路径；
  F10 CostRead/能耗/热未做；F11 固定 CPU0 控制面/Attachment 未动。
