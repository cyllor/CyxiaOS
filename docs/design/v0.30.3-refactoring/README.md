# V0.30.3 重构：当前实施与历史方案入口

本页维护当前阅读路径。R1 原方案、原审计、同步清单和原始证据保留各自固定身份；当前代码与验证以实施记录中的提交和配置为准。

| 阅读对象 | 入口与用途 |
| --- | --- |
| 当前实施 | [首批实施记录](../../implementation/v0303-refactoring-r1.md)：真实调用链、已实施切片、验证边界及后续记录 |
| 原生 epoll 后续切片 | [epoll 实施与验证](../../implementation/v0303-refactoring-r1-epoll-20261213.md)：20/21/22 接线、原等待责任、三进程运行及仍阻断 CI 的启动失败 |
| 当前机器映射 | [refactoring-r1-map.json](../../implementation/refactoring-r1-map.json)：基线、增量、case、回退和遥测读取合同分别登记 |
| 本轮复核 | [R1 缺口复核](../../implementation/v0303-refactoring-r1-reaudit-20261213.md)：方案待决事项、实施剩余范围和阶段退出条件 |
| 历史提案与审计 | [R1 固定快照](r1/README.md)：11 个工作包、18 个 RF 候选组及原件摘要；历史状态不覆盖后续证据 |

## 实际 owner 与候选模型

| 路径 | 正常入口、唯一写者和完成责任 | 范围 |
| --- | --- | --- |
| 默认原生 RT | `signed_business::prepare/open` → 受保护实时资格 → `crates/prototype/src/domains/tasks/scheduler.rs::Scheduler` 与 `scheduler/realtime.rs` → 原生 worker → `realtime::settle_dispatch` / `Scheduler::finish_realtime_job` | 按实际默认构建和签名任务目录验证；普通任务不自动取得 RT 资格 |
| 受保护 Linux / RuntimeOwner | 受保护 ABI 绑定 → 原生 syscall 适配 → `task_services/native_runtime`、`owner_context`、`group_custody` → 各专业 owner 的完成与退休 | fixed、arena、动态 FILE provider 及 browser trial 按实际特性分别记账；一个 case 不代替其他组合 |
| `v0302` 调度、预算与配置路径 | `crates/kernel-core/src/v0302/scheduling`、`budget`、`configuration` 按配置保留已有接线与候选模型；消费者包括 `desktop/user/parallel.rs`、`arch/x86_64/dispatch.rs` 及 `arch/aarch64/smp/realtime/strict.rs` | 这些路径不是默认原生 RT 的 Scheduler；已有接线、候选模型和各配置证据分别核验，不跨配置借用通过结论 |

R1 §12 是原输入提交上的导航快照。具体改动应沿当前实施映射追踪实际消费者，不能仅因同名 Task、budget 或目录存在而建立第二套执行或计量权威。

## 原审计建议的当前处理

RFA-S01～S04 的阶段/case、早期双向回退、五类 Browser 安全合同和遥测读取边界，已在实施记录 §4～§7 及机器映射中补充。原审计归档的 OPEN 状态描述原审核时点；文字补充也不等于运行验收通过。

RFA-R01 的生产 VA/ASLR 条件风险仍待布局绑定时澄清。它只约束直接消费该布局的切片。正式 G/L/B 门、BrowserProfile、原测试分母与实体时间资格继续分别核验，不由本索引授予状态。
