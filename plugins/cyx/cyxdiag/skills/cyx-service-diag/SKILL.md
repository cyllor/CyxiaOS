---
name: cyx-service-diag
description: "Use for CyxiaOS native system service lifecycle, IPC, dependency failures, resource exhaustion, error propagation, storage/network service faults."
---

# 系统服务故障定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 根据已确认接口和运行状态建立服务依赖图、生命周期、权限、IPC/资源契约与正常基线。
2. 沿请求/事件关联 ID 核对入口、队列、工作线程、下游依赖、资源分配/释放、超时、取消、重试和错误传播；找到最早出现异常的边界。
3. 区分服务内部故障、依赖故障、资源耗尽、配置漂移、版本不兼容、背压与级联放大；涉及持久状态时检查提交、恢复和幂等不变量。
4. 用隔离重放、最小请求、受控依赖失败和容量测试验证候选原因；不擅自重启服务、清除数据或改变安全策略。
5. 输出服务依赖及失败路径、证据、影响范围、可回滚缓解建议和端到端回归判据。

## Linux 应用兼容增量

涉及 LAC 时，沿应用视图到原生文件/网络/图形后端追踪对象和错误，区分 FDtable/OFD、连接/会话、运行时代际和数据状态；对退出、排空及恢复保留原键与当前授权。
