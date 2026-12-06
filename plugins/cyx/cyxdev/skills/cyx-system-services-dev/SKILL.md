---
name: cyx-system-services-dev
description: "Use when implementing CyxiaOS native system services, resource managers, service lifecycle, IPC interfaces, scheduling integration, filesystem, networking, or device I/O."
---

# 系统服务开发

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 读取服务契约、启动依赖、生命周期、调用者和权限模型；定义资源配额、所有权、取消、超时、错误与恢复。保持各内核机制、资源执行子系统及系统服务同等 AI 接入地位。
2. 定义原生 IPC/协议接口、参数/消息验证、版本兼容、背压与可观测指标；把策略与执行解耦，在服务热路径只采用已验证的策略。
3. 实现最小服务与资源管理路径，验证并发、生命周期及异常回收；对持久状态定义更新原子性、崩溃恢复和迁移/回滚条件。
4. 运行契约、集成、故障注入、资源预算和负载测试；报告依赖、服务行为、隔离、可恢复性及未经确认的资源策略。

## Linux 应用兼容增量

涉及 LAC 时，按原生对象后端实现文件、网络、设备和图形的适用语义；保持页/文件总账唯一权威。实现 FDtable/OFD、SCM 在途所有权、持久失败语义、会话和当前授权边界；OFF 下新应用业务与既有完成恢复持续。
