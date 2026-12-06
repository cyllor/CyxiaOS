---
name: cyx-service-architecture
description: "Design native system services, dependency graphs, supervision, lifecycle and failure contracts."
---

# 系统服务架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 建立服务目录、职责与依赖图；区分内核机制、执行子系统、系统服务和外部客户端。
2. 定义注册/发现、启动、就绪、停止、重启、升级与资源生命周期，避免无界重试、依赖环与级联故障。
3. 定义 IPC/调用权限、限流、取消、版本兼容和服务不可用时的确定性行为；各服务同等架构地位接入 AI。
4. 比较服务组织与故障隔离方案，确定服务级验收和依赖故障演练。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/ICD.md`
- `references/templates/AVP.md`

## Linux 应用兼容增量

涉及 LAC 时，区分原生服务与 Linux 应用视图，列文件/网络/设备/图形后端能力、认证与会话边界；为兼容任务、运行时代际和未决完成定义启动、排空、退出及恢复责任；将相关设计、直接依赖和阶段退出判据写入适用模板，未批准选择保持 Proposed。
