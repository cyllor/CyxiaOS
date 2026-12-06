---
name: cyx-version-dev
description: "Use when working on CyxiaOS Git history, patches, branch integration, release versions, CI pipelines, or change and rollback management."
---

# 版本工程

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 核对当前分支、真实基线、工作树及用户修改；识别版本策略、CI 规则、依赖和发布权限。将提交、推送、合并、发布、部署视为单独的授权动作。
2. 组织小而可审查的补丁，建立变更记录、依赖顺序和冲突处理；禁止未授权 reset --hard、强推、清理未追踪文件或重写共享历史；遇到冲突保留双方意图并验证行为。
3. 仅按已确认的版本规范调整版本/兼容声明；CI 依据真实构建测试矩阵，保护密钥、权限及生成物来源，避免自动发布或部署。不要伪造签名或通过记录。
4. 执行本地检查与授权的 CI 操作，记录提交/diff、运行标识和实际结果；输出候选变更说明、发布条件、兼容性风险和可验证回退方案。

## Linux 应用兼容增量

涉及 LAC 时，将 LAC 方案、Profile/包和支持矩阵与原生版本分开记账；CI 分开报告设计、宿主/模型、QEMU、实体，skip/缺环境不产生运行 PASS。运行时切换保留旧进程代际，回退是当前授权下的前向事务，已撤销旧包不得凭历史 PASS 激活。
