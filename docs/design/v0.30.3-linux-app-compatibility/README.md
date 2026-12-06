# V0.30.3 Linux 应用兼容增量设计

本目录将 Linux 应用兼容提案及其历史审计作为**独立增量**同步到仓库。当前提案修订为 **0.2，Proposed**；所有新增兼容运行验证为 **NOT_RUN**。基线提交为 `82081bf009310850100be8c6bddaa1b64631dc67`。

本方案的正式目标是在同 ISA 的原生 CyxiaOS 上，通过独立 Linux 用户 ABI 前端、固定运行时和原生资源后端执行指定的未经修改 Linux 二进制。现阶段交付的是设计与验证计划；尚没有新增兼容实现或目标应用运行证明。

## 文档与身份

| 文件 | 用途及效力 |
| --- | --- |
| [CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md) | 当前修订 0.2；包含阶段计划整改、测试组及候选应用矩阵 |
| [CyxiaOS-V0.30.3-Linux-App-Compatibility-CyxAudit.md](CyxiaOS-V0.30.3-Linux-App-Compatibility-CyxAudit.md) | 原审计 1.0 的仓库展示副本；审计对象仍为提案 0.1，来源链接可移植 |
| [REVISION_NOTES.md](REVISION_NOTES.md) | 0.1 → 0.2 变更对照、LAC-AUD-001 关闭候选和待复核边界 |
| [verification_plan.json](verification_plan.json) | 10 个需求、19 个测试组、7 个阶段、5 个候选 Profile 及条件用途的设计级映射；不是机器 TestRegistry |
| [manifest.json](manifest.json) | 当前文件摘要、原始来源身份、审计对象绑定、版本与状态清单 |
| [SHA256SUMS.txt](SHA256SUMS.txt) | 全部交付文件和 manifest 的散列；不含自身，避免递归自散列 |
| [history/README.md](history/README.md) | 原始提案/审计的逐字节保留规则与来源摘要 |

当前文件的 SHA256 和字节数以 manifest 中的 `files` 为准。`manifest.json` 不将自身或 `SHA256SUMS.txt` 放入 `files`；外层校验清单绑定 manifest。原始来源固定为：

| 原始对象 | 修订/版本 | SHA256 |
| --- | --- | --- |
| [history/proposal-r0.1.md](history/proposal-r0.1.md) | 提案 0.1 | `39494e95309bc2d34c8f7745efe0993c4eda13214430521ac6bb9d8402e6cf8e` |
| [history/cyxaudit-r0.1.md](history/cyxaudit-r0.1.md) | 审计报告 1.0，审查提案 0.1 | `e63084069dc4e1d67c239297ad9069f3a7335b1d02433eff34cbf58b6fb7198a` |

## 审计整改和当前门槛

历史审计只有一个已确认发现：P2 `LAC-AUD-001`，实现前冻结条件提前消费实现后运行证据。修订 0.2 在 §13.2、§15、§17.3、§19.2 拆分当前切片的设计/输入准入与阶段退出/能力启用证明；静态整改登记为 `STATIC_CLOSURE_CANDIDATE`，`closure_review=PENDING`，不将原报告重新绑定为已审 0.2。

L0 按当前切片冻结来源、直接依赖、有限试验配置、测量方法和预登记阈值，必要时按 F15 §12 开展隔离原型。L1 退出产生迁移后的冷 OFF、多核、迁核、预算拒绝和回收证据；L2 产生进程/VM/文件证据；L3 产生原始动态 CLI 与适用升级/回退证据；L4/L5/L6 按实际网络、桌面和扩展能力另取证。网络 T14 和图形 T15 不作为无对应能力的早期切片前提。V01–V05 为补证建议和具体子场景，仍未运行，不转为新增已确认缺陷。

继承的统一 CPU 调度、控制面可选接入方向保持 Accepted；新提案与 ADR 保持 Proposed。AI 仅建议，原生对象保留最终权威；冷 OFF 必须同时支持合法新业务及已受理旧义务的查询、完成、回收与恢复。固定专用控制 CPU 的旧规则不重新生效。

正式门保持 G0 `REVIEW_PENDING`、G1 `NOT_READY`，G2/G3/G4-QEMU/G5-ARCH 和正式 `MODEL_CHECK` 均为 `NOT_RUN`。文档 CI、宿主辅助检查、参考 Linux、隔离原型、正式模型、QEMU 与实体证据分别记账；任何文档散列或映射检查都不能提升运行门。

## 复现静态检查

在仓库根目录执行，使用 Python 3.10+ 标准库：

```sh
python3 -B tools/verify_linux_app_compatibility.py --self-test
```

该命令核对文件摘要、历史审计对象、状态、阶段依赖、条件用途和需求/测试引用，并执行校验器的拒绝反例。它不运行 LA-T01–T19：计划中这些组的 `command=null`、`command_status=NOT_IMPLEMENTED`、`execution_status=NOT_RUN`。在实际命令、冻结输入、目标构建、环境和独立判定器绑定前，不能运行或宣称相应兼容验收。

本轮静态检查的实际命令、退出状态与局限见[同步与复现记录](../../implementation/v0303-linux-compatibility-sync.md)。[现有准备检查 CI](../../../.github/workflows/v0303-preparation.yml) 分别保留既有准备验证和本目录静态核验。

## 与原有基线的关系

[V0.30.3 完整设计](../v0.30.3/README_设计文档索引.md)与[G1 契约与验证准备](../v0.30.3-g1-preparation/README_G1准备索引.md)按原字节保留。本目录不改旧 155 份完整设计文件、66 份 G1 准备文件，也不改变软件 `VERSION`、原生 syscall、旧 wire/media、机器 TestRegistry 或既有运行结论。F02–F05 等范围扩展通过当前提案 §18 显式登记，等待对应规范所有者按直接依赖冻结。

[设计总导航](../README.md) · [文档总导航](../../README.md)
