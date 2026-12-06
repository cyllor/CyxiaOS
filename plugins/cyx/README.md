# CyxiaOS 专业技能源

本目录维护六个 cyx 插件的完整源码，源版本统一为 **1.2.1**，共 80 个 skills。各插件保留自己的名称、入口、专业范围、模板与引用；`cyxiadep` 的显示名称是 **CyxOpt**，二者是同一插件。

| 插件目录 | 用途 |
| --- | --- |
| [cyxarch](cyxarch/README.md) | 总体与专业架构设计、接口、演进和治理 |
| [cyxaudit](cyxaudit/README.md) | 独立架构审核、需求追溯和证据审查 |
| [cyxdev](cyxdev/README.md) | 原生内核、系统服务、构建、测试与版本开发 |
| [cyxreview](cyxreview/README.md) | 代码、正确性、并发、安全、性能和测试审核 |
| [cyxdiag](cyxdiag/README.md) | 复现、故障定位、根因、观测与回归诊断 |
| [cyxiadep / CyxOpt](cyxiadep/README.md) | 算法设计、资源机制、形式化与性能工程 |

## 本版口径

用户已确认 V0.30.3 延续 R2/R3 的 **统一 CPU 调度、控制面可选接入**。它替代旧 skills 中固定一个专用控制核的要求；CPU0、单核配置或控制面未装载，不能仅凭这些条件判为违规。调度位置不授予角色权限，隔离须由权限、地址空间、真实来源门、生命周期与预算约束支持。

以下要求持续保留：正式成员原生运行 CyxiaOS；运营大脑与安全大脑相互隔离且仅提供建议；各机制、资源子系统和服务具有同等架构地位；业务热路径不等待模型。OFF 须保留本地必要规则、合法新业务与旧义务处理。

设计依据见 [V0.30.3 索引](../../docs/design/v0.30.3/README_设计文档索引.md)；接口与证明状态见 [G1 准备包](../../docs/design/v0.30.3-g1-preparation/README_G1准备索引.md)。本次快照仍为 G0 `REVIEW_PENDING`、G1 `NOT_READY`、正式 `MODEL_CHECK NOT_RUN`。版本刷新与辅助检查成功均不批准这些工程门。

## 主包 Linux 应用兼容专章

本版统一读取 V0.30.3 的 SAD-00、相关分册与 [Linux 应用兼容专章](../../docs/design/v0.30.3/04_Linux应用兼容/README.md)。主包整合修订为 `linux-app-integration-r1`，专章修订 0.3；索引通过 `design_integration` 绑定主包清单与合入记录，通过 `linux_app_compatibility` 绑定专章清单。原独立包及 0.2 原件保留历史追溯。候选路线为同 ISA 用户态 ABI 前端、固定运行时、原生唯一权威；Proposed 与新增运行 NOT_RUN 保持，不宣称 V0.30.3 已完整兼容 Linux。

- 按受保护进程属性选择 ABI，覆盖 `0x40`/`0x50` 冲突，保护原生调用与旧 wire；原始二进制、Linux 重新构建、源码移植分别记账。
- 实现准入冻结当前切片直接依赖，有限隔离原型与阶段退出/能力启用证明分开；兼容 L0–L6 与主线集成 L1/L2/L3 分开，不自动扩大生产派工或既有验收分母。原 0.2 定点复审的关闭建议不自动成为 0.3 复核通过或 LAC-AUD-001 正式关闭，也不把 V01–V05 补证场景定性为已证实缺陷。
- 六个入口各自提供 `references/linux-app-compatibility.md`；80 个技能各自携带紧凑基线，专业步骤和审核清单按职责补充，无跨插件运行依赖。
- 支持结论绑定构建、Profile/包、平台和完整工作流；静态检查、宿主/模型、QEMU 与实体结果分别记录，历史 PASS 不继承。

## 维护与验证

- [index.json](index.json) 记录各插件根路径、版本与 skill 数量；不保存部署账户、连接凭据或插件后台身份。
- 每个 `skills/<name>/SKILL.md` 直接引用自己的 `references/architecture-baseline.md`；各安装包独立携带所需资料，不依赖另一个插件是否安装。
- 修改当前基线时同时检查专业 SKILL、frontmatter 描述、审核清单和模板。保留历史设计的版本语义，不在整个仓库替换旧核编号或历史验收结论。
- 在仓库根执行 `python3 -B tools/verify_v0303_sync.py --help`，按该工具说明核对同步资料、插件结构与基线。持续检查入口为 [V0.30.3 preparation CI](../../.github/workflows/v0303-preparation.yml)。
- 插件更新时以各目录为包根，保留 `.codex-plugin/plugin.json` 的既有名称与展示元数据，并使用当前发布版本作并发保护。代码源更新与插件发布分别验证；本目录本身不声明某次远端发布已完成。

资料规则检查只能发现结构与指定口径回归，不能替代架构判断、真实执行或正式验收。
