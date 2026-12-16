# V0.30.3 Linux 应用兼容设计、CI 与 cyx skills 同步

日期：2026-12-06。本次源基线为 `82081bf009310850100be8c6bddaa1b64631dc67`。此次同步范围为设计、验证计划、资料检查与技能内容；没有新增 Linux 兼容内核实现。

## 同步内容

| 入口 | 内容 |
| --- | --- |
| [兼容增量](../archive/design/README.md#member-946933100e89) | 主提案修订 0.2、0.1 历史原件与审计、修订说明、manifest、验证计划和散列清单 |
| [验证计划](../archive/design/README.md#member-4c6b5c57ea52) | 10 项需求、19 个 LA-T 验收组、L0–L6、Profile 与 V01–V05 补证场景；当前运行 NOT_RUN |
| [任务刷新口径](v0303-linux-compatibility-task-refresh.md) | 十五项既有持续任务的设计读取、阶段区分、职责关联与状态边界 |
| [cyx 插件源](../../plugins/cyx/README.md) | 六包 1.2.0，80 个既有 skills；保留身份、展示信息、模板和既有能力 |
| [准备工作流](../../.github/workflows/v0303-preparation.yml) | 加入兼容包触发和静态检查工件，保留原有准备模型及已有原生工作流 |

旧 V0.30.3 完整设计和 G1 准备原件保持字节不变。软件 VERSION、已有 ABI、介质、正式 TestRegistry 与生产派工台账未因这次同步升级。

## 复核意见的处理

修订 0.1 的 LAC-AUD-001 指出实现前冻结与后续运行产证互相依赖。修订 0.2 将当前切片的设计／输入冻结与阶段退出／能力启用证明分开；有限原型、预登记阈值和新 Profile 校准按 F15 规则执行。原审计固定对象为 0.1，修订及复审状态见增量目录的记录。

V01 close 错误与 FD 复用、V02 CLONE_FILES/exec、V03 SCM_RIGHTS 引用环、V04 当前授权／映射撤权、V05 已撤销旧 runtime 回退，均作为具体补证场景；没有转成已证实漏洞或运行通过。

[独立定点静态复审](v0303-linux-compatibility-recheck.md)已逐项核对原四条关闭判据，建议关闭 LAC-AUD-001 的文档／计划问题。被审提案 0.2 的 SHA256 为 `dead27a062f90add8404f22fd240287477f0026c22edeb021fd347d4d35d7abd`。该意见不代行规范所有者的关闭登记；包内保留原 `STATIC_CLOSURE_CANDIDATE / PENDING` 输入状态及历史审计，不修改 ADR 或工程门。

入库时对四个原件／审核绑定 Markdown 文件设置精确的空白规则，保留原有双空格换行和已绑定的末尾字节；其他源码、技能和文档继续接受通常空白检查。

## CI 复现

在仓库根目录运行：

```sh
python3 -B tools/verify_linux_app_compatibility.py --self-test --output artifacts/v0303-preparation/linux-app-compatibility.json
python3 -B tools/verify_v0303_sync.py --self-test --output artifacts/v0303-preparation/sync-check.json
work=$(mktemp -d "${TMPDIR:?}/design.XXXXXXXX")
python3 -B tools/design_archive.py --extract "$work/history"
prep="$work/history/docs/design/v0.30.3-g1-preparation"
python3 -B "$prep/tools/run_all.py" --output results/ci-lac-recheck-02
python3 -B tools/verify_v0303_sync.py --run-summary "$prep/results/ci-lac-recheck-02/run_summary.json" --output artifacts/v0303-preparation/fresh-result-check.json
```

准备包输出目录必须新建或为空；复跑时换用未使用的名称，不能覆盖历史 delivery_run。校验器验证包身份、引用、显式状态、需求／测试映射和阶段依赖等结构条件；它不能证明正文所有语义正确，更不能代替应用、内核、模型独立证明或实体运行。

## 本轮实际核对

本轮实际运行环境为 Python 3.12.16，以下检查均正常退出：

| 检查 | 实际结果 |
| --- | --- |
| 新 LAC 校验器 | 27 项结构正反例符合预期；3 项实际 CLI 负例均退出 1，分别拒绝审计对象错绑、旧测试 PASS 注入和阶段循环 |
| 既有同步校验器 | 原有 17 项正反例符合预期 |
| 既有准备模型重跑 | 6 个有限模型，23,376 个可达状态、335,019 条转换边；16 个故意错误变异被捕获 |
| 既有准备资料控制 | 28 个夹具及 3 个实际 CLI 拒绝用例符合预期 |
| 原件保真 | 原完整设计 155 份与 G1 准备 66 份，共 221 份原文件，与源提交逐字节一致 |
| 插件结构 | 6 包 1.2.0、80 个 skills、258 条直接引用；80 份 frontmatter 校验通过，114 份模板／agent 元数据保持原样 |
| 独立技能情境复核 | 正确区分单核／CPU0／OFF、方案缺未来证据、阶段循环和跨来源类型 PASS 推导；未将待验证回退风险直接定为已发生漏洞 |
| 工作流结构 | 保留原六步骤，增加一个 LAC 静态检查步骤；固定 actions SHA、contents 只读和 checkout 不保留凭据均保持 |

实际输出位于 `artifacts/v0303-preparation/linux-compatibility-static-check.json`、`artifacts/v0303-preparation/sync-check.json` 和准备包 `results/ci-lac-sync-local-01/`。本轮有限模型运行摘要 SHA256 为 `d885d64ce1dc7692d911bbdd15cb0e2f56d4336622003312decc7c4be520a2ed`。复现命令采用新的输出目录，不覆盖这些记录。

新 CLI 负例会在临时包中重新绑定变异计划的散列，确认拒绝来自相应语义字段／依赖规则，而非只被散列不符挡住。检查仍限于显式资料结构，不证明全部正文语义或运行行为。本记录不将尚未执行的 GitHub Actions、自动任务后续运行、Linux 应用、QEMU 或实体测试写为通过。

独立代码复核发现并复现了一个产证映射漏报：从 LA-T19 的生产阶段中删除 L6 后，L6 的原生退出条件仍可误用祖先 L3 的声明。已增加原生运行条件的本阶段产证者检查与精确反例；RED 复现、GREEN 拒绝和独立定点复核均已完成。一般前置阶段／Profile 依赖仍可消费合法祖先证据。最终校验器 SHA256 为 `26429bb49ebd5ca72d329c36d11a99b7a2318e8384060d60d6c9f1a5303caf36`；本次修复没有改动计划文件或重跑无关模型。

六包发布前已读取当前插件源码，核对本次修改的 180 个既有文件与上述 Git 基线逐字节一致。已采用当前 release 并发保护完成六包 1.2.0 更新，随后回读本次全部 186 个发布文件，均与仓库当前字节一致；原有文件集、私有受众、身份和未修改资源保持。插件源更新、已安装插件更新和运行验证分别确认。

## 状态与边界

统一 CPU 调度、控制面可选接入延续用户确认；两脑隔离且仅建议，原生授权和资源所有者保持唯一权威，OFF 保留合法新业务与旧义务。Linux 兼容提案及 LA-ADR 保持 Proposed，新能力与应用运行仍为 NOT_RUN。

G0 REVIEW_PENDING、G1 NOT_READY，以及正式 MODEL_CHECK 和原生运行状态保持原设计快照。资料检查、有限模型或技能刷新不自动推进这些门。

本轮沿用现有文档同步分支与 PR，不替代既有生产主线或正式目标分支。持续任务只更新设计依据和关联要求，原计划、启用状态、职责及写入权限保留；已在途实例是否采用新指令须以其实际运行记录判断。
