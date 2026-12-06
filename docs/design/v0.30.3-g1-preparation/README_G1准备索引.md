# CyxiaOS V0.30.3 契约与验证准备包

日期：2026-12-06。方向：统一CPU调度、控制面可选接入（Accepted）。本包新增契约Proposed；正式G0 REVIEW_PENDING、G1 NOT_READY、原生运行NOT_RUN。

## 阅读入口

- [完整准备文档（Markdown）](CyxiaOS-V0.30.3_G1契约与验证准备.md)
- [完整准备文档（Word）](CyxiaOS-V0.30.3_G1契约与验证准备.docx)
- [实际运行结果与复现命令](运行结果与复现.md)
- [九个接口族冻结登记](contracts/freeze_register.json)
- [十四个部署参数候选](contracts/profile_candidate.json)
- [本次总入口真实结果](results/delivery_run/run_summary.json)
- [原V0.30.3完整设计包](baseline/CyxiaOS-V0.30.3_设计文档包.zip)

本次实际运行6个有限抽象模型，检查23,376个可达状态、335,019条边，16个故意错误变异均被捕捉；28个校验器正反例及3个CLI拒绝用例符合预期。具体边界、轨迹和限制在文档与结果JSON中逐项记录。这些是辅助设计证据，不能替代正式MODEL_CHECK、QEMU或实体证明。

## 一键复现

在解压包中运行 `python3 tools/run_all.py`，使用Python 3.10+标准库。默认创建results/reproduced；目录已存在且非空时选择新的 `--output results/recheck-02`。输出必须位于包内新/空子目录，避免覆盖原始证据。

## 目录

| 目录 | 内容 |
| --- | --- |
| baseline | 上一轮完整设计包原字节副本 |
| contracts | 九族冻结清单、原199+新增8目录、计划记录、28个校验器夹具、辅助记录模板、部署参数候选 |
| models | 三个核心和三个安全模型的两个可执行脚本 |
| tools | 总入口、准备资料校验器、CLI拒绝用例 |
| results/delivery_run | 本次实际运行结果、原始输出、记录绑定与命令日志 |
| documents | 分项契约、来源映射和交叉复核记录 |
| source_snapshot | 固定提交的14个相关源码/工具文件与Git blob核验清单 |

72个OPEN核对项是九族乘八个冻结维度；14个部署参数为null/UNBOUND，需真实平台/profile输入。源码快照只支持所列接线观察，不是全部代码审计。原设计包中历史运行记录仍属于其原提交；本包未将其提升为V0.30.3运行结果。

辅助记录模板中的占位值不可作为证据提交；本次真实记录位于results/delivery_run/preparation_records.json。文件身份以SHA256SUMS.txt为准，当前文档及Word检查见交付复核记录.md。
