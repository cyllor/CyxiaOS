# V0.30.3 设计、cyx skills 与准备检查同步

日期：2026-12-06。设计来源提交：`b06c713e544daf81187bd61d62436b00780cc599`。本记录区分已交付资料、原准备包中的运行证据和同步到仓库后新执行的检查。

## 同步范围

| 路径 | 内容与维护边界 |
| --- | --- |
| [完整设计](../archive/design/README.md#member-8cf8576d2dc3) | 155 个原文件，包含 SAD-00、F01–F15、Word/Markdown、审核、契约、来源映射与校验清单；与已交付完整目录逐文件保持字节一致。 |
| [G1 准备包](../archive/design/README.md#member-2a81c2cfac01) | 66 个原文件，包含候选契约、两个脚本中的六个有限模型、校验器、实际交付运行记录、源码快照及嵌入的原设计 ZIP；内部路径和清单保持原样。 |
| [cyx 插件源](../../plugins/cyx/) | 本轮刷新插件源的位置；插件身份、专业技能与共用参考资料随源版本维护。具体更新内容和发布状态以该目录的说明及本轮真实发布结果为准。 |
| [准备检查 CI](../../.github/workflows/v0303-preparation.yml) | 仓库级文档、技能与准备证据检查入口；只按实际运行输出判断本次结果。 |

原 `docs/design/v0.30.2/`、`docs/design/v0.30.2-attachment-r3-cdcf/` 及历史冻结件现按原路径保存在[设计归档](../archive/design/README.md)内。根 README 与文档导航增加 V0.30.3 入口；旧 V0.20、V0.19 等带版本的实现说明不做全文替换。

本次工作没有把 `VERSION` 改成设计版号；同步时实际值仍为 `0.20.0-dev`。文档和 skills 刷新不等于业务代码已实现 V0.30.3，也不改变旧 ABI、介质或机器测试目录。

## 架构口径

当前会话已确认统一 CPU 调度、控制面可选接入。所有合格 CPU 可承载业务；角色身份、地址空间、权限及资源账户独立于调度位置。可选控制面关闭时，本地必要职责和新的合法业务继续，旧义务仍可查询、完成与退休。双脑保持独立建议通道，本地底座持有最终确定性裁决与执行权。

旧 skills 或历史记忆中的固定一个专用控制核约束不再作为本版现行约束。历史版本记录仍按其原适用范围保存。正式成员原生运行原则、全领域同等架构地位和 AI 无最终授权保持不变。

## 准备检查复现

从仓库根目录运行：

```sh
work=$(mktemp -d "${TMPDIR:?}/design.XXXXXXXX")
python3 -B tools/design_archive.py --extract "$work/history"
prep="$work/history/docs/design/v0.30.3-g1-preparation"
python3 -B "$prep/tools/run_all.py" --output results/reproduced
```

完整 CI 对应命令为：

```sh
python3 -B tools/verify_v0303_sync.py --self-test --output artifacts/v0303-preparation/sync-check.json
work=$(mktemp -d "${TMPDIR:?}/design.XXXXXXXX")
python3 -B tools/design_archive.py --extract "$work/history"
prep="$work/history/docs/design/v0.30.3-g1-preparation"
python3 -B "$prep/tools/run_all.py" --output results/ci-local-sync
python3 -B tools/verify_v0303_sync.py --run-summary "$prep/results/ci-local-sync/run_summary.json" --output artifacts/v0303-preparation/fresh-result-check.json
```

以上 `ci-local-sync` 已用于本轮实际执行，复跑时换用新的 `results/ci-...` 名称。要求 Python 3.10 或更高版本，仅使用标准库。`--output` 相对准备包根目录解析，必须位于包内且为新的或空的子目录。再次运行可使用 `--output results/recheck-02`，不要覆盖 `results/delivery_run/` 原始交付记录。

总入口核对原设计 ZIP、19 份设计来源、14 个选定源码文件、未绑定部署参数和辅助证据记录，再执行模型与校验器负向检查。模型输入与检查器位于同一脚本；它们不是正式独立判定器，也不提供内核执行、内存序、真实硬件或实时性证明。

原交付记录见 [运行摘要](../archive/design/README.md#member-bb2d82e26409)：六模型检查 23,376 个可达状态、335,019 条转换边，捕捉 16 个故意错误变异；28 个校验器正反例和 3 个实际 CLI 拒绝用例符合预期。这些数字属于原包中已执行的辅助检查。本轮仓库路径下的新检查结果应另行记录，不复用旧结果冒充重跑成功。

## 本轮同步与检查状态

- 完整设计与 G1 准备目录已复制，逐文件字节及导航核对另附本轮同步记录。
- 仓库级准备检查已在同步后的真实路径执行：17 个资料规则正反例符合预期，6 个插件均为 1.1.0，80 个 skills 与 252 个直接引用有效，203 个设计链接和 30 个本轮导航链接可解析。
- 本轮从仓库路径重新运行了六个有限模型：23,376 个可达状态、335,019 条转换边、16 个故意错误变异；28 个资料校验夹具和 3 个 CLI 拒绝用例符合预期。新输出为 `results/ci-local-sync/`，并用同步校验器复查；正式状态保持原值。
- 三个独立技能场景复核覆盖单核 CPU0 且 AI 未装载、有限模型 PASS 冒用正式冻结、双脑代际与共核权限边界；均未观察到旧政策回归。它们属于有限范围的指令行为检查。
- GitHub Actions 远程结果按对应提交的实际工作流记录判定；本记录不把本地结果写作远程 PASS。
- G0 `REVIEW_PENDING`，G1 `NOT_READY`；正式 `MODEL_CHECK` 及 G2/G3/G4-QEMU/G5-ARCH 为 `NOT_RUN`。
- 本轮未执行原生内核、QEMU 或实体平台验收。

九族的 72 项 OPEN 是冻结核对项，14 个部署参数仍需真实平台数据绑定。后续实现和批准应按 [冻结登记](../archive/design/README.md#member-a94a2332b049) 逐项落实，不能由准备脚本的成功退出码代替。

## 字节保真与工作流边界

原样归档中的 `.diff` 空上下文行必须保留单空格前缀，两份已绑定散列的 Markdown 保留原末尾空行。`.gitattributes` 仅对这些明确路径调整相应空白检查，其他源码与技能继续按通常规则核对；原设计和准备包的全部文件仍由散列清单校验。复跑的 `results/ci-*`、`reproduced` 与 `recheck-*` 目录被精确忽略，避免把新的工作流输出误纳入原交付清单。

新工作流仅授予 `contents: read`，checkout 不保留凭据，外部 actions 沿用现有固定提交 SHA。文档、插件、检查器、导航及相关 Git 配置修改均可触发；实际命令与原始输出作为辅助证据上传，现有 V0.30.2 原生工作流保留。
