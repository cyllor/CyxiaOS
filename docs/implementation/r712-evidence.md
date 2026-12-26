# R7.12 直接依赖与宿主证据登记

在仓库根目录离线运行。采集使用新目录，原始回执保留在该目录的 `wp/` 下。省略 `--wp` 会执行全部工作包的宿主测试。只生成索引时不执行测试。

```sh
mkdir -p artifacts
python3 -B tools/r712_evidence.py > artifacts/r712-source-index.json
python3 -B tools/r712_evidence.py --run artifacts/r712-example --wp R6-F15-D1
python3 -B tools/r712_evidence.py --replay artifacts/r712-example
python3 -B -m unittest tests.host.test_r712_evidence
```

## 从消费边检查证据

1. 在 `registry.json` 的 `priority` 读取 M0/M1 普通 CPU 参考配置。这里只声明 CPU 为真，选中 41 个切片，8 个切片条件未知。242 条依赖在该配置下适用，另有 4 条消费边待核实。实际条件和责任方的排除依据仍由 R7.12 条件解释器核对。
2. 在 `slices[消费方].contracts` 按 `slice` 查提供方。每条边保留角色、适用条件、义务、责任方、来源工作包与出口状态。查 `slices[提供方].site` 可定位 [41 个优先切片的调用点](r712-priority-sites.csv)、文件摘要和局限。其余切片以 `priority_reason`、`scope`、`owner` 和 `selection` 说明范围，空入口不等于已排除。
3. 用 `if_selected` 查看直接用例入选时涉及的接口。空列表不引入额外依赖。比如 F02-D1.1 使用原生子任务创建入口，不能用该工作包的选配图执行测试替代。按接口 ID 查 [89 个源码线索](r712-interface-evidence.csv) 和 `interfaces` 中的 267 条原始正常、异常及并发断言。逻辑 schema 修订仅标识设计原件，正式 Judge 修订保持为空。
4. 在 `packages` 核对工作包入口、测试文件、测试名和构建特性。只有已核验的本地执行且具名测试函数自身包含登记调用时才记入 `observation.json` 的 `observed_callers`。辅助函数、同包其他测试、导入日志均不据此获得调用证明。原始日志和退出码以 `wp/receipts.json` 和同目录日志复核。

## 证据边界

`build.json` 记录宿主、解释器、所选命令，Rust 运行还记录工具链版本及部分构建变量摘要。登记采用原工作包的提交、树、工作区源码摘要、测试与清单摘要。采集期间保持源码稳定，重放需同一源码和宿主工具环境。重放重新计算登记、计划、日志与结果，拒绝输入变化、冒用导入日志或篡改结论。整个目录缺少独立可信签发，不能仅凭自洽摘要证明生产者身份。

Rust 核对限定到去除注释和字面量的指定函数体，Python 工具核对顶层函数及其语法树。源码范围沿用运行路径、选配、测试和局部实现四类线索。静态检查不能证明接收者类型、条件编译生效、分支实际执行或语义等价。宿主回执缺少目标镜像构建、运行配置、逐请求授权与回收、完整时序及正式判据。所有正式绑定和出口保留 `UNBOUND`、`NOT_RUN`。RT 对应关系仅供检索，旧版本限定项不自动迁移。
