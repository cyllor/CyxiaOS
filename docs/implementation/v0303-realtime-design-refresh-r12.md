# V0.30.3 实时设计 R1.2 刷新与同步

日期：2026-12-12（Asia/Shanghai）。目标分支：`work/v0302-unified-cpu-refactor`。本次文档输入提交：`ea23e84021a18737b76373f2b07a4e683d9dab58`。

## 变更目的

R1.1 的基础实时模型采用单作业并行度 1。R1.2 将这一约束明确限定为 `SERIAL_V1` 配置，并为需要单作业多核加速的负载加入 `PARALLEL_DAG_V1` 扩展合同。两类合同继续使用 F02 唯一派发与 F12 唯一账本；最大并行度、未完成作业数、CPU 完成、设备工作流完成和资源退休分别约束。

## 同步内容

[当前设计入口](../design/v0.30.3-realtime/README.md)已切到 [R1.2](../design/v0.30.3-realtime/r1.2/README.md)。主设计、10 项 ADR、并行合同、两类候选 Profile、66 个 case 和独立证据计划同步更新。RT-R21–28 与 RT-T51–66 覆盖本次新增范围；原 R1.1 的六项修订继续继承。

新增合同覆盖图的有限上界、并行供给时序、父预算与子租约、待入核票据/运行集合的停止、结果发布和跨 Profile 共同准入。`RT-PAR0–3` 将有界原型、组合与平台证据、指定配置严格声明分阶段推进；对当前切片没有依赖的 Linux、浏览器或未来硬件工作不成为原型前置门。

[R1.2 刷新记录](../design/v0.30.3-realtime/refresh_record_R1_2.json)登记本次范围、计数和历史保持规则。[原 R1.1 首次同步记录](../design/v0.30.3-realtime/sync_record.json)及对应实施说明继续描述其原阶段，不改写为 R1.2 的完成记录。

## 来源和保留范围

原源码分析输入仍为 `b45cf85c8d79dab7247d9f9ac6194d29b5344e22`。R1.2 [来源表](../design/v0.30.3-realtime/r1.2/source_evidence.json)对原 12 个源码/规范 Git blob 在文档输入提交处重新核对，身份一致。

原 `r1.1/` 的 23 份文件与 `docs/design/v0.30.3/` 主包 192 份文件保持原字节。新目录独立登记清单，不改变旧 Word、合订本、既有代码/机器编码、正式 TestRegistry、软件 VERSION 或 CI 工作流。三处导航更新，`.gitattributes` 的新增规则仅保留 R1.2 文本和 CSV 的字节身份。

## 核验方法

- 原有同步检查：`python3 -B tools/verify_v0303_sync.py --output /tmp/v0303-realtime-r12-baseline-check.json`。
- 新增目录的 JSON/CSV 解析、需求与用例覆盖、独立证据 ID/阶段/范围、候选参数的 JSON 指针与 UNBOUND 登记、相对链接和全部运行状态另行核对。
- 在实时增补根目录和 `r1.2/` 分别执行 `sha256sum -c SHA256SUMS.txt`；完整枚举清单只排除自身和对应校验文件。
- 提交前核对暂存 Git blob 与交付字节一致，并与输入提交比较全部历史保持对象；运行 `git diff --cached --check`。

实际静态核验结果保存在 [artifact_validation.json](../design/v0.30.3-realtime/r1.2/artifact_validation.json)，定点设计复核范围见 [design_review.md](../design/v0.30.3-realtime/r1.2/design_review.md)。文件清单不证明时延上界，文档复核不替代实现与运行验收。

## 状态与后续消费

当前设计 `Proposed`、候选 Profile `NOT_ACTIVE`、产品 case 与独立证据义务 `NOT_RUN`。实施时先冻结所选切片依赖的真实配置与判定器；严格支持按同一平台/构建/图/工作流/分析器身份消费相应证据。后续变更重新核对影响范围，不能把串行证明、理想数学示例或旧版本结果继承为并行实时支持。

纳入提交由本文件的 Git 历史识别，不在内容中嵌入自身提交号。远端发布时比较完整 Git tree，确保接口发布不改变已核验的文件内容。
