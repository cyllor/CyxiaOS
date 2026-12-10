# 进程 VM 实施与验证交付

最终有界进程 VM 的标准 release AArch64 QEMU 严格运行通过。默认核心878项、Linux特性安全测试570项、宿主测试入口91项通过；不同配置和抽取测试的计数存在重复，不能相加。

`validation.json` 是本目录的最终索引，记录当前通过结果、源文件绑定、保护合同、历史失败及验证边界。`archive-files.json` 记录压缩包各项的原始路径、字节数和 SHA256。

## 压缩包内容

- `source/changes.patch`：基于 `bba1b224fa0d241b567e97601d2aa2396d1e9e77` 的完整实现、测试、CI与说明变更，共47个文件；不包含本证据目录自身。
- `source/changed-inputs.json`：补丁涉及文件的完整摘要。
- `binary/kernel.elf`：本轮已通过严格判据的标准 release 镜像，使用 PUBLIC 测试签名输入。
- `report/implementation.md` 与 `report/validation.json`：完整实施说明及验证结果。
- `raw/final-validation02/`：冻结源码的最终核心、宿主、格式、浏览器布局和关闭Linux构建记录。
- `raw/native_release02/`：最终镜像的构建收据、静态符号核验、严格运行、受保护报告与只读预算轨迹。
- 其余 `raw/` 子目录：开发过程中的失败、旧镜像对照、合同和旧key问题的 RED/GREEN 证据；均保留原字节。

## 补丁复核

在上述基线的干净工作树中，解压后先检查再应用：

```bash
git apply --check source/changes.patch
git apply source/changes.patch
```

这是工作树补丁交付。分支名为 `work/process-vm-completion-20261209`；基线提交号不包含本轮尚未提交的变更。

## 证据边界

原生通过来自 CPU2 上的扩展fixture：27次SVC、20个VM请求、13次缺页陷入、8次Pending续入、退出码0，退役后VM活页与reservation均为0。CPU0/CPU3迁移历史、精确远端ACK与拒绝路径另有生产源码宿主测试；此fixture不构成完整迁核压力或物理硬件验证。

停止后预算轨迹尚未封存，只作为诊断使用。旧开发profile的预算拒绝、初版BBM超出4KiB合同，以及宿主磁盘空间耗尽记录都未被最终通过结果覆盖或删除。正式工程门、完整Chromium readiness及执行/JIT授权没有因本次有界fixture自动升级。

本目录直接展示的日志和串口文本仅去除了文件末尾多余空行；压缩包中的原始日志、串口二进制和收据保持原字节。原始记录中的绝对路径表示执行当时的位置，复现时以收据中的输入摘要和仓库锁定工具为准。
