# V0.30.3 R1 缺口实施：固定证据

日期：2026-12-13（Asia/Shanghai）。本轮代码补齐原 FD/OFD 动态 FILE 保管、临时 signal mask、应用原账只读观察、无损元数据表示、block begin 内部计量边界及独立动态线程 epoll/FILE 用例。**本地两份固定源码各执行三次新鲜签名 QEMU，共六次正式 FAIL，均在 Linux 业务之前结束。R1 整体及 11 个工作包没有因此完成。**

## 入口与来源

- [实施记录](../../v0303-refactoring-r1-gap-closure-20261213.md)：实现、证据层级及未关闭项。
- [validation-report.json](validation-report.json)：机器可读的固定验证记录；初次与后续运行分开。
- [signed-layouts.json](signed-layouts.json)：六份实际签名 ELF 的 metadata/VM 报告及哈希。
- [publication-equivalence.json](publication-equivalence.json)：本地执行提交与 GitHub 等价代码对象的完整 Git tree 对照。
- [初次运行首拒绝复核](initial-source-first-failures.md)、[对应解码](initial-source-first-failures.json)。
- [最终源码首拒绝复核](final-source-first-failures.md)、[对应解码](final-source-first-failures.json)。
- [metered begin 独立复核](metered-begin-review.md)、[CDCF 原驱动来源重绑定](driver-source-rebinding.json)。
- [全仓宿主历史摘要](workspace-host-summary.json)、[artifact-index.json](artifact-index.json)：文件大小、SHA-256 和 Git blob 身份。

实际执行提交如下。发布对象 commit ID 不替换原运行收据的 commit ID。后加文档与证据会形成另一份交付 tree；最终交付的本地/GitHub 完整 tree 对照及最新 head CI 记于 [PR #350](https://github.com/cyllor/CyxiaOS/pull/350)，不在本证据中循环改写。

| 阶段 | 本地实际执行提交 | 完整代码 tree | GitHub 等价代码对象 |
| --- | --- | --- | --- |
| 原 FILE/wait/观察/压缩切片 | `31cfb9aeff675dcb30400105551a9ad4def25192` | `996fc6cf5a8f4239e2ae3bc9f68a9b2f5e0b858e` | `68f103dcd33d20df62c65f4c99fc224a40cd684c` |
| 增补 SDK 存储及 metered begin | `4058232eac5fa1ec9660ffa50003a39c6cf2fde1` | `6df52fb21516a647dc60c41217c2bd986b28e86b` | `984b1da9174cff13395faca9e288fb6336a148a8` |

不可变 R1 设计的 SHA-256 为 `0cdf8d00dba4a591f91b5cd0ee9a4934e8a724948fe0de6f3bb52c69c8d35b45`。原映射的历史 JSON 值及来源保留，新记录追加于 `r1_gap_closure_20261213`；没有把历史记录改成新源码的结果。

## 六次实际原生运行

每个压缩包含原 `summary.json`、实际签名 `kernel.elf`、构建/签名输入、fixture、磁盘、UART、原始 report、失败 trace、判定记录和 driver 日志。归档内路径从 `validation/` 开始，保持原目录名。每次捕获的 3,493 份源码哈希均与其实际执行提交核对一致。SDK/channel 与 native IPC 的输入清单摘要各自保留。

| 原始目录 / 同名 `.tar.xz` | 提交 | Metadata / 524,288 B | 正式结果 | 首个已定位拒绝 |
| --- | --- | ---: | --- | --- |
| `sdk-native-final` | `31cfb9ae` | 550,301 | FAIL；Linux 未开始 | Coordination；旧窗上界 2,136,840 / 2,000,000 ns |
| `dynamic-epoll-final` | `31cfb9ae` | 514,733 | FAIL；Linux 未开始 | Coordination；旧窗上界 2,391,967 / 2,000,000 ns |
| `runtime-epoll-final` | `31cfb9ae` | 513,699 | FAIL；Linux 未开始 | Recovery 8,522,078 / 8,000,000 ns |
| `sdk-native-metered-final` | `4058232e` | 484,765 | FAIL；Linux 未开始 | Coordination；旧窗上界 2,425,912 / 2,000,000 ns |
| `dynamic-epoll-metered-final` | `4058232e` | 514,733 | FAIL；Linux 未开始 | Coordination；旧窗上界 2,041,116 / 2,000,000 ns |
| `runtime-epoll-metered-final` | `4058232e` | 513,699 | FAIL；Linux 未开始 | Coordination；旧窗上界 3,724,011 / 2,000,000 ns |

Metadata 从实际 ELF 的映射 `PT_LOAD` 中读取。旧 SDK 的超额是独立容量阻断；它不是该次更早 Coordination 拒绝的原因。新三份 ELF 已满足原容量上限，但运行在 metadata 准入检查之前结束，因此构建容量结果不等于运行准入 PASS。

最终 dynamic-epoll 捕获到了新增 begin stage 37 的真实拒绝：第三条 READ 尚未进行私有准备，原 owner 继续保管此前两条 READ。该证据证明此门已接线；应用 worker 的 FILE、ONESHOT、共享偏移和 close oracle 仍未执行。

停止后的 dense trace 尚未封口，复算只用于定位首拒绝。callback 耗时包含原 Recovery 结算、供给等待和拒绝返回，不能归成单次 MMIO、timer 或设备成本。没有在相同源码上重试性能失败直到变绿。

## 宿主证据与计数边界

`host-slice-evidence.tar.xz` 保存源提取 harness、日志、receipt、源码冻结清单、布局证明和独立复核。`host-slice-members.json` 与 `native-members.json` 为逐成员大小和 SHA-256 清单。Cargo target、工具链下载缓存及可再生测试执行文件不作为原始证据重复保存；必要的实际布局 ELF 和源码 harness 保留。

历史全仓命令结果为 **3,505 passed / 0 failed / 1 ignored**，269 个结果组。执行期间生产源码保持与 `31cfb9ae` 相同，只提交了动态 fixture 的 FD 分配/oracle 修正。它不代表最终 `4058232e` 全仓重新测试。首次 ENOSPC 编译失败仍保留。

后续 SDK 存储与 driver 源码有各自定向验证：SDK 5 个 wrapper、driver 196 单测＋8 PCI＋3 RNG 集成、20 个 scratch/observer wrapper，以及 276 个绑定/fixture/CDCF 测试通过。新 begin 的 10 个用例包含在 driver 单测总数中；wrapper、Rust 用例、旧全仓及各套件存在重叠，不相加为一个新的全仓数字或 R1 覆盖率。原行为 RED、两个旧 harness 编译失败及其独立修正重跑也都保留。

## 恢复实际源码与验证归档

`validated-source.bundle` 是以 `e4606cf9758e390bee75c2a78a3f30e01fba813f` 为先决提交的增量 Git bundle，保留实际本地实现历史直到 `4058232e`。已有该仓库与先决提交时，先用 `git bundle verify` 验证，再从 bundle 获取到独立本地分支；不要重写当前工作分支。`source-bundle-verify.txt` 保存本次验证输出。

逐文件核验 `artifact-index.json` 后，可在单独目录解开归档。成员路径均为相对路径，不包含 `..`。将其中 `validation/` 恢复到工作区后，原 command 数组、source-inputs、工具二进制哈希、QEMU 上游及补丁哈希、SDK/runtime 锁定输入、实际 kernel/fixture/judge 身份都可从原收据取得。宿主和 QEMU 工具本身仍应按锁定流程重新获取；不能用另一版本的工具替换后沿用原收据。

完整浏览器参数仍为 38 项：9 个候选绑定、29 个未绑定。UNKNOWN 未归零，原预算、容量、判定器、签名边界和正式 G/L/B 状态不变。最新 CI 是独立验证来源，需按它实际运行的 head 或 merge checkout 解读；旧提交的绿色状态不能覆盖这里的六次失败。
