# FILE 启动空 redo 区间的有界批量零校验

日期：2026-12-12。范围：原生 FILE 启动读取路径的固定 I/O 开销。

本次实现把连续空区间按最多四个 4 KiB block 分组，通过已有的八个 2 KiB DMA chain 读取并检查。保留完整范围内每个字节的零校验、原始预算与失败保管路径。**本记录的验证级别是实际源码 HOST 回归及 AArch64 release 构建／静态帧观察，没有新增 Guest 运行，也没有据此宣布 Chromium 或 native provider 验收通过。**

## 1. 触发证据及结论边界

原始失败来自 source `5fbbda76b57c9f1d8fb591e31d3278e963966213` 的 GitHub Actions run `48899850758`、job `150387773074`、artifact `16583291821`。60 秒捕获结束时，串口最后阶段是 `V020_W11_MEDIA_STEP a=1 b=1 c=1`，没有 `BUSINESS_READY`，provider 业务报告仍为零。块观察记录停在 sector `32240`，对应 block `4030`，位于待检查的 redo tail `[8, 4098)` 内；记录为 active、未 frozen，meter error 为零。

保留的 trace 前缀与 startup-wait 记录显示空尾扫描反复经过原有 Recovery 预算补充与窗口等待。最后记录可解释为等待下一个预算边界，但捕获没有指令 PC 或调用栈，不能把这一解释提升为停机现场的完整证明。原始 seed 与停止后磁盘的完整摘要相同，空尾字节已独立检查。较后的另一 provider 样本曾通过，不覆盖此失败，也不证明仅此改动即可消除全部启动波动。

原始精简证据包 `provider-5fbbda76-boot-timeout-raw.zip` 的 SHA-256：

`88cc39f01edae3e55ffb51440d7310d1ead260b5a16db7c4398805a28d45df47`

因此本次只减少已明确存在的重复调用与显式 drain 开销。原零尾仍有 `4090 × 4096 = 16752640` 字节；在八槽设备上，外层调用及显式 drain 从 4090 次变为 1023 组，最后一组只有两个 block。**2 KiB 数据请求总数仍为 8180**，现有 notify 合并策略未改；这些计数不是吞吐倍数或启动耗时测量。

## 2. 生产接线

| 入口 | 行为 |
| --- | --- |
| `EpochBlockIo::check_zero_blocks(first, blocks)` | 新增有界接口，最多四个 block；默认实现仍逐块读取到一个 4 KiB 缓冲并检查全部字节。零长度、越界、溢出返回 `Invalid`。 |
| `volume::require_zero_blocks` | 精确切分输入区间，不越过末端；空区间不发起 I/O。只有所有分组成功后才返回成功。 |
| `Disk::check_zero_blocks` | startup catalog 的普通计费路径调用实际 scratch reader；非零结果在已排空后转为 `Conflict`。其余构建保持单块后备路径。 |
| `scratch_blk::check_zero_blocks_metered` / `read_zero_batch` | 复用现有 `BatchedBlockIo<2048>`、DMA backing、token、deadline 和 observer；根据实际 queue capacity 再切分，不新增 DMA 池。 |

`v020-production-g1-shared-io-load` 故意保留六个外来 completion，不能用于独占八槽扫描；该 profile 在调用端和实现端均排除新快路径，继续使用原两槽读取及压力观察语义。

### 完成、错误与保管

每次 begin 前、显式 drain 前、每次 poll 前，以及 driver 内部 drain/poll 的原有检查点均保留。每个有效 completion 的全部 2048 字节参与 OR 校验，核对 token、操作和 sector 后才 ACK；未知、重复或错配 completion 不 ACK。

发现非零字节后，先完成本次已发出的全部请求与 ACK，才把内容冲突交还给 FILE。中途 begin、drain、poll、ACK 或预算失败则保持原错误，不把部分完成提升为“全零”。`Disk::reads` 只在同一 block 的两个半块均成功 ACK 后增加，后半批失败不抹掉已完成计数，也不计入未完成 block。

预算拒绝仍通过原 `drive_metered` 先 fence 并保留未确认 DMA/token；失败 meter 不授权 reset。driver 故障仍经过原 `finish_io` 恢复路径。设备不 quiescent 时直接返回 `Busy`，不接管已有工作。挂载发布仍依赖调用者取得完整成功，批次失败没有新的成功出口。

以下边界均未变：Recovery `8 ms`、窗口 `100 ms`、media safety margin `3.5 ms`、Guest oracle `60 s`、单请求 deadline、observer 计量域与采样、fixture 磁盘内容、FILE 格式及常驻资源额度。

## 3. 实际源码回归

最终窄门禁为：

```sh
PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v \
  tests.host.test_scratch_zero_batch tests.host.test_file_zero_scan \
  tests.host.test_scratch_block_metered tests.host.test_scratch_block_observation
```

结果：**13 个 Python 入口 PASS，内部共 43 个 Rust 用例 PASS**。其中新 `test_file_zero_scan` 有 7 个实际源码用例，新 `test_scratch_zero_batch` 有 10 个实际源码用例。新测试通过现有提取机制运行生产 caller、`Disk` 方法和 `drive_metered`，I/O seam 显式替代硬件，不模拟原生时间或验收结果。

覆盖包括完整 4090-block 范围、四块内每一字节、最后短尾、读错误、空区间和范围拒绝、不同 queue capacity、逆序 completion、未知／重复／错误操作 token、模糊 begin 失败、部分 ACK、每一个实际执行检查点拒绝、非零排空后拒绝、已完成 block 的成对计数。

RED 使用基线 `5f064d57d5d84566f2e2d31bf006e2eeacf398cd` 的原 `volume::require_zero_blocks` 函数，并使用相同最终测试：6 PASS / 1 FAIL。失败是运行时断言“批量接口调用数 0，期望 1023”，不是编译失败。新 caller 为 7/7 GREEN，原有逐字节拒绝语义也通过。

两个模块及其 path filters 已接入既有 `.github/workflows/native-owner-executors.yml` HOST gate。`git diff --check` 通过。三个完整改动文件的 rustfmt 检查及新 `Disk` 方法的 rustfmt 等价检查通过；`media_staging.rs` 其他既有格式差异未扩展修改，首次格式检查日志保留。

## 4. 实际 AArch64 构建与栈边界

使用 Rust `1.95.0 (59807616e 2026-04-14)`、target `aarch64-unknown-none-softfloat`、feature `v0303-native-owner-trial`、原 release LTO、`CYXIA_CONTROL_PLANE=off`。fixture 来自上述已保留的 provider artifact，先复制到诊断目录，再执行现有公开测试 lifecycle 签名流程；原始 fixture 未改。unsigned build 与安装签名后的第二次 build 均成功。

这是基线 `5f064d57d5d84566f2e2d31bf006e2eeacf398cd` 加本次改动的编译观察，合并后的 HEAD 仍须由 CI 重建与判定。最终 ELF 为 2,749,320 字节，SHA-256：

`e546dffa8156d86081c64b51525085fe9ae46f82163f14729524971b2dbbc72d`

实际链接符号 `__stack_base = 0xffffffc0409c8000`、`__stack_top = 0xffffffc040a08000`，CPU0 startup catalog 执行栈仍为 **262144 字节**。该值同时受现有链接断言约束，未扩大栈。

LTO 把新 `Disk` 与 scratch helper 内联进 `require_zero_blocks`。该实际函数固定帧为 `96 + 4096 + 448 = 4640` 字节，包含后备读取共用空间；不能因源码 completion 缓冲为 2 KiB 而声称实际帧仅 2 KiB。没有新增 16 KiB 聚合数组或常驻池。

| 实际链接函数 | 固定帧，字节 |
| --- | ---: |
| `require_zero_blocks`，包含内联快路径 | 4640 |
| 既有 `BatchedBlockIo::begin_recorded` | 288 |
| 既有 `BatchedBlockIo::drain_inner` | 112 |
| 既有 `BatchedBlockIo::poll_inner` | 128 |
| 既有 `drive_metered` checkpoint closure | 48 |
| 既有 `RecoveryBatches::prepay` | 288 |
| 既有 `Budget::reserve_recovery` / `idle_until` / `sample_gap` | 256 / 224 / 176 |
| 既有 `finish_io` / `retain_for_recovery` | 352 / 272 |

实际可见的 boot 到 zero 直接调用前缀固定帧相加为 `4016 + 32 + 16 + 60000 + 1248 + 36880 + 4640 = 106832` 字节。这里只为本次新增／改变路径提供编译帧与已有 CPU0 栈边界证据；**不是整条启动调用链、所有间接回调、异常嵌套的最坏栈证明，也不是运行高水位测量**。不得把前缀与部分下游帧之和当作完整系统栈上界。

## 5. 尚待原生判定

本次没有额外 Guest 样本。HOST 的接口分组、字节覆盖和 custody 回归，以及 release 构建成功，均不能证明原 60 秒期限已满足。组合 HEAD 的原生 CI 仍需在原预算、原 oracle 下给出成功或保留的首次失败；原 provider timeout 不删除、不改写为通过。
