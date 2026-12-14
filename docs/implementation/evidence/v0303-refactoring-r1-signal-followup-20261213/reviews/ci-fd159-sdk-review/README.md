# fd159 SDK 标准时限归档复核

## 结论

原 `fd159b9da24c4b2e7c2bd1c27a6493f66461ff88` 的 **dynamic-sdk 与 dynamic-epoll 均保留标准 120 秒 PASS**。本次在冻结的原判定器上重新执行 catalog 校验、原始报告判定和原 `native_dynamic_sdk_ci.check_run`，两例均通过，重算结果与归档中的 `recheck-capture.jsonl` 完全相同。本次没有执行 Guest、修改仓库、增加预算、修改时限或消费后来新增的 runtime-epoll 信号判定器。

| 原用例 | 原时限 | READ / MAP | 原 stdout | FILE issued / admitted / completed / ACK | 退休状态 |
|---|---:|---:|---|---|---|
| dynamic-sdk | 120 秒 | 7,488 / 486 | `cyxiaos-sdk:7\n`，14 字节 | 四项均为 15,013 | protected state=4、exit=0；FD、lease、VM page、reservation、pending 全为 0 |
| dynamic-epoll | 120 秒 | 757 / 54 | `cyxia-libraries:42\n`，19 字节 | 四项均为 1,586 | protected state=4、exit=0；相同五项余额全为 0 |

dynamic-epoll 另外满足原判定器的 **4 次 wait / 4 个 terminal / 0 次 EINTR**；thread parked mask=2、thread terminal mask=2、arena parked mask=0。它验证的是原动态线程、ONESHOT rearm、64 位数据与共享 FILE OFD 范围，不是本轮新增的 pre-pending SIGUSR1 → epoll_pwait EINTR → handler → rt_sigreturn 链。

## 原始输入与判定器绑定

- 原 ZIP：`continuation-input/fd159-sdk.zip`，SHA-256 `4f0cdc0478ace330fb5442b297d0be276ecfdccd154badf656d898c8c3bcb390`。
- 归档 182 个成员 CRC 均通过；已解压的 trial / epoll 共 164 个文件与原 ZIP 逐字节相同。
- CI commit 身份来自归档；归档 tree 为 `1771ec05a1ff62a3a748475e4e2db249de904957`，对应本地固定 commit `6f33e33c2d0f10765d61c898df103ed6a8115888`。不把本地不存在的 fd159 commit 对象声称为已独立核验。
- 两例 SDK 输入清单均为 3,498 项，清单文件 SHA-256 均为 `082ce0dc3360f669ebfd56f179d246dcd6f42df2d7df8848fa49888982ca6b37`。3,497 项从冻结目录逐字节重算；该目录由早先 runtime 清单导出，缺少的 `.github/workflows/native-dynamic-sdk.yml` 用 Git 6f33 的确切 blob 独立重算。未改冻结目录。
- 导入代码固定为 `/workspace/scratch/4f7e794cfa2e/validation/ci-fd159-frozen-source/tools/`，其中旧 SDK 判定器 SHA-256 为 `0715a2e22dd7a3a4e0b96fd84d0834c11f81df06410da96368f80cda408c4d39`；旧 browser 动态 epoll 判定器为 `08ada6db5fd5becd6efc82d3a2c8b36fbd05cd5b1348b1d3ddf6d9cd8b070d78`。

| 实际归档 ELF | 字节数 | SHA-256 |
|---|---:|---|
| trial/kernel.elf | 3,123,872 | `825de3d540551da44f955c3da36f51f9341c32b82f131074c6609370286a0d80` |
| epoll/kernel.elf | 3,221,840 | `2a9b6e76c982b1d31a74b6fc6869d11c165021f0dea52f99832791ce523780ae` |
| ZIP 内原 QEMU | 116,718,904 | `87b8648e89996933c296a8c8887bdc8759c6e05f00964bf7d81db4fe2e7229b6` |

两例各 25 个 catalog 准备输出均逐字节匹配收据。原 PUBLIC config、bootstrap、task grant、native owner、dynamic manifest、FILE owner/client、file volume 的签名和绑定通过；实际 kernel 包含原 bootstrap、config、签名 grant 与 lifecycle signature。原有二阶段构建记录和生命周期消息一致。SDK 主例保留 1,024 VM 页；动态 epoll 保留 2,048 VM 页；FILE owner 授权仍是 12,000,000 ns，原 256 字节 READ wire 未改变。

## 时限、capture 与范围限制

SDK 主例的归档 guest argv 显式为 `--timeout 120`；动态 epoll 使用原 browser driver 中固定的 `process.run(..., 120)`。两例 `run.json.timeout_seconds` 都是 120，且原 `check_run` 强制验证此值并拒绝 extended diagnostic。summary 中的 180 秒是外层命令清理余量，不是 Guest 时限。归档中未使用 360 秒结果或扩时替代。

QMP 中的 ringbuf 返回可重建两份原 `serial.bin`，原 FrameDecoder 重算的文本也与 `serial.txt` 相同；806 / 145 帧的 lost、corrupt、pending_bytes 均为 0，没有 Guest failure marker。原始报告位置、大小以实际 kernel ELF 符号独立复核；详细地址与 ZIP 成员校验见 `source-capture-review.json`。

两例在首个 CRC 校验通过的 `CYXIA_CONTROL_PLANE` 之前，主动内存读取与 `pmemsave` 均为 0。trial / epoll 的 10 / 15 次 `pmemsave` 全部发生在 QMP stop 成功回包之后，并匹配实际 ELF 的报告物理地址、大小和原始文件；各只有一次 STOP 和一次 quit，无 cont / reset。

**原 ZIP 不包含 `seed.raw`。**本次没有重建 seed、没有调用完整 `verify-capture`、也没有声称独立验证原磁盘镜像字节。只校验了现存 catalog 的签名及其基础输入、prepare/run 中一致的 seed 收据，以及原始 capture。CI 自身的 `recheck-capture` 命令 returncode=0 和完整 PASS 输出仍在归档中，作为原 CI 证据保留。`trial-review.json` 与 `epoll-review.json` 均显式记录 `full_verify_capture_rerun=false`、`seed_raw_available=false`、`seed_raw_rebuilt=false`。

归档 QMP 未记录启动的主机单调时间，本次不声称独立测得精确总 wall time。可选 application observation 的最后退休时间分别约为 99.251 秒、49.360 秒，时间域是 Guest `native_monotonic`，它们不是主机端性能 SLA，且这些 observation 的 `authoritative` / `formal_verdict` 均为 false。

两份有限原生 PASS 不代表完整 Chromium、生产准入、全工作包闭合或性能资格。原来的标准时限失败、扩时诊断及本地启动失败应继续作为历史记录保留，不能被本次成功覆盖。

## 产物与复算命令

- `trial-review.json`、`epoll-review.json`：完整 catalog/raw oracle/check_run、输入身份、只读观测与范围限制。
- `trial-raw-oracle.json`、`epoll-raw-oracle.json`：由旧原始报告判定器重算，与原 CI recheck 完整相同。
- `source-capture-review.json`：ZIP CRC、逐项源输入、实际 ELF 符号/capture、原时限证据。
- `catalog-raw-review-summary.json`：简明机读摘要及复核脚本 SHA。
- `review-summary.json`：两部分独立核验的汇总、完整性散列与范围限制。

```bash
cd /workspace/scratch/4f7e794cfa2e/validation/ci-fd159-frozen-source
PYTHONDONTWRITEBYTECODE=1 python -B /workspace/scratch/4f7e794cfa2e/validation/ci-fd159-sdk-review/recheck.py
```

退出码为 0；输出 `PASS`，用例为 `dynamic-sdk`、`dynamic-epoll`。这是离线复核命令，不启动模拟器。
