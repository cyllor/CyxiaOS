# cebb 原生 epoll 24 / 24 / 1 捕获独立复核

## 结论与范围

**原 runtime-epoll 在原 60 秒时限内 PASS，独立离线复核通过。**实际 `V0303_NATIVE_EPOLL_REPORT` 为 calls=24、terminals=24、eintr=1，thread parked/terminal mask 均为 0，arena parked mask=1。三普通进程、三独立 root 全部退休；原 IPC、FD/wait 零余额与 35 阶段断言保留。

本次证明的是：**已阻塞且预先 pending 的自身 SIGUSR1，在空 epoll 的 1 ms 临时 mask 等待中解屏蔽，产生唯一 EINTR，经实际 handler 和 nr139 restorer 恢复原上下文与 mask，然后继续原测试并完成物理退休。**它不证明 park 后新到达的异步信号竞态，也不覆盖 sigreturn copy-busy 注入。

实际 fixture 的有限机器码图和跳转目标契约独立重算通过：handler/restorer 和 phase10 必经路径均绑定。该 ELF 包含单次 handler、完整 mask、精确 SP、x26 和 FPSIMD 恢复断言，protected exit=0 表明原断言路径完成；独立的停止后 epoll 报告又确认所有 24 次实际调用终结且仅一次 EINTR。未把 host decoder 当作 Guest 执行证据。

| 原判据 | 实际原始报告 |
|---|---|
| epoll calls / terminals / EINTR | **24 / 24 / 1** |
| thread parked / terminal mask | **0 / 0** |
| arena parked mask | **1** |
| protected state / exit / VM pages / reservations | **4 / 0 / 0 / 0** |
| published / peak / retired processes | **3 / 3 / 3** |
| process identities | **258、288、289**，三者不同 |
| actual roots | **1081704448、1168130048、1168252928**，三者不同且页对齐 |
| entered / retired roles、successful waits | **7 / 7、2** |
| exit_error_or / live_ofd_refs / pending_waits | **0 / 0 / 0** |
| IPC sendmsg / recvmsg / ppoll | **2 / 2 / 4** |
| rights queued / consumed | **2 / 2** |

## 原始归档与固定源码

- 发布 commit：`cebbf0cbee1268c8b4390328bc6211b067987a34`；PR 350；workflow 49106930229、job 151058918562、artifact 16673507493（这些编号由任务上下文给定，未重新请求 GitHub API）。
- 固定本地 commit：`a68af0b58ce78a147859a59f7047f1690c7e7b94`；实际 Git tree 与归档一致，均为 `a3ec8692c878acd02806c3bd9caf23a894cd3e5d`。
- ZIP SHA-256：`283efee3f9b74d41bb1a532a24350f40616add9769ae8e3e0291396134561eb8`。**75 个成员 CRC 全通过，63 个已提取 trial 文件与原 ZIP 逐字节一致。**
- 输入清单 SHA-256：`dfe9c48661d8a70c79969e4ccd10a4dcc00aed5aff299b0178c008232f605e80`。**3,498 项全部读取固定 Git commit 的实际 blob 后重算 SHA-256 并匹配**，路径集合也符合原 `source_inputs` 选择规则。
- 将这些确切源码另存本证据目录的 `frozen-source/`，复核只从此处导入原判定器；未使用旧 6f33 epoll 判定器，也未依赖随后可能变化的 root 工作树。

| 实际原始对象 | 字节数 | SHA-256 |
|---|---:|---|
| kernel.elf | 3,011,112 | `aef9e2ef6f2a21ca8bb66aafbaa280994d99c06f7245e1484088946583c86722` |
| 编译 fixture ELF | 17,552 | `d01650cef5ec6b0fc113b5e31ff48c058849253f5e390d0e1a5f2c8f7c8e45a2` |
| 原 QEMU | 116,712,536 | `ad15157d5c1d7a388ca9b1ba011df25f2ec641cb8d2dd91fc4f3d875dd4f745f` |

fixture 与隔离分支新信号链的已记录编译产物 SHA 相同。原 native runner 判定器 SHA 为 `4fc47a0546e77eaaa7732252c1f4323203147fb5a7bc8deb4dc3f543881d1e08`；epoll 契约判定器 SHA 为 `e7f14724f0d7934ab66d15a7e3c54822a21c91ad835c0fc5147b10bd96aed110`。

17 个 catalog 输出逐项匹配 prepare；config、Linux bootstrap、task-service grant、group manifest、file-volume 与 lifecycle 的所需 PUBLIC 签名通过。实际 kernel 含同一编译 fixture、config、group manifest 和签名 grant。原签名供给仍为 **1 owned page + 56 VM pages**；group 限额为 3 processes、3 contexts、每进程 1 thread、每进程 16 FD，未增资源或 phase。

## 原判定器、时限与 capture

从冻结源码实际运行原 `native_owner_native_ci.py verify-report --case runtime-epoll`，退出码为 0；完整 JSON 与原 `recheck-report.jsonl` 相同。随后重算 `validate_inputs`、实际 ELF `contract`、`verify_report`、`verify_extra`、`observations`、`check_run`，全部通过并与 run/summary 相符。

原 guest argv 显式为 `--timeout 60`，`run.json.timeout_seconds=60`。summary 的 120 秒仅为外层 guest 命令超时。没有使用扩时诊断或重跑取绿。

- 原始 UART 从 QMP ringbuf 可逐字节重建，56 帧的 lost、corrupt、pending_bytes 均为 0，无 Guest failure marker。
- 第一条 CRC 有效的 `CYXIA_CONTROL_PLANE` 在 QMP 第 2195 行；首次主动报告读取为第 2196 行。gate 前主动内存读取为 **0**。
- 14 次主动报告读取全部为原精确 96 字节命令；最后一次结果与 `report-latest.bin`、停止后的 `report.bin` 完全相同。
- stop 成功回包在第 2252 行；**13 次 pmemsave 全部在其后**，物理地址、大小与实际 kernel ELF 符号一致。报告及额外报告、terminal locations、stack bounds 均独立重算匹配。
- 各只有一次 STOP 和 quit，无 cont / reset。
- 可选 host QMP observation 有 1,142 条完整命令记录，其首命令开始到末命令结束为约 56.337 秒。该数值只描述被记录的主机命令区间，未含启动前缀，也不是 Guest CPU 时间或性能资格结论。

## 缺失 seed 与未扩大范围

**ZIP 没有 `seed.raw`。**本次未重建 seed、未声称原磁盘字节已重新校验；只验证现有 catalog 签名和 prepare/run 一致的 seed 收据。原 CI recheck 是 `verify-report`，它本身不执行 seed 校验，本报告没有扩大它的证明范围。

未运行 Guest、编译 kernel/fixture、修改仓库、预算或工作流。尚未证明 park 后异步 signal、sigreturn busy 注入、并发 epfd close、网络/nested epoll、完整浏览器或整个 R1 工作包完成。历史失败记录应保留。

## 证据与复算

- `source-archive-review.json`：全部 ZIP 成员、3498 源码 blob 与 SHA。
- `original-verify-report.json`：实际运行原 CLI 得到的完整结果。
- `review.json`：签名、实际 ELF、编译契约、原 oracle/check_run 与范围限制。
- `capture-review.json`：QMP/UART、gate、stop 后 raw captures 和可选 host timing。
- `evidence-index.json`：上述证据的 SHA-256 汇总。

```bash
PYTHONDONTWRITEBYTECODE=1 python -B /workspace/scratch/4f7e794cfa2e/validation/ci-cebb-epoll-review/recheck.py
```

复算退出码为 0；输出 PASS、24 / 24 / 1、原时限 60 秒、56 个有效 UART 帧。本命令只读取归档并写复核证据，不启动 QEMU。
