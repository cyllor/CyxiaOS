# CEBB SDK：标准失败、动态 epoll 成功与独立诊断失败

## 结论

**这次 CEBB SDK 标准 120 秒运行确实失败，不能用先前 fd159 的 PASS 覆盖。**同一工作流的 dynamic-epoll 仍在原 120 秒内 PASS；工作流另起的 360 秒 SDK 诊断也失败，但它遇到的是另一个停止条件。

| 原运行 | 原时限 | 原结果 | 停止时的实际状态 |
|---|---:|---|---|
| trial / standard SDK | 120 秒 | **FAIL** | protected state=2，未退休；SDK phase=2、nr222 libc mmap；read=2,686、map=172；无 PANIC_STOP、无 worker/fence 首错 |
| dynamic-epoll | 120 秒 | **PASS** | protected state=4、exit=0；read=757、map=54；原动态线程 epoll 为 4 wait / 4 terminal / 0 EINTR |
| independent extended SDK | 360 秒 | **FAIL，diagnostic_only** | 约 Guest 111.7 秒触发 CPU0 Supervisor 预算封锁，继而 worker epoch 失效并出现 PANIC_STOP；SDK 仍为 phase=1、first_pc=0、read=258、map=18；protected exit=125 |

冻结原判定器对标准 SDK 原始根报告的拒绝为 `dynamic root has not physically retired with a protected identity`；对扩时诊断的拒绝为 `dynamic root exited unsuccessfully or retains VM obligations`。动态 epoll 的原 raw oracle、旧 `check_run` 均通过，重算结果与归档 `recheck-capture.jsonl` 完全一致。没有把失败观察重新包装为 PASS。

## 来源与输入绑定

- ZIP：`continuation-input/cebb-sdk.zip`；SHA-256 `532f53490390372cae87dcfff48496c7e7f286fc72867282de940eabeb1adc06`。
- 归档 237 个成员 CRC 全通过；237 个已提取文件与原 ZIP 逐字节相同。
- 归档发布 commit `cebbf0cbee1268c8b4390328bc6211b067987a34`；固定本地 Git commit `a68af0b58ce78a147859a59f7047f1690c7e7b94`；实际 tree 与归档均为 `a3ec8692c878acd02806c3bd9caf23a894cd3e5d`。
- 两例 source manifest 相同，SHA-256 `064a1f2fbf3e737367d6e7c1c1f0527fd6c24c96e9758102ca83ec3cd19a3610`。3,498 项全部读取固定 Git blob 后重算 SHA-256，路径集合也与原输入规则相同。复核仅从另存的 `frozen-source/` 导入 a68 对应原判定器。
- 两个 kernel、catalog 输出、所需签名、编译 bootstrap contract、内核嵌入输入、lifecycle 与原运行收据全部核对通过。未使用后来修改的 root 工作树或重编译产物。

| 实际原始二进制 | SHA-256 |
|---|---|
| SDK kernel | `825de3d540551da44f955c3da36f51f9341c32b82f131074c6609370286a0d80` |
| dynamic-epoll kernel | `2a9b6e76c982b1d31a74b6fc6869d11c165021f0dea52f99832791ce523780ae` |
| 本次原 QEMU | `e2caab7463a9757f9f01047a5661a2bee562bdd8c6037c64450b97b443a86575` |

**两个 kernel 都与 fd159 成功样本逐字节相同；各自全部 25 个 catalog 输出也相同。**源码清单相较 fd159 只改变五个文件：

1. `tools/fixtures/v0303-native-epoll.S`
2. `tools/native_owner_epoll_fixture.py`
3. `tests/host/native_epoll_phase10.py`
4. `tests/host/test_native_owner_epoll_fixture.py`
5. `tests/host/test_native_owner_native_ci.py`

生产源码、SDK fixture、SDK judge 没有改变。两份 native input 收据唯一的非字节输入差异是 FILE owner 编译命令中的临时输出路径；实际输出内容相同。QEMU 声明的上游、补丁和修改后源文件 SHA 相同，但 QEMU 二进制身份与 fd159 不同，且两次运行不是受控的同一主机调度环境。因此不能把失败归因于新 epoll fixture，也不能把不同结果当成某项优化的因果证据。

## 标准 120 秒失败：libc mmap 尚未完成

实际 dynamic report：phase=2，last_syscall=222，参数为 address=`0x2003000000`、length=1,826,832、protection=5、flags=2066、fd=3、offset=0。该地址与固定 SDK manifest 的 libc 窗口一致；对应生产路径是 `task_services/dynamic_runtime.rs::dynamic_file_map`。verified/file_read/mapped mask 均为 7，failure_stage=0、errno=0，stdout 尚无输出；live_fds=4、live_leases=6、reservations=3、pending=1。mask=7 不代表已经完成全部映射和退休。

客户端 FILE custody 为 queued/read、issued=10,221、admitted/completed/ACK=10,220。独立 CPU3 FILE_READ_CUSTODY 为 contexts/admissions/terminals=10,221、ACK=10,220，说明捕获时有一个 terminal 尚未被客户端 ACK。两套统计属于不同的阶段和独立原子字段，不应把这一个差值当作权限丢失或死锁证明。

CPU2 dynamic、CPU3 FILE worker、CPU1 worker 的 first-stop 观察均为空；FILE owner role=12、retired=0；resident fence 也为空。没有 Guest failure marker。原失败是 deadline 到期仍未完成，现有数据没有证明 FILE owner 已停止或授权失败。

失败观察保留了原 **12 ms / 100 ms** 的 FILE owner 供给，READ wire 仍为 256 字节。首个记录的 CPU3 dispatch 约在 Guest 78.660 秒，最后 dispatch finish 约在 119.991 秒。保留的前 16 个窗口中，排除第一个不完整窗口，15 个完整窗口合计 1,174 owner turns / 384 ACK，约 **3.057 turns / ACK**，平均 owner charge **11.043 ms / 100 ms**。这些只是前缀窗口，不能当作全程分布；它们没有提供可证明的额外空转／重复工作优化。

现有 production 已包含 page transport、完成 ACK 后接续 next READ、有限 page lookahead、prepared-page 复用以及 FILE 等待时的 continuation readiness gate。当前证据不足以给出保持原预算、ACK 和授权语义的新增最小优化，更不能通过提高时限或删除验证“修复”标准失败。

## 独立 360 秒诊断：Supervisor 超额触发封锁

扩时 run 与标准失败的 kernel、QEMU、fixture、seed receipt、任务供给、contract、judge 均相同；原 `check_extended_inputs` 和 `check_extended_run` 重算通过。context 的原 summary/run、diagnostic run SHA 全匹配。它是独立诊断，`diagnostic_only=true`、`qualifies_for_standard_ci=false`，未替代标准结果。

原 CRC 有效 UART 中有：

```text
V020_SIGNED_TURN_PHASE_NS a=11 b=269954 c=13220
V020_SIGNED_SLOWEST_SVC_NS a=11 b=4 c=8583
V020_SIGNED_RESIDENT_OVERRUN a=11 b=510121 c=500000
PANIC_STOP g=1 o=2 a=f u=0
```

role manifest 的 `Role::id()` 明确把 actor 11 映射为 **Supervisor**。原 `signed_resident.rs::reservation` 为其普通 Coordination turn 预付 500,000 ns；`settle_observing` 在 actual 超过 reserved 时产生 `Fault::Budget`。本次 resident first-fence 与 UART 一致：used=510,121 ns、prepaid=500,000 ns。`run_quantum` 已有 Supervisor 250,000 ns 退出余量，不能宣称这里完全缺少余量保护。

原代码的 `fence` 随后调用 `signed_business::close`，关闭 epoch。原观察记录了 CPU1、CPU3、CPU2 的 `loop_epoch` 退休，其中 observed_epoch 为 CLOSED；FILE owner retired=1。CPU2 terminal reason 为 `0x53420001`，对应 `BUSINESS_FAULT`。这支持“CPU0 Supervisor 封锁之后业务 worker 失去原 epoch”的停止链，但不证明最初超额是由某一个 SDK syscall 或 FILE 请求引起。

此次 SDK 尚未开始实际 loader EL0：phase=1、first_pc=0、last_syscall=0；因此不能描述成 libc mmap 超时后再次失败。观测给出的 entry/return 总计 269,954 ns、syscall 总计 13,220 ns、最慢 svc4 为 8,583 ns；其余已计费时间无法仅凭这三项细分。两份 failure CPU0 budget trace 的 magic/version/count 都为 0，**没有 sealed CPU0 trace**。本次未找到能据此直接证明并安全修复的最小生产代码缺口；不能提高 Supervisor 预算、削弱封锁或凭残差猜测某个操作重复执行。

扩时 UART 的完整性也必须保留：458 个有效帧、lost=1、corrupt=64、pending=0。有效 OVERRUN / PANIC_STOP 帧可独立解码且与停止后观察一致，但整条 UART 流不满足标准 PASS 要求，不能用它认证完整时间账本。

## Capture 与原始磁盘

| 运行 | 有效 UART 帧 | lost / corrupt / pending | gate 前主动读取 | stop 后 pmemsave |
|---|---:|---|---:|---:|
| standard SDK | 583 | 0 / 0 / 0 | 0 | 26 |
| dynamic-epoll | 157 | 0 / 0 / 0 | 0 | 15 |
| extended SDK | 458 | 1 / 64 / 0 | 0 | 27 |

三份 UART 原始字节都能从原 QMP ringbuf 重建，文本和 transport 统计均匹配。raw capture 地址／大小均与实际 ELF 符号或已验证 stack bounds 相符，所有 pmemsave 在 stop 成功回包之后；各一 STOP、一 quit，无 cont/reset。

ZIP 没有裸 `seed.raw`，但**包含原 seed.raw.gz 和 disposable.raw.gz**。已对清单中的五份原压缩磁盘流式解压并重算所有 536,870,912 字节：压缩 SHA、原始字节数、原始 SHA 全部匹配 `failure-disks.json`，两份 seed 也匹配 prepare 的 genesis SHA。没有写出新磁盘，也没有重建一个替代 seed。该检查是原归档磁盘完整性核对，不是新 Guest 执行。

## 证据与后续边界

- `review-summary.json`：保留 **FAIL / PASS / FAIL** 三个原结果、来源比较和非因果边界。
- `standard-sdk-review.json`、`dynamic-epoll-review.json`、`extended-sdk-review.json`：原 oracle、原始报告、完整 FILE/worker 观察、capture 地址与时序。
- `dynamic-epoll-original-oracle.json`：重算后的原 PASS 判定。
- `source-archive-review.json`：237 成员与 3,498 个确切 Git blob。
- `original-disk-review.json`：五份原压缩磁盘的完整性检查。
- `evidence-index.json`：文件 SHA 汇总。

复算命令：

```bash
PYTHONDONTWRITEBYTECODE=1 python -B /workspace/scratch/4f7e794cfa2e/validation/ci-cebb-sdk-review/review.py
```

退出码 0 表示本次**复核完整性通过**，输出仍明确为 standard_sdk_status=FAIL、dynamic_epoll_status=PASS、independent_extended_status=FAIL。本次没有运行 QEMU、改代码、预算、时限或工作流。fd159 两例 PASS、新原生 epoll 24/24/1 PASS 与本次 SDK 两种失败均应分别保存；不据此扩大完整浏览器、生产准入或整个 R1 工作包完成状态。
