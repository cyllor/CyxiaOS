# F02 G4 单线程身份与退出清零验证

2026-12-20，基线 `1508a7a955540b52eb1d7f7c820678156295eb67`，本地并行开发工作树。G4 仍为 **OPEN**。本次范围限定在已签名并显式选择的 Linux 配置。默认 Native ABI v3、候选包、未绑定主体和未授权调用继续执行原有拒绝规则。

## 行为与边界

- [ABI 分派](../../crates/kernel-core/src/security/syscall_binding.rs)验证已登记的身份、根、ASID 和 SVC。单线程入口 `getpid`、`gettid` 和 `set_tid_address` 均返回可表示为正 `pid_t` 的受保护任务号。登记只保存用户虚拟地址，空指针撤销登记。
- [进程所有者](../../kernel/src/arch/aarch64/production/signed_business/task_services/linux_process.rs)在 `exit` 或 `exit_group` 时保存停机上下文。下一次取得调度额度后复核身份、代次、当前根及 ASID，通过原有可写叶映射检查、固定页和复制窗口清零四字节并读回。跨页最多两段，临时资源冲突只重试未确认部分。失效的用户指针允许退出，身份或托管错误触发保守关闭。完成写入的证据与原 96 字节 VM 报告独立。
- 已启用 `v0303-native-owner-trial` 时沿用其逐上下文清零和 futex 所有权。[信号状态查询](../../kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs)的 `rt_sigpending` 只报告当前线程已阻塞的待处理信号，查询不消耗信号。
- 单线程样本要求 `clone`、`execve` 和 `wait4` 返回 `-ENOSYS`。本次没有授予新配置启动权限。完整 L2 派生、TLS、COW、FD 共享及回滚、冻结的运行时与独立验收仍按 [G4 关闭条件](f02-gap-register-20261219.md#L246)追踪。

## 宿主证据

| 范围 | 实测 |
| --- | --- |
| 生产进程实现与脚本化 VM | 初次 16 通过、4 失败。额外复现根或 ASID 被替换后错误进入复制的情况。修正后 21 通过，7 个变异负控均检出 |
| 信号查询和返回 | 初次 10 通过、1 失败，修正后 11 通过。另有 12 个信号重启用例通过 |
| kernel-core | Linux 实验配置下 `security::` 681 通过。默认 `security::syscall_binding` 9 通过，候选及实验组合下 21 通过 |
| 兼容性与判定器 | 以下 9 个宿主模块合并运行 184 项通过，包括既有 VM、原生所有者 CI、进程退出和恢复，以及新增线程判定器。进程及信号用例已包含在该组，kernel-core 另行运行 |

宿主验证命令如下。临时产物使用独立的 `$T` 目录。

```sh
git cyx-run cargo test --offline --locked --target-dir "$T/target" -p cyxia-kernel-core --lib --features v0303-linux-process-trial security::
git cyx-run cargo test --offline --locked --target-dir "$T/target" -p cyxia-kernel-core --lib security::syscall_binding
git cyx-run cargo test --offline --locked --target-dir "$T/target" -p cyxia-kernel-core --lib --features v0302-candidate,v0303-linux-process-trial security::syscall_binding
git cyx-run env TMPDIR="$T" CARGO_TARGET_DIR="$T/target" python3 -B -m unittest \
  tests.host.test_linux_process_owner tests.host.test_native_wait_sigreturn \
  tests.host.test_native_signal_restart tests.host.test_native_arena_exit \
  tests.host.test_native_arena_recovery tests.host.test_linux_process_fixture \
  tests.host.test_linux_process_native_ci tests.host.test_native_owner_native_ci \
  tests.host.test_linux_thread_fixture
```

## AArch64 来宾验证

使用 Rust 1.95.0、Apple Clang 17，目标 `aarch64-unknown-none-softfloat`。两份镜像均使用公开的 RFC 8032 测试向量、签名启动目录、关闭的控制平面和显式 `v0303-linux-process-trial`。原始镜像在两种模拟器之间保持一致。运行结果限本地验证，无生产签名、目标硬件或远程 CI 验收效力。

### 区分项目标准构建与 Darwin 诊断构建

两者的上游均为 `f8ed81651e61d9c2166df6121ce2af0f44f06b3e`，都含 [每 vCPU PMU](../../tools/qemu/cyxia-per-vcpu-pmu.patch) 和 [MTTCG CNTPCT](../../tools/qemu/cyxia-mttcg-cntpct.patch) 补丁。已核对补丁摘要及反向应用检查，七个项目补丁所改文件的内容哈希逐一相同。

- 标准构建报告版本 `10.2.2 (v10.2.2-dirty)`，二进制 SHA-256 为 `94f258d4beff561841bf15bf344e375db7355395702100cb83448d609435fae9`。通过 [qemu_identity](../../tools/linux_process_native_ci.py#L151) 的提交、路径、补丁、变更文件集和 `git diff --check` 核验。
- Darwin 诊断构建报告版本 `10.2.2`，二进制 SHA-256 为 `e8106fb5ddf50581f945235add2e08804de7d6fcb095cfb76d23e81240fae065`。其 `util/oslib-posix.c` 另用 `pthread_threadid_np` 获取宿主线程号。该修改补丁的 SHA-256 为 `81c1aeb019958cbe1a91bb2affbbb86ba63d5011e8b19d5d4ad5c633fbcfd49e`。项目核验实际拒绝这一额外变更，且版本串与 CI 要求不同，故单列诊断数据。

| 模拟器 | 样本 | 结果 | SVC | VM 请求 | 页故障 | 续行 | 退出码 | 剩余页 / 保留 | 清零字节 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 项目标准 | 原 VM | PASS | 27 | 20 | 14 | 110 | 0 | 0 / 0 | — |
| 项目标准 | 线程 | PASS | 10 | 1 | 2 | 4 | 0 | 0 / 0 | 4 |
| Darwin 诊断 | 原 VM | PASS | 27 | 20 | 15 | 48 | 0 | 0 / 0 | — |
| Darwin 诊断 | 线程 | PASS | 10 | 1 | 2 | 3 | 0 | 0 / 0 | 4 |

原始记录位于本地工作区 `tmp/f02-g3-g8-1508a7a9/g4/`。原 VM 样本位于此目录下，线程样本位于 `thread/`。两份样本在 `standard/` 和 `guest/` 下分别记录项目标准和 Darwin 诊断运行。页故障计数包含 Busy 重试。

| 文件 | SHA-256 |
| --- | --- |
| `kernel.elf` | `47d602c05700919becc6167ad846829809dbec6473cc30578403088c97a22bd7` |
| `thread/kernel.elf` | `1b0d06fcde61442890f19900a20a8fac2b68ca4afe868e0e5e7d9280fe6ff85f` |
| 项目标准 原 VM `run.json` | `034f3bc46bf185047a9bd5d886a0767878d23b2e4b172e1acab32097751ee2f1` |
| 项目标准 线程 `run.json` | `cbe71c3f4e3371d560914ee85fed1d981ef7135d54a1c312b5853c4a63ec08da` |
| Darwin 诊断 原 VM `run.json` | `b4bc4c6fb9efb15fb6a8f9538d866288646642615bb9fb8ca2586e690ec71da2` |
| Darwin 诊断 线程 `run.json` | `3cd4aa7cdb4c34ad10943882a737879e1b1815eac9e150597a4088faf72d41e9` |

[线程样本](../../tools/fixtures/v0303-linux-thread.S)与[独立判定器](../../tools/v0303_linux_thread_fixture.py)复用既有签名、QMP 和停机采样通道。原 Linux VM 样本和判定器保持原样。线程判定同时要求 10 次系统调用、11 个已编译断言阶段、1 个 VM 请求、至少 1 次页故障、至少 2 次续行，以及匹配身份、代次和 4 字节写入的独立内核记录。

四次来宾记录均显示任务号 258、代次 1、控制平面关闭，传输丢失数、损坏数和残留字节数均为零。两次线程样本的独立 `native-cleared-tid.bin` 都解码为 `(258, 1, 4)`。另用标准构建的原始报告分别尝试代入原 VM 工作负载、改动代次、缩短写入长度和移除独立记录，独立 `verify-report` 四次均拒绝。信号掩码只在宿主抽取的实际运行时方法中验证，两个 EL0 样本均未启用该配置。

### 复验入口

准备全新的工作目录 `$T`，指定工具链绝对路径 `$CYXIA_CC`、`$RUSTC`、`$QEMU` 及对应的 `$CYXIA_PINNED_QEMU_FIRMWARE`。运行器使用 GNU 兼容的 `cp` 克隆一次性磁盘。本机使用经逐字节比对的 APFS 克隆适配器。

```sh
set -eu
export T QEMU CYXIA_CC RUSTC CYXIA_PINNED_QEMU_FIRMWARE
export TMPDIR="$T" CYXIA_CONTROL_PLANE=off CARGO_INCREMENTAL=0
export CYXIA_STARTUP_CATALOG_DIR="$T/fixture/catalog"
export PYTHONPATH="$PWD/tools"
git cyx-run python3 -B tools/v0303_linux_thread_fixture.py prepare \
  --output "$T/fixture" --clang "$CYXIA_CC" --rustc "$RUSTC"
for stage in unsigned signed
do
  git cyx-run cargo build --locked --offline --release --target-dir "$T/target" \
    --target aarch64-unknown-none-softfloat -p cyxia-kernel \
    --features v0303-linux-process-trial --message-format=json-render-diagnostics > "$T/$stage.jsonl" || exit 1
  git cyx-run python3 -B - "$T" "$stage" <<'PY'
import json, sys
from pathlib import Path
import linux_process_native_ci as ci
import v0303_linux_process_fixture as base
t, stage = Path(sys.argv[1]), sys.argv[2]
row = ci.checked_build(t / (stage + ".jsonl"), t / "target", signed=stage == "signed")
if stage == "unsigned":
    (t / "before.json").write_text(json.dumps(row))
    base.sign_lifecycle(t / "fixture", Path(row["message"]))
else:
    ci.check_rebuild(json.loads((t / "before.json").read_text()), row,
                     (t / "fixture/catalog/lifecycle-packages.sig").read_bytes(),
                     Path(row["executable"]).read_bytes())
PY
done
git cyx-run python3 -B tools/v0303_linux_thread_fixture.py run --timeout 60 \
  --qemu "$QEMU" --kernel "$T/target/aarch64-unknown-none-softfloat/release/cyxia-kernel" \
  --fixture "$T/fixture" --output "$T/guest"
git cyx-run python3 -B tools/v0303_linux_thread_fixture.py verify-report --report "$T/guest/report.bin"
```
