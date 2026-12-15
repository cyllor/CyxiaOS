# F02-03 动态进程的退出保管及终态发布

基线为 `05c09eae46710ab08ba0ee76204d2b02d6bd9e6c`。标准 dynamic-sdk 和
dynamic-epoll 工作流排除 group-parallel。串行 worker 遇到强制退出时，
原先可先拆除 Group 的 FD 与 VM，并将 Linux 报告写成 state 4，
随后才因动态执行者仍有责任而进入通用 BUSINESS_FAULT。
运行 49384996488 的原件与此顺序相符，但不能证明旧现场的具体失败条件。
原报告的 pending 位也包括启动阶段，不能据此推定有待决 FILE 系统调用。

串行 Group 在修改资源前先核对动态退出、原始退出码记录、FILE 排空、
描述符、映射和在途引用。未兑现时沿用 fail-stop，保留相关资源和原键，
不在未付费的尾部重新发起调用。最终发布前再次核验动态责任，随后由
Linux 核对注册、在途调用及 VM 回收。两项均通过才能发布终态。
原有并行配置仍使用其独立 Recovery 供给，未改变预算或成功判据。

| 终止原因 | ss 表示实际内部阶段，mm 按位从低到高记录 |
| --- | --- |
| `0x5344ssmm` | 阶段非 9、待决调用、令牌、映射、预留、读取租约、运行时描述符、缺原始退出记录或 FILE 未排空 |
| `0x5346ssmm` | FILE 保管报告的第 1、3、4、6、7、8、9、10 号下标非零 |

## 验证

[测试原件](evidence/f02-dynamic-retirement-20261215/runs.json)记录相同新增夹具的两次宿主执行。
基线编译通过，15 项原用例通过，3 项新增用例失败。修复后 18 项通过，
另有 4 个原有变异控制按预期拒绝。串行测试执行至首个清理动作，
终态测试使用实际 Linux 发布方法。注册的认证结果、VM、FILE 和时钟使用夹具。
组合回归共 42 个 Python 方法，已包含上述测试入口，未重复相加。

```bash
export RUSTC="$(command -v rustc)" PYTHONPATH=tools:tests/host:.
python3 -B -m unittest -v tests.host.test_{native_dynamic_exit_boundary,native_dynamic_sdk_ci,native_dynamic_parallel_ci,linux_process_owner,native_dynamic_file_owner,native_legacy_recovery,native_legacy_drain,native_dynamic_wake,native_dynamic_read_submit,native_dynamic_output}
cargo fmt --all -- --check
```

使用已有 `f02-03-retained-finalizer-20261214/compile-inputs.tar.xz` 的
`compile-inputs/dynamic` 作为 CYXIA_STARTUP_CATALOG_DIR，控制面 off。
三种 AArch64 softfloat 配置的 `cargo check --locked --offline --release`
均通过，分别为 dynamic-channel 单独启用、叠加 group-parallel、叠加 native-fork-vm。
此次未提供新 Guest 执行。串行强制退出后的独立付费恢复仍待接入，未关闭 E02-01。
