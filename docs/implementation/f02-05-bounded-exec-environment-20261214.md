# F02-05：可信静态 exec 的有界环境快照

审核基线：`4cbf7c5a946ab036a4cd0b1545e7dace2f9e500d`。本项完成 `/proc/self/exe` 静态 exec 原路径中的非空 `envp` 支持。**F02-05 整体仍 OPEN**：通用 fork/vfork、可信其他映像的 exec、活跃同组线程 exec 和动态运行时完整 L2 语义不由本提交声明完成。

## 真实执行路径

原 `runtime_exec` 在发现第一个非空环境项时返回 `-E2BIG`。现在接受原停止调用者和原私有 FD 候选后，将 `argv`、`envp` 指针及当前解析游标保存在同一 `ExecPreparation` 中，由原付费运行回合逐步捕获。没有重新派发旧映像，也没有创建第二个进程、资源域、FD owner 或预算。

限制保持有界：最多 64 个参数、32 个环境项，所有字符串及其 NUL **共用原 3,072 字节**额度；环境变量不再获得另一份字符额度。每次快照仍使用原 `EXEC_SNAPSHOT_BYTES_PER_TURN` 字节上限，最多完成两个字符串。字符串读取跨页分段，指针算术检查溢出，必须读取到向量终止指针。重复键、项顺序和空字符串按原字节保存，不解析或修改环境变量。

完整输入和栈几何验证位于 `ExecPhase::Memory` 之前。非法地址、过量项、字符串额度用尽、栈/TLS 空间不足均在改写旧映像前报错，继续使用既有 Abort/私有 FD 候选释放协议。可重试读错误保存原 actor、root/ASID、session 和已捕获游标。已开始内存替换后的失败仍由原受保护续体保管，不声称可恢复旧映像。

栈构造写入 `argc → argv → NULL → envp → NULL → auxv`，保持 16 字节对齐和原 TLS 保留区。新 `runtime_environment_stack` 先检查整个布局，再作首次用户写入。原 `runtime_argument_stack` 保留空环境包装，已有受限子进程启动调用语义不变。新增固定偏移表通过 `size_of` 纳入现有 runtime 元数据收费，没有提高原额度。

所有原包认证、同 root 活跃线程拒绝、session 连续性、FD 私有表/CLOEXEC、信号与 TLS 重置继续由原路径处理。不同 image、并发线程组切换及未支持的动态 exec 仍明确拒绝。

## 验证结果

### 实际源码 RED/GREEN

在审核基线提取真实 `runtime_exec`、`runtime_cstring` 及原 `ExecPreparation`，构造合法非空 `envp`：编译成功，行为测试返回 `Rejected(-7)`，与预期的受理保管相矛盾，退出 101。此为原拒绝路径的实际行为 RED。最初新 harness 的路径字符串长度错误也保留日志，但不计为生产行为 RED。

新实际函数 harness 的 8 项通过，覆盖非空环境受理、原映像不变、空 argv、重复键/空串/顺序、原字节额度共享、32/33 项边界、地址异常和 EAGAIN 保管、栈/TLS 不足时零写入，以及仍拒绝活跃共享线程。实际写栈结果逐字检查指针、终止项和 auxv；快照完成后修改源用户内存，写出的内容仍来自原受保护副本。

与原 fork/exec 分段拷贝、生命周期和原生驱动判断回归一并运行，共 **100 个 Python 测试方法通过**。其中新环境测试方法内包含 8 个 Rust 用例，不能将两者相加冒充独立测试总数。合法 runtime-parallel signed catalog 的 AArch64 release typecheck 通过。

```sh
python3 -B -m unittest \
  tests.host.test_native_exec_environment \
  tests.host.test_native_owner_fork_staging \
  tests.host.test_native_owner_runtime_lifecycle \
  tests.host.test_native_owner_native_ci
```

### 原生测试

`runtime-thread` 的真实 AArch64 汇编夹具已加强：向 exec 传入三个环境项（重复键与空字符串），在新映像入口检查每个环境指针、原值、顺序和 NULL，再继续原 CLOEXEC/OFD、TLS、信号/session 检查。原 14 阶段和既有系统调用序列保持，失败不能伪装为成功。

第一次驱动调用传入 rustup 代理的符号链接，规范化后无法通过固定 Rust 工具链身份检查，属于 **Guest 未运行的输入失败**。更正为真实的 1.95.0 rustc/cargo 绝对路径后，新独立目录完成 unsigned/signed 构建并实际启动 Guest，结果 **FAIL**：

```text
V020_SIGNED_RESIDENT_OVERRUN a=0 b=9001446 c=8000000
V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced command=status
```

捕获 phase 为 `before_linux_retirement`，运行时观测尚无可用于证明该 exec 环境检查执行成功的记录。本次不能给环境 exec 原生 PASS，不能断言启动预算失败由本项造成或与其他失败同根。原限额、超时和判定不变；未用主机通过覆盖原生失败。

源身份、实际输入/构建/捕获、原始 host 日志及逐文件摘要保存在 `evidence/f02-05-20261214/`。受测代码提交为 `ea0f1074b74ec2397234e52b18f0d9a87743792f`；随后增加的说明和证据不改变为这一原生运行绑定的源身份。完整 F02-05 及 E02 原生关闭条件继续保留。

## 组合分支验证

合入 F02-04、F02-02、F02-07 初步 profile、CI 依赖和真实结算存储夹具修复后，刷新 Chromium 源文件绑定链，并运行以上回归、`test_process_vm_owner`、`test_chromium_binding_freshness` 和 `test_chromium_profile_bindings`，共 **160 个 Python 测试方法通过**。第一次组合调用未显式指定 `RUSTC`，15 个子检查因默认编译器路径不存在而报错；固定到实际 1.95.0 编译器后通过，两份日志均保留。组合验证未重新运行 Guest，也不改变前述原生失败结论。
