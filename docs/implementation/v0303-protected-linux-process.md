# V0.30.3：受保护 Linux 进程的最小运行链

> 后续实现见 [进程 VM 补齐](v0303-chromium-process-vm.md)。本页的匿名 private 限制、原 fixture 计数和既有运行结果保留为本次补齐之前的历史证据。

日期：2026-12-09。设计基线：V0.30.3 / `browser-port-integration-r1` / LAC 0.3。

实现起点为 `work/v0303-chromium-port-foundation` 的 `1e76faa54b43aa3c23efa5278ad3fa67566d7fab`。本地实施分支为 `work/protected-linux-process-chain-20261209`。

**有界运行链已经在 AArch64 QEMU 中通过一次完整执行：独立签名 ELF → 受保护 ABI 注册 → EL0 syscall → 既有匿名 VM → 停止上下文续行 → exit(0) → 实际退休。** 成功运行的 15 次 syscall、8 个 VM 请求键、3 次缺页处理、3 次续行恢复，以及最终零动态物理责任、零活跃预留，均来自来宾受保护报告。控制面 OFF 由同次启动的 UART 记录确认。

这项结果是单线程、静态、自相对 AArch64 ELF 的显式试验。默认配置、原生 ABI3、BrowserProfile 准入、生产资格和正式工程门不因这项结果提升。期间出现的开发构建 CPU 超额及 release 启动预算拒绝保留在证据中，尚无稳定性或最坏执行时间通过结论。

## 1. 实施范围与代码位置

新增默认关闭的 `v0303-linux-process-trial`，依赖既有 `v0303-linux-vm-trial`、原生 production 启动和 kernel-core 的同名开关。

| 环节 | 实际实现 | 约束 |
| --- | --- | --- |
| 包输入与加载 | `kernel/build/business_package.rs`、`signed_business.rs` | 显式 ELF/signature 成对输入；重新校验实际 ELF 摘要；复用静态 PIE 校验、私有映像/栈与固定表封存 |
| 独立准入 | `security/startup_catalog_v0199/linux_process.rs` | 新签名域绑定离线策略摘要与 ELF 摘要；原 native package 签名不能选择 Linux ABI |
| ABI 注册 | `security/linux_process.rs`、`security/syscall_binding.rs` | owner 持有不可复制的 live registration；绑定 holder/generation 与实际 root/ASID；先身份后 syscall 编号 |
| 停止上下文 | `signed_business.rs`、`task_services/linux_process.rs` | 在向量有效期内保留 observed root；完整 Context 与原请求键由进程对象保管 |
| 匿名 VM | 既有 `task_vm.rs` 与 `task_vm/linux.rs` | 继续使用唯一的 native VM、FrameMeta、表页预算、BBM 与 TLB 路径 |
| 退出退休 | `task_services.rs`、`signed_business.rs` | 先关闭 ABI；排空已有 VM 义务；清 root/context；scheduler remove 成功后发布 retired |

上表 kernel 文件位于 `kernel/src/arch/aarch64/production/`，core 文件位于 `crates/kernel-core/src/`。新的 controller 为 `signed_business/task_services/linux_process.rs`。

### 包与初始上下文

试验包为 `linux-process.elf` 和 `linux-process.sig`。签名消息为：

```text
CYX/STARTUP-LINUX-PROCESS-TRIAL/v1 || config_sha256 || elf_sha256
```

任务服务 grant 仍独立签名，并绑定同一 Linux ELF 摘要。启动目录、离线策略、签名域、包摘要或原生 grant 不匹配时拒绝准入。ELF 的 OSABI 字段、用户寄存器、CPU 编号和 syscall 编号都不产生 ABI 权限。

加载器复用既有受保护静态 PIE 路径。当前验证 ELF 不含解释器或动态依赖，不需要动态重定位。初始栈 16 字节对齐，包含 `argc=0`、空 argv/envp、`AT_PAGESZ`、`AT_ENTRY`、`AT_NULL`；寄存器从完整空 Context 初始化。该栈足够本次静态程序，不宣称已经满足 libc、动态加载器或通用 Linux 进程启动需求。

### syscall 与返回约定

Linux 注册只开放既有 decoder 所允许的匿名 private `mmap`、`munmap`、受限 `mprotect`，以及单线程 `exit` / `exit_group`。未实现编号返回 Linux `-ENOSYS`。`0x40`、`0x50` 不会进入 native ControlRPC、服务权限检查或历史桌面表。

`PROT_EXEC`、shared 映射和已映射页的权限 BBM 更新继续按既有后端明确拒绝。对尚未建立数据 PTE 的合法区间可以调整权限；对已建立映射的同权限请求可以完成。没有将尚未实现的权限改变报告为成功。

## 2. Pending 的保管与调度闭环

新增 `Process` 由现有 task-services owner 持有；没有创建第二套 scheduler、能力账本或物理页分配器。注册的所有可失败检查在 `Vm::prepare` 分配帧之前完成。Process 与续行存储大小计入同一既有 32 KiB VM metadata 上限，不另开预算。

每个新的、已解码 VM 调用分配一个内核生成的单调 request ID。ID 达到上界后关闭进程，不能回绕。`Pending` 或内部 `Again` 会把完整 `user::Context` 移入保存对象，原可运行 Context 清空；保存项同时绑定原 call、request ID、holder/generation、ABI binding 和 captured root/ASID。

下一轮通过既有 D01 dispatch 取得 credit 后，只重试该保存项。`finish_owner_work` 不得越过 Linux controller 提前消费其完成结果；`resume_linux` 位于 `enter` 之前，任何续行结果都会结束当前调度轮次。即使本次完成，也须在下一次正式 dispatch 才能重入 EL0。

完成时恢复全部 Context，仅替换 x0 为结果。尚未受理的重试遇到合法错误可返回 errno；已经受理的请求发生不可重试错误时，关闭 ABI 并保留 Context 和 native 义务，交由独立退休路径处理。

续行将 `ran_workload` 置为 false 不会免除计费。真实 CPU 成本仍由原 `settle_dispatch` 写入线程、CPU、group 账本，超额仍会导致保守退出。新增诊断只观察实际提交的数值，不授权或修改预算。

## 3. 实际停止证据与退出顺序

`user::captured_user_root()` 只在活动异常入口有效。原先 trap 已核对 `ACTIVE`；本次在该处将真实 observed root/ASID 交给每 CPU 的 `STOPPED_ROOTS`。`enter` 等完整用户上下文保存返回后单次消费该值，核对实际根、ASID、非零 kind 和已消费的 ACTIVE，再产生 `Stopped`。缺捕获、错根和遗留/重复 mailbox 均拒绝。

Linux owner 对 Timer、fault 和 syscall 返回再次核对 live registration 的身份。epoch 存活性独立控制新准入，避免合法停止证据因并发 fencing 被误认成伪造身份。

退休的实际顺序是：

1. 关闭 ABI registration，禁止新的 Linux dispatch。
2. `Vm::retire` 排空已接受的 pending unmap，完成 Mapping/Pin/transition 与数据帧责任，退休匿名动态页表。
3. 从 native owner 读取实际 physical responsibilities 和 active reservations，二者均为零后释放 Pending 保存的 Context。
4. 校验并清理固定 root，完成其 ASID invalidation；清空 owner Context。
5. scheduler remove 成功后，最后发布 report state 4 与业务 retired 位。

固定 image/stack/root backing 属于既有永久 pinned arena，并不作为普通动态堆页返还。零计数指本次动态匿名 VM 及其 pending/table 责任；不声称整个内核或永久 arena 的物理使用归零。

当前仍继承历史业务切片的固定 owner/ASID 与 CPU2 接线，不构成进程迁核、通用 ASID 复用、Linux 线程或 fork/exec 实现，也不改变 V0.30.3 统一调度的设计基线。

## 4. 实际运行验证

验证程序为 [`v0303-linux-process.S`](../../tools/fixtures/v0303-linux-process.S)，生产加载器实际加载其独立签名 ELF，随后由来宾 EL0 执行。程序检查 Linux 栈、编号碰撞、非法参数拒绝、匿名页零初始化和读写、权限限制、完成 munmap 后的地址复用、重复空 unmap，以及退出时仍有两页 dirty anonymous mapping 的清理。

本次复用的 browser-trial 几何允许 guard 预留，但禁止提交 guard。验证程序为待启用的 `PROT_NONE` 页显式给出 128 GiB 的非固定 hint，随后无 hint 的 RW 分配验证 first-fit 复用。内核 guard 检查未放松；该程序不证明通用 Linux `mmap(NULL, PROT_NONE)` 地址选择策略。

成功记录见 [`run.json`](evidence/linux-process-chain/native-pass/run.json) 和 [`serial.txt`](evidence/linux-process-chain/native-pass/serial.txt)。后者是仅规范文末空行的阅读视图；原始串口字节保留在 `serial.bin`，未经修改的解码文本保留在原始证据归档中：

| 观测 | 值 |
| --- | ---: |
| protected holder / generation | 258 / 1 |
| Linux SVC 次数 | 15 |
| 内核 VM request ID 最终值 | 8 |
| 已处理 fault trap | 3 |
| continuation resumes | 3 |
| Linux exit code | 0 |
| 退休状态 | 4 |
| 动态物理责任 / 活跃预留 | 0 / 0 |
| UART 丢帧 / 损坏帧 | 0 / 0 |
| 控制面 | 同次启动确认 OFF |

成功内核 SHA-256 为 `4e054ae9ab22ea4cd6504791dbba306268aa13abf70ba49ca4957c55450ee718`；Linux ELF 为 5,304 字节，SHA-256 为 `8e50c88760af9dac98ee666c92109d5cf37a76841eac6f4a1b377ea09ed22053`。完整输入及工具身份见机器可读证据。

运行使用预先存在的 QEMU 10.2.2 定制构建，具有仓库的 per-vCPU PMU/CNTPCT 计时后端，4 个 A53 vCPU、1 GiB RAM、TCG multi-thread、独立签名测试 genesis 的一次性磁盘副本。QEMU SHA-256 为 `64e1beea515c1f4e1a1b1f91e6308d2c19581d7a00ec9c1a6a1ec6959af5d0b8`。这属于模拟来宾执行，不是实体 A53 缓存/TLB、WCET 或跨平台验收。

### 失败记录和性能边界

原始记录完整保留，不以成功记录覆盖：

| 运行 | 结果与可支持的结论 |
| --- | --- |
| dev run01 | 宿主禁止创建 Unix QMP socket，未取得 guest 执行证据；runner 改用已有 QMP stdio pipes |
| dev run02 | Linux 进入 EL0，phase 9 被 guard 检查拒绝；修正验证程序的合法地址 hint，内核 guard 不变 |
| dev run03 | 11 次 syscall / request 5 后以缺省 125 关闭并完成回收；旧记录没有足够因果观测，不能认定其具体关闭原因 |
| dev run04 | 启动 resident 超过既有 8 ms CPU 门，SECURE_DEGRADED；Linux report 尚未初始化 |
| dev run05 | 证实 D01 超额：reserved 2,000,000 ns、actual 2,473,678 ns、settled 失败；125 为内核保守关闭，不是 EL0 phase 125 |
| dev run06 | 完整最小链 PASS，见上表 |
| release run01 | release 编译成功；启动阶段 actual 8,313,636 ns 超过 8,000,000 ns，Linux 尚未准入，运行 FAIL |

run05 证明发生了计费超额，尚不足以确定 VM 工作、准备或结算锁等待分别贡献多少。run06 最后退出轮次的分段值不能解释先前失败轮次。源码保留有界诊断以便后续定位；没有修改预算、scheduler 结算或启动失败门，也没有通过重试次数统计宣称性能问题已解决。release 运行不能记为通过。

## 5. 宿主回归与工程门

| 检查 | 本轮结果 | 证据范围 |
| --- | --- | --- |
| kernel-core feature-on security | 546 通过 | 含实际策略/包签名、注册、ABI 分派；不等于 guest |
| 默认 ABI binding | 8 通过 | feature 关闭时的原 native/ENOSYS 行为 |
| Process owner | 13 个 Rust 行为用例通过 | 真实 controller、Registration、AbiBinding、decoder、完整 Context；VM/epoch 为明确 seam |
| owner 负控 | 3 个变异均编译成功并按预期失败 | 丢 Context、改 request ID、已接受错误直接返回 errno |
| 既有 native VM | 82 通过 | 真实 VM 方法及有界硬件替身；不等于真实 PTE/TLB |
| 既有 table owner | 48 通过 | 真实 owner/FrameMeta 及入口交接控制流；硬件根捕获仍为宿主 seam |
| evidence reader | 8 个 Python 用例通过 | 拒绝未退休、剩余责任、错误计数、错误退出及畸形报告 |
| 最终定向宿主批次 | 14/14 Python tests 通过 | 上述 owner/负控、VM/table 正向和 reader 的包装入口，不与内部 Rust 数量相加 |
| AArch64 编译 | 默认、无 Linux 的 signed task-services、Linux process dev/release 均成功 | 仅 Linux process dev run06 获得本次完整运行 PASS |
| 格式 | `cargo fmt --all -- --check` 通过 | 未放宽检查 |

最终宿主 receipt 对其输入逐项核对，`inputs_unchanged_during_execution=true`。既有 VM/table 的 mutation negatives 与借用 compile-fail 也保留原始通过记录。

机器可读汇总见 [`validation.json`](evidence/linux-process-chain/validation.json)，最终宿主摘要见 [`host-verification.json`](evidence/linux-process-chain/host-verification.json)，构建、失败运行、签名输入、冻结 harness 与负控原始日志见 [`raw-evidence.zip`](evidence/linux-process-chain/raw-evidence.zip)。归档不包含 512 MiB 磁盘、QEMU 可执行文件、内核可执行文件或宿主 harness 二进制；这些可由记录的输入与工具重建。

新增 host 测试和独立 process feature 编译接入既有 workflow；默认 native 回归继续存在。Chromium native source binding 只刷新对应源文件摘要；layout-check 继续返回 `BLOCKED_NATIVE_RUNTIME` / exit 2，`native_ready=false`、`target_runtime=NOT_RUN`。本轮未运行远端 CI，也未把当前有预算失败记录的 QEMU 试验设成自动验收门。

## 6. 复现

使用仓库固定 Rust 1.95.0、AArch64 softfloat target、Clang/LLD、Cargo.lock 缓存，以及上述计时契约的 QEMU。测试签名仅使用公开 RFC 8032 测试向量密钥，不读取部署私钥。

```sh
python3 -B tools/v0303_linux_process_fixture.py prepare \
  --output artifacts/linux-process-fixture \
  --clang /absolute/path/to/clang --rustc /absolute/path/to/rustc

CYXIA_CONTROL_PLANE=off \
CYXIA_STARTUP_CATALOG_DIR="$PWD/artifacts/linux-process-fixture/catalog" \
  cargo build --locked --offline -p cyxia-kernel \
    --target aarch64-unknown-none-softfloat \
    --features v0303-linux-process-trial \
    --message-format=json-render-diagnostics > artifacts/linux-process-build.jsonl
```

首次编译只产生实际 lifecycle roster 待签消息。由该 JSON 中 `cyxia-kernel` 的 `build-script-executed.out_dir` 定位 `startup-catalog/lifecycle-packages-to-sign.bin`，再执行：

```sh
python3 -B tools/v0303_linux_process_fixture.py sign-lifecycle \
  --fixture artifacts/linux-process-fixture \
  --message /actual/kernel/out_dir/startup-catalog/lifecycle-packages-to-sign.bin

CYXIA_CONTROL_PLANE=off \
CYXIA_STARTUP_CATALOG_DIR="$PWD/artifacts/linux-process-fixture/catalog" \
  cargo build --locked --offline -p cyxia-kernel \
    --target aarch64-unknown-none-softfloat \
    --features v0303-linux-process-trial

python3 -B tools/v0303_linux_process_fixture.py run \
  --qemu /absolute/path/to/the-pinned/qemu-system-aarch64 \
  --kernel target/aarch64-unknown-none-softfloat/debug/cyxia-kernel \
  --fixture artifacts/linux-process-fixture \
  --output artifacts/linux-process-run --timeout 45
```

如该 QEMU 需要固件目录，设置 `CYXIA_PINNED_QEMU_FIRMWARE`。fixture 和运行输出目录必须为新的目录，工具不会覆盖已有证据。对 release 验证应在构建与 kernel 路径中一致选择 release，并重新核验该构建的实际 lifecycle roster；本轮该模式的运行结果如前所述仍为 FAIL。

定向宿主复现：

```sh
cargo test --locked --offline -p cyxia-kernel-core \
  --features v0303-linux-process-trial --lib security::
RUSTC=/absolute/path/to/rustc python3 -B -m unittest -v \
  tests.host.test_linux_process_owner tests.host.test_linux_process_fixture \
  tests.host.test_chromium_linux_vm tests.host.test_chromium_native_vm \
  tests.host.test_chromium_page_tables
```

下一项独立工程问题是复现并分解启动/dispatch 的实际 CPU 超额，建立稳定运行证据；完整 libc、动态链接、信号、文件/网络、线程与浏览器仍需各自的实现和验收。
