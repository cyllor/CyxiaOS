# V0.30.3 原生动态 SDK：C、ld.so、libc 与资源退休

日期：2026-12-12。实现起点：`c9c4dc82ea1c59527984c9a350dd67e6546ec6da`，分支 `work/v0303-content-shell-milestone-20261212`。各轮构建、Guest 运行和失败捕获分别绑定实际 source commit，不能互相替代。

**当前状态：IMPLEMENTED_CANDIDATE；已有原始 ld.so 入口证据，main 与完整退休尚未通过。** `687dea37` 的 [run 48922484601](https://github.com/cyllor/CyxiaOS/actions/runs/48922484601) 实际进入原始 loader，并发起 libc mmap，但在 120 秒截止时尚未完成。随后 `d70641b` 合入页读取接续与剩余 Recovery 准入，宿主及构建通过；其 [run 48925198345](https://github.com/cyllor/CyxiaOS/actions/runs/48925198345) 在首次可记录 dispatch 之前进入提前退役，最终被动态清理守卫拒绝，本轮没有运行到 loader 或 FILE 读入阶段。此前失败分别保留原始身份，不能用 host、构建、仅进入 loader 或其它 native 用例移作本动态 SDK 的 Guest PASS。

目标是让固定的真实 AArch64 C ELF 经批准的原始 `ld.so` 加载真实 `libc.so.6`，进入 `main`，产生精确 stdout，以 0 退出，并完成 VM、FILE 和调度上下文退休。本用例仅覆盖这个有限闭包；不构成 `content_shell`、Chromium、V8 JIT、浏览器 B2/B3、生产 BrowserProfile 或独立 TLS 测试通过。C 源码声明了一个 `_Thread_local` 值，但没有独立的 TLS 初始化、隔离、多线程或动态模块断言。

## 1. 独立特性与真实输入

新增 `v0303-dynamic-runtime-trial`，依赖现有 browser capacity/native owner、受保护 Linux process/VM 和 `cyxia-posix/linux-elf`。这条独立试验有自己的签名 RuntimeBundle、CPU2 FILE client 格式和执行报告，不扩大已有静态 native-owner 的授权。现有十个 native-owner case 保持原有矩阵。

实际程序由已有 `tools/chromium_sdk.py probe` 编译：

```c
#include <stdio.h>
#include <stdlib.h>
static _Thread_local int tls_value = 7;
int main(void) { void *p = malloc(32); if (!p) return 2; printf("cyxiaos-sdk:%d\n", tls_value); free(p); return 0; }
```

源文件为 196 B，SHA-256 为 `450cae6c208d70129946c5e64ad341f601a662cd4086b0860ab4e8313d4b05e8`。应用使用锁定 Chromium Clang 24 与 arm64 sysroot；执行库来自 `runtime_sources.lock.json` 认证的真实 Debian arm64 软件包，不能使用 SDK 中的链接桩。

| 对象及签名路径 | 实际长度 | container offset | 固定 load bias | 签名窗口大小 | 实际 PT_LOAD 页 |
| --- | ---: | ---: | --- | ---: | ---: |
| executable `/app/sdk-probe` | 8,048 B | 0 | `0x2001000000` | 200,704 B / 49 页 | 4 |
| interpreter `/lib/ld-linux-aarch64.so.1` | 201,344 B | 8,192 | `0x2002000000` | 270,336 B / 66 页 | 44 |
| library `/lib/aarch64-linux-gnu/libc.so.6` | 1,716,616 B | 212,992 | `0x2003000000` | 1,830,912 B / 447 页 | 430 |

窗口合计 562 页，包含 LOAD 之间的空洞；实际 LOAD 合计 478 页。固定地址是本试验的布局，不是 ASLR 或生产布局承诺。libc 自带 PT_INTERP 是实际输入事实：分页解析的 library 模式接纳它，interpreter 模式仍拒绝嵌套 PT_INTERP。

| 输入 | SHA-256 |
| --- | --- |
| C executable | `cdb3b6f21e317442123d17e383442db5321f40181d67cf718f4432682ed98c56` |
| 原始 loader | `8839358cf3489b3399256c8ad6daff5147e61023cc3dd584966dfb3eb1928035` |
| 原始 libc | `8ca3645e66bacafe8f1f0d3a1919ec2b1f3931ec99015beec432a88ec5a4704e` |
| 1,933,312 B / 472 页 `sdk-runtime.bundle` | `a41df018a8c6f4f67b28423d8a77a75a5a1430281addc981e17d7ab2f5912d00` |
| r5 的 608 B manifest，generation 1 | `49f3e2e8592deb0c5c04ba64a031fd74154c408d505921a8666b1422820794ee` |
| 已签 Linux bootstrap ELF，6,240 B | `49e7893b13f0cffa37cd590ec97b4860947903782172e100dd0d91916d5dc4f0` |
| role 12 FILE owner ELF，69,808 B | `1639d715509cb392301bab522e832593e11166488b1b0c39d8fdfedac1b37294` |
| signed offline config，588 B | `4f8db5adddc5d66c3b3493fc2dcd73384ad916cac7fbab5089431f99a08396f5` |
| 512 MiB fresh seed | `86b40d700080403be49da64ea0eeae96a6ffcf4ce0121797678c8325f2e09e86` |

bootstrap 复用 `tools/fixtures/v0303-linux-process.S` 作为已签名的固定 root 载体。其指令及静态 fixture 成功计数不是动态用例判据。动态入口必须是 loader 的真实地址 **`0x200201b280`**；应用入口为 **`0x2001010800`**。

## 2. 权限、内容身份与预算

`crates/kernel-core/src/security/dynamic_runtime.rs` 只在独立签名验证后返回字段私有的 `VerifiedRuntimeBundle` / `VerifiedRuntimeObject`。manifest 为 128 B header 加三条 160 B record，明确角色、路径、container 子范围、对象摘要、load bias、窗口、全局 runtime generation 和预算。保留字节必须为零；对象范围不可重叠，也不能越过有限 container 或签名 VM 窗口。

签名消息为以下原始拼接，manifest 不再套一层摘要：

```text
b"CYXIA-DYNAMIC-SDK-BUNDLE-V1\0"
    || SHA256(完整 signed offline config)
    || 原始 608 B manifest
```

header 另绑定已签 Linux bootstrap 的 SHA-256。对象摘要、磁盘 bundle 内的内容或自述构建回执都不能独立授予执行权限。试验工具只接受 RFC 8032 section 7.1 vector 1 的公开测试签名密钥；它不提供生产授权。

| 约束 | 当前精确准入值 |
| --- | --- |
| runtime owner | role 0；1 process、1 thread、1 context；child roles 0 |
| VM grant | 1,024 页；另保留已有 1 个 owned page，task 总 committed limit 1,025 |
| FD / IPC | FD 16；IPC endpoint 8 |
| 单次 FILE 源读取 | 最多 256 B |
| stdout / stderr 捕获 | 每个流最多 256 B，溢出不通过 |
| FILE 单对象格式上限 | 仍为 8 MiB；本 container 约 1.84 MiB |
| heap | 固定试验地址 `0x2004000000` 起，最多 128 页，并继续受真实 VM 总额度约束 |

native `Grant::qualify_dynamic` 要求这组精确预算，较小的已签预算不能继承编译时最大值。Recovery、Coordination、FILE owner 和调度派发的原预算没有因这条用例而放宽。

新 FILE client 是 64 B `CYXFCL04`，绑定 CPU2、AArch64 machine 183、inode 1 / generation 1 / ACL generation 1、principal `(2, 1)`，仅授予 READ。其独立签名域为 `CYX/DYNAMIC-SDK-FILE-CLIENT/v1`，消息还绑定 config、Linux bootstrap、真实 FILE owner 三者摘要。旧 CPU3 / ABI3 client wire 及验签入口不被重新解释。

seed 的 inode 1 覆盖 blocks `4270..4742`，root 目录项为 `sdk-runtime.bundle`。readonly ACL 不授予写入、创建或通用路径执行能力。三个 ELF 从同一 FILE 的有界子范围取得独立执行租约；任何活动租约/映射引用继续阻止对应 inode 代次的修改。

## 3. 实际执行链的接线

### FILE owner 与异步内容读取

CPU0 在启动签名和配置准入后，将真实 CPU2 Linux actor、generation、root/ASID 与已授权只读 FILE grant 绑定。CPU2 不借用 CPU3 的 `ReadState`；固定单槽 mailbox 使用 release/acquire 转交有界请求及回复责任。

CPU3 校验实际 capability、lineage、ACL、committed FILE 版本、manifest 和对象范围，再在真实读取中累计对象 SHA。`tools/fixtures/native_dynamic_file_owner.rs` 是 role 12 的通用 READ owner：接收真实 work，执行实际 ADMIT / COMPLETE / work ACK；client ACK 由 CPU2 bridge 的实际完成路径协调。它支持 0..256 B 的真实复制长度，不保留旧 fixture 的六次八字节请求或固定 used 长度假设。

`Pending` 保留原 read ID、verifier 和回执，不能重启为新请求；取消也必须清理已完成但未领取的 token/mapping 或未完成读取，不能用一个摘要替代 FILE 授权。

### 按页发布与真实初始入口

`task_services/dynamic_runtime.rs` 通过 `paged::AsyncSource` 读取元数据。metadata cursor 与 `OwnedPageRead` 在暂停期间保留；每次最多完成一个有界源读取，整个 4 KiB staging page 在可取得前必须准备完成。主程序和解释器由该路径装入；libc 先建立已签窗口，随后由 EL0 loader 的实际 syscall 加载。

`task_vm/runtime_image.rs` 使用既有 VM、FrameMeta 和受保护页表编辑入口，按真实 LOAD/文件范围和 W/X 权限发布页面。匿名 BSS 清零，空洞保持不可访问；替换页遵守原 break-before-make / TLB / cache 规则和真实配额。只有 VM 和 FILE 两边的私有授权都有效时才能安装可执行页。

生产 `build_initial_stack` 构造 AArch64 SysV 的 argc/argv/env/auxv，提供应用 `AT_PHDR` / `AT_PHNUM` / `AT_ENTRY` 与解释器 `AT_BASE`，SP 保持 16 B 对齐。首次 EL0 Context 的 PC 指向真实 `ld.so`，初始 TLS 为零；原 loader 负责重定位、符号解析及其 libc/TLS 初始化。内核不模拟动态链接完成，也不从 bootstrap 跳出一条伪成功输出。

### loader 的有限 syscall 范围

动态 FD provider 只暴露三个清单路径与有界标准流。实际 `openat`、`read`、`pread64`、`fstat`、有限 `fcntl/lseek/readlinkat`、`write/writev`、`brk`、`getrandom` 和批准的 file mapping 由该闭包实现；匿名 VM、信号、futex 和生命周期继续复用已认证的原 owner。

glibc 的 64 KiB 对齐 NOACCESS 占位申请产生真实有限 reservation；后续固定 file LOAD 和 BSS 映射继续受签名 libc 窗口约束。读取大于 256 B 的 loader 请求由有界续执行拆分，例如 728 B `pread`，不缩短返回值来伪造成功。随机数据来自启动时独立 DRBG draw，不使用固定数据、时间戳或地址充当随机性。

本版本拒绝从这个 bootstrap 派生 fork/clone/exec 或不属于本闭包的执行映射。它不提供任意程序运行库发现、通用 `dlopen`、完整 Linux ABI、多进程浏览器沙箱或网络。

### 退出与失败保管

退出先在仍映射的 libc/TLS 用户页上执行有界 robust-list、clear_child_tid 和唤醒；随后在原付费 exit continuation 中分步完成实际 PTE/TLB/frame 退休。VM 余额归零后先 drain 被放弃的 FILE ingress 完成，再逐个释放 mapping 引用、关闭执行 token。失败后同样保管既有请求及已发生的效果。

最终 dynamic phase 4 只能在实际 VM、FILE、FD、reservation 和 pending 责任全部归零且 outer Linux root 已完成其原生退休链后发布。失败路径保留 errno / failure stage，最终报告使用 phase 255；不会因完成了一部分回收而变为成功。

## 4. 精确放行判据

`tools/native_dynamic_sdk_fixture.py run` 使用原生 QEMU driver；`verify-capture` 重新核对签名输入、seed、kernel 内实际绑定与 raw reports，但单独运行后者只产生 `DYNAMIC_SDK_CAPTURE_ORACLE_ONLY`，不声明重新执行了 Guest。

成功必须同时满足：

1. 本次签名内核、fixture、判定器、QEMU 二进制及固定补丁来源绑定，Guest 实际启动，正常关闭 QEMU，控制面为 off；UART 无 lost/corrupt/pending bytes，且无终结失败标记。
2. 受保护 outer Linux report `state=4`、实际 task/generation 非零、syscalls 非零、exit 0、VM live pages 和 reservations 为零。
3. `V0303_DYNAMIC_SDK_REPORT` 为完整 768 B，magic/version/reserved 和输出长度/尾部合法；phase 4，bundle generation 对应已签 manifest。
4. `first_pc == loader_entry == 0x200201b280`，`app_entry == 0x2001010800`；verified/read/mapped masks 均为 7；真实 `read_calls` 在 `1..65536`、`map_calls` 在 `1..1024`。
5. stdout 精确为 14 B `cyxiaos-sdk:7\n`，hex `63797869616f732d73646b3a370a`；stderr 空，exit code 0，无 output overflow，failure stage 与 errno 为零。
6. live FDs、live leases、live VM pages、reservations、pending 全为零。只能用实际退休状态通过，不能用相应配置预算或宿主分配计数替代。

`V0303_DYNAMIC_FILE_CUSTODY` 为独立 optional 128 B 观察：phase、command、pins、mappings、verified bytes、read/job ID、fetching、terminal/work credit、sticky errno 和 issued/admitted/completed/client ACK counters。逐个原子字段的快照可能跨回合；缺失或解码失败不改变成功判据，合法的观察也不能拯救错误的主报告。

## 5. 已执行的核对与原生失败

本记录编写时，动态 fixture / oracle 的 12 项、独立 CI 身份与失败保留的 6 项、block observation decoder 的 7 项宿主测试合计 25 项通过。CI 测试包括真实产生一个忽略 SIGTERM 的子进程，在超时后确认整个命令进程组停止，再允许复制磁盘；回读成功、替代 kernel/QEMU/judge/seed、缺少原生执行或终结失败都不能通过。诊断新增项有修复前 RED 对照，验证 optional 数据无法改变主报告结论。FILE owner 自身的两个 Rust host 用例验证有界请求、实际 payload 摘要和无效 work 拒绝；它们不证明 role 12 已在 Guest 执行。

真实 bundle 经 `check_async_runtime` 的生产分页/启动栈 helper 核对为 `HOST_STRUCTURE`：实际 LOAD 4/44/430 页，metadata 分别读取 775/628/891 B，所有源请求最多 256 B。另一个只读 scratch harness 直接引用生产 `reopen::recover_resident_for_layout`，对 r3 seed 和 R1 disposable 各执行 4,277 次 READ、0 次 WRITE/FLUSH，通过 inode、extent、bitmap、DIR、ACL 及系统对象验证；四种坏结构/ACL 注入均拒绝。这些结果限定在宿主执行的结构验证。

| 本地样本 | 内核 SHA-256 | 实际结果及边界 |
| --- | --- | --- |
| R1 | `c50a9359ba4b1d801a7a15b4fdad7c932ea7e367c83bfc0def4579d646197d05` | `BOOT_RECONCILE_REFUSED`，security `Unknown=6`；redo 全零扫描中的 READ part 3 / ACK 后检查点，随后 9,435,987 ns 超过原 8,000,000 ns resident grant；`SECURE_DEGRADED`，动态报告未初始化 |
| R2 | `3ff583fc1a439a289b3a7b700318fa22b13302f94f92fa099bc80f15ab2abfab` | 同为启动阶段 `BOOT_RECONCILE_REFUSED`；first sector 16320、READ part 6、copy-before；原始观察的前一 checkpoint 到 callback CPU 2,476 ns，callback CPU 2,109,782 ns；`COORD_OVERRUN` 2,082,767 ns，随后 `SECURE_DEGRADED`；动态及 FILE custody 均未初始化 |
| R3 | `bbb6cecfd07ae8cc09f274acee7a6ecb0238a51d67b872291398a5b0e40bb245` | dynamic phase 1 / generation 1，真实 FILE OPEN 校验过程中 pins 1、verified bytes 5,120、issued/admitted/completed/client ACK 均 20；CPU2 `PANIC_STOP`，D01 reserved 2,000,000 ns、actual 4,193,665 ns，而 before-settle 5,795 ns；首次 PC、LOAD/map 及 stdout 仍为零 |

三次 QEMU 均为 10.2.2，二进制 SHA-256 `346f881c2fedb7874662f74bce8ab27206575d2706fc7f74dc95c853386b4bc8`。R1 的旧诊断 decoder 没接纳零区批量读取的 part 2..7；r5 仅对 READ 的 begin/copy/ACK 扩展这组合法序号，原始捕获和原失败记录保持不变。R2 已使用新的有界零扫描切片，仍在启动路径失败；其短前置工作与较长 callback 观察不能被写成 loader 或 C 程序执行失败，也不能仅凭观察归因到单一硬件操作。

R3 另使用 `signed_resident.rs::reserve_recovery`，避免当前余额必然不足时重复发起最终会被 `Exhausted` 拒绝的申请；它减少冗余准入工作，不扩大原预算，也没有证明 R2 的约 2.08 ms callback 峰值已经消失。新增 host harness 直接编译生产 source 的 7 项 Rust 断言通过。R3 的 FILE 数据是失败时的诊断快照，不是完整租约验证成功；当时 `verified_mask=0`、`first_pc=0`、`mapped_mask=0`，故只记录到达真实读取链，不宣称原 loader 已执行。

R4 候选针对 R3 的结算争用路径：before-settle 5,795 ns 到最终 4,193,665 ns 的差额为 4,187,870 ns，位于 gate 结算段。CPU2 最近一次 IRQ 的 2.607872 ms 是墙钟观察；未记录 gate miss 次数或 IRQ 的 CPU 时钟括号，因此不能把整个峰值归因于它。`signed_business` 在原有一个字节 gate 中记录 held / waiting；持有 active grant 的结算等待继续屏蔽 IRQ，使用 WFE 等待，去掉已确认可避免的开 IRQ 等待路径，gate 释放后 DSB + SEV 唤醒。正常 terminal closure 在 seal 后同样发布 DSB + SEV，仅作唤醒提示，不代替终结 ACK；waiter 检查既有 closed latch 后进入原 fatal trampoline。原 Dispatch、开始计时值和 PMU 计费保持不变。`test_signed_scheduler_settlement` 的 10 项实际源码 host 行为断言、arena latch 正/负回归和 AArch64 release dynamic `cargo check` 已通过；这项候选尚未完成新的原生执行，不能由这些结果推导峰值已消失或 SDK 已通过。

R4 另对真实 FILE 读取续执行复用已有双槽干净页缓存：`client_read` 仅对私有、冻结且已授权的只读 execution view 使用 `Fetch::Page`，普通 READ 保留原来的 `Fetch::Range` 路径。`test_file_execution_cache` 直接编译生产源码的 9 项 host 断言通过；顺序 16 次 256 B 请求的旧 `drive_read` 需要 16 次 Range fetch，RED 对照失败，新路径只 fetch 一次 Page，仍保留 16 个 READ 协议模型回合。这些测试覆盖跨页、双槽换出、EOF、Pending、版本校验、Unknown 和授权前提。Unknown 保留原 fetching / pin 责任，不安装新 cache metadata，也不重新发起读取。该改动不新增缓存槽位，不放宽授权、工作量或预算；host 模型结果不能替代 Guest 中实际 FILE owner 的运行。独立 CI 已加入两个新测试模块。

当前 r5 的实际 catalog 与 r4 逐字节相同，generation 1；source bindings 已更新。`prepare.json` 保留准备时 `lifecycle_signature=NOT_CREATED` 的事实；后续真正构建产生的 `lifecycle.json` 与 `catalog/lifecycle-packages.sig` 单独记录签名，不回写或伪造旧 preparation receipt。

R4 原生复跑使用内核 `a1556baa90ec1e47a087b099d17f7a2d2fbcff54cedefdc479630c58ac2ee7b9`，再次在启动媒体扫描阶段失败：`V020_SIGNED_RESIDENT_OVERRUN` 的实际 CPU 为 15,606,609 ns，原额度为 8,000,000 ns，随后 `SECURE_DEGRADED`。动态报告未初始化，因此本轮没有验证结算等待和执行缓存在 Guest 中的效果。原始捕获另存为 `local-r4-captures.tar.gz` 及逐项摘要索引，原 R1–R3 归档保持不变。独立 CI 将在相同预算与判据下重新构建并执行；当前仍未取得原 loader / main 的运行通过证据。

## 6. 复现入口

以下命令从仓库根执行。`$SDK_ROOT`、`$RUNTIME_ROOT`、`$FIXTURE_DIR`、`$NATIVE_QEMU_SOURCE`、`$SIGNED_KERNEL` 和 `$CAPTURE_DIR` 指向调用者实际保存的输入/输出；新 prepare、target 和 capture 目录必须不存在。

先用已有 SDK/runtime 工具验证材料并重建真实 C probe：

```bash
python3 -B tools/chromium_sdk.py verify --sdk "$SDK_ROOT"
python3 -B tools/chromium_debian_runtime.py verify --runtime "$RUNTIME_ROOT"
python3 -B tools/chromium_sdk.py probe --sdk "$SDK_ROOT" \
  --runtime "$RUNTIME_ROOT" --output "$C_PROBE_DIR"
python3 -B tools/native_dynamic_sdk_fixture.py prepare \
  --output "$FIXTURE_DIR" --clang "$SDK_ROOT/clang/bin/clang" \
  --rustc "$(rustup which rustc)" --image "$C_PROBE_DIR/sdk-probe" \
  --loader "$RUNTIME_ROOT/rootfs/lib/ld-linux-aarch64.so.1" \
  --libc "$RUNTIME_ROOT/rootfs/lib/aarch64-linux-gnu/libc.so.6"
```

fixture 严格检查上述三份固定 ELF 身份，替代构建需要单独评审 fixture 修订。准备后先编译该配置的 unsigned 内核，从此次 Cargo JSON 中唯一匹配 kernel 的 build-script OUT_DIR 取得 `lifecycle-packages-to-sign.bin`，使用已有 `v0303_linux_process_fixture.py sign-lifecycle --fixture ... --message ...` 验证并签署，再重新编译 signed 内核。新独立 CI driver 自动完成这两次构建、来源核对及真实运行：

```bash
python3 -B tools/native_dynamic_sdk_ci.py run \
  --output "$SDK_NATIVE_OUTPUT" --target-dir "$SDK_NATIVE_TARGET" \
  --sdk "$SDK_ROOT" --runtime "$RUNTIME_ROOT" \
  --rustc "$(rustup which rustc)" --cargo "$(rustup which cargo)" \
  --qemu-source "$NATIVE_QEMU_SOURCE" \
  --qemu "$NATIVE_QEMU_SOURCE/build/qemu-system-aarch64" \
  --expected-commit "$(git rev-parse HEAD)"
```

driver 要求干净、已跟踪的精确提交和新 target，保留两个构建的 JSON、roster、签名、实际 kernel、原始 Guest 捕获以及来源清单。它不会把宿主未执行 Guest 的错误标成原生失败，也不会把启动后的失败改成 NOT_RUN。独立 workflow 仅增加一条新 job，不改变旧 native-owner 矩阵。QEMU 构建依赖使用仅属于本 job 的 Ubuntu 官方 source-list 与 lists 目录，保留 Ubuntu keyring / Release / 包签名检查，避免 runner 镜像中的无关第三方 apt 源阻断；不修改系统原有源配置。

已有 signed kernel 的直接原生运行与单独回读入口：

```bash
python3 -B tools/native_dynamic_sdk_fixture.py run \
  --qemu "$NATIVE_QEMU_SOURCE/build/qemu-system-aarch64" \
  --qemu-source "$NATIVE_QEMU_SOURCE" --kernel "$SIGNED_KERNEL" \
  --fixture "$FIXTURE_DIR" --output "$CAPTURE_DIR" --timeout 120
python3 -B tools/native_dynamic_sdk_fixture.py verify-capture \
  --kernel "$SIGNED_KERNEL" --fixture "$FIXTURE_DIR" --capture "$CAPTURE_DIR"
```

有界 host 验证命令：

```bash
python3 -B -m unittest -v tests.host.test_native_dynamic_sdk_fixture \
  tests.host.test_native_dynamic_sdk_ci \
  tests.host.test_scratch_block_observation.BlockObservationDecodeTests
cargo test --locked --offline -p cyxia-kernel-core \
  --features v0303-dynamic-runtime-trial --lib security::dynamic_runtime
cargo run --locked --offline -p cyxia-posix --example check_async_runtime \
  --features linux-elf -- "$FIXTURE_DIR/catalog/dynamic-sdk-manifest.bin" \
  "$FIXTURE_DIR/catalog/sdk-runtime.bundle"
```

证据归档字段与每轮独立目录要求见 [动态 SDK 证据目录说明](evidence/v0303-dynamic-sdk-20261212/README.md)。其中已有 R1、R1-repeat、R2、R3 的 82 份失败捕获包及逐项摘要索引；大体积内核、QEMU 和磁盘不包含在该诊断包中。原始工作树身份及失败结论保持不变，后续 CI 另行绑定自己的实际提交、构建和运行，不填入尚未产生的 Guest PASS。

### 浏览器原生源码绑定更新

`89c04827008615004c53535821568ed2b5352adb` 的 [Chromium foundation 运行 48916701632](https://github.com/cyllor/CyxiaOS/actions/runs/48916701632/job/150445357255) 在 source-and-host 步骤保留为失败：三个用例由 `Native reference changed: crates/arch-aarch64/src/vectors.S` 拒绝，完整核对发现 `sandbox_profiles.json` 中 11 个源码 SHA 仍为本轮实现前的身份。后续修订仅以实际源码重算这 11 个 SHA，并更新 `upstream.lock.json` 对该 profile 的唯一摘要引用；几何、容量、`native_ready` 和状态等语义字段保持原值。旧绑定在本地同样使原三个用例失败，更新后这三个用例通过，其中篡改源码绑定及缺失后端文件的负对照继续拒绝。此更新恢复来源一致性，不代表原生容量或浏览器运行验收；原提交的失败记录及正在运行的其他证据不被覆盖。

同一运行的 [native-build job 150445357213](https://github.com/cyllor/CyxiaOS/actions/runs/48916701632/job/150445357213) 完成各项 AArch64 编译后，在 WP-05 linked terminal checker 仍要求旧的 `STLR → MOV` 尾序列时失败。后续 checker 严格要求已经发布的 `STLR → DSB ISHST → SEV → MOV → terminal handoff` 顺序；普通与 software PAN 布局均新增缺 DSB、缺 SEV、交换 DSB/SEV 三类拒绝控制，不通过跳过指令来接受新 ELF。原 job 的失败身份保持不变；host checker 回归通过不代替下一提交的 linked ELF / Guest 检查。

后续 `b05d626ba0ab33297e6bcd30ad9a40db84366de8` 的 [Foundation 运行 48917548542](https://github.com/cyllor/CyxiaOS/actions/runs/48917548542) 已通过原源码绑定步骤及完整 native-build / linked WP-05 检查；source-and-host 随后在 WP-02 拒绝过期的 B0 候选依赖摘要。此次仅重绑定 `profile_binding_candidates.json` 中涉及 `upstream.lock.json`、`sandbox_profiles.json`、`task_vm.rs` 的 19 个 `evidence_refs.sha256`，所有候选值、38 个键、9 个 CANDIDATE / 29 个 STILL_UNBOUND、NOT_RUN、冻结设计及历史重绑定记录保持不变。原 WP-02 的 44 项测试在旧摘要下重现失败，重绑定后连同既有负对照全部通过；b05 的原失败记录保留，新的来源一致性检查不提升任何运行验收状态。

更新后的 checker 已另行检查本地真实 R4 ELF（SHA-256 `a1556baa90ec1e47a087b099d17f7a2d2fbcff54cedefdc479630c58ac2ee7b9`），其 linked vectors / stack gate 检查通过。该 ELF 的原生动态用例仍保留前述启动失败结果；静态 linked 检查没有改变它的 Guest 结论。


### 独立 CI 首轮：已验证真实内容和装载，初始栈路径拒绝

[89c04827 的独立动态 SDK 运行 48916701470](https://github.com/cyllor/CyxiaOS/actions/runs/48916701470) 已真实启动 Guest。实际报告为 phase 255、failure stage 6、errno -14、exit 126；`first_pc=0`，未进入 ld.so。三个原始 ELF 的 verified/read masks 均为 7，主程序和解释器的 mapped mask 为 3、已装 48 页。FILE issued/admitted/completed/client ACK 均为 8,223（完整对象校验 7,525 次加后续读取 698 次），退出后 FD、执行租约、VM、reservation 和 pending 五项余额全部为零。这是失败后的真实回收证据，不能作为成功执行证据。

确定根因是 stage 6 使用 `copy_out_pool`：其 `VmPool::fragment` 只接受动态 VMA 区间，而初始栈位于已有固定根的 stack 区。修复改为在同一个 canonical `VmPool::with_space` 注册作用域中调用 `copy_out`，由 `Space::fragment` 检查固定栈的实际 span、祖先页表、物理页和 RW 权限。未扩大动态区间、权限或任何预算。实际生产分支与 walker 的 host 回归保留旧路径 RED（合法固定栈返回 EFAULT，零复制）；新路径五项通过，覆盖固定栈成功、Busy 保留、guard/越界/只读拒绝、错误页表及身份拒绝。原 AArch64 release 构建已通过。构建、host 路由及 CI 原始捕获的作用域分别保留；下一提交仍需真实 Guest 验证修复。

本地 R5（kernel SHA-256 `3b3f745074e723f3fdcb8e48bd8da7aaf6a7c647bf447aaf870e2a3a0000bdd0`）已经运行修复候选，但在启动阶段出现 SECURE_DEGRADED，动态报告尚未初始化，故不能验证 stage 6 修复。本地未用重复运行、放宽预算或更换判据取得通过。

首轮 CI 还暴露原流程耗时：动态失败时 finished_ns 为 111,123,011,168；CPU0 的 519 次 FILE runtime 窗口实际 CPU 总计 719,256,847 ns。每 100 ms 窗口仅完成一个冷页获取，单次平均约 1.386 ms CPU，形成明显空等。尚未执行的 libc 文件装载至少涉及 6,657 个 256 B 请求及约 415 个冷页。后续性能优化须保留同一 8 ms Recovery、2 ms Coordination、120 s 总期限、真实 FILE 回执和完整身份检查；本记录不把这个趋势推算当作尚未发生的超时。

原始独立 CI 报告、UART/QMP 和身份清单保存于 `ci-89c04827-captures.tar.gz`，逐项摘要见 `ci-89c04827-index.json`；它们继续绑定原提交和失败结果。


### 后续 CI：确认完整对象校验的吞吐限制

[b05d626b 的动态 SDK 运行 48917548541](https://github.com/cyllor/CyxiaOS/actions/runs/48917548541) 和 [d16ba3c0 的动态 SDK 运行 48918679272](https://github.com/cyllor/CyxiaOS/actions/runs/48918679272) 均真实启动 Guest，在原定 120 秒截止时未完成。两者 dynamic phase 均为 1，verified/read mask 为 3，mapped mask、first PC、Linux syscall/fault 和 stdout 均为零；主程序和解释器已经验证，第三对象 libc 仍在进行完整 SHA 校验。b05 的真实 READ/ADMIT/COMPLETE/client ACK 均为 5,107、verified bytes 为 1,307,120；d16 分别为 3,719 与 951,792。两者 FILE pins 均为 3、最后 FILE error 为零，未捕获到 PANIC_STOP 或 terminal owner。这些快照不能证明全程无预算峰值，也不能归因于尚未开始的 ld.so syscall、映射或 TLS。

[d16 的 Foundation 运行 48918679414](https://github.com/cyllor/CyxiaOS/actions/runs/48918679414) 的 native-window、native-build 和 source-and-host 全部成功，真实 CI 已确认前述 B0 SHA 闭包恢复。动态 SDK 的 FAIL 独立保留；基础回归成功不提升其执行状态。

### FILE 吞吐候选：两页预取与 ACK 后单次续发

仅在 `v0303-dynamic-runtime-trial` 的私有冻结执行视图中，CPU0 可在同一个 Recovery writer 下获取相邻两页。每页仍执行原 `fetch(Page)` 的 FileVersion 核对和 I/O checkpoint；count、整数溢出及 EOF 在读取前与发布前均受约束。第一页面继续使用原 Command 的 4 KiB buffer，第二页面使用单独 4 KiB 静态 staging，不在 owner 栈上传递 8 KiB 返回值。CPU0 对整个命令成功后才发布 DONE，CPU3 匹配版本和 source 后直接复制到原有两页 cache，完整复制后才发布 cache metadata。跨页 READ 已经需要的缓存页不能被预取换出。`Unknown` 保留整个 command、DONE 和 staging，通用取消或遗弃消费路径也不能释放这份未决责任。

预取不签发 FILE 完成回执，也不推进对象 SHA。每个最多 256 B 的 READ 仍分别经过原 READ、ADMIT、COMPLETE、work ACK 与 client ACK。`Command::Open` 在真实 client ACK 已清理当前 read ID 并推进真实 SHA cursor 后，可在同一回合提交至多一个后继 READ；它重新检查 CANCEL、调用者及 cursor，且不会循环消费尚未产生的第二份回执。最后一个 ACK 仍由真实 digest 验证形成 token。此调整消除每 256 B 后人为清空 owner 队列造成的休眠。

两页 cache 回归的 16 项和 Open 续执行回归的 9 项均执行生产 Rust 代码；存储介质与 owner 调度使用明示 host seam。旧路径在同一吞吐断言中需要 2 次冷页工作回合，新路径只需 1 次；旧 Open 路径 ACK 后计数停在 `[1,1,1,1]`，新路径为 `[2,1,1,1]`，且连续 16 块仍必须完成 16 次真实协议生命周期。这些结果证明有界行为与原回执约束，不是 Guest 速度或 `main` 已执行的证据。

本地 R6 签名 AArch64 release 构建完成，ELF SHA-256 为 `23435d14f1ae57c785603efa9eb634c61a83d8e4e3c5e3657324222c7202a392`。实际 ELF `V0303_KERNEL_METADATA_REPORT` 为 490,197 / 524,288 B，包含新增 staging 的完整 4,096 B；原 ReadState 16 KiB 限制继续成立。它来自 d16 基线加本段候选的未提交工作树，不能重标为后续提交的原生证据。原 8 ms Recovery、2 ms Coordination、120 s 总期限及严格 stdout / 退出 / 回收判据保持不变。


R6 实际 QEMU 结果仍为 FAIL：启动 FILE journal 路径出现 `SECURE_DEGRADED`，Recovery resident 实际 27,893,864 ns 超过原 8,000,000 ns。动态报告和 FILE custody 均未初始化。原始 block 观察停在 `drain_before / capacity_matched_before_atomic_queue_drain`，前一 checkpoint 后工作 1,310 ns，callback 区间 26,313,176 ns；这一观察不能独立确定峰值发生于哪一个具体硬件或模拟器操作。该样本未执行新的动态预取或后继 READ 路径，故不能据此评价它们的原生吞吐效果。定向格式化后再次执行 cache / Open / stack 的 30 项实际源码 Rust 断言、独立 CI driver 的 6 项拒绝测试和 74 项来源/B0/布局回归均通过，仍待独立 CI 建立执行证据。


### 调度结算与 FILE 等待修复

[5b3e8d8 的独立动态 SDK 运行 48920614814](https://github.com/cyllor/CyxiaOS/actions/runs/48920614814) 在约 76.39 秒实际进入 CPU2 `PANIC_STOP`。D01 原预留为 2,000,000 ns，进入结算前为 9,979 ns，取得 scheduler gate 后为 2,068,035 ns；后一个样本在调用账本 `settle_dispatch` **之前**取得。该差额定位到锁等待/重试及末次 PMU 读取区间，未单独证明其中每个操作的成本。动态报告仍为 phase 1、verified/read masks 3、first PC 0；FILE 已校验 1,290,224 B，issued/admitted/completed/client ACK 为 5,042/5,041/5,041/5,041。原始失败不能写成 loader syscall 失败。

固定 QEMU v10.2.2 源码 `target/arm/tcg/translate-a64.c::trans_WFE` 在 `CF_PARALLEL` 时把 WFE 当作 NOP；当前 IRQ-masked 等待因此仍可消耗当前 vCPU 的实际 CPU 时间。原 `release_scheduler` 的 `swap(0)` 还会清除已登记等待者，让新的普通操作抢先取得锁。新增生产源码行为回归直接复现该插队：旧实现 RED，新实现保留一个字节 gate，以 HELD 位和最多三个登记等待者计数表达责任；释放只清 HELD，普通操作只允许从零取得，结算者通过一次 CAS 取得并减少自己的登记。无竞争路径保持原快速取得，所有等待 CPU 仍计入原 Dispatch；异常终结和溢出保持原拒绝路径。该修复不是 FIFO 或任意平台等待上界的证明。

`Group::wake` 原先会对整个 FILE 对象校验期间的每次 `dynamic_pending` 再次唤醒 CPU2。此时 QUEUED mailbox 的进度完全归 CPU3，CPU2 重试不能产生新进度。新增查询只在既有 CPU/epoch/actor/root/ASID 绑定下读取 mailbox phase：QUEUED 未完成时保留阻塞，EMPTY/READY 允许原续执行重新授权并推进；不读取或消费 CPU3 的 Mail，不生成完成。只有确实等待 FILE 的阶段使用该提示，VM、固定栈、已准备页、匿名映射、信号及退出/取消清理不受抑制。查询错误进入原实际拒绝与清理路径，READY 晚到和 scheduler Busy 保留可重试状态。

本轮分别取得旧算法 RED 与新行为 GREEN：scheduler gate 14 项 Rust 断言，动态 wake 17 项 Rust 断言；其中旧唤醒调用点作为反向回放继续失败。它们仅证明宿主下实际源码的状态/权限/记账行为，不代替 Guest。独立动态 workflow 同步执行新增 wake 测试；浏览器 source SHA 引用随真实代码更新，候选值、历史记录、运行验收状态和正式门保持原义。

本地精确 `5b3e8d8` 基线另在启动恢复阶段 `SECURE_DEGRADED`，原 8,000,000 ns Recovery 实测 11,574,182 ns；动态报告尚未初始化。原始 block 观察将约 9.563 ms 增量定位于 poll 入口的时间采样区间，其墙钟括号约 9.644 ms，回调本体仅 16,654 ns。该观察不能区分采样、同步 helper 与其间执行，不据此更改启动代码、模拟器或原预算，也不作为动态候选的成功或失败证据。

本切片对应 LA-T02 与 LA-T19 的 main 前子场景，并消费 LA-T06/08/09/11/12 的有限前置能力。C probe 是固定 SDK 重新编译的应用，loader/libc 是原始认证包字节。未映射真实 vDSO、未验证首次线程/join/取消/信号，因此即使本探针成功，也不自动提升 LA-T19 整组、完整 L3、任意原始 Linux 应用或 Chromium 的运行状态。


### 687dea37：原始 ld.so 实际执行，libc 文件映射仍超时

[独立动态 SDK run 48922484601](https://github.com/cyllor/CyxiaOS/actions/runs/48922484601) 使用 source commit `687dea3707cb4ab35b9cc7fff101c81ae0e48c38`、tree `1a0d306c51cd50705a60da1d995348be35969c2f`；实际 signed kernel SHA-256 为 `b2b1335c8883cbb2224f4cb44fe8e9af1d1c65c8847990a0775328e2e2c53972`。其 3,385 项已跟踪源码输入与本地同一 tree 逐项相符。QEMU 仍为锁定的 10.2.2 / MTTCG / 四个 Cortex-A53，沿用原 PMU 与 CNTPCT 补丁；Recovery、D01、FILE owner 和 120 秒截止均未放宽。

实际动态报告为 phase 2，`first_pc == loader_entry == 0x200201b280`，应用入口 `0x2001010800`。verified/read/mapped masks 为 7/7/7，表示三个对象都已发生相应操作，**不表示全部 libc 页已装完**。原 loader 的最后 syscall 为 222 (`mmap`)，参数为地址 `0x2003000000`、长度 1,826,832 B、权限 5、flags `0x812`、FD 3、offset 0。截止时 `read_calls=2837`、`map_calls=181`；没有 C main 的精确 stdout，也没有完成退出/退休。failure stage 与 errno 均为零，只表示未记录动态错误，不能将这轮超时改为 PASS。

FILE 观察记录 issued 10,363、ADMIT / COMPLETE / client ACK 各 10,362；command 为 Read，last_error 为零。动态 FD 4、lease 6、reservation 3、pending 1。计数可能跨回合，不是事务完成或资源归零凭证。UART 951 frames，lost / corrupt / pending bytes 均为零，未捕获 terminal 终结记录。

该轮 CPU0 的 332 个 FILE Recovery 批次实际 CPU 总计 673,448,605 ns，最高单批 2,972,100 ns；原额度仍为每窗口 8,000,000 ns。运行日志中的 FILE 服务约在第 455 个 100 ms 窗口附近开始，说明总 120 秒还包含启动开销。源码另确认：`run_tasks` 主恢复选择每窗口一次，`reserve_recovery` 在同窗口已有扣账后只能等待下窗再申请完整 8 ms；动态每个 256 B 分块在消费完成后也会先返回，下一次 CPU2 派发才提交后继读取。这些是后续待修复的多余等待，不是修改预算或截止的理由。

[原始小捕获](evidence/v0303-dynamic-sdk-20261212/ci-687dea3-captures.tar.gz) 与[逐项索引](evidence/v0303-dynamic-sdk-20261212/ci-687dea3-index.json)保存 26 个未经改写的报告、UART/QMP、源码清单、lifecycle 消息和 QEMU 来源。原始 artifact `16593934092` 的 ZIP SHA-256 为 `545da7153cee49ee597c9d7068338b77ff6d78d42b984905c188ad5b11168f2c`。该轮只证明本固定闭包已经通过原始 ld.so 入口并开始加载 libc；LA-T02、LA-T19 前置子项及其他部分证据仍不能提升为完整 L3、main、Chromium 或正式验收。


### 后继页读取接续

`Source::poll_page` 仅在本次真正消费一个 `Reply::Read` 后、该页仍未准备完整时，最多再调用一次现有分页读取。单生产者 mailbox 此时为 EMPTY，第二次调用只发布精确后继块并返回 Pending；不会在同一 D01 回合消费第二条回执。stage 5 的主程序/解释器页与 stage 7 的 libc file Map 使用该入口；metadata 和普通 Work::Read 保留原路径。

实际 production Source、bridge poll/auth/drain、PageRead/OwnedPageRead 及两个调用点组成的 host 回归保留旧单次 poll 的确定 RED。新实现 8 个 Rust 行为用例通过：一个 4 KiB 完整页的 CPU2 提交/消费步骤由 32 次减少为 17 次，仍需 16 条最多 256 B 的真实 READ 回复；prepared 页重试、末块/EOF、Pending、身份和对象代次错误、取消/drain 均保留原责任。这里的 CPU3 完成发布是显式测试 seam；该结果不证明原生吞吐、owner 实际运行或 main 通过。既有 D01、FILE owner Sleep/预算和捕获截止未修改。


### 同窗口额外 FILE Recovery 准入

新增路径仅在 `v0303-dynamic-runtime-trial + cyxia_file_read_client` 启用。CPU0 在该窗口的角色、控制和 console 获得原有服务机会后，若没有 audit、role、arena 或 snapshot 待办，可为 FILE 增加一次使用真实 Recovery 剩余余额的机会。开工前先执行 `sample_gap`，拒绝跨入尚未安排角色首轮的新窗口，保留原 50 ms wall headroom，并要求剩余余额至少为原 2 ms operation margin 的两倍，即 4 ms。真正的 grant 仍由原 ledger 授予，原每 100 ms 窗口 8 ms 上限不变。

首次准入额度不足或 ledger Exhausted 时返回未准入，不进入媒体操作，也不等待下个窗口。其他账本错误保持错误。准入后原 Sample / Turn 直接成为 `RecoveryBatches.active`，后续仍用未修改的 checkpoint、真实结算以及必要时完整 grant 的跨窗续租。不能将整条 I/O 描述为非阻塞；本次只消除了首次准入中的必然等待，没有新增深层 Busy yield，也没有修改 drive_metered 的 Unknown / fence / retain 语义。

每窗口最多一次额外准入尝试；尚无 FILE job 时最多每 2 ms 重查，并在原 50 ms headroom 边界停止。所有 gap、轮询和等待仍计入原 Coordination。额外操作不推进 `RecoveryOrder` 轮转；如果已经接纳的操作跨窗，只依据最后实际结算的 Recovery 窗口暂停该窗重复的完整 Recovery 选举，角色 `next_window` 仍按原路径补排，不能再次因无足额 grant 把角色推迟一窗。

新增 13 个生产源码 Rust host 用例通过；原完整 Recovery 准入的 7 个用例仍通过。确定 RED 用旧完整 grant 路径实跑：已有 2 ms 扣账时，首次准入采样从 2,000,001 ns 等到 100,000,000 ns；新路径在原窗真实授予剩余 6 ms。覆盖余额不足不进入媒体、跨窗拒绝、partial→full 正常续租、真实结算、一次尝试、角色补排、Coordination 超额与 Unknown/fence 保管。时钟与设备 seam 不提供原生耗时证明。合成后的 signed catalog 配置已通过 AArch64 release `cargo check`，完整签名构建及 Guest 仍由下一轮独立 CI 核验。

合成回归共 130 项 Python unittest 通过（其中部分调用生产 Rust 行为 harness，计数不重复相加），包含动态输入/oracle、原始失败保留、FILE 租约/缓存/OPEN、初始栈、唤醒、读取接续、完整/额外 Recovery、调度结算、零区扫描及当前浏览器来源绑定。验证范围与原始日志见[验证索引](evidence/v0303-dynamic-sdk-20261212/runtime-overlap-validation.json)。


### d70641b：首个可记录派发之前提前退役

[run 48925198345](https://github.com/cyllor/CyxiaOS/actions/runs/48925198345) 绑定 commit `d70641b0c3c7d61e2f36b6795bdf6915fe44026b`、tree `4070434c4edf8e0986081f2fd8ac0b4009034ac5`；3,387 个 source manifest 项逐一与 Git blob 相符。实际 kernel SHA-256 为 `d65c2baa0707c90cde0020f3b6ea875f0d70a0f316926cf709832902368f4630`，原始 artifact 的 SHA-256 为 `06d4fc9c16fa24c69a6822be00e0a1a99a88497b7198d7a9352d09a537537792`。

实际动态报告保持 phase 1、first_pc 0、三个 masks 0、read_calls/map_calls 0、stdout 为空；live_fds 3/pending 1 恰好是 CPU0 prepare 阶段初始化的标准流与准备责任，不能证明 CPU2 运行过动态 continuation。FILE custody 和九项 dispatch diagnostic 均为零。外层 Linux 报告 state 4，但 exit 125、syscall/fault 计数为零，不能判成功退休。约 101.071 s 时 CPU2 发布 `BUSINESS_FAULT=0x53420001`；四核停核确认均完成，UART frames 48、lost 1、corrupt 64，捕获也不满足干净 UART 判据。

精确 ELF 与原始栈共同定位了终结尾部：`finish_linux_retirement` 发布外层 state 4 后，`dynamic_finish_retirement` 发现动态内部 stage 不是 9，跳到共享 fatal 块。**更早为何进入 retire，本次旧观察没有给出原因。** 当前没有实际 reserved / before_settle / actual 数字，不能沿用 5b3e8d8 的结算超额解释，也不能因共享 fatal 块附近出现 D02 指令而归因 D02。

启动媒体记录 991 批、累计真实 CPU 4,445,169,879 ns，没有任何 FILE_RUNTIME_BUDGET。因此这一轮不能测量 d706 新 FILE 接续的运行收益。[小证据包](evidence/v0303-dynamic-sdk-20261212/ci-d70641b-small-evidence.tar.gz)及[索引](evidence/v0303-dynamic-sdk-20261212/ci-d70641b-index.json)保存 35 份未经改写的相关捕获与逐项 SHA；完整原始 artifact 为 `16594948545`。原失败状态保持不变。

### 首次 worker 退役观察与启动重查门

新增的可选 `V0303_DYNAMIC_WORKER_OBSERVATION` 使用 16 个 u64（128 B，已加入原 KernelMetadata 计费），只由真实 CPU2 的动态 worker 写入。首条已覆盖的退役分支以 0→1→2 发布并冻结：三个 epoch 变化位置、初始 dispatch 拒绝、实际 settlement 失败和未启动 grant 取消失败分别有独立 origin。记录保留实际操作时间、Scheduler 单调时间与 recovery generation floor；读取发生在已有 owner 范围内，没有新锁。它不是全系统首次故障记录，也不构成执行或成功证据。

独立的真实 Scheduler 反例证明：CPU2 的旧跨窗 Service receipt 尚未结清时，初始 dispatch 可以合法返回 Busy；原 worker 将它当作永久错误并退役。修复只让这个派发前 Busy 释放 permit 后走原 `poll_later`，保留原上下文；其余 20 类错误、失败取消、超额结算和 quarantine 行为保持不变。此反例与 d706 的具体首次退役原因没有建立因果关系，不能写成该次 Guest 失败的根因。

d706 的 WaitTrace 同时确认：启动 roster 尚未输出完时，新增的无 FILE job 重查已按约 2 ms 间隔唤醒。extra Recovery 的外层条件现收紧为 `dispatch_ready && ready_record.is_none()`，位于任何 extra 余额检查及重查之前。原 FILE 主服务、角色/控制次序及所有预算保持不变。这个门消除已观测到的无效启动工作，尚不证明解决 d706 的首次退役。

解码器严格检查记录身份、发布状态、六种 origin 和各字段约束；全零表示未记录，raw error 0 表示 Format。缺失、半写入或非法可选记录只进入 capture error，不会补全 mandatory SDK 报告或将 FAIL 改成 PASS。dynamic `verify_report` / `verify_execution` / `verify_extra` 及 generic process `verify_report` 与 d706 逐字相同。新增 worker、observer 与启动门的定点 RED/GREEN 行为测试已通过；组合构建与新一轮 Guest 结果分别记录，不从这些 host 测试推导 main 已执行。

组合验证：141 项 Python unittest 通过（其中直接运行生产 Rust 行为 harness，计数不重复相加）；原 catalog、control-plane OFF 的 AArch64 release dynamic `cargo check` 通过。当前绑定和所有测试源摘要及原始日志列于[验证索引](evidence/v0303-dynamic-sdk-20261212/worker-observation-validation.json)。这轮没有本地 Guest PASS 声明。
