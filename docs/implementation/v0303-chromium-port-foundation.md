# V0.30.3 Chromium 移植首批实施

日期：2026-12-08（Asia/Shanghai）。代码来源：`6c3899fc0e9536d385507f19fbfa556a02b74888`。设计来源：主包 `browser-port-integration-r1`、浏览器方案 0.2、LAC 0.3。实施入口见 [ports/chromium](../../ports/chromium/README.md)。

## 本次范围

本轮开始执行用户已确认的 Chromium 源码移植方案，交付三个可审查增量：固定上游输入和可重复源码准备、真实 V8 沙箱初始化补丁、接入原生加载/调用路径的受保护 ABI 分派门。B0 仍在进行，B1 只完成本文列明的内部切片；B2 多进程窗口及后续完整工作流尚未运行。

原生调度器、资源与授权所有者保持既有职责。本轮没有把历史 `ported` / `legacy-desktop` 配置认定为 v0.30.3 统一 CPU 浏览器运行底座，也没有引入浏览器专属调度器、权限账本或新的 syscall 编码。

## 需求到实现

| 设计条目 | 实现增量 | 本轮证据与限制 |
| --- | --- | --- |
| §7.1 固定上游；B0 | Chromium/V8/DEPS/工具链来源锁与逐文件摘要；独立准备工具 | 源码切片可复核；完整依赖、目标 SDK 和运行时闭包仍未齐备 |
| BA-01；BR-22/BP-T22 | 盘点所选 V8 的完整预留，并在 CyxiaOS 构建选择下禁止不完整预留降级 | 上游补丁及宿主控制流测试；没有新的可运行 VA Profile 或按需页提交结论 |
| BA-03；§6.1；BR-18/BP-T18 | 在调用号解释前消费现有所有者认证的内部 ABI 绑定；保留 Native v3；Linux 缺失分支拒绝 | 直接接入原生 Rust 消费点及正负测试；Linux 加载、通道、沙箱安装和原生攻击测试未完成 |
| BA-02；BR-17/BP-T17 | 固定 V8 JIT 接点，明确该配置的 W^X/发布缺口 | 接点清单是源码分析，不代表 JIT 发布协议或实体缓存验证通过 |
| BA-04/05；BR-19/20 | 保留派生、继承净化和可信网页主体责任 | 本轮未实现 zygote、原生 sandbox broker 或网页主体映射 |

冻结主包、G1 准备包、历史审计原件和原生 19 调用表均不作为本轮输出目录。设计候选的 `UNBOUND`、运行 `NOT_RUN` 保留其原始证据身份；本轮实际来源和结果另行登记，不回写历史 PASS。

## 固定上游与 VA 冲突

| 对象 | 本切片来源 |
| --- | --- |
| Chromium | `158.0.8127.107`，commit `03768130ff041b65ae5b9ec12e4f1902756ffb44` |
| V8 | Chromium DEPS 指定的 `87d7094b57ea42ac78cc43b88db46808eca9829f` |
| GN | DEPS 固定的 `938087829fcbcc8fd87835ee301dd522c7637685` |
| Ninja | `version:3@1.12.1.chromium.4` |
| 上游 Clang package | `llvmorg-24-init-14453-ge063be79-1`；来源锁记录包摘要，本轮未执行此完整工具链 |
| 本轮内核验证 Rust | `1.95.0`；与既有开发 CI 一致 |

来源锁及清单绑定实际文件字节，不能以标签名替代 commit/DEPS，也不能把上游 Debian sysroot 当作已经冻结并验证的 CyxiaOS 运行时。

所选普通 Linux/AArch64 V8 的 sandbox 为 1 TiB，guard 为前后各 64 GiB，additional trailing guard 为 224 GiB；完整申请总计 **1,376 GiB**，且存在对齐与其他映射约束。REF-A53-QEMU-4 当前 39-bit EL0 总空间为 512 GiB、匿名窗口为 192 GiB，因此该原始组合在静态空间约束上已经不成立。

V8 原源码允许在相应条件下转向 partial reservation。新 `v8_cyxiaos_require_secure_sandbox` 选择默认关闭；开启后把严格完整预留要求编译到实际初始化路径，完整预留或必需保护区域失败时拒绝启动，运行时 flag 无法重新开放降级。该补丁防止产生虚假的安全可用状态，不解决容量冲突本身；后续 VA 变更必须形成独立 Profile 和平台/安全证据。

选定构建宿主为 Linux x64；宏只进入 OS/CPU 与目标匹配的代码，避免把目标 zero-segment 要求施加到 x64 snapshot 生成器。完整 GN 生成与宿主生成器仍未执行，原生 arm64 构建宿主也未验证；静态工具链关系检查不作为这些组合通过的证据。

## ABI 绑定、授权与生命周期

新增内部 `AbiBinding` 复用现有加载所有者的受保护注册。绑定包含主体及代际、根页表/ASID 与类型化 personality；不从用户寄存器、调用号范围、ELF 标签或角色字符串生成。原生调用继续由原 `decode_aarch64_authorized_svc_v3` 执行已有的编号、参数和权限预检，后续 capability、用户复制、对象代际与资源准入仍由原所有者检查。

消费点在处理已捕获的调用和延迟请求时重新取得当前注册，失配先拒绝再解释调用号。既有角色所有者对调度位置的检查仍归该所有者，本绑定没有增加按 CPU 编号授予 ABI/角色的逻辑。Linux personality 仅有内部拒绝路径：当前没有生产构造入口，未实现调用返回 Linux `-ENOSYS`，不会进入 Native v3 或历史 NativeOs 表。

本轮没有开放 `fork/exec`、新的 Linux 程序装载、sandbox broker、JIT 服务或可委派通道。因此它只建立受保护的分派边界和后续接入点，不能被当作已实现 Linux 兼容或完整浏览器隔离。

## 验证与证据

验证采用先出现预期失败、再通过同一行为测试的顺序。Rust 测试覆盖 Linux/native 撞号、受保护上下文失配、未知包 ABI、保留编号/参数和原生调用兼容。V8 行为测试消费固定上游及应用补丁后的真实初始化函数；其受控 allocator/flags/fatal 接缝只用于宿主控制流验证，不等于完整 V8 编译或目标执行。

准备工具另行验证来源、补丁与产出身份，并拒绝错误输入或越界路径。输出状态区分 `SOURCE_SLICE_PREPARED_NOT_BUILT`、宿主测试、内核目标链接与尚未运行的浏览器。完整记录为 [validation.json](evidence/chromium-foundation-r1/validation.json)，原始日志、命令收据及编译配置保存在 [raw-evidence.zip](evidence/chromium-foundation-r1/raw-evidence.zip)。

| 实际执行 | 结果 | 可支持的结论 |
| --- | --- | --- |
| ABI 先失败后通过及原 syscall 回归 | 定向 36 项通过，含新增 8 组 | 内部 ABI 选择、拒绝与 Native v3 预检行为 |
| 原角色注册回归 | 8 项通过 | 现有完整身份/代际/root/ASID 注册约束保持 |
| kernel-core 全包，`v0302-candidate` | 1,022 项通过；1 项既有 fixture 导出测试忽略 | 本机 Rust 回归；忽略项不计入通过 |
| 原生源码接线守卫 | 58 项通过 | 正常及延迟调用消费点仍使用受保护注册与预检顺序 |
| 源码准备工具行为 | 22 项通过 | 错版本/摘要/路径、失败发布、DEPS 关联和真实补丁处理 |
| 固定来源与补丁 | 官方 GitHub 镜像显式取得 34 份原件；离线验证、实际 patch 与 postimage 一致 | 该源码切片确实可以准备；完整 DEPS checkout 尚未生成 |
| V8 初始化方法体宿主编译 | 两种构建模式，各 9 个场景通过 | 固定方法体在受控接缝下的行为；完整 V8、GN 和目标执行未验证 |
| AArch64 普通候选内核 | `v0302-candidate` 实际链接成功，ELF machine 183 | 目标编译与链接 |
| AArch64 signed resident lifecycle 配置 | 实际链接成功，ELF machine 183 | 无 startup catalog 的消费分支得到目标编译覆盖 |
| AArch64 catalog / business / task-services，控制面 OFF | 实际链接成功；Cargo 输出确认四个所需 cfg 均开启 | 含延迟请求的真实消费分支得到目标编译覆盖；没有启动 guest |
| 设计包身份与结构 | 36 项静态变异控制符合预期，现行设计包校验通过 | 冻结设计和历史证据没有被实现产物改写 |
| 格式与补丁空白 | `cargo fmt --all -- --check`、`git diff --check` 通过 | 已执行的源码格式检查 |

第一次显式 signed resident 构建因缺少预先生成的 `cyxia-local-echo` 目标 ELF 退出 101。随后使用既有公开测试身份和真实工具链构建该依赖，原命令重试并链接成功；初始失败日志保留，不把缺依赖失败隐藏为第一次就通过。构建日志仍有条件编译或未使用项警告，本轮没有把警告数当作测试结果。

编译目录生成器 [chromium_native_compile_fixture.py](../../tools/chromium_native_compile_fixture.py) 复用已有公开 RFC 8032 测试种子和实际 AArch64 task/VM fixture，真实检查配置、卷、业务包和可选 grants 签名。它不接受生产密钥，不生成启动镜像或 lifecycle 授权签名；成功状态固定为 `COMPILE_ONLY_NOT_BOOT_AUTHORIZED`。这使条件编译覆盖可复现，不构成生产启动授权或浏览器运行证据。

```sh
python3 -B tools/chromium_native_compile_fixture.py \
  --output artifacts/chromium-native-fixture \
  --clang /absolute/path/to/clang --rustc /absolute/path/to/rustc \
  --with-task-services
CYXIA_CONTROL_PLANE=off \
CYXIA_STARTUP_CATALOG_DIR="$PWD/artifacts/chromium-native-fixture/catalog" \
cargo build --locked --offline -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat --features v0302-candidate,prototype-memory
```

输出的父目录需已存在。新增 [CI 工作流](../../.github/workflows/chromium-port-foundation.yml) 自动执行来源准备、宿主回归与两个 AArch64 编译配置，并保存日志、源码身份、实际 cfg 和目标 ELF。CI 的执行结论按具体提交及运行记录查看，不能从工作流文件存在推定通过。

## 独立复核

独立只读复核检查了原生注册的来源、正常/延迟消费顺序、`Execution::handle_return` 是否提前解释 `x8`、原 19 调用语义和 Linux 未开放分支的范围，未发现当前可达的 P0/P1/P2 问题。`AbiBinding` 只是可复制快照；未来新增消费者仍必须通过现有 Live 所有者取得当前绑定，不能把一份旧快照自身当作有效性证明。

另一轮独立复核真实复现两项 P2：输出祖先符号链接可将生成目录落入输入切片，以及 DEPS 字节摘要正确但其中 V8 revision 与锁失配。修复后增加对应负例；独立复跑原绕过、失配、重复 revision 及正常 patch 正例，4 项均通过，建议关闭这两项实现缺陷。准备工具开发还修复了外层 Git 工作树使补丁被静默跳过的问题。上述复核针对本次实现，不提升原 CyxAudit 报告或正式工程门的结论。

## 未决项与后续顺序

首先落实能够服务所选 Chromium 的 AArch64 目标 SDK 和真实内存/进程基础，再接通 V8 JIT、Mojo 与原生安全入口。大地址空间必须同时约束虚拟预留、实际物理页、页表和元数据预算；不能把 `PROT_NONE` 预留等同于已经具备稀疏映射。JIT 要覆盖初次编译、后续修补、优化/去优化及声明启用的 Wasm 路径，不能仅替换 `FlushICache`。

进程派生须在不可信入口执行前完成继承净化、模板安装及当前授权复核。实现 B2 时再生产真实多进程 `content_shell`、软件显示/输入和崩溃隔离证据；B3/B4 的 HTTPS、资料持久化、上传下载、控制面冷 OFF 与完整工作流分别消费对应前置证据。

## 回退

V8 选择默认关闭，上游默认路径保留。回退本轮代码提交可移除准备工具、补丁和内部绑定接线；本轮没有更新持久介质格式、线上数据或已部署浏览器镜像。回退后仍须运行既有原生 ABI/加载相关回归，不把回退动作本身当作验证通过。
