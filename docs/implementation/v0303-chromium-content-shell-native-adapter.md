# V0.30.3：content_shell 原生运行时接线

## 本次范围

基线为 `af39191ee6028e7fddd29835e881681ea7e6ca1f`。Chromium 固定提交为
`03768130ff041b65ae5b9ec12e4f1902756ffb44`，V8 固定提交为
`87d7094b57ea42ac78cc43b88db46808eca9829f`。本次新增实际上游接点补丁、C++
适配器、独立来源清单和验证。属于默认关闭的 SOURCE_PORT 接线；没有实现或
批准原生进程派生服务，没有执行完整 `content_shell`。

`ports/chromium/content_shell_adapter.json` 逐文件绑定上游 commit、Git blob、
SHA-256、字节数和补丁后镜像。`native/` 文件以清单规定的目的路径安装到
Chromium 的 `cyxia/`。测试 owner 只存在于 `tests/host/`，不进入 overlay。
原有上游锁、设计包、原生 syscall 编号和 RuntimeBundle candidate 权限不变。

## 实际上游接点

| 接点 | 原生分支行为 |
| --- | --- |
| `ShellMainDelegate::BasicStartupComplete` | 在 Shell 初始化前确认固定运行时与受保护注册；失败返回 125。 |
| `ShellMainDelegate::ZygoteForked` | fork 后重新确认子进程身份、代际和原生模板，禁止沿用父进程 session。 |
| `ZygoteHostImpl::Init/LaunchZygote` | 向唯一 native owner 确认模板并创建 zygote；不退回 Linux SUID/namespace 或普通 `base::LaunchProcess`。 |
| `ChildProcessLauncherHelper::GetZygoteForLaunch` | 显式采用 Renderer 经 zygote 派生、Network/Graphics 原生 exec 的现有设计关系。 |
| `ChildProcessLauncherHelper::LaunchProcessOnLauncherThread` | Network/Graphics 等合法直接派生由原生 owner 受理；错误保持失败，禁止其他启动器重试。 |
| `Zygote::ForkWithRealPid` | 有界复制 argv、全局 FD 映射、区域、PID oracle 与私有握手管道，交由 native owner 完成受保护 fork。 |
| `ZygoteMain` | 原生模板确认后进入现有 zygote 请求循环；额外 fork delegate 被拒绝。 |
| `SandboxLinux::PreinitializeSandbox/InitializeSandbox` | 原生 owner 确认实际模板，保留资源预初始化 hook 及其失败，在 hook 后重验当前授权。 |

以上分支由 `cyxia_native_runtime = true` 显式开启，仅作用于当前 Linux ABI /
AArch64 目标工具链。x64 宿主生成器不继承该定义。Linux sandbox 状态位仍表示
对应 Linux 机制；不会伪造 SUID、namespace、seccomp 或 Yama 的成功位。原生
安全状态来自独立 owner 的受保护注册，不由该位图代替。

## 内部接口与失败语义

`cyxia/runtime_owner.h` 是内部 C++ 源码适配接口，未分配 syscall 或 wire。
最终目标必须强链接 `GetRuntimeOwner()` 和 `ExpectedRuntimeIdentity()`；本次
没有提供默认、弱符号、Linux 回退或返回成功的 provider。没有 provider 时
最终链接失败，不能生成一个表面成功的浏览器运行包。

`RuntimeIdentity` 包含完整 manifest 摘要和代际。该值由受保护装载事务钉住，
不从命令行或环境变量读取。完整 bundle manifest 会包含最终 executable
摘要，因此不能把它自身的摘要编进该 executable；构建依赖闭包身份与最终
bundle 身份分别保存，最终身份由已验证 loader/provider 提供。

`OwnerSession` 包含 owner、owner generation、session、authority generation
和 RuntimeBundle 身份。`EnterProcess` 必须重验当前注册、真实父代、当前授权
及实际模板。它是幂等的重验，不生成新的身份、资源义务或可重置的预算。
`--type`、Linux PID/UID、FD 数字和适配器界限始终只是请求数据。

`LaunchChild` 的 native provider 必须在同一责任记录中完成当前授权复核、
普通及恢复供给预留、稳定输入、原生 FD/OFD/端点绑定、七类继承净化和受保护
释放。exec 选择固定 RuntimeBundle 内的 `content_shell` 对象，不把 `argv[0]`
当作可执行对象授权。全部参数和 feature 选择还必须匹配该运行时的启动 Profile。
这些义务是尚待真实 provider 实施的接口前提，宿主 test double 不证明它们。

适配器仅复制最多 256 个参数、合计 64 KiB、64 个描述符；FD 数字界限为
0–1023。它们是本切片的输入界限，不是已冻结的浏览器容量 Profile。溢出、
重复目的槽、非法区域、未知进程类型以及禁用 sandbox、single-process、
JIT-less 参数均在 native 创建前拒绝。调用失败没有 Linux 回退；`UNKNOWN`
原键、停止子进程和恢复保管责任留在 native owner。因 Chromium 会重试普通
创建失败，UNKNOWN 会使当前发起上下文立即 trap，避免被转换成新一次创建。
provider 声称成功但返回非法 PID 同样终止，不能凭错误返回推定没有副作用。

### fork 的私有握手管道

上游 fork 子路径还需要 PID oracle 和 zygote 私有 pipe 的 read end。
只复制公开全局 FD 映射会遗漏这条管道。本补丁分别记录 `kPidOracle`、
`kForkControlRead` 和 `kForkParentWrite`。前两项在子进程中保留，最后一项在
子进程中明确关闭；父进程的副本保持。全局 key 不当作 POSIX FD 目的槽。
特殊控制端点不得通过另一全局槽形成别名。子路径对已经净化关闭的 write
end 仅释放 C++ wrapper，不再次 `close` 旧整数，避免 FD 复用后的误关。

如果 native fork 返回子路径 `pid = 0`，适配器立即查询当前受保护注册。
owner/session 仍等于父代、运行时改变或注册缺失时，立即 trap 停止该上下文；
不能把此错误当作父侧 `-1` 返回，从而让错误子进程重新进入 zygote 请求循环。

## 验证与对应关系

宿主验证直接编译 `runtime_bridge.cc`，共 11 组行为检查，覆盖合法角色、
禁止模式、参数界限、不可自授角色、幂等重验、缺失或不一致 owner、稳定输入、
真实父子派生关系、私有 pipe/区域、UNKNOWN、fork 子身份和非法返回。
另外执行三项失效检查：缺 provider 的最终链接必须失败；删除控制 pipe
完整性判断的变异体必须编译成功并在相应断言失败；三种不合法 fork 子上下文、
UNKNOWN 及三种不合法 exec PID 均必须因 trap 终止。它们属于宿主适配器证据。

源清单和补丁经过真实固定上游字节的应用验证，十个补丁后镜像一致，四个
修改后的 GN 文件通过固定 GN 语法解析。`runtime_bridge.cc` 还使用锁定
Chromium Clang、AArch64 sysroot 和固定 libc++ 头交叉编译为 ELF64 /
`EM_AARCH64` 对象；这不等于整个 Chromium 已完成 GN/Ninja 构建或已经运行。

| 设计追踪 | 本切片提供 | 仍需目标侧证明 |
| --- | --- | --- |
| BR-18 / BP-T18 | 主入口、原生 sandbox 确认与错误传播接点 | 真实 provider、当前授权、包及主体绑定 |
| BR-19 / BP-T19 | zygote fork、私有 pipe 和实际 fork 子入口接点 | 受保护 fork/COW、线程/TLS/信号/锁及七类继承净化 |
| BR-21 / BP-T21 | FD/OFD、全局 key、区域与控制端点输入接线 | 真正 Mojo/SCM/共享对象和在途引用生命周期 |
| BR-27 / BP-T27 | 同一代际 RuntimeBundle/session 检查接口 | 真实加载、撤销、升级、排空和恢复 |

## 明确未完成的目标能力

当前生产 trial 的 Linux 进程仍只接入有限 VM 和退出；fork/clone、exec、
等待、IPC/SCM 和完整线程运行时未进入该真实 owner。新 C++ provider 因此仍
未绑定。完整 `content_shell` 构建、正常 V8 JIT 执行、多进程页面、图形与输入
均不能记 PASS。后续启用必须绑定实际 RuntimeBundle、原生 provider 和与
最终字节一致的独立 case 证据；本补丁不提升设计包 28 组/124 case 的状态。
