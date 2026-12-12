# V0.30.3：完整 content_shell 构建与运行包制备

本实现补充独立的完整目标构建任务。任务运行 Chromium 158.0.8127.107 的
GN/Ninja `content_shell` 目标，保存实际 AArch64 ELF、GN `runtime_deps`、
源码与工具身份、构建日志，并从真实目标库制备可回读的运行包。
任务成功状态为 `CONTENT_SHELL_PACKAGED_NOT_RUN`。它不启动目标程序，
不改变 RuntimeBundle、原生沙箱、JIT 或正式验收状态。

## 入口与资源边界

`.github/workflows/chromium-content-shell.yml` 使用标准 `ubuntu-24.04`
公开 Linux runner。只有 `work/v0303-content-shell-milestone-*` 分支上涉及
移植输入或本任务的 push，以及显式 `workflow_dispatch` 才触发完整构建。
普通 PR 和集成分支仍使用既有 SDK、对象、原生执行器测试。

runner 仅在确认 `RUNNER_ENVIRONMENT=github-hosted` 后清理本任务不用的
预装 Android、.NET、Haskell、Swift、CodeQL SDK。驱动在下载前要求首次
构建工作目录至少有 40 GiB 可用空间；已制备源码的本地续编要求 12 GiB。
不足时保存失败回执，不开始大归档下载。已核验、提取并写入源码回执后，
驱动删除其自身下载的压缩源码，给编译对象留出空间。

固定源码归档为 4,246,942,384 字节。2026-12-12 对官方文件末尾 XZ 索引的
Range 读取显示展开 tar 为 25,555,456,000 字节；索引大小用于容量判断，
不能替代完整归档的 SHA-256 核验。当前本地 scratch 的整个卷仅 20 GiB，
因此完整目标交由上述 runner 构建。本地工具链恢复、包制备及单元测试
不构成一次完整 Chromium 构建。

Ninja 并发固定为 2。驱动给实际构建最多 18,000 秒，并在超时后停止整个
构建进程组，再保存增量对象。job 总上限为 360 分钟，构建步骤上限为
340 分钟，给日志、运行包和 checkpoint 上传留出时间。runner 的实际
可用空间、网络速度和目标编译耗时仍决定该次构建能否完成；失败不能用
对象探针的成功替代。

## 精确输入与运行库

`tools/chromium_content_shell_ci.py` 校验请求的完整仓库 SHA 和干净的已跟踪
源码，消费已有 Chromium/V8、Clang、sysroot、GN、Ninja 与适配器锁。
完整官方源码归档核对长度和 SHA-256，随后核对 `chrome/VERSION`、DEPS
与全部登记补丁。编译继续使用 `cyxiaos-arm64-small-va` 显式候选配置、
完整 V8 sandbox，以及真实 `native_owner` provider；没有加入禁沙箱、
单进程或关闭 JIT 的验收替代选项。

`ports/chromium/content_shell_runtime_sources.lock.json` 是独立桌面运行库
候选锁。它复用基础运行库锁的同一份 Debian InRelease、公钥与已冻结
arm64 Packages 索引，登记 137 个库或数据包，包含 X11、NSS、GTK、音频、
软件图形及字体配置候选输入。没有加入 Debian 的 Chromium 可执行文件。
制备只提取经过摘要验证的包数据，所有包脚本均不执行。

这批输入的压缩包总计 79,969,676 字节，完整候选树为 345,249,428 字节、
2,404 个文件或链接，树 SHA-256 为：

```text
b5f0283ad2bccd52230f73fd36b9fb618ca581b966db7002096a853d2f3ceae9
```

基础工具的默认包数限额仍是 64。完整目标驱动显式选择最多 256 个包的
候选制备限额，签名、索引、包摘要和落盘树身份的检查保持不变。
最终运行包只包含实际 ELF `PT_INTERP`/`DT_NEEDED` 闭包和 GN 声明的
运行资料，不把候选库存整体解释成安装或执行授权。

打包完成后，`verify_package` 再次读取落盘文件、大小和 SHA-256。
这证明静态运行包闭包和复制身份；运行时 `dlopen`、NSS、locale、字体、
图形服务及输入工作流仍须由相同包的原生执行记录验证。

## 产物与续编

完整任务保留两个明确区分的 artifact：

| 产物 | 内容 | 保留期 |
| --- | --- | --- |
| `content-shell-aarch64-<source-sha>-<attempt>` | 回执、失败日志；成功链接后的 ELF、`args.gn`、`runtime_deps`；成功制备后的运行包归档 | 14 天 |
| `content-shell-incremental-<source-sha>-<attempt>` | 失败或超时后的 `out/CyxiaOSArm64` 和绑定回执；不重复上传完整源码 | 3 天 |

增量归档最多包含 200,000 个路径、24 GiB 展开字节，压缩文件上限为
6 GiB。超限或保存失败会在 `retention_error` 留下失败原因，不能报告
可续编成功。成功制备运行包后不再保存增量缓存。

checkpoint 同时绑定 CyxiaOS 源码 SHA/tree、Chromium 源码锁、官方发行
身份、适配器摘要、构建配置和绝对构建/SDK 路径。恢复前核对归档摘要、
成员清单与大小，在空目录内安全提取，只发布预期 GN 输出目录。文件
时间、执行位、硬链接和 Ninja 增量日志得到保留。不同来源或不同移植
输入不能复用此缓存来声明本次构建成功。

在 GitHub 上重跑同一 job 时，工作流从同一 run 的旧 attempt 选择最新
的同 SHA checkpoint。若此前未发布 checkpoint，则重新准备源码。
显式 dispatch 也可通过 `resume_run_id` 和 `resume_artifact_name` 选择
同 SHA 的已有产物；指定而不匹配的缓存会报错。

本地同样可以执行驱动，工作目录应放在能容纳完整源码和对象的卷上：

```sh
python3 -B tools/chromium_content_shell_ci.py \
  --expected-commit "$(git rev-parse HEAD)" \
  --work /build-volume/chromium-content-shell \
  --output /build-volume/content-shell-evidence \
  --jobs 2 --build-seconds 18000
```

证据输出目录必须是新目录。运行包使用宿主侧检查和 AArch64 字节验证；
只有后续受保护的安装、装载和实际 EL0 运行记录能证明浏览器已在客体运行。
