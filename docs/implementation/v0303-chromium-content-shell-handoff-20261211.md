# V0.30.3 · AArch64 Chromium `content_shell` 交接

2026-12-11，北京时间。交接目标是让 Chromium 158 的完整 `content_shell` 在 AArch64 CyxiaOS 上启动。13:50:31 的构建快照记录了本轮 71,116 项 Ninja 工作中的第 2,007 项。源码、SDK、增量构建盘及日志均已保存，完整 ELF 仍在编译，CyxiaOS 上的浏览器启动待验证。

## 代码和在途 PR

| 项目 | 交接状态 |
| --- | --- |
| 工作主线 | 本地及 GitHub `work/v0303-unified-integration` 均为 `51044e9900639f468391d3b2e6165e0839c02bc9`。整合范围为当前 V0.30.3 各分支，已核实 `diag/entry-inline-local-67878761` 是该提交的祖先。 |
| Chromium 移植 | PR #302 的合并提交是 `01dfa381`。PR #303 修复 provider 参数边界和宿主陷阱测试，13:47 合入主线，19 项 GitHub 检查全部通过。静态和动态 provider 各自在签名的 AArch64 CyxiaOS 客体中运行并以 0 退出。 [PR #302](https://github.com/cyllor/CyxiaOS/pull/302) · [PR #303](https://github.com/cyllor/CyxiaOS/pull/303) |
| 文件服务启动验签 | `b5970e89` 将验签拆到独立预算轮次，`1b61b3ad` 更新源码指纹。该分支已纳入 `51044e99` 并推送，远程头为 `f0c64e8c7745b2695f464f003c40c7a0a2279b3c`，分支名 `fix/v0303-prepay-startup-signatures`。交接时 PR 仍打开，新提交的 CI 在运行。前一提交的 CI 使用了修复前的 provider。 [PR #304](https://github.com/cyllor/CyxiaOS/pull/304) |

日常工作目录为 `$HOME/CyxiaOS-V0.30.3-Code`。三个旧版本目录已从原位置移除。Cargo 缓存位于外盘 `build-cache/v0.30.3/volume/target`，仓库内的 `target` 指向该处。

## 从现有构建接手

在这台 Mac 上执行下列只读命令，即可看到实时进度、当前编译项和 PR 检查。`build-progress.json` 约每 50 秒更新一次。`handoff-20261211-1348/receipts/build-progress.json` 保留了上文引用的静态快照。

```sh
cd "$HOME/CyxiaOS-V0.30.3-Code"
build_cache=/Volumes/VirtualHost/CyxiaOS/build-cache/v0.30.3/chromium-build-158
ssh_config=/Volumes/CyxiaOS-v0303-Cache/cs-lima/cs-build/ssh.config
git status --short --branch
jq '{updated_utc,stage,full_target_progress,target_built,guest_execution}' "$build_cache/build-progress.json"
ssh -F "$ssh_config" -o ControlPath=none lima-cs-build 'systemctl is-active cyx158-provider-full-target.service; tail -n 3 /var/tmp/cyx-fast/output/ninja.log; df -h /var/tmp/cyx-fast'
gh pr checks 304 --repo cyllor/CyxiaOS
```

- **构建与日志。** `cyx158-provider-full-target.service` 正在编译官方 Chromium `158.0.8127.107`，源提交 `03768130ff041b65ae5b9ec12e4f1902756ffb44`，GN 配置为 `cyxiaos-arm64-small-va`。Linux 虚拟机承载固定版本的编译工具，构建根目录为 `/var/tmp/cyx-fast`。物理盘是 `$build_cache/content-shell-linux-native.raw`，交接时盘内可用 40 GiB。增量对象、`.ninja_log` 和 `.ninja_deps` 都在原构建目录。
- **产物位置。** 完整目标位于虚拟机 `output/src/out/CyxiaOSArm64/content_shell`（相对构建根目录）。正式构建回执位于 `output/build-receipt.json`，成功后导出到 `$build_cache/guest-reports/final-build.json` 和 `$build_cache/guest-reports/content_shell`。同一流水线随后校验运行库、打包并检查 ELF 和初始栈。`cyx158-stage-complete-runtime.service` 和 `cyx158-observe-built-target-entry.service` 已启动，正在等待产物。
- **中断恢复。** 先查服务和 `output/ninja.log` 的首项失败。已有构建绑定 `8a305a47` 时的 Chromium 合约，`source_lock_sha256` 为 `26334abe92506c7ee3a466b77b0c957f112737b767f5df6ee0d618765ec5ae9f`。源码回执是 `$build_cache/guest-reports/source-prepared-owner-bounded-arguments-r4.json`，记录了 98 项校验。恢复时使用匹配的仓库版本和同一个输出目录。原构建已退出时，虚拟机中的 `/mnt/cyx-downloads/local-build-operation/launch-native-volume.sh` 会用正式的 `build-content-shell --resume` 入口接续。首次迁移脚本 `start-owner-bounded-full-target.sh` 已完成其一次性输入替换。
- **观察器和辅助构建。** 若宿主进度文件停止刷新，可通过上面的 SSH 命令读取 Ninja 原始日志。宿主和客体观察器副本保存在 `$build_cache/handoff-20261211-1348/observer/`。macOS 上已发起的补丁版 QEMU 10.2.2 编译使用 `/Volumes/CyxiaOS-v0303-Cache/target/qemu-f8ed8165-18ae-ci-apple-arm64`。原有驱动在链接后会回放一个历史签名样例，其 `build-receipt.json` 和可能产生的 `live-receipt.json` 位于下述证据根的 `guest-loader-check/qemu-signed-fixtures/native-apple-arm64/`。

## 已验证的范围

外盘证据根为 `$build_cache`。第二个挂载点 `/Volumes/CyxiaOS-v0303-Cache/chromium-content-shell/158.0.8127.107` 存放完整对象、客体诊断和运行库来源记录。交接目录 `handoff-20261211-1348/` 内有本文副本、静态回执和 `SHA256SUMS`。在该目录执行 `shasum -a 256 -c SHA256SUMS` 可逐项复核。

| 已取得的结果 | 证据位置，相对 `$build_cache` |
| --- | --- |
| 13 个 Chromium 移植单元都已用 GN 生成的目标编译命令产出 AArch64 对象。与 3 个适配器做部分链接后，16 个 CyxiaOS 接口全部解析。仍有 424 个上游或系统符号留给最终链接。 | `guest-reports/thirteen-patched-gn-commands-r4.json`、`guest-reports/all-registered-object-link/summary.json` |
| PR #303 的静态和动态 provider 均取得真实客体退出回执。另一个 arena 检查首轮触发 2 ms 预算保护，同一提交重跑成功。 | `guest-reports/github-303-provider/trial/summary.json`、`guest-reports/github-303-provider-dynamic/trial/summary.json`、`handoff-20261211-1348/receipts/ci-pr303-runtime-arena-*.json` |
| PR #304 的正例签名让客体发布与卷 UUID 匹配的只读文件授权。翻转一位签名后，在发布前被拒绝。37 项 Python 测试、44 项 Rust 测试及 3 种 AArch64 内核配置检查通过。 | `signed-policy-admission/summary.json`、`signed-policy-admission/signed-guest-pair.json`、`signed-policy-admission/SHA256SUMS` |
| 真实 AArch64 glibc 解释器长 201,344 字节，SHA-256 为 `8839358cf3489b3399256c8ad6daff5147e61023cc3dd584966dfb3eb1928035`。Linux 对照能运行该解释器。Debian Chromium 156 在 Linux 中单独验证过页面 JavaScript。参考应用的 101 条路径已通过 G1 介质逐字节回读。 | `guest-reports/linux-reference-loader-control-entry/summary.json`、`guest-reports/reference-linux-browser-dom.json`、`guest-reports/reference-g1-runtime/summary.json` |

## 接手后的验证顺序

1. 核对 PR #304 的最新提交和检查结果。分支保护要求 `host`、`native-builds`、`reference-registers`，且分支与主线同步。随后按正常 PR 流程处理。
2. 等待完整 `content_shell` 的构建回执给出 `target_built=true`，再比对最终 AArch64 ELF 和运行包入口的 SHA-256。目标的 46 个 `-l` 系统库均已在 SDK 和已校验的候选运行库中找到，最终动态依赖仍需用该 ELF 确认。GN 生成的最终链接命令选用了 CIPD 提供的 mold，完整链接结果待取。当前 GN 编译了 X11 并关闭了 Ozone headless，已有 Linux 启动观察脚本却传入 `--ozone-platform=headless`。使用该脚本得出浏览器启动结论前，应把参数与实际构建后端对齐。
3. 继续验证 CyxiaOS 的真实文件读取。普通负载下，正、负样本在帧表注册阶段分别实测 10.418 ms、14.280 ms，触发 8 ms 预算保护。已保存的客体记录中，解释器首页所需 16 次文件读取完成数为 0。`signed-file-interpreter-page/summary.json`、`signed-policy-admission/file-replay.tar.gz` 及第二个挂载点下的 `verification/file-redo-coordination-stopped-r1/summary.json` 可用于复核不同启动阶段的超限。
4. 文件服务目前给出只读、不可执行的快照。真实 `ld.so` 还需要与已认证镜像绑定的可执行页映射及 EL0 入口。当前签名启动样例的 ELF 上限为 128 KiB。已有页布局与权限检查保存在第二个挂载点的 `guest-loader-check/ld-entry-page-review/receipt.json`。完整验收要在 AArch64 CyxiaOS 上启动相同哈希的 `content_shell`，保留客体进程、加载器和实际页面运行的记录。
