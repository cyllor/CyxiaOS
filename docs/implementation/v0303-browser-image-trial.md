# AArch64 浏览器镜像与分段读取试验

`v0303-browser-image-trial` 只接受独立 `CYXDSDK4` 签名域，依赖
`v0303-segmented-runtime-trial`。旧镜像继续使用原配置、签名与上限。

| 配置 | ELF 总数 | FILE 描述符预算 | VM 页预算 | 单次执行 READ 上限 |
| --- | ---: | ---: | ---: | ---: |
| V1 | 3 | 16 | 1,024 | 256 B |
| V2 | 3–6 | 64 | 2,048 | 256 B |
| V3 | 3–6 | 64 | 2,304 | 256 B |
| V4 | 3–8 | 128 | 3,584 | 416 B |

V4 的 ELF 总数包括主程序与解释器，最多再装入 6 个动态库。标准流占用
3 个描述符。3,584 个 4 KiB 页共 14 MiB。签名清单检查所有镜像窗口的
总跨度，运行时还须在实际预算内安排栈、匿名页和共享映射。256 GiB
是虚拟地址空间预留，不能据此推算应用的常驻内存。

## 从已固定摘要的运行包导出

`closure` 是已独立固定的运行包摘要，`bootstrap` 是预期 Linux 引导 ELF
的 SHA-256。输出目录必须不存在。分段暂存和 V4 导出分别验证包与文件。

```sh
python3 tools/chromium_segmented_runtime.py stage \
  --package "$package" --closure-sha256 "$closure" --directory "$parts"
python3 tools/chromium_segmented_runtime.py export-browser-image \
  --package "$package" --closure-sha256 "$closure" --directory "$parts" \
  --bootstrap-sha256 "$bootstrap" --output "$unsigned"
```

导出物含待签名 `dynamic-sdk-manifest.bin`、`image.json` 和按顺序拼接的
`browser.01.bundle` 等只读数据。每段最多 8 MiB，2–32 段最多合计
256 MiB，包含页对齐与解释器测试填充。实际安装还需要独立授权每个
G1 inode 并验证引导程序、角色与生命周期签名。导出不会签名或写来宾卷。
遇到数据资产、缺失的 DT_NEEDED、超限或路径不匹配时整包拒绝。
Chromium 的 ICU、资源包等资产仍需单独的受权文件路径。

## 运行与复核

为 `tools/native_browser_runtime_fixture.py` 的 `prepare`、`run`、
`verify-capture` 传入相同的参数组合。构建使用与清单匹配的内核 feature，
保留原有两次 release 构建、中间生命周期签名和 120 秒来宾期限。

- `--segmented --browser-image --resident-pages 3072` 运行 6 个 DT_NEEDED
  库、128 个描述符的边界和回收、跨段 pread、匿名页及 JIT 探针。
- 追加 `--large-elf` 给真实 ELF 增加 8 MiB 非 PT_LOAD 段。它迫使同一
  对象的全量 SHA-256 和 pread 跨越 G1 inode。单独的匿名页探针检验常驻量。

CPU3 在现有 552 B IPC 帧里处理至多 416 B。每个完整页由 9 次 416 B 和
1 次 352 B 的独立授权、完成及 ACK 组成。核验游标停在页边界，重放不会
重复更新 SHA。普通 FILE 客户端仍限 256 B。V4 动态 read/pread 单次最多
请求 1 MiB，分多个受计量的轮次处理。超时、残留映射、IO 失败或缺少回收
证据均不能计为通过。原始报告复核只校验报告与签名输入的一致性。

## X11 手测条件

仅 V4 的 `/app/content_shell` 与 `/app/out/CyxiaOSArm64/content_shell`
收到 Ozone/X11 参数、`DISPLAY=:0` 和离线交互页面。来宾仍须实际启动
X 服务、浏览器和渲染进程，并取得连接许可。具备这些条件的 Openbox 来宾
可在原 `tools/desktop.py` 命令上追加 `--check-content-shell-input`。
该选项只观察来宾并注入 QMP 输入，不负责安装或启动浏览器。它要求同一
X 窗口在点击和按 A 键前后更新标题及两块画面颜色。缺少浏览器时会超时，
不会将桌面演示程序计为通过。现有桌面启动器与 V4 试验内核仍是独立路径。
