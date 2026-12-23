# COSMIC 网络 applet 移植：构建与镜像准入切片

日期：2026-12-23（Asia/Shanghai）
工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-cosmic-network-applet-v1`
分支：`work/cosmic-network-applet-v1`，起点 `fb6e0482`（未 commit）。
状态：候选；**v4 探针 ui_status=PASS（两轮 popup + Wi-Fi 开关 on→off→on），整体
status/network_status 仍 NOT_VERIFIED；真实网络后端未接入。**

## 范围

上游 `cosmic-applet-network`（cosmic-applets @ `406d1b7d627138fdf4078f654268d3d8774e50f1`，
Epoch 1.10.0）打进 x86_64 CyxiaOS 的 FullOsV3 静态 ELF 与 catalog，并接入：
- 新增端口合同、静态 Wayland/XKB 补丁；
- kernel feature `cosmic-network-applet-v1` 与 `kernel/build/os.rs` 的资产断言；
- `os_cosmic_network_probe.py` 探针（v4 已运行；见文末“第 2 阶段”）；
- 设计（未实现）：x86 只读网络状态面 `/proc/cyxia/network` v1；
  最小 NetworkManager D-Bus shim 的 zbus 原型（仅 host 编译/测试）。

明确**没做**：NetworkManager/polkit/SecretService/system bus、Wi-Fi/VPN/连接配置、
x86 网络数据面接入、运行时写配置。没有伪造任何连接成功。

## 新增 / 改动

### 端口（新，untracked）
- `ports/cosmic/native-network-applet-v1/{source-policy.json,native-recipe.json,resource-profile.json,native.patch,README.md}`
- `tools/cosmic_network_applet_v1.py`：独立的 network 合同（不调用 time v2 的
  `contract()`，旧 parent_build 已不存在）；`original_inputs/export/verify_export/
  metadata_identity/resolution/commands` 同形。
- `tools/build_cosmic_network_applet_v1.py`：调用 time v2 的通用 build 驱动，
  `contract_module=cosmic_network_applet_v1, programs=('cosmic-applet-network',)`；
  `os.umask(0o022)`（`git cyx-run` 的 077 会让 `git apply` 产生 0600 的 Cargo.lock，
  触发 `verify_export` 失败）。
- `tools/test_cosmic_network_applet_v1.py`（6 个 host 测试）。

### 内置静态 binding 补丁
`native.patch` sha256 `b818a332…927a5`：根 `Cargo.toml` 加 native-deps exclude +
`[patch.crates-io]`（wayland-sys / wayland-backend / xkbcommon-dl 本地静态路径）；
`Cargo.lock` 去掉三者的 registry source/checksum 并给 `cosmic-applet-network` 加
wayland-sys/xkbcommon-dl 依赖；`cosmic-applet-network/Cargo.toml` 加同两 path 依赖和
`[features] cyxia-native=[wayland-sys/cyxia-static-client, wayland-sys/cyxia-static-egl,
xkbcommon-dl/static-wayland]`。所有 GUI/NetworkManager 原功能保留不变。

关键 after hash：Cargo.toml `a3507604…6ccf410`，Cargo.lock
`7902316e…9070b916`，cosmic-applet-network/Cargo.toml `1929438b…2708e0`。
before/after 与 `native.patch` 由 `verify_export` 全量比对（1296 files）。

### kernel / OS 接线
- `kernel/Cargo.toml:57-60`：`cosmic-network-applet-v1 = ["cosmic-app-library-v1"]`。
- `kernel/build/os.rs:250,384-402`：catalog image `cosmic-applet-network`；desktop
  断言 `Exec=cosmic-applet-network` + `X-CosmicApplet=true`；symbolic icon 存在。
- `tools/os_x86.py:24-27`：新 feature 加入 `NOTIFICATIONS_OBJECT_FEATURES`
  （notifications 对象合同，shared_objects=48；沿用同一 profile，没有放宽限额）。
- 实测 catalog 237 entries / 240,178,015 B（256 MiB 余 28,257,441 B），无需调整
  256 MiB 预算；ELF 上限 54,635,377 B，实测 26,377,936 B。

### 装配
- `tools/assemble_cosmic_network_applet_v1.py` + 5 host 测试。
- base：`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/cosmic-ci-A9Ru2L/desktop`
  （BUILT_NOT_RUN，base catalog 213,736,594 B / 229 inputs，catalog_inputs ==
  manifest.external_inputs，已认可）。
- 输出：`artifacts/cosmic-network-v1/network-catalog-v1`，
  status `GENUINE_NETWORK_APPLET_CATALOG_ASSEMBLED_NOT_RUN`；
  origin sha256 `79c851e01ecf141a08a8a06b515235ff8c36a450ddab73f8b3b632e0879549cc`。
- 新增 8 项：`cosmic-applet-network.elf`、desktop、symbolic svg、LICENSE、
  xkbcommon-dl-LICENSE、libcosmic-LICENSE、OpenSans-LICENSE、NotoSansMono-LICENSE。
- 上游 system-bus secret-agent D-Bus policy **未安装**（guest 只有 session bus，
  安装会无依据地放宽 `com.system76.CosmicSettings.Applet` own_prefix），收据中有
  `excluded_assets` 记录原因。默认 panel JSON 已含 `com.system76.CosmicAppletNetwork`，
  未修改。
- `cosmic_applet_object_profile_v1.validate(output, inputs, notifications=True)` 通过；
  `cosmic-applets-v1.json` 与 base 相同（未改对象合同）。

### 探针（v4 已运行；判据修正）
`tools/os_cosmic_network_probe.py` + host 单测。复用 startup 45s first-frame
gate；检查 feature/ELF/desktop/icon 存在、QMP 真实鼠标 popup 开/关两轮、
popup 落在测得的网络按钮下（bbox 含 `--network-x`）且 accent 色 Wi-Fi 开关
用真实点击 on→off→on 可逆、原 panel 进程存活、shared 资源回收。
`ui_status=PASS` 缺一即 NOT_VERIFIED；`status`/`network_status` 永远
NOT_VERIFIED（网络功能未验证）。需要 `--network-x` 实测像素中心。
serial 的 start 日志与 nmrs 报错自 v4 起不再是判据（v3 的两个 soft check
为何不可观测见文末“第 2 阶段”）。

### 模型/设计（第 5 阶段：nm-shim 源码/设计已移入 ports 受版本控制路径）
- `artifacts/cosmic-network-v1/backend-state-design.md`：推荐只读虚拟文件
  `/proc/cyxia/network` v1（单行 `CYXIA_NET v1 ...`），数据只来自 F07 原生栈；
  无栈必须 `stack=absent`。当前 x86 COSMIC 不编译 network 模块且 `-nic none`。
  实现需约 6–9 文件，本轮没有改源码。
- `ports/cosmic/native-network-applet-v1/nm-shim-design.md` + `nm-shim/`（zbus 5.19 原型
  817 行）：snapshot 最小 2 对象/2 接口/7 成员；有线状态 5 对象/5 接口/35 成员；
  读取 `/proc/cyxia/network` v1 的 stack/device/ipv4/prefix/gateway；绝不伪造
  connected。host cargo check/test 12 passed；未 release/musl、未接入。
- session bus 上限当前 32；接入 nm-shim 需要抬到 ≥40 并同步对象合同，或起第二
  dbus-daemon（未决）。

## 环境恢复（必须记录）

原 v017 sysroot/`runtime-sdk-origin.json` 与 parent build 已丢失。
- 旧 V0.30 x86_64 sysroot：`/Volumes/VirtualHost/CyxiaOS-V0.30/artifacts/sysroot/x86_64-musl`
  13/15 native_inputs 匹配 time v2；2 个 hash 需重 pin：builtins
  `13d9a212…4fefb62`、libgallium `7e845d65…d40715`。在 sysroot 写入新
  `runtime-sdk-origin.json`（sha `fe4cf758…8ce5a4`）记录重 pin；
  `source-policy.restored_sdk_repin` 记录 before/after。**不是原审核收据的复现**。
- cargo cache（旧 exFAT）：555 registry 包全部末位 0700、14166 个 AppleDouble、
  17 个 git checkout 也有 AppleDouble → registry_identities/git_identity 失败。
  在 MacData 建干净 APFS cache：`/Volumes/MacData/CyxiaOS/v0.30.3/tmp/cosmic-network-clean-cache`
  （705 个 .crate、index 符号链接、17 个 checkout 按 git tree 修 mode、无 AppleDouble），
  脚本 `artifacts/cosmic-network-v1/prepare-clean-cargo-cache.py`。
- sysroot 的 `bin/x86_64-linux-musl-cc` 硬编码 `/Users/robin/CyxiaOS-V0.30/...`；
  恢复为 `ln -s /Volumes/VirtualHost/CyxiaOS-V0.30 /Users/robin/CyxiaOS-V0.30`。
- `tools/cosmic_notifications_elf.py` `_REVIEWED_LOADER_CONTRACT` 的 4 个 hash
  是 11-22 的旧值，main 其后发生 V0.20 loader 改动，任何 fresh build 都会在
  `inspect_full_os_elf` 失败。2026-12-23 复核后重 pin 为当前 hash：
  user_layout `8c97945d…d244e7`、image `8344a288…e9706a`、executable
  `eec4b005…75116`、exec_memory `ff6bc624…d650`。**静态路径解释未变**
  （layout 常量/镜像 ABI 未变；新增的 dynamic/PT_INTERP 路径本准入仍拒绝），
  但不认证新动态路径。`tools/test_cosmic_notifications_elf` 24 tests OK。
- 清理：删了 `tmp/f02-p0-6cbf460b/target`（4.8G）与
  `tmp/cpu0-pool-d7427745/{aggregate-target,target,check-target}`（约 2.2G）腾空间。
  MacData 现约 4.5 GiB free。

## 构建与验证结果

| 项目 | 结果 |
|---|---|
| applet build | **成功**：build-report `status=cross-built`，785.774s，kind `cosmic-network-applet-v1`，report sha `2578b644…6e84e4d` |
| ELF | 26,377,936 B，sha256 `12094b537a0965d60beabef6cfef21505a377a9dffcba158579468d7cf405b34`，通过固定静态准入 |
| 输出 | `artifacts/cosmic-network-v1/network-build-v1/`，1.6G |
| catalog | **已装配**：`artifacts/cosmic-network-v1/network-catalog-v1`，初始 237 entries / 240,178,015 B；后补 network 状态图标 → 252 entries / 240,193,076 B |
| host 单测 | network contract 6 + assemble 5 + probe 17 + os_x86 17 = 45 OK；ELF 24 OK |
| x86 OS 镜像 v1 | `artifacts/cosmic-network-v1/os-network-applet-v1`：BUILT_NOT_RUN，features `[…cosmic-app-library-v1, cosmic-network-applet-v1, full-os]`，kernel sha `b5c78386…18ff1`，boot sha `12c1702b…9b93`；**首轮探针发现托盘没有 network 图标** |
| x86 OS 镜像 v2 | 补 cosmic-icons 状态图标后 `os-network-applet-v2`：BUILT_NOT_RUN，kernel sha `f1035797…e6e72`，boot sha `1fe7109a…bd35`，manifest sha `e6a44455…9357` |
| QEMU v3 探针 | startup PASS（45s first-frame）；`popup_cycles_matched=true`（2 轮 open/close 都 matched）；core/panel 存活、结束回收全 true；**仍 NOT_VERIFIED** — `popup_network_error_evidence=false`、`network_identity_start_log_observed=false` |
| QEMU v4 探针 | startup PASS；`ui_status=PASS`（2/2 popup open/close + anchor + Wi-Fi toggle on→off→on 各 2 次）；全部 lifecycle checks true；`network_status=NOT_VERIFIED`、顶层 `status=NOT_VERIFIED`（exit 1） |

### 运行时证据（2026-12-23）

1. `network-session-v1`：用 v1 镜像探针。startup PASS、进程/回收检查通过；
   `ui_status=NOT_VERIFIED`、`popup_attempted=false`（未给 --network-x）。看
   `gate.ppm` 发现右托盘只有 Tiling 与 Notifications 两个图标：applet 的初始
   icon 名是 cosmic-icons 的 `network-wired-disconnected-symbolic`，catalog 当时
   只有 applet 自己的 `com.system76.CosmicAppletNetwork-symbolic.svg`。
2. 补图标：`artifacts/cosmic-network-v1/add_network_icons.py` 从 cosmic-icons
   gitlink 固定 commit `f1a282a0…b401eb` 的 `extra/scalable` 取回 16 个源引用
   图标中的 15 个（`network-vpn-symbolic` 在该树中不存在），并在
   `cosmic-network-applet-origin.json` 的 additions/inputs 记 hash，另记
   `supplemental_icons` provenance。**这是初始装配后的补丁；尚未并入
   `assemble_cosmic_network_applet_v1.py` 的源资产清单，上游化时需补。**
3. `network-session-v2`：v2 镜像（补图标 catalog）。startup PASS；截图右托盘
   变成 3 个图标（x 中心 935 / 969 / 1003），969 首现 network 图标。
4. `network-session-v3`：`--observe-seconds 60 --network-x 969`。两次 QMP 短按
   都使弹窗 open/close matched；真实截图 `network-open-1.ppm` 显示
   "Airplane mode / Wi-Fi / Visible wireless networks / Network settings…" 菜单。
   进程存活、无 abnormal exit、teardown 资源归零同样通过。但探针的额外
   “网络专属证据”不存在（nmrs 的 snapshot 错误日志没有出现在 serial；上游
   start log 也没进 serial），所以 `ui_status/network_status=NOT_VERIFIED`，
   `network_function_verified=false`，顶层非 PASS（exit 1）。这是**人工可见
   的 UI 证据**，不是自动 PASS，更不是网络功能验证。
   - 探针根因：`START_LOG` 期待 main.rs 的 tracing::info 行，但该行没出现在
     serial；`popup_network_error_evidence` 假设 NM 缺 bus 时会打 nmrs 错误行，
     实际也没出现。需要下一步确认是日志路由还是状态行为。
   - 弹窗里 Wi-Fi 开关显示为 on 是 applet 默认状态，不是实际网络连接；
     没有 NM/system bus，不能宣称可用。

ELF 失败尝试证据保留：`network-build-v1.attempt-{sysroot-mismatch,registry-mode,
metadata-cache-incomplete,elf-loader-pin}.json`、`...attempt-budget-abort.cargo.log`
（一次 `--cache-from` 复用因 native 路径变导致重复编译到 2.278 GiB，在 3 GiB 预算前
手动停止）。

## 未决 / 未验证

- **没有 system bus / NetworkManager / polkit / Secret Service / Wi-Fi**，因此
  applet 的 snapshot 不会拿到真实网络状态；“有 UI 但不可用”，不是完整的网络配置。
- 探针整体仍 NOT_VERIFIED（自动证据条件如上）；没有网络功能验收。
- x86 只读状态面、NM shim 只是设计/原型，未接入；需要按设计继续实施。
- 补的 cosmic-icons 图标还没并入 assembler 的资产清单/复核；`network-vpn-symbolic`
  缺失（只在 VPN 显示路径使用）。真实 icon theme 覆盖应作为独立资产项审查。
- sysroot 的 2 个 recomputed hashes 属于环境恢复重 pin；loader contract re-pin
  属于仓库 drift 的 reviewed refresh，均不能算原始审核通过。
- 未 commit。工作树未最终 code review；未跑全仓 CI/全量 QEMU。

## 第 2 阶段 v4：探针判据修正与重跑（2026-12-23）

**v3 的两个 soft check 为什么是假**（不是 applet 没运行/没报错）：

- 上游 `cosmic-applet-network/src/main.rs:4,7`：`tracing_subscriber::fmt::init()`
  后 `tracing::info!("Starting network applet with version {VERSION}")`。构建
  实际启用 tracing-subscriber 0.3.23 `env-filter`；`EnvFilter::from_default_env()`
  在 RUST_LOG 未设时默认 ERROR（`filter/env/mod.rs:289-292`），INFO start 行
  根本不产生。
- fmt 默认 writer 是 stdout（`fmt/fmt_layer.rs:749`）。锁定 panel `3ce6ce1`
  `space/wrapper_space.rs:640-660` 用 `Process` 的 `with_on_stdout` → panel
  `info!("{name}: {out}")`、`with_on_stderr` → `error!` 转发；panel
  `main.rs:77-79` 的 EnvFilter 默认 "warn"（RUST_LOG 未设）。因此 applet 写
  到 stdout 的 ERROR（含 nmrs）也被 info 级过滤；只写 stdout 的 tracing
  fmt writer 不走 stderr 通道。v3 serial 中 `network`/`nmrs`/`NetworkManager`/
  `cosmic-applet-network` 各 0 行（连 panel 的 `Starting: cosmic-applet-network`
  INFO 也没有，但 panel WARN 正常），与此一致。
- 结论：serial 缺 nmrs 行既不能证明 snapshot 成功也不能证明失败。本轮没有
  改 applet/panel/kernel 去开日志；只把该观测限制记入
  `serial_log_channel_analysis`，从 verdict 中移除这两个假判据。

**新证据（替代，不是删除）**：

- popup 差分区域必须盖住测得按钮 x（969）、bbox 顶 y≤64；两轮 open/close 仍
  各须 15s 内 matched。
- 在截图里找饱和 accent 色的胶囊形开关（COSMIC 开态 toggle）；真实点击后
  accent 像素 642→0，再点 0→640/673（阈值 ≤35%/≥80% 基线），两轮各一次
  on→off→on；`network-wifi-off-N.ppm`/`network-wifi-on-N.ppm` 存证。
  `wifi_toggle_roundtrip_observed` 与 `popup_anchor_observed` 是 soft checks：
  任一缺失 → ui_status=NOT_VERIFIED，不为变绿而忽略。
- 负例：仅 open/close（v3 形态）无 toggle → NOT_VERIFIED；无 anchor →
  NOT_VERIFIED；hard lifecycle 失败 → FAIL；network_status=PASS 被拒绝。
- 仍无法自动验证：文本语义（人工截图可读 Airplane mode / Wi-Fi / Visible
  wireless networks / Network settings…）与真实 snapshot/连接是否成功。故顶层
  `status=NOT_VERIFIED`、`network_status=NOT_VERIFIED`、
  `network_function_verified=false` 不变。

**v4 运行**：在既有 `os-network-applet-v2` 上
`--observe-seconds 60 --network-x 969 --accept-source-drift`，输出
`artifacts/cosmic-network-v1/network-session-v4/`，image sha `1fe7109a…` 与
v3 相同，startup 45s PASS。

- 两轮 popup：cycle1 open 1.610s / close 0.544s；cycle2 0.808s / 0.269s；
  bbox 分别 `[664,44,1021,169]`（首帧尚在分块渲染）和 `[664,44,1021,257]`；
  `network-wifi-hover-1` 已是完整菜单。
- toggle：cycle1 off 1.069s（642→0）、on 0.527s（→640）；cycle2 off 0.804s、
  on 0.271s（→673）。`evidence_counts`: anchor 2、toggle 2。
- 全部 hard checks true（PID6、初末进程、children 9..13 不变、无异常退出、
  无 panel swap 失败；teardown shared 全 0、ANON_POOL 0、OFD 0）；
  `ui_status=PASS`。
- 顶层仍 `status=NOT_VERIFIED`、`network_status=NOT_VERIFIED`，exit 1；
  `status_reason` 写明 NetworkManager state/function remain NOT_VERIFIED。
- `serial_sha256=406b8d…`，`network` 0 tokens。人工查看
  `network-open-1.png`（partial）、`network-wifi-hover-1.png`（完整）及
  `network-wifi-off-1.png`/`network-wifi-on-1.png`，见 Wi-Fi 开关切换。
- 本次不能直接跑 `os_x86.validate_build`：其他 lane 在 v2 镜像后又改了
  kernel/tools（source drift 7 changed / 19 added，producer `tools/os_x86.py`
  1 changed）。新 CLI `--accept-source-drift` 仍校验 manifest contract、
  boot/kernel 精确字节、完整 catalog external_inputs、对象 profile 与 feature
  selection，并把这些 drift 写进 `build_validation`。未改 kernel。

Host 测试：23 通过（新增 accent 开关/bbox/source drift/负例分类）。

## 第 2 阶段（2026-12-23 继续）：x86 只读状态面 + 图标入 assembler

### 改动

- `ports/cosmic/native-network-applet-v1/icons-policy.json` + `icons/`（15 SVG + LICENSE/COPYING）；
  assembler 已校验并纳入 icons，产出 `network-catalog-v2`（252 entries / 240,193,076 B）。
  旧 artifact 脚本的 v1 `supplemental_icons.added` 有 5 个 `.../lable/actions` bookkeeping 错；
  v1 已过时，v2 用正确 destination。
- `kernel/src/desktop/network/state.rs`（新）：`SnapshotV1`、`encode_v1`、原子 seqlock 镜像、
  `snapshot_v1()`/`publish_v1()` + 9 host 单测；`service.rs` 增 prefix/gateway/source/dhcp；
  `runtime.rs` 在 init 后、`with()` 返回后发布。
- `kernel/src/desktop/user/netstatus.rs`（新）+ `linux.rs`/`files.rs`/`user.rs`/`crates/posix/src/lib.rs`：
  虚拟只读 `/proc/cyxia/network` v1；每 open 不可变快照（`Object::Snapshot`），
  fstat mode 0444 uid0 size=len；write/ftruncate→EACCES，unlink/mkdir/rename/symlink→EROFS；
  5 个 posix integration tests。Object 128→272（full-os gate），
  cosmic-applets OpenDescriptions 793,088 B < 64KiB。
- `v0303-cosmic-net-state` 窄 feature（不含 openssh 授权，ip_sockets=0）：
  `kernel/Cargo.toml`、`composition/x86_64.rs`、`runtime/os.rs`；`os_x86.py` 加
  `--net none|user` 与 `nic_argv()`（默认不变）。
- 为在 guest 走 Linux personality 读虚拟文件：新增 `user/ported/netstate_probe.c` →
  `netstate-probe.elf` 36,656 B sha `94594a22…87220d`；`kernel/build/os.rs` 在
  state feature 下 push `netstate-probe`；`crates/shell/src/lib.rs` 加 posix exec 白名单。
  产出 `network-catalog-v3`（253 inputs / 240,229,732 B），`os-network-state-v2`。
  `os_cosmic_startup_probe.py` 加 `--net`（默认 none）。
  说明：serial shell 的 `cat` 直接用 kernel RAMFS，看不到虚拟 /proc 文件，所以必须用
  Linux ELF probe，不能拿 `console.command('cat ...')` 当验证。
- `nm-shim` 已静态编译：3,110,896 B sha `1f55ea9f…9e00`，build 92.8s，
  `tools/build_cosmic_network_shim_v1.py` + 6 host 测试。未接入 catalog/启动/bus。
- bus 容量：新 `ports/cosmic/native-workspace-applets-v1/session-bus-v2.conf`（32→48），
  object profile validator 接受 v1/v2，相关 tests 通过；**生产 writer 未切到 v2**，
  env 注入与 shim 启动顺序仍未接线（hunk 建议见 `user-env.patch` 报告）。

### 验证（通过 / 未通过）

- `v0303-cosmic-net-state` + 完整 COSMIC 配置的 cargo check（合并 VFS 后）exit 0；
  `cargo test -p cyxia-posix --features full-os --test network_status_snapshot` 5 passed；
  `test_os_x86` 19、`test_assemble...` 6、`test_os_cosmic_network_probe` 23、
  shim builder 6 等 host 测试通过。
- `os-network-state-v2` 构建 `BUILT_NOT_RUN`：kernel sha `0f84cf88…e7055`，
  boot sha `2a3cac27…5e41`，manifest sha `c8bac78e…e4339`；features
  `[os-runtime,graphics,ported,cosmic-app-library-v1,cosmic-network-applet-v1,full-os,v0303-cosmic-net-state]`。
- **`/proc/cyxia/network` 真机 QEMU 验证 PASS**（`netstate-session-v4`，`--net none`）：
  fstat mode=100444 uid=0 size=151；read 得
  `CYXIA_NET v1 stack=ready device=absent ipv4=none prefix=none gateway=none source=loopback dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0`；
  write rc=-1 errno=13，open O_WRONLY errno=13，unlink rc=-1 errno=30(EROFS)。
- **带 NIC 的 QEMU 验证 PASS**（`netstate-session-v5`，`--net user`）：
  size=160；`stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2 source=static dhcp=none …`。
- `network-session-v5`（state image + icons + x=969）：strict `validate_build` PASS；
  startup 45s PASS；popup anchor+toggle 2 轮、ui_status=PASS；顶层/network 仍
  NOT_VERIFIED（NetworkManager state/function 未验证），exit 1。
- 仍未做：NM shim 进 catalog/启动、DBUS_SYSTEM_BUS_ADDRESS 注入、session-bus v2
  producer 切换、UNIX pool 扩容、connect/write 配置、DHCP 实机状态。

## 第 3 阶段（shim 首次接线尝试，进行中）

为验证 shim 接线，手工做了版本化新目录（旧 v1/v2/v3 回执均保留）：

- `network-catalog-v4`：在 v3 基础上 + `cyxia-nm-shim.elf`（3,110,896 B，
  sha `1f55ea9f…9e00`，来自 `nm-shim-build-v1`）；把
  `rootfs/etc/dbus-1/session.conf` 换成 `session-bus-v2.conf`（32→48）；
  `cosmic-applets-v1.json` 改为 `cosmic-notifications-applet-objects-v2` /
  session_bus_connections=48 及新 sha。captures 测试：catalog_inputs 254 项 /
  243,340,894 B，object profile validate(v2) OK。
- `kernel/build/os.rs` 在 state feature 下也 push `cyxia-nm-shim`；
  `crates/shell/src/lib.rs` posix exec 白名单加 `cyxia-nm-shim`；
  `kernel/src/desktop/user.rs` 的 session_environment/settings_environment 加
  `DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/user/0/bus`，uses_session_runtime
  列表加 `cyxia-nm-shim` 与 `cosmic-applet-network`。
- `tools/os_cosmic_startup_probe.py` 增加 `--nm-shim`（dbus-daemon 之后、启动
  cosmic-session 之前发 `posix exec cyxia-nm-shim`，等 serial 的 own-name 行）；
  同样新增 `--net`（前面阶段已加）。`run-netstate-probe-v6.sh` 用
  `--net user --nm-shim`。
- `os-network-state-v3` 构建成功（BUILT_NOT_RUN，features 同 v2 的 state 配置）。
- **v6 实测失败（接线不完整）**：shim 确实启动并打印
  `cyxia-nm-shim: state=/proc/cyxia/network ready=true device=Some("virtio-net")
  ipv4=Some("10.0.2.15")/Some(24) (PROTOTYPE, read-only)` 与
  `cyxia-nm-shim: own name org.freedesktop.NetworkManager on the bus named by
  DBUS_SYSTEM_BUS_ADDRESS`；cosmic-session 启动，COMP_ENV 可见
  DBUS_SYSTEM_BUS_ADDRESS；约 45s 时 `cosmic-applet-notifications` panic
  `called Result::unwrap() on an Err value: NoCompositor`（wayland_handler.rs:108），
  `USER pid=11 Exited code=134`，probe FAIL（guest failure）。怀疑是之前
  env-recovery 已警告的 UNIX pool 余量不足（env 全局唤醒额外 Connection::system()
  消费者）+ 没做 endpoint/connection/epoll 扩容；也可能是并发/环境不稳定，需复现。
- 因此 shim 接线尚未通过验收；下一步按 env-recovery 报告扩 UNIX pool
  （endpoints 128→160 / connections 64→80 / epoll 64→80）或缩小 env 范围，
  然后重建并重跑 v6。该次失败也说明 48 上限只解决 session bus，不解决 UNIX 资源账。

### 第 2 阶段审核发现（未全部修复）

- 当前源码漂移让旧回执的 `validate_build`/assembler 的 producers 重算失效；
  最终用重建后的 `os-network-state-v2` 做 strict validate 通过。
- `test_cosmic_network_applet_v1` 在 `git cyx-run` 的 umask 077 下会因 0600 失败：
  已在该测试 export 调用周围临时 `os.umask(0o022)`（lead 修）。
- 其它：assembler.validate 单测覆盖不足、base provenance 仅 process trust、
  probe 曾覆写 startup `status` 语义（需后续确认）、文档旧数字等需后续整理。

## 第 4 阶段（容量扩容后的 v7 验证，2026-12-23）

- env-recovery 做了版本化 v3 profile：`cosmic-notifications-applet-objects-v3`，
  48 session bus / 160 endpoints / 80 connections；catalog `network-catalog-v5`
  （254 inputs / 243,340,894 B，contract profile v3）。旧 v1..v4 仍可 validate。
- 首次用 v5 重建时编译失败：`epoll_instances: 80` 触发
  `crates/posix/src/epoll/nesting.rs:158` 的 `EPOLLS <= usize::BITS as usize`
  编译期断言（嵌套 epoll wake 位图是 u64）。lead 把
  `crates/posix/src/limits.rs` 的 cosmic-applets `epoll_instances` 临时回退为 64，
  保留 endpoints 160 / connections 80；然后生成 `os-network-state-v4`（build exit 0）。
  **epoll 上限仍是 64，扩容未解决（需改嵌套位图类型或缩 env 范围），是未决项。**
- **v7 netstate probe PASS**（`netstate-session-v7`，`--net user --nm-shim`）：
  fstat size=160；CYXIA_NET v1 `stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24
  gateway=10.0.2.2 source=static dhcp=none endpoints=0 active=0 pending=0 draining=0 denied=0`；
  write EACCES errno13，unlink EROFS errno30；`cyxia-nm-shim: own name
  org.freedesktop.NetworkManager` 与 shim 的读状态行均出现在 serial；
  没有 code 134 / notifications panic；startup+after_observation 顶层 PASS。
  os_x86.validate_build strict PASS（用 current source 重建的 manifest）。
- 在 v4/v7 配置上重跑 UI probe（`network-session-v6`，x=969，--net user --nm-shim）：
  startup 45s PASS、popup anchor 2 轮、全部 hard lifecycle checks true；但
  `wifi_toggle_roundtrip_observed=false` → 整体 NOT_VERIFIED（shim 报无 wireless
  设备，因此 applet 不再显示可切换的 Wi-Fi 胶囊；不再是之前的 PASS 判据）。
  这是 shim 状态生效后的合理 UI 变化，不是 regressions；仍无网络连接功能验收。
- 新增 `--nm-shim` 后相关 CLI 修正：network probe argparse 加 allow_abbrev=False
  以避免 `--net` 与 `--network-x` 歧义。

## 第 5 阶段（10 路并行；CI L1 合入后）

- PR #414 已合入 CI L1 `ci/resume-content-shell-3d694279-j10`（merge commit
  `ed8212ce`）；本轮分支 `work/cosmic-network-v2-20261223`，提交 `8808f134`。
- **epoll 上限真正到 80**：`crates/posix/src/epoll/nesting.rs` / `epoll.rs` /
  `open_description.rs` 的 topology/observe/ready 位图 usize→u128，`limits.rs`
  的 cosmic-applets `epoll_instances: 80`。新增 index 79 的 reachable 与真实
  eventfd 回归测试；posix lib 392 + integration 601 tests 通过。QEMU serial 出现
  `USER_OBJECT_PROFILE ... epolls=80`。
- **x86 DHCPv4（opt-in）**：新 feature `v0303-cosmic-net-dhcp`（= state +
  `cyxia-net-transport/dhcpv4`），启用时 x86 `runtime.rs` 用 `AddressSource::Dhcp`，
  未启用时原 static 10.0.2.15/24 不变；x86 主循环每轮 `network::poll_turn(now)`
  驱动租约；`os_x86.py` 增加该 feature。host check/test（20 os_x86 tests）通过。
- 新 `network-catalog-v6`：在 v5 上刷新 `cyxia-nm-shim.elf` 为新源码构建的
  `nm-shim-build-v2`（sha `ca0d7cb9…44b1`, 3,112,144 B；v5 旧 ELF sha
  `1f55ea9f…`）。v6 inputs 254 / raw_bytes 243,342,142；object profile v3
  (48/160/80) validate OK。
- 新 `os-network-dhcp-v1`：sysroot v6，features 为
  os-runtime/graphics/ported/cosmic-app-library-v1/cosmic-network-applet-v1/
  full-os/v0303-cosmic-net-state/v0303-cosmic-net-dhcp。
  build-manifest sha `f6a602ba…24cc`，kernel sha `2ea27f9e…eed1`，boot sha
  `ceb4eb22…7f82`；`os_x86.validate_build` PASS。
- **QEMU DHCP PASS**（`netstate-session-dhcp-v1`，`--net user --nm-shim`）：
  fstat size=162；read
  `CYXIA_NET v1 stack=ready device=virtio-net ipv4=10.0.2.15 prefix=24 gateway=10.0.2.2
  source=dhcp dhcp=assigned endpoints=0 active=0 pending=0 draining=0 denied=0`；
  write EACCES 13 / unlink EROFS 30；serial sha `16dbf2bb…6ef8`；image sha
  `ceb4eb22…7f82`；shim own name 仍出现，无 code 134；测试仍标
  `network_function_verified=false`（状态面验的是租约，不是 socket 连通功能）。
- **nm-shim 源码入仓**：原 `artifacts/cosmic-network-v1/nm-shim/` 移入
  `ports/cosmic/native-network-applet-v1/nm-shim/`（Cargo.toml/lock/src/README/
  fixtures，原 artifacts 副本已移除）；builder `DEFAULT_SOURCE` 改到该目录并加
  测试。`WirelessEnabled`/`WwanEnabled` 变成进程内易失软件偏好（不创建设备/
  连接；其余动作 NotSupported）；action 矩阵与真实连接缺件见
  `ports/cosmic/native-network-applet-v1/nm-shim-actions.md`。
- **env 影响面实测**（`env-scope.md`）：session bus established 25→33，locker
  free 15/48；UNIX conn 63/80、endpoints 128/160、epoll 62/64→80（新构建）。
  全局 DBUS_SYSTEM 的 source 候选包括 cosmic-comp、nm-shim、nmrs、settings-daemon、
  time；仅删 session_environment 一行会断 shim/panel 继承路径，缩 env 需 user.rs +
  cosmic-session + panel 三处联动且不能替代 epoll 80。本轮未做缩 env 代码。
- **CI 漂移**：`docs/design/v0.30.3/contracts/build_features.json` 与
  `04_实施阶段与开放事项.md` 同步新增的两个 feature；manifest/SHA256SUMS 与
  g1-if01 引用重绑；`ports/chromium/sandbox_profiles.json` 6 条 source_evidence
  更新，`upstream.lock`、两份 profile_binding_candidates 连带重绑
  （`verify_v0303_consolidated.py --self-test` 通过）。`tools/cosmic_notifications_elf.py`
  的 loader pin `crates/posix/src/executable.rs` 重新钉到 `2e496249…`，
  `test_cosmic_notifications_elf` 24 tests 通过。
- **旧回执边界（`evidence-audit.md`）**：当前（本轮改源之前）没有旧
  catalog/build strict validate 能通过，原因均为 source/producer/loader 漂移；
  v4/v7 等只能标为历史。最新可引用证据链变为本次 `os-network-dhcp-v1` +
  `netstate-session-dhcp-v1`。为腾磁盘已删除旧 network-catalog-v1..v4、旧
  os-network-applet-v2/os-network-state-v2 与 network-build-v1/target（历史哈希见
  审计报告）。旧 artifacts 仍不被宣称能 strict validate。
- **仍缺**：真实配置写/连接、Wi‑Fi/VPN（无 802.11/驱动/控制 ABI/UDP/DNS/TLS）、
  可写策略存储、polkit/secret 授权；`wifi-vpn-gap.md` 分层列明，不应伪造 UI 状态。

## 第 6 阶段（8 路实施：写配置/连接/Wi‑Fi/VPN/UDP/DNS/TLS）

工作树 `work-cosmic-network-write-v1`，分支同名，起点 `345b8dbc`（CI L1）。本轮
8 路全部落工作树但 **未 commit**；新能力尚无 QEMU 实机验证（仅 host/cargo check）。

- **可写配置 (lane1)**：`kernel/src/desktop/network/config.rs` 的 `NetworkConfigV1`
  (Dhcp/Static)、`ConfigAuthority::NmShim`、seqlock store；路径是 sibling
  **`/proc/cyxia/network-config`**（不是 /network/config）。新 feature
  `v0303-cosmic-net-config`。只有 trusted image `cyxia-nm-shim` 获 NmShim；普通
  uid0 也不可写。写为单次整行 ≤128 B，非法 EINVAL 不改 store；读初始 `mode=none`。
  RAM-only proposal，generation 递增，尚未有用户态 transport 调用它。
- **connect/disconnect (lane2)**：`TcpSet::disconnect/reconnect` 停 DHCP / abort TCP /
  清地址等；`Service::disconnect/apply/apply_config` + `LinkState`/generation/
  last_error；`runtime::poll_turn` 消费 config generation 一次；down 时 socket→
  ENETUNREACH、旧 handle BADF；`CYXIA_NET v1` schema 不变（down: source=none）。
  未 QEMU / 未镜像 build。
- **UDP (lane3)**：opt-in feather `udp` (smoltcp socket-udp)；`TcpSet` UDP 槽
  (2 槽、1200B、8 metadata)，posix `SOCK_DGRAM` datagram Phase；x86 只授予可信
  image `udp-loopback-probe` 的 `LoopbackDatagram`，仅 127.0.0.1（普通 None→EACCES，
  link down→ENETUNREACH），在既有 `openssh-server` feature 内。仅 loopback；
  无 connect/sendmsg/recvmsg/IPv6/raw；不接 DNS/10.0.2.2。没有 probe ELF，QEMU NOT_RUN。
- **DNS (lane4)**：`crates/net-transport/src/dns.rs` A/AAAA 查询编解码、响应校验、
  有界 CNAME、安全偏移压缩指针（≤8 跳/回环检测/≤255 名）、重试/源与 ID 匹配、
  `DatagramTransport` 钩子；23 tests 通过（含压缩），no_std / udp feature check 过。
  512B/no EDNS0/TCP fallback/TTL cache；与 UDP 的 adapter 尚未写。
- **TLS (lane5)**：host-only WebPKI 原型 5 tests（rustls ring + RootCertStore，
  SAN/时间/root 校验、TLS1.3 握手）；`docs/implementation/v17-cosmic-network-webpki-lane5-20261223.md`
  明确现有 tls 只是 SEC-N 固定钉扎，缺 CA/可信时钟/通用 TCP；未接 guest。
- **Wi‑Fi (lane6)**：新 `crates/net-transport/src/wifi_control.rs` 的
  `WifiAvailability::{Absent,Unavailable,Ready}` 能力门；QEMU 10.2.2 无 802.11
  模型，当前正确值只能是 `Unavailable`；未接 scan/connect。
- **VPN (lane7)**：`crates/net-vpn` WireGuard v1 报文/键/profile 解析 slice，15 tests；
  明确缺 UDP/TUN/路由/DNS/Crypto 状态机/密钥存储；不能算 VPN 完成。
- **nm-shim (lane8)**：`ControlClient` trait 与 `ActivateConnection/
  AddAndActivateConnection/DeactivateConnection/Device.Disconnect` 从 NotSupported
  改调用 control（默认 Unavailable）；错误映射、accepted 不伪造 connected；21 tests。
  transport 未实现（仍是 Unavailable）。

集成检查：`git diff --check` rc0；`cargo fmt --all -- --check` rc0；
`verify_v0303_consolidated.py --self-test` rc0；合并 feature 的 x86 cargo check
(os-runtime,graphics,ported,cosmic-app-library-v1,cosmic-network-applet-v1,full-os,
v0303-cosmic-net-state,v0303-cosmic-net-dhcp,v0303-cosmic-net-config,openssh-server)
rc0；整合后 `cargo test -p cyxia-net-transport --features udp,tls --lib` 99 passed、
`--test udp_contract --test webpki_host` 5 passed。
**未运行**：任何新 QEMU 实机/镜像 build；真实配置 transport；WiFi/VPN 数据面。
旧 `wifi-control`/`webpki`/`net-vpn` 等报告路径见 docs/implementation/ 下新增名。
