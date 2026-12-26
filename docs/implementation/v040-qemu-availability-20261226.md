# V0.4.0 QEMU 存储证据可运行性（2026-12-26）

- 工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
- 只读探索；构建和 QEMU 输出只写临时目录 `/Volumes/MacData/cyxia-par11-qemu.SKwcXC/`；
  未改代码、`docs/design` 或 R-05。

## 结论：可以跑（legacy-desktop、1 vCPU profile）

- `/opt/homebrew/bin/qemu-system-aarch64` 为 QEMU 10.2.2；`tools/doctor.py` 返回 `ready: true`
  （rustc/cargo 1.95.0、`aarch64-unknown-none-softfloat`、LLVM）。
- v0.4.0 仓库内没有现成可用 ELF（`target/aarch64-unknown-none-softfloat` 只有 check 产物），需现场构建。
  临时克隆的 `target` 后，构建 3.35 s，`tools/verify_storage.py` 9 s，exit 0，**PASS，6/6 项**。
- 证据目录：`/Volumes/MacData/cyxia-par11-qemu.SKwcXC/storage-evidence-legacy/`，含
  [summary.json](/Volumes/MacData/cyxia-par11-qemu.SKwcXC/storage-evidence-legacy/summary.json:1)、
  `cyxia-kernel.elf`、`build-legacy.log`、`verify-storage.log` 及逐次 guest 的 serial/console 输出。

```sh
TMP=/Volumes/MacData/cyxia-par11-qemu.SKwcXC
CARGO_TARGET_DIR="$TMP/target" cargo build --locked --offline -p cyxia-kernel \
  --bin cyxia-kernel --target aarch64-unknown-none-softfloat \
  --no-default-features --features v0199-local-native
python3 -B tools/verify_storage.py \
  --elf "$TMP/target/aarch64-unknown-none-softfloat/debug/cyxia-kernel" \
  --output "$TMP/storage-evidence-legacy"
```

- build exit 0（16:40:05–16:40:09Z）；verify exit 0（16:40:29–16:40:38Z）。
- kernel SHA-256 `4e81c476792e41c20837ddc7ef4f3c6467fb18809ba2be065370899c1b783d75`；
  disk SHA-256 `ca7c0e36127c17c4f956911682b0f70af50019bfdaf776bc6e8f69d2a0a67739`。
- 6 项检查含：最新代 payload CRC 损坏后
  `STORAGE_RECOVERY_REQUIRED reason=payload_crc EIO normal_service=blocked`，无旧槽回退、无提示符、
  不响应 `storage status`（见 `recovery-required/console.txt`）；只读盘拒绝 checkpoint；无盘保留 RAM shell。
- 该 profile 是 legacy-desktop ARM（1 vCPU、256 MiB）；QEMU argv 见 `recovery-required/qemu-command.json`
  （`-smp 1 -m 256M -nic none`，仅 Unix socket，不占 TCP 端口）。

## 默认 features 不能直接配 `verify_storage.py`（观察）

- 默认 features 构建 exit 0（10.47 s），ELF SHA-256
  `1ae684d89b30ed4e9943e3d4a7dacc46e1f89740190972b717601606da357fd7`。
- 用它跑同一命令 exit 1：`TimeoutError("Missing guest output: b'cyxia:/> '")`，boot 到
  `SMP_REJECT_CPU_COUNT a=1 b=4 c=0` 为止（`evidence-default/summary.json`）。
- 直接原因：[tools/shell.py](/Volumes/MacData/CyxiaOS/v0.4.0/tools/shell.py:118) 的 `Guest` 固定 `-smp 1`，
  而默认 [kernel/Cargo.toml](/Volumes/MacData/CyxiaOS/v0.4.0/kernel/Cargo.toml:19) 含 `v020-production`
  （:121，含 smp-selftest），要求 4 vCPU（[smp.rs](/Volumes/MacData/CyxiaOS/v0.4.0/kernel/src/arch/aarch64/smp.rs:761)）；
  且 production 入口不经 desktop shell。存储 QEMU 验证需要用 legacy desktop profile。
- 另一条 `--no-default-features --features ported` 构建 exit 101：build script 要求先运行
  `tools/build_sysroot.py`（[kernel/build/aarch64.rs](/Volumes/MacData/CyxiaOS/v0.4.0/kernel/build/aarch64.rs:596)）。
  本轮未搭 sysroot，不采用。

## 其他 runner 用法（本轮未运行）

- [tools/run_qemu.py](/Volumes/MacData/CyxiaOS/v0.4.0/tools/run_qemu.py:140)：
  `python3 -B tools/run_qemu.py --elf <ELF> [--case boot-entry|pages|mmu|timer|all|pressure] [--output DIR] [--timeout 30]`。
  QMP + ringbuf 串口、`-nic none`、Unix socket；用例要求 selftest 标记（`PAGE_SELFTEST_OK` 等），
  对应 `--features selftest` 构建（如 `tools/build.py --arch aarch64` 的 dev+selftest），不适用于本存储 profile。
- `tools/v020_production_qemu.py` 无独立 CLI，是 [tools/verify_v020_production.py](/Volumes/MacData/CyxiaOS/v0.4.0/tools/verify_v020_production.py:1412)
  的 QEMU helper。入口 `... verify_v020_production.py --output DIR [--elf ELF] [--timeout 120] [--media-staging|--media-reopen ...]`；
  省略 `--elf` 时会先构建 guest 与 kernel（`--features smp-selftest,<feature>`），是更重的证据链，本轮未尝试。

## 证据身份与边界

- 16:38:05Z 构建起点：`git diff HEAD | shasum -a 256` = `7084506a21bd8dc88f613b9322aa4a560b6f66e3ad7bf7ab71fb1a87b4712760`（167 个改动路径）。
- 期间其他 agent 继续改树；16:41:33Z 的 snapshot hash =
  `9d27658d5adc6544b503a8a5431ecf65c1c5b9c5c50ac6f7fdbacb2691969733`（171 个路径）。成功的 legacy
  build 在 16:40:05Z（这些改动之后）完成；16:41:33Z 重跑 cargo 报 up-to-date（0.04 s），ELF SHA 仍为 `4e81…`。
- 覆盖：legacy-desktop ARM（1 vCPU、256 MiB）的 desktop shell + storage checkpoint/recovery 6 项。
  不覆盖 v020-production resident 入口、x86 入口，亦未运行 run_qemu/verify_v020_production。
- 建议：引用本 PASS 时注明 `--no-default-features --features v0199-local-native` 的 1-vCPU
  legacy-desktop profile；不要把默认 production image 直接喂给 `verify_storage.py`。
