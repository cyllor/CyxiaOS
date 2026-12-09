# OpenSSH 工具链恢复与复现

本文记录 OpenSSH PTY 开发所用的实际恢复环境。版本、文件哈希和构建来源见
`/workspace/scratch/97fbcb6fda8e/toolchain/recovery/recovery_receipt.json`
及其引用的原始收据。源码版本还由 [OpenSSH 来源锁](../../ports/openssh/sources.lock.json)、
[Bash 来源锁](../../ports/bash/sources.lock.json) 和 [libc 来源清单](../../ports/libc/manifest.json) 固定。

这些 checkpoint 保留工具和构建输入的原字节。当前内核的原生运行结果需要另行生成；
工具恢复、应用交叉编译及既有历史结果都不能作为新的 production／G0／G1 证明。

## 1. 当前路径与环境

以下路径以本轮 workspace 为根，命令均使用现存恢复目录：

```sh
CYX_WS=/workspace/scratch/97fbcb6fda8e
CYX_REPO="$CYX_WS/CyxiaOS"
CYX_RECOVERY="$CYX_WS/toolchain/recovery"
CYX_CHECKPOINTS="$CYX_WS/deliverables/openssh-pty-checkpoints"
. "$CYX_RECOVERY/activate.sh"
```

`activate.sh` 设置两个 QEMU、Clang 和 Rust 的 `PATH`、专用 `CARGO_HOME`、
`CARGO_BUILD_JOBS=1`、`CARGO_INCREMENTAL=0`、`CYXIA_CONTROL_PLANE=off`，以及：

```text
LD_LIBRARY_PATH=/workspace/scratch/97fbcb6fda8e/toolchain/recovery/host/usr/lib/x86_64-linux-gnu
CYXIA_PINNED_QEMU_FIRMWARE=/workspace/scratch/97fbcb6fda8e/toolchain/recovery/qemu-source/pc-bios
```

| 输入 | 固定版本／身份 | 当前路径 |
| --- | --- | --- |
| Rust / Cargo | 1.95.0；Rust commit `59807616e1fa2540724bfbac14d7976d7e4a3860` | `$CYX_RECOVERY/rust/bin` |
| Rust targets | host `x86_64-unknown-linux-gnu`，目标 `x86_64-unknown-none`、`aarch64-unknown-none-softfloat`；已安装 LLVM tools | `$CYX_RECOVERY/rust/lib/rustlib` |
| Clang | Debian 19.1.7（3+b1） | `$CYX_RECOVERY/bin/clang`；完整 resource headers 在 `host/usr/lib/llvm-19/lib/clang/19/include` |
| x86_64 SDK | musl 1.2.6 + compiler-rt 20.1.8；`x86_64-linux-musl` | `$CYX_REPO/artifacts/sysroot/openssh-pty-x86_64-01` |
| AArch64 SDK | musl 1.2.6 + compiler-rt 20.1.8；`aarch64-linux-musl` | `$CYX_REPO/artifacts/sysroot/openssh-pty-aarch64-01` |
| Linux UAPI | 6.18；x86_64 1028 个头文件，AArch64 999 个 | `$CYX_RECOVERY/linux-6.18-uapi-x86_64`、`linux-6.18-uapi-aarch64` |
| x86 QEMU | 10.2.2（`v10.2.2-dirty`） | `$CYX_RECOVERY/qemu-x86-01/build/qemu-system-x86_64` |
| ARM QEMU | 10.2.2（`v10.2.2-dirty`） | `$CYX_RECOVERY/qemu-arm-02/build/qemu-system-aarch64` |

两套 SDK 均由原 `tools/build_sysroot.py` 真实构建，各通过 `check_sdk` 的 226 项绑定。
UAPI 由原 `tools/prepare_openssh_uapi.py` 执行上游 `make headers` 生成，保留各自的
`headers-report.json`。musl 官网恢复时返回 HTTP 503；Buildroot 缓存中的同 SHA 原归档
通过正式 `offline_file` 导入路径使用，实际镜像来源记录在恢复收据中。

两 QEMU 的上游 commit 均为 `f8ed81651e61d9c2166df6121ce2af0f44f06b3e`。
x86 保留 `cyxia-x86-execution.patch`；ARM 保留 `cyxia-per-vcpu-pmu.patch` 和
`cyxia-mttcg-cntpct.patch`。两者实际枚举到 `user` 网络后端。ARM 内部 FDT 使用该
QEMU 源声明的 DTC commit `b6910bec11614980a21e46fbccc35934b671bd81`。

| 二进制 | SHA-256 |
| --- | --- |
| `rust/bin/rustc` | `bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6` |
| `rust/bin/cargo` | `841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66` |
| `qemu-x86-01/build/qemu-system-x86_64` | `ae003989dac398f7303b96173369cf64a54ef578ccab2615d5f995157328e34e` |
| `qemu-arm-02/build/qemu-system-aarch64` | `64e1beea515c1f4e1a1b1f91e6308d2c19581d7a00ec9c1a6a1ec6959af5d0b8` |

## 2. 从三个 checkpoint 恢复

先恢复 CyxiaOS 仓库及相应源码补丁；下面三个包覆盖工具与安装后的输入文件。
包中的 manifest 使用相对路径，原根目录固定为 `/workspace/scratch/97fbcb6fda8e`。
SDK driver 和 producer 收据也绑定原绝对路径；换根目录需要重新构建并生成新收据，
不能通过改写旧收据中的路径或哈希完成迁移。

| 包 | 字节数 | 内容 |
| --- | ---: | --- |
| `cyxiaos-openssh-pty-qemu-checkpoint.zip` | 83019681 | 两 QEMU、所需私有 DSO、完整 pinned firmware、构建收据、配方、环境与恢复脚本 |
| `cyxiaos-openssh-pty-sdk-uapi-checkpoint.zip` | 7166042 | 每 SDK 的 226 个绑定文件、必要 linker wrapper／probe／许可证，以及两套 UAPI |
| `cyxiaos-openssh-pty-clang-checkpoint.zip` | 77030588 | Clang 19、完整 resource headers 和所需私有运行库 |

将三个包放入 `$CYX_CHECKPOINTS` 后先核对整个 ZIP 的固定 SHA：

```sh
cd "$CYX_CHECKPOINTS"
sha256sum --check <<'SHA256'
a106aa983dd60dff99a49ccb345dcbbd58e6748e15cf59d7ff098c52aa2da586  cyxiaos-openssh-pty-qemu-checkpoint.zip
cdce38a8790de0a4fd9d0ce17c9b8531471a45d9b0799f2351848400589bcf0c  cyxiaos-openssh-pty-sdk-uapi-checkpoint.zip
56682c5f088a3e121a14fa152b7b2c04bda70e6e3b6755f8ade977d631ab746b  cyxiaos-openssh-pty-clang-checkpoint.zip
SHA256
```

只有三项均匹配后才继续。若恢复 helper 已随临时环境丢失，从已核验的 QEMU 包读取
这一固定条目；已有同名 helper 必须字节一致：

```sh
python3 - "$CYX_CHECKPOINTS/cyxiaos-openssh-pty-qemu-checkpoint.zip" "$CYX_WS/restore-checkpoint.py" <<'PY'
import pathlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    data = archive.read('toolchain/recovery/restore_checkpoint.py')
helper = pathlib.Path(sys.argv[2])
if helper.exists():
    assert helper.is_file() and not helper.is_symlink() and helper.read_bytes() == data
else:
    with helper.open('xb') as stream:
        stream.write(data)
PY

for CYX_PART in qemu sdk-uapi clang; do
    python3 "$CYX_WS/restore-checkpoint.py" \
        "$CYX_CHECKPOINTS/cyxiaos-openssh-pty-${CYX_PART}-checkpoint.zip" --restore
done
```

helper 核对 ZIP 条目闭包、每文件 SHA／CRC、路径及 symlink 目标，拒绝越界链接；
恢复缺失文件时拒绝覆盖已有的不同内容。去掉 `--restore` 可只验证。
基础 Debian 宿主运行库的实际哈希保存在 manifest 中，系统目录中的这些库未复制进包。
源码树、源归档、Cargo registry 和编译缓存也不在这三个包内。

三个包没有 Rust 本体。若没有另行保留的 Rust checkpoint，使用 QEMU 包中的原配方
恢复 Rust 1.95.0、host std、两个 none target 与 LLVM tools；组件来源和 SHA 见
`rust-recovery.json`。然后启用环境并补齐仓库锁定的 Cargo 依赖：

```sh
python3 "$CYX_RECOVERY/restore_rust.py"
. "$CYX_RECOVERY/activate.sh"
cd "$CYX_REPO"
cargo fetch --locked
```

## 3. Bash 使用冻结的已审核基线

Bash 5.3.20 构建必须使用基线 commit
`99f4e4d75ac0bfbc6b10ebc33fb57f9d93be8353` 的
`tools/build_bash.py`。该基线的 runtime profile 对两个架构均匹配原 7 项源码绑定。
当前内核的 PTY 改动继续在主工作树进行；冻结 worktree 保持原样。

若 `$CYX_RECOVERY/bash-producer-base` 缺失，恢复该 worktree：

```sh
git -C "$CYX_REPO" fetch --depth=1 origin 99f4e4d75ac0bfbc6b10ebc33fb57f9d93be8353
git -C "$CYX_REPO" worktree add --detach "$CYX_RECOVERY/bash-producer-base" \
    99f4e4d75ac0bfbc6b10ebc33fb57f9d93be8353
```

不能把正在修改的内核源码哈希填回旧 Bash runtime profile 来使检查通过。
基线构建器及其原 profile 一同保留，实际执行构建后产生新的 `CROSS_BUILD` 收据；
冻结基线构建成功也不代表当前内核已通过 Bash／PTY 运行验收。

## 4. 使用同一 SDK 真实重建应用

下面以 x86_64 为例。AArch64 将 `CYX_ARCH` 改为 `aarch64`，并使用新的输出目录。
`mkdir` 的目标必须尚不存在；各构建器也要求 fresh output。源缓存缺失时，显式
`--fetch` 按各自固定来源锁恢复输入。

```sh
CYX_ARCH=x86_64
CYX_SDK="$CYX_REPO/artifacts/sysroot/openssh-pty-${CYX_ARCH}-01"
CYX_UAPI="$CYX_RECOVERY/linux-6.18-uapi-${CYX_ARCH}"
CYX_REBUILD="$CYX_RECOVERY/openssh-rebuild-${CYX_ARCH}-01"
mkdir "$CYX_REBUILD"

python3 "$CYX_RECOVERY/bash-producer-base/tools/build_bash.py" build \
    --target "$CYX_ARCH" --sdk "$CYX_SDK" \
    --cache "$CYX_REPO/artifacts/bash/sources" --fetch \
    --output "$CYX_REBUILD/bash" --jobs 1

python3 "$CYX_REPO/tools/build_openssh.py" prepare \
    --cache "$CYX_REPO/artifacts/openssh/sources" --fetch \
    --output "$CYX_REBUILD/openssh-source"

python3 "$CYX_REPO/tools/build_openssh.py" build \
    --target "$CYX_ARCH" --sdk "$CYX_SDK" --linux-headers "$CYX_UAPI" \
    --cache "$CYX_REPO/artifacts/openssh/sources" \
    --prepared "$CYX_REBUILD/openssh-source" \
    --output "$CYX_REBUILD/openssh" --jobs 1

python3 "$CYX_REPO/tools/prepare_openssh_guest.py" \
    --target "$CYX_ARCH" --sdk "$CYX_SDK" \
    --build "$CYX_REBUILD/openssh" --bash-build "$CYX_REBUILD/bash" \
    --output "$CYX_REBUILD/catalog"
```

OpenSSH 10.6p2／OpenSSL 3.5.10 使用主工作树中的当前 `tools/build_openssh.py`。
该构建与 Bash 必须传入同一个已验证 SDK；guest catalog 的准备工具比较真实
SDK 身份、producer 绑定、构建收据及 ELF 哈希。不得移用旧构建结果后改写收据。
当前移植还绑定 [patches.lock.json](../../ports/openssh/patches.lock.json) 中的单行
`ttymodes.c` 头文件修正。`prepare` 会应用并记录该补丁；复用预备树时会从官方
归档重新应用补丁、独立比较全树哈希。早期恢复的 `openssh-prepared-01` 没有这份
补丁，不能再作为当前构建的 prepared 输入，只可复用其经过校验的原始归档缓存。
本轮修正后的预备树为 `openssh-prepared-03`；重新运行时仍须选用 fresh output。

以上最后一步生成应用输入 catalog。实际 SSH 服务 fixture、host key、客户端认证材料、
当前内核构建与双架构原生验收由相应验证流程另行完成；本恢复文档不提供密钥材料。
