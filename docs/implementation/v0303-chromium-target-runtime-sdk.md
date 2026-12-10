# Chromium 目标 SDK、实际运行库与 C++ 闭包

日期：2026-12-10。代码基线：`af39191ee6028e7fddd29835e881681ea7e6ca1f`。
范围：AArch64 Chromium `SOURCE_PORT` 构建输入与独立运行库候选。

## 本次实现

本次提供能够实际执行的 SDK 获取、验证、目标编译、运行库组装和 ELF 依赖检查入口。SDK、运行库和 C++ 源码各自保留来源与字节身份，检查结果不授予原生执行权限，不提升浏览器、LAC 或正式 G 门。

| 产物 | 实现入口 | 当前可核验范围 |
| --- | --- | --- |
| 固定目标 SDK | `tools/chromium_sdk.py` | 下载摘要与长度、展开目录内容、交叉编译器及目标 sysroot |
| 真实 glibc 运行库 | `tools/chromium_debian_runtime.py` | 官方公钥 → InRelease 签名 → Packages 摘要 → 固定 `.deb` → 实际运行库字节 |
| 固定 C++ 源码与构建 | `tools/chromium_cxx.py` | 上游完整 Git tree、Chromium 配置、49 个 libc++ 和 17 个 libc++abi 源文件、真实目标静态库 |
| 应用静态依赖闭包 | `tools/chromium_runtime_closure.py` | ELF64/AArch64、PT_INTERP、DT_NEEDED、版本名依赖、TLS 段和显式动态库／数据输入 |
| CI | `.github/workflows/chromium-runtime-sdk.yml` | 重新取得输入、验签、实际 AArch64 C/C++ 链接、保存原始输入和生成物 |

## 修复的实际构建问题

固定的 Chromium `debian_bullseye_arm64-sysroot` 包含链接用 ELF 桩。实际读取发现其 `ld-2.31.so` 的入口不在保留的可执行文件区间内，`libc-2.31.so` 的 PT_INTERP 长度为零。因此不能直接把该 sysroot 的 `/lib` 目录交给运行时当作可执行库。

SDK 清单明确登记 `FORBIDDEN_LINK_TIME_STUBS_REQUIRE_SEPARATE_RUNTIME`。运行闭包检查拒绝空 PT_INTERP、入口不在实际可执行字节中的对象、错误 ISA、RWX、可执行栈和文本重定位。真实运行库来自单独认证的 Debian 13 arm64 包；不将 SDK 桩转换成假成功运行库。

SDK 与运行库验证不仅比较一个本地自述 receipt。`sdk_materialization.lock.json` 和 `runtime_sources.lock.json.materialized_tree` 固定实际展开目录的摘要、字节量和条目数；即使同时修改文件与自述 receipt，仍须匹配独立锁定的展开结果。目录摘要包含实际文件字节、可执行属性及符号链接目标。

## 固定输入

沿用 `upstream.lock.json` 的 Chromium `03768130ff041b65ae5b9ec12e4f1902756ffb44`、V8 `87d7094b57ea42ac78cc43b88db46808eca9829f`、Clang 24 固定包及 arm64 sysroot。未替换上游版本或借用宿主 C++ 库。

实际运行库候选的官方 InRelease 为 Debian 13.8 / trixie，签发日期 `2026-11-21 09:15:44 UTC`。保存的原件为 `ports/chromium/runtime-provenance/InRelease`；公钥来自 Debian 官方密钥目录，固定摘要与官方指纹记录于 `runtime_sources.lock.json`。

三条签名分别由 Debian 12 archive、Debian 13 archive 和 Debian 13 release 密钥验证。验证使用独立空 GnuPG home 和明确公钥集合，要求 GnuPG 验签退出码为零及三个精确主密钥指纹；不消费宿主用户信任库。签名认证后再验证 Packages 和软件包字节。运行库组装只读取 `.deb` 数据区，不执行维护脚本，不安装到宿主系统。

| 包 | 固定版本 | ISA |
| --- | --- | --- |
| libc6 | `2.41-12+deb13u5` | arm64 |
| libgcc-s1 | `14.2.0-19` | arm64 |
| gcc-14-base | `14.2.0-19` | arm64 |
| libcrypt1 | `1:4.4.38-1` | arm64 |

真实 loader 为 201,344 字节，SHA256 `8839358cf3489b3399256c8ad6daff5147e61023cc3dd584966dfb3eb1928035`；真实 libc 为 1,716,616 字节，SHA256 `8ca3645e66bacafe8f1f0d3a1919ec2b1f3931ec99015beec432a88ec5a4704e`。这些是本次实际下载和解析的字节身份。

C++ 输入来自固定 Chromium DEPS：

| 组件 | 修订 | 当前用途 |
| --- | --- | --- |
| libc++ | `9ba7713d3a0f1e179904c984bb626748b15e57d6` | 49 个 Linux 源文件实际交叉编译 |
| libc++abi | `440f88852530ac197479edb1463dda1916692cce` | 17 个异常、RTTI、线程析构及运行时源文件实际交叉编译 |
| libunwind | `9e44ea2ff4f53a60c2a3d2b6f511d7bab9ab12f0` | 完整源码与 Git tree 验证；本 Linux 配置不链接它 |
| LLVM libc | `567c143bea85f11d15702a120561a8e51f46f02c` | `charconv` 实际所需的共享头文件 |

构建早期实际遇到 `charconv.cpp` 缺少 `shared/fp_bits.h`。按冻结 DEPS 补入 LLVM libc 源码，并消费上游 `third_party/llvm-libc/BUILD.gn` 的 include 和 `LIBC_NAMESPACE=__llvm_libc_cr` 配置后，66 个源文件全部编译成功。没有删除 charconv 来缩小分母。

`build/config/unwind.gni` 对此 Linux 配置保持 `use_custom_libunwind=false`，因此使用固定目标 `libgcc_s.so.1` 提供展开功能。libunwind 的下载与 Git tree 验证不能被写成其目标编译或运行通过。

## 实际验证结果与适用范围

本地执行 `python -m unittest tests.host.test_chromium_sdk -v`：30 个测试通过。包括实际宿主编译器生成的动态 ELF 解析，目标 ISA 错配、缺库、版本名缺失、空解释器、链接桩、错误 PT_DYNAMIC 映射、RWX、目录逃逸、符号链接循环、同名覆盖、设备节点、伪造展开 receipt 和真实 GPG 篡改签名拒绝。C++ 配置 include 目录必须精确包含两个锁定的普通文件；新增 `vector` 覆盖头、同时伪造 receipt 或改变固定配置字节均拒绝。

实际执行固定 Clang AArch64 交叉链接：

| 验证对象 | 本地结果 | 限制 |
| --- | --- | --- |
| C 探针 | `CROSS_LINKED_NOT_RUN`；malloc/free、TLS、stdio 的真实目标 ELF 已生成 | 未在目标系统执行 |
| libc++／libc++abi | 66/66 源文件成功；两个 AArch64 静态归档已生成 | 独立有限构建，不是完整 Chromium GN 构建 |
| C++23 PIE 探针 | `CXX_RUNTIME_CROSS_LINKED_NOT_RUN`；vector/string、thread/join、thread_local、浮点 from_chars、异常 throw/catch 链接成功 | 未把链接通过记为线程、异常或 TLS 的目标运行通过 |
| C 依赖图 | 4 个虚拟 ELF 路径、3 份不同 ELF 字节 | 两个 loader 路径是别名 |
| C++ 依赖图 | 8 个虚拟 ELF 路径、7 份不同 ELF 字节 | 不重复计数 loader 的别名；完整 content_shell 另行求闭包 |

正式复现生成的 C++ PIE 为 429,296 字节，SHA256 `4f10ff93be3b3aedb68c237ca4e8609561f55a3fbb7b4dc4e47c4e36b8f1ce98`。libc++ 归档为 2,407,596 字节，SHA256 `46c09061632d11db54d6ddeb38c1d0f20440397b64fc215d6882a397c48fca66`；libc++abi 归档为 723,278 字节，SHA256 `26403cb32df2dc1515310c243637a01bad19d39d9486c0ecd244e6296d6ece70`。CI 对自己的命令、路径和生成物另行记录摘要，不继承这些本地字节的结论。

## 使用入口

以下入口只准备当前工作目录下的输出；每个组装或构建输出必须是新目录。

```sh
python tools/chromium_sdk.py fetch --cache artifacts/chromium-sdk/inputs
python tools/chromium_debian_runtime.py fetch --cache artifacts/chromium-sdk/inputs
python tools/chromium_cxx.py fetch --cache artifacts/chromium-sdk/inputs
```

SDK `assemble` 消费 fetch 返回的两个精确 archive 路径。CI 已将获取和组装完整串接，无需手工修改 receipt。组装后实际构建：

```sh
python tools/chromium_sdk.py probe \
  --sdk artifacts/chromium-sdk/sdk \
  --runtime artifacts/chromium-sdk/runtime \
  --output artifacts/chromium-sdk/c-probe
python tools/chromium_cxx.py build \
  --sdk artifacts/chromium-sdk/sdk \
  --sources artifacts/chromium-sdk/cxx-sources \
  --runtime artifacts/chromium-sdk/runtime \
  --output artifacts/chromium-sdk/cxx-build --jobs 4
```

取得实际应用输出后，运行 `chromium_sdk.py closure --sdk ... --runtime ... --application ... --entrypoint /app/content_shell --output ...`；按实际构建添加 `--extra-library` 和 `--asset`。这些路径必须属于固定应用目录或运行库目录。CLI 强制使用单独的真实运行库，不把 SDK sysroot 桩作为替代。

## 后续消费与未证明项

解析器从 PT_LOAD 支持的动态字符串与版本表求依赖；PT_DYNAMIC 的文件偏移与实际映射字节必须一致。它验证版本名存在，未模拟完整符号绑定、重定位执行、IFUNC 或动态加载行为。receipt 明确保留受保护 RuntimeBundle 安装、真实 loader/TLS/构造函数、`set_tid_address`／robust-list／rseq、首次线程、dlopen/NSS/locale/ICU/字体及内容进程工作流等运行前置。

构建时使用固定完整 libc++／libc++abi 源码和 Chromium 配置，保留正常异常、RTTI、线程及 FAST hardening；未实现的内核能力仍需各自真实执行证明。`content_shell` 的最终 DT_NEEDED、动态加载、资源数据、签名包、沙箱、JIT 发布与多进程接线必须消费自己的精确二进制与 Profile，不能继承探针的闭包或链接结果。`runtime_authorized=false`、`native_runtime_authorized=false` 和目标执行 `NOT_RUN` 在这些构建 receipt 中保持明确。
