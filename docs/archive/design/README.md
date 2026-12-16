# CyxiaOS 旧版设计归档

后续开发使用[现行 V0.30.3 设计](../../design/v0.30.3/README.md)。此处只保留可还原的交付记录。归档内的 `docs/design/v0.30.3/` 是融合前的主包，不能解压覆盖现行目录。

[下载归档](pre-consolidation-v0.30.3.zip) · [逐文件清单](manifest.json) · [SHA-256](SHA256SUMS.txt) · [复核记录](../../implementation/v0303-consolidated-audit-20261214.md)

## 收录范围

| 来源 | 文件数 | 保留内容 |
| --- | ---: | --- |
| `f7b842106754e765b943a96fc5090190893b53ee` | 449 | 该提交下的整个 `docs/design/`，含历版规范、Word、基线、V0.30.3 r2 主包、G1、LAC 和重构 R1 |
| `9277fc98139ba4196b86e775a112e63625ab9830` | 43 | 独立的实时与并行专项，含 R1.1、R1.2、复审与交付输入 |
| `docs/design/v0.30.3-consolidated/` | 19 | 融合前的 Markdown 初稿，按原始摘要序列核验 |
| 同期支持文件 | 4 | 原工作流、文档入口和两份 Linux 兼容记录，用于重现历史包内的相对链接 |
| `migration/` | 6 | 迁移期间的导航版本与支持文件，和提交中的同名原件分别保存 |

共 521 个文件。ZIP 的 SHA-256 为 `b6e60c21e4a07d820829abdb0a98fd5f05956789ff774f2573cba6fdcbb6a5fc`。清单逐项记录路径、长度和摘要。历史文档中的当前版本、证据与运行状态均以其原交付时间为准。

## 校验与还原

在仓库根目录执行。MacData 上用 `git cyx-run` 设置临时目录。还原命令只接受未创建的目标目录，先核验整包、清单和所有文件，再按仓库相对路径写入。读取单个文件时可用 `--read` 直接输出原始字节。

```sh
git cyx-run python3 -B tools/design_archive.py --check
git cyx-run python3 -B tools/design_archive.py --read 'docs/design/v0.30.3/包清单.json'
work=$(mktemp -d /Volumes/MacData/CyxiaOS/v0.30.3/tmp/design.XXXXXXXX)
git cyx-run python3 -B tools/design_archive.py --extract "$work/history"
```

重新运行 G1 准备检查时，在独立的副本中生成新结果。正式工程门状态见[实施册](../../design/v0.30.3/04_实施阶段与开放事项.md#verify)。

```sh
cp -R "$work/history/docs/design/v0.30.3-g1-preparation" "$work/check"
git cyx-run python3 -B "$work/check/tools/run_all.py" --output results/recheck
git cyx-run python3 -B tools/verify_v0303_sync.py --self-test --run-summary "$work/check/results/recheck/run_summary.json"
```

## 常用引用

下表沿用归档中的相对路径。目录可按前缀查找，单个文件可把完整路径传给 `--read`。原引用中的章节或行号列在末列。

| 归档路径 | SHA-256 前 12 位 | 原定位 |
| --- | --- | --- |
| <a id="member-c435a658e946"></a>`docs/design/README.md` | `1220a23e170d` | — |
| <a id="member-dd7ea662746f"></a>`docs/design/archive/CyxiaOS-ai-decision-contract.md` | `2acc55645aad` | — |
| <a id="member-8dc3d29ea29b"></a>`docs/design/archive/CyxiaOS-design.md` | `9cc3065f939f` | — |
| <a id="member-be34375f3735"></a>`docs/design/archive/CyxiaOS-detailed-design.md` | `6333e3935ab2` | — |
| <a id="member-f1737f2a1955"></a>`docs/design/archive/CyxiaOS-gui-design.md` | `24bfa9f94007` | — |
| <a id="member-d1c05d529867"></a>`docs/design/archive/CyxiaOS-learning-prototype-design.md` | `a90d28a9220e` | — |
| <a id="member-d3e38008f4dc"></a>`docs/design/archive/CyxiaOS-linux-compatibility-design.md` | `e97c0e388ee0` | — |
| <a id="member-9b34d96ff70c"></a>`docs/design/archive/CyxiaOS-posix-design.md` | `910aacf86c17` | — |
| <a id="member-c31946b5cf74"></a>`docs/design/archive/CyxiaOS-system-prototype-design.md` | `69d501074a9c` | — |
| <a id="member-394bb5e4fd15"></a>`docs/design/archive/CyxiaOS-v0.17-platform-design.md` | `02d1d03a54c2` | — |
| <a id="member-d9fe5dd5b742"></a>`docs/design/archive/specs/2026-11-25-v020-wave11-production-wiring-design.md` | `fc84e05a0947` | — |
| <a id="member-5e402c199c25"></a>`docs/design/archive/v17-system-capacity-design-20261121.md` | `f32db9fcd63c` | — |
| <a id="member-cac92be67e1a"></a>`docs/design/baselines/v0.19.9-implementation-spec.txt` | `16a53c5c4f89` | `#L5315` |
| <a id="member-897db320f622"></a>`docs/design/v0.20-g0-baseline-freeze.md` | `b6c2aae7af70` | — |
| <a id="member-f94fe7d9f807"></a>`docs/design/v0.20-g1-media-freeze.md` | `07b3b622fd9c` | `#d7-黄金向量独立编解码与验收映射` |
| <a id="member-9212da6d2938"></a>`docs/design/v0.20-g1-snapshot-parameters.md` | `bd7b1a60e2f8` | — |
| <a id="member-b43b9d32cb66"></a>`docs/design/v0.20-native-local-system.md` | `48424f361ba2` | `#2-平台与可信边界`、`#7-验收与发布` |
| <a id="member-5a0d3865a22b"></a>`docs/design/v0.30.2-architecture-audit.md` | `fc5c86f9c562` | — |
| <a id="member-69cb8f183182"></a>`docs/design/v0.30.2-attachment-r3-cdcf/01_功能设计/F08_设备驱动中断与IO.md` | `5bef984886db` | — |
| <a id="member-b38419df971c"></a>`docs/design/v0.30.2-control-plane-performance.md` | `6406cb7996dd` | — |
| <a id="member-f6f785014374"></a>`docs/design/v0.30.2-g0-source-review.md` | `bf5206694fa5` | — |
| <a id="member-54b7afc2f3a6"></a>`docs/design/v0.30.2-g1-test-registry-candidate.md` | `08d348120ad7` | — |
| <a id="member-fe7d6f91ba9a"></a>`docs/design/v0.30.2-test-registry-candidate.json` | `b6407527228a` | — |
| <a id="member-25dd19cf1981"></a>`docs/design/v0.30.2/01_功能设计/F15_验证验收与工程交付.md` | `ababcd943e77` | — |
| <a id="member-417275733b03"></a>`docs/design/v0.30.2/README_设计文档索引.md` | `635c93e1d98b` | — |
| <a id="member-f9295620584e"></a>`docs/design/v0.30.3-consolidated` | 目录 | — |
| <a id="member-2a81c2cfac01"></a>`docs/design/v0.30.3-g1-preparation/README_G1准备索引.md` | `c8fe34107d1d` | — |
| <a id="member-51e156cf1d77"></a>`docs/design/v0.30.3-g1-preparation/baseline/CyxiaOS-V0.30.3_设计文档包.zip` | `43ffa8915acf` | — |
| <a id="member-a94a2332b049"></a>`docs/design/v0.30.3-g1-preparation/contracts/freeze_register.json` | `525a4407f642` | — |
| <a id="member-bb2d82e26409"></a>`docs/design/v0.30.3-g1-preparation/results/delivery_run/run_summary.json` | `3a777624c575` | — |
| <a id="member-1e58ea72aff1"></a>`docs/design/v0.30.3-g1-preparation/source_snapshot/git/Cargo.toml` | `abcf243611b7` | — |
| <a id="member-e6610fe4144f"></a>`docs/design/v0.30.3-g1-preparation/source_snapshot/git/crates/kernel-core/src/control_plane/advice_disposition_v1.rs` | `30e1c8ad4feb` | — |
| <a id="member-b5465bdbe7d2"></a>`docs/design/v0.30.3-g1-preparation/source_snapshot/git/crates/kernel-core/src/control_plane/security_finding.rs` | `d3690a42e47c` | — |
| <a id="member-395e6eab8859"></a>`docs/design/v0.30.3-g1-preparation/source_snapshot/git/crates/kernel-core/src/security/verdict_v4.rs` | `18a49fc73651` | — |
| <a id="member-c021126aebbf"></a>`docs/design/v0.30.3-g1-preparation/source_snapshot/git/crates/kernel-core/src/v0302/configuration.rs` | `0c21ad51d378` | — |
| <a id="member-ff412563a8ad"></a>`docs/design/v0.30.3-g1-preparation/source_snapshot/git/rust-toolchain.toml` | `2e1127f01253` | — |
| <a id="member-514d6ae6f0e5"></a>`docs/design/v0.30.3-g1-preparation/source_snapshot/git/tools/verify_v0302_control_attachment.py` | `cb663f2c53cb` | — |
| <a id="member-9ee35bfff925"></a>`docs/design/v0.30.3-g1-preparation/source_snapshot/git/tools/verify_v0302_test_registry_candidate.py` | `308f980330e0` | — |
| <a id="member-a3fca2f0f0e5"></a>`docs/design/v0.30.3-g1-preparation/运行结果与复现.md` | `17cbdc27f50c` | — |
| <a id="member-24421419c34b"></a>`docs/design/v0.30.3-linux-app-compatibility/CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md` | `dead27a062f9` | — |
| <a id="member-946933100e89"></a>`docs/design/v0.30.3-linux-app-compatibility/README.md` | `4e298b6e03e8` | — |
| <a id="member-ee20d236477f"></a>`docs/design/v0.30.3-linux-app-compatibility/REVISION_NOTES.md` | `0a4c7c848cce` | — |
| <a id="member-38755e4c870d"></a>`docs/design/v0.30.3-linux-app-compatibility/history/cyxaudit-r0.1.md` | `e63084069dc4` | — |
| <a id="member-d245496ea989"></a>`docs/design/v0.30.3-linux-app-compatibility/manifest.json` | `414269d79c54` | — |
| <a id="member-4c6b5c57ea52"></a>`docs/design/v0.30.3-linux-app-compatibility/verification_plan.json` | `a2d743be426a` | — |
| <a id="member-3243aa0e33c0"></a>`docs/design/v0.30.3-realtime/r1.2/manifest.json` | `5a5fe611d24f` | — |
| <a id="member-4e7184bf3710"></a>`docs/design/v0.30.3-refactoring/README.md` | `678948621b72` | — |
| <a id="member-ecc840c3742a"></a>`docs/design/v0.30.3-refactoring/r1/CyxiaOS_V0303_Refactoring_Plan_R1_20261213.md` | `0cdf8d00dba4` | — |
| <a id="member-b0f57f51d0e7"></a>`docs/design/v0.30.3-refactoring/r1/README.md` | `aea909736437` | — |
| <a id="member-ef38b482c495"></a>`docs/design/v0.30.3/01_功能设计/F03_内存管理与地址空间.md` | `5fb08885a2bb` | — |
| <a id="member-d22d67797ce9"></a>`docs/design/v0.30.3/02_架构审核/Linux兼容合入复核.md` | `f29ed1cacf24` | — |
| <a id="member-df5ae523d5f0"></a>`docs/design/v0.30.3/02_架构审核/交付证据/Linux兼容纳入_Word渲染核验.json` | `de96f9675317` | — |
| <a id="member-2a3533b78cee"></a>`docs/design/v0.30.3/02_架构审核/交付证据/浏览器纳入_MD_Word保真.json` | `0c9aade595f4` | — |
| <a id="member-27653ae1092b"></a>`docs/design/v0.30.3/02_架构审核/交付证据/浏览器纳入_Word渲染核验.json` | `2ca8930e0290` | — |
| <a id="member-8e9172fdf69a"></a>`docs/design/v0.30.3/03_来源与追溯/Linux兼容合入记录.json` | `2d5df95ca1fa` | — |
| <a id="member-4bc0b3a8b7ce"></a>`docs/design/v0.30.3/03_来源与追溯/浏览器合入前/CyxiaOS-V0.30.3_设计文档包.zip` | `6382ad2e336c` | — |
| <a id="member-e79bc5e9310b"></a>`docs/design/v0.30.3/03_来源与追溯/浏览器移植合入记录.json` | `fe1274170cf6` | — |
| <a id="member-278ac89bda65"></a>`docs/design/v0.30.3/04_Linux应用兼容/CyxiaOS-V0.30.3-Linux-App-Compatibility-CyxAudit.md` | `40b78c666be8` | — |
| <a id="member-a7fe2434c9f4"></a>`docs/design/v0.30.3/04_Linux应用兼容/README.md` | `111c7a89d0e8` | — |
| <a id="member-7780698f5155"></a>`docs/design/v0.30.3/04_Linux应用兼容/history/cyxaudit-r0.1.md` | `e63084069dc4` | — |
| <a id="member-a843d57ce599"></a>`docs/design/v0.30.3/04_Linux应用兼容/history/proposal-r0.1.md` | `39494e95309b` | — |
| <a id="member-fe99270b9669"></a>`docs/design/v0.30.3/05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md` | `b171dba607d4` | — |
| <a id="member-27a50ee88cd3"></a>`docs/design/v0.30.3/05_浏览器移植/README.md` | `a07458d63b36` | — |
| <a id="member-9c09d280211a"></a>`docs/design/v0.30.3/05_浏览器移植/audit_response.json` | `81bfd583493e` | — |
| <a id="member-1169d5ebcf3d"></a>`docs/design/v0.30.3/05_浏览器移植/profile_candidate.json` | `50872a1435b7` | — |
| <a id="member-8cf8576d2dc3"></a>`docs/design/v0.30.3/README_设计文档索引.md` | `16e340932f46` | — |
| <a id="member-6c99bca9f143"></a>`docs/design/v0.30.3/包清单.json` | `3cd24866b49f` | — |
