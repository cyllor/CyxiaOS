# F02 原生验收环境：隔离无关 APT 源

PR #359 的提交 `40e541ca` 在 Linux process native trial 的 QEMU 依赖安装阶段失败。运行 `49320069756`、作业 `151760560212` 的原始日志显示：微软 Ubuntu noble 仓库返回 HTTP 403，`apt-get update` 退出 100。此时还未执行 Guest，不能记为进程语义失败或原生通过。

工作流现在复用仓库现有 `tools/native_owner_qemu_deps.sh build`，使用与原步骤相同的 QEMU 构建包清单。该脚本只从现有 Ubuntu archive keyring 验证的 Ubuntu 主仓库、安全更新仓库获取缺失包，使用独立索引目录，不读取 runner 上无关第三方源。没有忽略 apt 失败、关闭签名验证或降级测试。

push/PR 的路径过滤同时纳入该依赖脚本；以后脚本变更会触发此验证。已有 `tools.test_v0303_ci_efficiency` 的依赖隔离、缺失密钥、已安装包和安装失败回归用于验证，原 403 日志和主机回归日志见 `evidence/f02-ci-20261214/`。

本修改恢复验收依赖的可达性；不会把 E02-01/E02-02 记为关闭，也不会替代随后必须重新取得的 Guest 证据。
