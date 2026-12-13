# fd159 原生 PASS 独立离线核验

两份原始下载 ZIP 的 SHA-256 与给定值一致；ZIP 内全部成员通过 CRC 读取，已解压 trial 的 58 / 62 个文件逐项与原始归档一致。ZIP 中实际 QEMU 二进制也与 run/summary 的 SHA-256 相符。

两份 source-inputs 共用同一份 3,498 项清单。每项均读取冻结提交 `6f33e33c2d0f10765d61c898df103ed6a8115888` 的 Git blob 重算 SHA-256，全部匹配。其 tree=`1771ec05a1ff62a3a748475e4e2db249de904957`，与 CI 归档一致。CI commit=`fd159b9da24c4b2e7c2bd1c27a6493f66461ff88` 来自归档收据；本地无该 commit 对象，因此独立证明针对完整输入清单及共同 tree，不伪称直接检查了远端 commit 对象。

两次原 verify-report CLI 最先在工具源码一致的 root `6a53e479` 上复算，均 PASS。随后将 3,498 项源码直接从 Git 6f33 导出到独立固定目录，重新复算原 verify_report / verify_extra / check_run 及全部签名与二进制绑定；结果与归档 recheck 完全一致。未使用正在编辑的 wait-signal 工作树或后续新 epoll 判定器；未运行 QEMU。

## 结果与边界

| 用例 | 原判定器 | 证据支持 | 不包含 |
|---|---|---|---|
| runtime-thread | PASS | 原 14 phase；2 轮普通自信号排队、显式解除屏蔽、真实 handler/restorer nr139；普通/备用栈、精确 SP、x26/FPSIMD、不同 mask 恢复及随后 exec reset | 临时等待 mask 导致的 EINTR；guest busy 注入 |
| runtime-epoll | PASS | 原 35 phase；phase10 非零临时 mask 的立即成功返回、完整 data、独立 rt_sigprocmask 恢复查询；原 IPC/页/rights 与三进程退休 | wait-mask EINTR→handler→sigreturn；共享表等待期间并发关闭 epfd |

thread：state=4、exit=0、clone=1、exec=1、futex wait/wake=1/1、clear_child_tid=1、OFD/wait 余额为零。epoll：三进程、三独立 root 退休，wait=2、exit_error_or=0、OFD/wait 余额为零；IPC sendmsg/recvmsg=2/2，rights queued/consumed=2/2。

## 原始绑定

- runtime-thread kernel SHA-256：`e0d1c67ff0a4176619d92d81e5cb1446125bf9e5da876c7281e56bf34dc4d9bb`；fixture SHA-256：`42ad71352b8f69c22c475e1cda7037c8750d3cf0e55ba000cebed449bb289cc7`。fixture 与之前固定源码本地输入逐字节相同。
- runtime-thread：8 份原始报告的大小及物理/虚拟地址匹配实际 ELF 符号；UART 55 帧，无丢失/损坏/残帧；gate 前 active read=0，gate 后 4 次；16 次 pmemsave 全在 stop 回包之后。
- runtime-epoll kernel SHA-256：`b8fde54403e215d83b004e840af0dc2191662015f3d40e2057e8c8bb62f25228`；fixture SHA-256：`0e12965abdbb523d3fe10de6ea65ffaacf7e4805e9504c536818efe23146d3da`。fixture 与之前固定源码本地输入逐字节相同。
- runtime-epoll：12 份原始报告的大小及物理/虚拟地址匹配实际 ELF 符号；UART 59 帧，无丢失/损坏/残帧；gate 前 active read=0，gate 后 16 次；12 次 pmemsave 全在 stop 回包之后。

准备文件全部输出、PUBLIC 配置/Linux ELF/runtime manifest/task grant 签名与 lifecycle 签名均已重验；实际 kernel 含精确 fixture、配置和已签名授权材料。实际 ELF contract 与 prepare/run 完全一致。

原本地两次 startup FAIL 保留；新增远端 PASS 只补充这两个有界 native 用例的成功证据，不表示生产、完整浏览器、sealed budget 或整个工作包完成。

明细：source-inputs-verification.json、archive-verification.json、runtime-thread.json、runtime-epoll.json。原 CLI 输出：thread-original-oracle.json、epoll-original-oracle.json。
