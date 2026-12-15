# 7bb CI dynamic-epoll：CPU0 Coordination 原件重放

Run49384996488 / job151996485715 / artifact16806467362。实际源码 `2afb872dd71f0da60a74dc8610ec228433010600`，tree `50949c336e5028a760a904cf381aa6db15aac9bd`，与 head7bb6a02 同 tree、同 input manifest。本件是 CI 原执行，独立于本地 r3。

原 trace SHA256 `2fe993aad50a700efb33a5ba539e7d0ac09e235a11b90e63b48093964d507a51`，266,240 bytes；来自严格 HTTP206 小范围读取，整 ZIP SHA 只记录 GitHub metadata，未在本地重算。driver run SHA `fbf270abd9649340255fad8bc2fd4b78fecdd4293ed2aba3601cc05cdda04a1f`。trace 未 sealed，但有2,305条连续非零记录、无洞、零尾部。既有原方法 Rust 与独立 Python 重放每行和全部输出字节一致；唯一 overrun 是最后2304行，所有 paid Turn 的 CPU / deadline / 跨窗均未失败。

## 确认的账目

末行时间43,464,787,232 ns，actual **3,617 ns**，scope0，未跨窗。该值与原 `resident-fence-observation` 的 Coordination `used/ended/crossed` 精确相同。window434 在该行前已用 **1,997,617 ns kernel Coordination**，最后累计 **2,001,234 ns**，比2ms上限多 **1,234 ns**。这里 used 是增量，不是累计值。

| window434 项目 | CPU ns |
| --- | ---: |
| 100个 scope0 gap 合计 | 1,577,260 |
| 3笔 paid kernel Coordination：232,595 + 20,438 + 170,941 | 423,974 |
| kernel Coordination 总计 | **2,001,234** |
| 另1笔 role Coordination，不计入 kernel 子额 | 153,824 |
| paid Recovery | 955,701 |
| 全部类别总计 | 3,110,759 |

UART 已有 BUSINESS_READY，最终帧为 PANIC_STOP；没有打印 COORD_OVERRUN UART。原内存 fence 记录与末条 trace 仍然能证明 CPU0 Coordination 账目关闭。**这不能证明它导致另一 CPU 的 PANIC_STOP，也不能据此补全 worker/retire 栈因果。**

与 r3 的差别明确：r3 是 Ready 前的一次2,054,725ns跨窗 gap，本身已大于2ms；此 CI 是 Ready 后3,617ns的小 gap 加在将满的kernel账目上。两者都必须保留原始失败，不能混为一个现场，也没有提高额度或改记Recovery的依据。

`coordination-replay.json` 含原件绑定、完整末窗分项和边界；`coordination-replay-last-window.tsv` 保存末窗，全部2,305行见gzip TSV。账目原方法源码及Python保存在相邻 `r3-startup-coordination/raw/`；其source-binding已确认相关实现与本CI输入完全相同。本次只读分析无新Guest、CI重跑、生产修改。
