# E02-01 默认实时任务启动等待复核

原运行源码为 `8b56105b59eed540ee8b154d972addceab3c6b96`，每个场景一次冷启动。
三次均在 BUSINESS_READY 前进入 SECURE_DEGRADED，保留原 FAIL。
[原始观测](evidence/f02-rt-startup-wait-20261215/captures.json)
包含三份 424 字节 V2 记录及完整 UART 帧，对应的镜像、判定器、QEMU 和观测摘要逐项保留。
本次仅离线回放，未重启 Guest。

| 场景 | 最新等待序号 | 等待 CPU 时间 ns | 定时器设置后至 WFI 返回采样 ns | WFI 返回采样至首次撤销定时器采样 ns | 等待结算报错 |
| --- | ---: | ---: | ---: | ---: | --- |
| periodic-on | 15 | 2,201,761 | 1,874,575 | 208,190 | 是 |
| periodic-off | 38 | 8,228,126 | 5,198,996 | 2,866,108 | 是 |
| budget-off | 3 | 1,007,919 | 402,488 | 495,376 | 否 |

本表按原 QEMU 的 1 GHz 每 vCPU PMU 计算，三份最新记录恰好也是各自保留的最大记录。
两份 periodic 观测与各自 UART 的 COORD_OVERRUN 末段用量和结束时刻同时吻合，
结束墙钟分别为 1,528,509,648 和 3,821,678,176 ns。采样区间包含周边指令及采样成本，
无法分离 WFI 指令、定时器操作和模拟器的各自耗时。
budget-off 的等待未报错，原串口另报 OVERRUN，实耗 8,876,640 ns，预付 8,000,000 ns。
这三次均未验证实时任务运行结果，也不足以判定控制面开关的性能影响。

## 复核方式

在仓库根目录运行以下 Python 代码。判定器在原 QMP 会话退出后执行同一解码，
读数异常只写入诊断错误。V2 使用写序号、完成数、最大样本序号和样本内计数交叉核对。
两段可选观测按实际采样顺序插入，缺席时保留未拆分区间。

```python
import base64, hashlib, json
from pathlib import Path
from tools.verify_v0303_realtime_default import FrameDecoder, decode_startup_wait

path = Path("docs/implementation/evidence/f02-rt-startup-wait-20261215/captures.json")
for case, item in json.loads(path.read_text())["cases"].items():
    data = bytes.fromhex(item["startup_wait_hex"])
    trace = decode_startup_wait(data, item["startup_wait_sha256"])
    serial = base64.b64decode(item["serial_base64"], validate=True)
    assert hashlib.sha256(serial).hexdigest() == item["serial_sha256"]
    decoder = FrameDecoder()
    frames = decoder.feed(serial)
    assert not (decoder.loss or decoder.corrupt or decoder.buffer)
    assert item["overrun_uart"].encode() in [frame.strip() for frame in frames]
    print(case, trace["count"], trace["latest"], item["overrun_uart"])
```
