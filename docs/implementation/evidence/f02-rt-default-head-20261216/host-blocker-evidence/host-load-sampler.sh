#!/bin/bash
# L9 宿主负载采样：每 5 秒记录 load average、构建/QEMU 进程数与最高 CPU 进程。
# 输出 JSONL 到缓存卷；只读宿主状态，不干预任何运行。
out=/Volumes/CyxiaOS-v0303-Cache/lane-9/host-load.jsonl
while true; do
  ts=$(date +%s)
  load=$(sysctl -n vm.loadavg | tr -d '{}')
  nq=$(pgrep -f qemu-system-aarch64 | wc -l | tr -d ' ')
  nc=$(pgrep -x cargo | wc -l | tr -d ' ')
  nr=$(pgrep -x rustc | wc -l | tr -d ' ')
  top=$(ps -Arcwwwxo pid,pcpu,comm | head -6 | tail -5 | awk '{printf "%s:%s:%s;", $1, $2, $3}')
  printf '{"epoch":%s,"loadavg":"%s","qemu_procs":%s,"cargo_procs":%s,"rustc_procs":%s,"top_cpu":"%s"}\n' \
    "$ts" "$load" "$nq" "$nc" "$nr" "$top" >> "$out"
  sleep 5
done