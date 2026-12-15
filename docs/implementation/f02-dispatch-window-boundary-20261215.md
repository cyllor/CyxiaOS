# F02 business and control completion window boundaries

Date: 2026-12-15 (Asia/Shanghai)

## Problem and resulting behavior

`settle_dispatch` and `complete_control` passed the completion timestamp itself
to late-window carry. For a receipt ending exactly on a later window boundary,
this charged the following window rather than the last window occupied by the
measured interval. The difference was observable through the next grant and
through a delegated service caller whose home CPU still had an active peer.

The accounting endpoint is now `max(started_ns, finished_ns - 1)` with saturating
subtraction. Carry begins when that endpoint reaches the original window end.
The start clamp preserves valid positive CPU measurements taken between equal
wall-clock samples. Actual `finished_ns` remains unchanged for monotonic state,
readiness, recovery, policy acknowledgements and realtime deadline evaluation.

This change retains the earlier control-overrun repair: capture the original
window's overrun, charge the full known actual cost through carry, then quarantine
the physical CPU and return the budget failure. A failed measurement is never
clipped to its reservation. A delegated service charges the executing CPU once
and retains the caller's home-thread carry without charging the home physical
CPU twice. No budgets, capacities or acceptance gates are changed.

## Evidence

The independent implementation is commit
`29dbf3d1d87fe2bd8a1777c1c5ddf73a75618f83`, based on
`af4bf3199dc83d5bed6dc10bfcb837ef187bbb27`. Its original public-API behavior
control has **3 failures and 2 passes**, exit 101. Its focused GREEN has **149
passes**. The raw results and source hashes are retained separately.

Integration onto `6d287613342324a192ef80ec62c63546aea90de9` combines this change
with both previously published scheduler fixes. The combined scheduler SHA-256
is `39460561e0a17a2955eac65064de7fcbd8ba89d126aa9fa1df29bf18bce06bc5`.

| Combined verification | Result |
| --- | --- |
| `cargo test --locked --offline -p cyxia-prototype`, including doc tests | 918 passed, 0 failed, 0 ignored |
| AArch64 `aarch64-unknown-none-softfloat` prototype check | Passed |
| x86_64 `x86_64-unknown-none` prototype check | Passed |
| Workspace formatting and Git whitespace checks | Passed |
| Independent review of the combined source and behavior cases | No blocker found |

The five new behavior cases cover boundary minus one / exact boundary / boundary
plus one, later boundaries, equal wall samples with positive CPU cost, forged and
replayed receipts, delegated execution with deferred home carry, overrun custody,
and realtime completion that must still use the true finish. These are host
checks of the production Scheduler. The 149 focused cases are a subset of the
918 combined cases; their counts must not be added.

Evidence and per-artifact hashes are in
[`evidence/f02-dispatch-window-boundary-20261215/manifest.json`](evidence/f02-dispatch-window-boundary-20261215/manifest.json).
The source binding manifests identify the new source without promoting native
or formal acceptance. This item does not establish normal CPU0 execution,
native stop/retirement, platform timing, or a passing Guest gate.
