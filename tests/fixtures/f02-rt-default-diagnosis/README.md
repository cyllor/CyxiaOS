# F02 rt-default diagnosis: frozen capture fixtures

Raw UART serial streams and EL0 probe words copied verbatim from the
`rt-default` GitHub Actions artifacts of run
[50442654053](https://github.com/cyllor/CyxiaOS/actions/runs/50442654053)
(attempts 1/2/4, diagnosed candidate head `a4f7d2b3`, artifact source head
`749769d76bfe1fe70753a3e429276be4d0bacec4`). They back
`tests/host/test_f02_rt_default_capture_replay.py` and the read-only diagnosis
of 2026-12-19.

**Not evidence by themselves.** These are frozen failure captures for
deterministic replay of the verifier's pure functions; no test here runs the
kernel or QEMU, and no replay result is a native or formal verdict. No test
reads `/tmp`.

`provenance.json` records the run/attempt/job identity, artifact kernel and
QEMU SHA-256 values, the original `run.json` transport counters, the verbatim
file SHA-256 values, and the measured prefix boundaries.

| Fixture | Bytes | Origin | Pins |
| --- | ---: | --- | --- |
| `a4-att2-periodic-on-serial.bin` | 13867 | attempt 2, job 155646966397 | 8 exactly-PASS passing prefixes; first at frame 103 / 7307 B (3 complete jobs); full stream ends in `RT_TRACE_LOST a=2 b=2 c=0` and stays FAIL |
| `a4-att4-periodic-off-serial.bin` | 7948 | attempt 4, job 155653627218 | exactly one passing prefix (frame 105 / 7578 B, 3 complete jobs); full stream ends in `RT_TRACE_LOST a=2 b=3 c=0` and stays FAIL |
| `a4-att4-budget-off-serial.bin` | 12194 | attempt 4, job 155653627218 | `check()` PASS with `StopReserve`; `26391345 + 3608655 = 30000000`; RT stopped, GENERAL still progressing |
| `a4-att4-budget-off-probe-{1,2,3}.bin` | 3 x 64 | attempt 4, job 155653627218 | real GENERAL probes completed=2 (slots 1/3) vs RT probe completed=0 (slot 2); only slot 2 rejects completion |
| `a4-att1-budget-off-serial.bin` | 6838 | attempt 1, job 155643766426 | byte offset 6617: seq 91 payload is split by a complete CRC-valid seq 92 frame (`V020_SIGNED_TURN_PHASE_NS`), then seq 91 resumes and a truncated seq 93 begins; transport `frames=91, lost=1, corrupt=90, pending=64` |

The raw serial files are exactly the `serial.bin` bytes of each capture; the
probe files are exactly `probe-{1,2,3}.bin`. Nothing was re-encoded or
trimmed. Captures were taken from the local copies of the CI artifacts at
`/tmp/cyx_d2_rt_art`, `/tmp/cyx_d4_rt_art` and `/tmp/cyx_d_rt_default_art`;
those paths are provenance only and are not used by the tests.

`a4-att2-periodic-on-serial.bin` is the a4 attempt-2 periodic-on capture: its
first passing frame-boundary prefix is 7307 bytes (103 frames, three completed
jobs), and each later passing prefix adds one completed job (frames 115/127/
139/151/163/175/187). `a4-att4-periodic-off-serial.bin` is the a4 attempt-4
periodic-off capture: only its 105-frame / 7578-byte prefix passes. Passing
prefixes end on a completed job boundary (`RT_COMPLETE`, no open job). A
trailing `RT_RELEASE` or `RT_SETTLE` is an in-flight job and stays FAIL: the
att2 prefix extended through frame 109 (7741 bytes, next `RT_RELEASE` plus its
real in-flight `RT_SETTLE`s) and the att4 prefix extended by the next
`RT_RELEASE` (frame 106, 7649 bytes) are rejected with an open-job error until
the next `RT_COMPLETE` closes the job (att2 frame 115 / 8172 bytes, then
`completed_jobs=4`); the att4 capture never closes that job.

`a4-att1-budget-off-serial.bin` contains the diagnosed UART interleaving. From
offset 6617 the seq 91 frame (`V020_SIGNED_RESIDENT_CPU`, declared payload 62
bytes / frame 90 bytes) has an invalid CRC because a complete CRC-valid seq 92
frame starts 63 bytes into it at offset 6680; seq 91's tail
(`=1536055916 c=58236579\n`) resumes at offset 6747 and a truncated seq 93
frame starts at offset 6774 (64 bytes remain). The minimal corrupt window is
`serial[6617:6838]` (221 bytes).
