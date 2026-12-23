# F02 OW07 follow-up: interleaved-loss periodic-on capture

`serial.bin` is the verbatim raw UART serial of the native `periodic-on`
capture from GitHub Actions run 50485240118 attempt 1 (artifact source head
`3de4ae3b`, candidate head `805d0210`, kernel
`8066cc56d1610189a9ad3674b093a3a1c3bdfa48c077aae80818d3032599af19`). Under
the first OW07 rule ("a loss resets the RT job state and the minimum three
completed jobs must strictly follow the last loss") this run reached the 90 s
deadline and reported `TIMEOUT_INCONCLUSIVE` even though the retained chain
was intact.

The capture holds seven `RT_COMPLETE` jobs (releases `17806424752` through
`20806424752`) with 25 `RT_SETTLE` records and **30 interleaved
`RT_TRACE_LOST` reports** whose cumulative `b` runs from 7 to 540. All loss
records are `a=2 c=0` and nondecreasing. The retained
RELEASE/SETTLE/COMPLETE chain is intact across them, so the follow-up policy
must validate the chain across the loss reports, keep completed jobs, and
not reset state on each report.

`first_ready_prefix` pinpoints the first prefix on which
`periodic_capture_ready()` becomes true: frame 172 (12725 bytes, 60 events)
ending at the third `RT_COMPLETE`. The last loss inside that prefix is b=121;
the earlier b values 141..540 arrive only in the full capture.

`provenance.json` records the raw-file hash, transport counters and decoded
counts. The bytes are frozen *failure* evidence for deterministic replay: no
test here runs QEMU/kernel, and a replay PASS is not native or formal
evidence.
