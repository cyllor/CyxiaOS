# F02 continuation: separate CI observations

Date: 2026-12-15 (Asia/Shanghai)

These observations concern later, explicitly identified source checkpoints.
They do not replace the original `19f6e3c` failure inventory in
[`f02-native-ci-diagnosis-20261215.md`](f02-native-ci-diagnosis-20261215.md).
They are historical captures, not a statement that the final PR is green.

## `6d287613`: cancellation and completed failures

Native-owner, dynamic SDK and default realtime workflows were cancelled after
a subsequent branch update. Completed child-job failures remain failures;
cancelled child jobs do not establish a runtime result.

The runtime-thread child reached `BUSINESS_READY`, then its UART recorded
`COORD_OVERRUN` with a last interval of 43,569 ns. The stopped capture had Linux
`state=4`, `exit_code=125` and zero syscalls. The recorded retirement started
after the Coordination fence timestamp, so the stopped report cannot prove
the application had already exited before that fence. Its signed ELF is
byte-identical to the earlier `19f6e3c` thread ELF. Crossing the media phase in
this later run is therefore not evidence that a new source fix improved boot.

The dynamic-epoll child was cancelled while its Guest command was still marked
`STARTED`. It retained no run.json or UART capture. The linked signed ELF still
contains the independently measurable 564,765 / 524,288-byte metadata charge,
but this cancelled run has no observed runtime failure stage.

The Linux-process child completed with a Coordination failure after business
readiness; its final interval was 5,253 ns and the stopped report had
`state=4`, `exit_code=125`. A final interval is not the whole 2 ms window debit.

Exact workflow, job/artifact provenance, source/ELF identities and scope limits
are in
[`6d287-followup/observation.json`](evidence/f02-native-ci-diagnosis-20261215/6d287-followup/observation.json).

## `b65c4602`: isolated window UART deadline

The development workflow passed. Within Chromium foundation, source/host and
native-build jobs passed, while the isolated native-window job failed.
In [run 49377678050](https://github.com/cyllor/CyxiaOS/actions/runs/49377678050),
11 matrix runs passed before `bridge-fault-4cpu` failed. The remaining matrix
and frame-retirement steps were not executed after that failure.

The protected stop record has all four CPU acknowledgements (`mask=15`, no
unknown CPU) within **4,202,352 ns**, under the original 100 ms stop deadline.
The separate owner emergency-UART record spans **36,956,400 ns**, exceeding
its unchanged **10,000,000 ns** limit, with zero bytes written and status 4.
The original judge rejects that record. Passing the stop acknowledgement does
not satisfy the independent UART gate.

The artifact ZIP SHA-256 was checked against GitHub's published digest before
extracting the original records. Exact merge-source, kernel/emulator hashes,
ticks, frequencies and retained bytes are listed in
[`b65-window/manifest.json`](evidence/f02-native-ci-diagnosis-20261215/b65-window/manifest.json).
No timing limit was increased and no retry was requested. This record alone
does not establish the cause of the UART timing miss.
