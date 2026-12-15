# F02-04 — bounded D01 scheduling observations

Date: 2026-12-14. Implementation base: `4cbf7c5a946ab036a4cd0b1545e7dace2f9e500d`.

This change supplies the normal signed D01 producer with owner-held queue,
wait, cumulative CPU and wakeup facts. It addresses the static implementation
gap in the CPU/process review F02-04. The new facts are protected in-memory
observations, not spendable grants. The deployed `SnapshotReplyV3` encoding and
old D01 feature units remain unchanged through an explicit adapter.

Host results below establish local semantics and actual producer wiring. Native
ON/OFF runs, observation cost measurements and formal schema/Profile freeze
remain separate evidence requirements; this item does not declare the complete
F02-04 acceptance condition or any G0–G5 gate passed.

## Sources and ownership

The review is `CyxiaOS_F02_CyxReview_20261214_4cbf7c5a.md`, F02-04. Its direct
design is the uploaded `F02_CPU调度与进程管理.md` §8.1. The overall architecture's
single resource authority, monotonic identity, bounded capacity and cold-OFF
rules apply. F15's layered evidence and RF-T15 observation-cost requirements
define the limits of the results here. Input hashes are retained in
[`evidence/f02-04-20261214/inputs.sha256`](evidence/f02-04-20261214/inputs.sha256).

`Scheduler` remains the sole writer. Accepted `settle_dispatch` receipts update
CPU history once, after receipt validation and before retirement. A duplicate
or rejected stale receipt cannot add another debit. Actual overrun and failed
turn overhead are included; an unused reservation cancellation contributes no
CPU. This does not change grant reservation, settlement, carry, quarantine,
selection, migration or thread removal decisions.

The sixteen existing registered group incarnations each hold one finite history
record. Group identity includes generation. Removing the final retained thread,
reusing a thread slot, advancing a budget window or relocating a thread does
not reset history. The existing `GroupResourceObservation.retained_actual_ns`
continues to describe currently retained thread records. It is not the lifetime
counter added here.

## Observation profile and precise semantics

The in-memory `D01_OBSERVATION_PROFILE` is revision 1: 64-bit counters,
nanosecond wait samples, capacity 128, percentile 99. The profile is carried
with each raw `GroupSchedulingObservation`. It is local implementation identity;
it does not allocate a machine wire version or amend the frozen old model.

| Observation | Unit and population | Window and unavailable value |
| --- | --- | --- |
| `queued_runnable` | Number of occupied runnable/released group contexts without an outstanding dispatch | Point-in-time owner view; excludes active contexts, blocked contexts and dormant RT phases |
| `cumulative_actual_ns` | Accepted measured CPU nanoseconds across all CPUs and delegated services | Group incarnation lifetime; checked overflow or an entered zero-clock interval makes the cumulative value sticky `None` |
| `cumulative_wakeups` | Successful `Blocked -> Runnable` transitions, including broker completion | Group incarnation lifetime; admission and duplicate wake requests do not count; overflow is sticky `None` |
| `wait_p99_ns` | Dispatch start minus the runnable episode's start; for RT, start is no earlier than that job's nominal release | Latest 128 accepted completed dispatches that entered normal runnable work; exact nearest rank `ceil(99*n/100)`; no samples or any retained unavailable sample gives `None` |
| `active_cpus` | CPU bitset for this group's outstanding dispatches | Point-in-time receipt state; does not estimate their unmeasured CPU time |
| `wait_samples_retained`, `wait_samples_missing` | Number of current ring entries and unavailable entries | Bounded by 128 |
| `wait_samples_recorded`, `wait_samples_unavailable` | Lifetime totals of recorded and unavailable wait events | Checked overflow is sticky `None`; these counters do not gate scheduling |

The wait window is a count window in accepted completion order, not an implied
100 ms interval. A reservation, cancellation, failed no-work turn or delegated
service is not a completed runnable dispatch sample. A genuine immediate
dispatch with measured work can have a zero wait. An entered dispatch with no
measured CPU clock contributes an explicitly unavailable wait sample and makes
lifetime CPU unavailable; it cannot manufacture a zero-use interval. Retained
wait validity can recover after an invalid sample leaves the 128-entry window;
missing lifetime CPU cannot recover by discarding the unknown interval.

Ring replacement is the declared window policy. It is not silently counted as
an event loss. No dynamic allocation, callback, background thread, second
scheduler, model request or new permission is introduced. Reads do not advance
the scheduler clock, spend credit, clear history or change the rate baseline.

## Protected publication and old-wire adapter

`signed_d01::observe` captures a coherent `GroupSchedulingSnapshot` while the
existing scheduler gate is held. It releases that gate before sorting the
detached sample array. It keeps the raw result in `D01Observation` alongside the
existing identity, timestamp and generation facts. The protected control owner
retains this structure in its existing prepared/published sample lifecycle.

`NativeControl::prepare_snapshot` selects the last successfully published
sample as the previous endpoint. An arbitrary readiness read does not move the
baseline. Failed preparation or an unpublished candidate cannot replace it.
The following adapter writes the old four fields:

| Existing D01 field | Adapter output | Missing conditions |
| --- | --- | --- |
| Queue depth | Exact count | Unknown raw profile |
| Wait p99, microseconds (`u32`) | `ceil(wait_p99_ns / 1000)` | Empty/partial sample window or value outside old field range |
| CPU occupancy, per mille (`u16`) | `floor(delta_actual_ns * 1000 / (elapsed_ns * eligible_cpu_count))` | First sample; changed identity/generation/pool; nonpositive interval; unavailable/decreasing count; zero capacity; outstanding dispatch at either boundary; result over 1000 |
| Wakeups per second (`u32`) | `floor(delta_wakeups * 1e9 / elapsed_ns)` | First sample; changed identity/generation/pool; nonpositive interval; unavailable/decreasing count or value outside old field range |

The CPU rate is deliberately unavailable if either endpoint has an unsettled
group dispatch. This avoids attributing CPU from outside the sample interval or
treating an active unmeasured interval as zero. A continuously active group may
therefore have a missing legacy CPU rate while its raw cumulative history
continues to be retained. `None` remains encoded through the existing missing
field mechanism; raw cumulative nanoseconds are never narrowed into the legacy
`u16` occupancy field.

The normal producer still binds the existing boot-admitted business CPU mask
and generations. F02-01's unified CPU/topology work must supply its own updated
admission and capacity identity. This patch does not authorize CPU0 or mutate
the deployment topology.

## Space and cost ownership

On the recorded 64-bit host build, `size_of::<Scheduler>()` is **66,288 bytes**,
within the updated declared metadata bound of **70,352 bytes**. The new group
histories use **17,920 bytes** in total. The source's existing native
`kernel_metadata_charge()` charges actual `size_of::<Scheduler>()`; the
protected control owner's charge uses actual `size_of::<NativeControl>()`,
including its larger retained samples. Existing aggregate quota limits are
unchanged.

Counter updates and insertion are constant bounded work at existing owner
transitions. Capture scans the existing bounded thread/dispatch population and
copies one finite history under the gate; percentile sorting runs outside the
gate on at most 128 values. Work remains inside existing scheduler/maintenance
and local snapshot execution paths. No separate spendable CPU account is
created and no second debit of task execution is performed.

These facts establish bounded storage and a source-level cost owner. They do
not measure probe CPU, maximum gate hold, stack high-water, tail latency or
interference under load. RF-T15 still requires source-matched minimal/normal/
detailed observation comparisons and overflow/clock evidence on the native
path; host wall-clock test duration is not such a measurement.

## Validation

Toolchain: Rust/Cargo 1.95.0, locked workspace dependencies, offline test runs.
Exact environment identifiers are in
[`environment.txt`](evidence/f02-04-20261214/environment.txt).

| Evidence | Result and scope |
| --- | --- |
| [`red.log.gz`](evidence/f02-04-20261214/red.log.gz) | Before implementation, two tests importing actual `signed_d01.rs` fail: active context incorrectly counted in queue (`3` vs `2`) and real 10 µs wait returned `None` |
| [`red-missing-clock.log.gz`](evidence/f02-04-20261214/red-missing-clock.log.gz) | Before the missing-clock fix, an entered zero-clock interval incorrectly retained cumulative `Some(0)` instead of `None` |
| [`prototype.log.gz`](evidence/f02-04-20261214/prototype.log.gz) | **195 tests passed**: 54 library, 4 application resource observation, 87 domain tasks, 5 group observation, 12 new scheduling observation, 33 RT scheduler |
| [`host.log.gz`](evidence/f02-04-20261214/host.log.gz) | **14 Python methods passed** across actual D01 producer, worker dispatch, runtime lifecycle, scheduler settlement and RT settlement; the producer harness exercises 6 Rust cases |
| [`producer.log.gz`](evidence/f02-04-20261214/producer.log.gz) | Producer-only evidence capture after exposing successful harness stdout: all **6 Rust cases passed**, retaining individual results as well as the wrapper outcome |
| [`host-initial-count-failure.log.gz`](evidence/f02-04-20261214/host-initial-count-failure.log.gz) | First regression run retained: an old assertion expected 10 tests although the new included telemetry counter test made 11. All Rust behaviors passed. Expected count was corrected, then the suite rerun |

The new scheduler cases cover known wait and wake sequences; exact bounded
nearest-rank p99; empty and invalid samples; failed/unused turns; multi-CPU and
out-of-order receipts; removal, slot reuse, window changes and migration;
RT release clipping; overflow without wrapping; metadata admission; and legacy
unit/rate validity. Actual producer cases cover owner-gate Busy/Stale refusal,
raw history without a reader, snapshot identity changes, and all four adapted
fields. The old `SnapshotReplyV3` round trip stays version 3 and 264 bytes.

The producer harness imports the actual production Rust source and uses actual
Scheduler, kernel-core and control-model crates. Host seams provide the clock,
online bitset, admitted epoch and serialized owner. This is not an emulation of
native IRQs, PMU measurement or an EL0 workflow. Its absent-reader case proves
observation-independent local progress, not a cold-OFF boot acceptance.

Reproduce from repository root:

```sh
cargo test --locked --offline -p cyxia-prototype --lib \
  --test group_scheduling_observation --test group_observation \
  --test application_resource_observation --test domain_tasks \
  --test realtime_scheduler -- --nocapture
python3 -B -m unittest \
  tests.host.test_signed_d01_observation \
  tests.host.test_signed_worker_dispatch \
  tests.host.test_native_owner_runtime_lifecycle \
  tests.host.test_signed_scheduler_settlement \
  tests.host.test_realtime_worker_settlement -v
```

## Remaining acceptance evidence

The implementation/host portion is complete for this item. Source binding
includes the new `scheduler/telemetry.rs` module in `REFERENCE_SOURCES` and its
anti-omission test. The integrating commit refreshes all affected source digests, the upstream
lock reference, and candidate evidence references; old hashes cannot certify
this change. A first integration run rejected a stale upstream-lock reference;
the original failed output is retained alongside the successful rerun.

Signed-catalog AArch64 release typechecking (default features, control plane OFF)
passed with Rust 1.95.0. The original log and catalog/source identity manifest are
in `evidence/f02-04-20261214/f02-04-native-check.*`. This is a typecheck, not an ELF
link or native execution result.

Native run results, ON/OFF and migrated-topology sequences,
native observation cost/interference and formal Schema/DeploymentProfile
publication require their own source-matched evidence. They are **NOT_RUN in
this item**. No existing historic native result is promoted to cover the new
producer. The review's full F02-04 acceptance remains open until those missing
evidence categories are produced and assessed.
