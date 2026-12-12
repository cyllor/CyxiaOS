# R5 protect first-Pending caller-test adaptation

## Outcome

The minimal production change separates `protect_owned` batch acceptance/break from `advance_protect`. This review owns only caller-test setup migration. The production file and the shared native VM harness/helper were not edited by this work.

The original two suites were run against the new production behavior before test edits. Five Rust cases reached obsolete synchronous setup assumptions. After explicit same-key continuation calls, all five Python gates pass; positive Rust execution is 12 backing cases, 4 browser-geometry cases, and 7 expanded-VM cases. Both original unmap negative controls still fail at their original diagnostic assertions, and the Python negative-control gates pass.

| Suite or control | Original RED | Updated GREEN |
| --- | --- | --- |
| mapped backing, actual production methods with counted seams | 9 passed / 3 failed | 12 passed / 0 failed |
| browser geometry, selected backing consumers | 4 passed | 4 passed |
| expanded VM | 5 passed / 2 failed | 7 passed / 0 failed |
| no-progress backing retirement mutant | intended Rust exit 101, Python PASS | same intended failure, Python PASS |
| bulk backing reclaim mutant | intended Rust exit 101, Python PASS | same intended failure, Python PASS |
| Python aggregate | 5 tests, 2 gate failures | 5 tests, PASS |

All ten Rust compilations succeeded. This is host behavioral evidence with the existing counted frame/table/TLB seams, not a native timing or hardware PTE/TLB acceptance result.

## Exactly what changed

Only these repository files changed in this work:

- `tests/host/mapped_backing_linux_harness.rs.in`
- `tests/host/test_chromium_vm_expansion.py`

The authorized coordinator `tests/host/test_mapped_backing_linux.py` remains byte-identical. Its case list, both negative-control implementations, and their expected fault text were not modified. The shared `tests/host/chromium_native_vm_harness.rs.in`, its `complete`/`finish_*` helpers, and production `protect.rs` belong to the separate implementation work and were not changed here.

The exact five affected cases are:

1. `backing_linux_seal_denies_upgrade_and_revocation_allows_none_retirement`: the successful removal of access now asserts first Pending, then explicitly resumes the same key/call before the original PTE, frame, publication, pin, share, and retirement assertions.
2. `backing_linux_pending_upgrade_revalidates_revoke_and_write_seal`: a separate same-key resume reaches the original Busy-after-TLBI seam before the existing revoke/seal injection. The expected Access error and every invalid-PTE, frame, publication, pin, share, replay, and retirement assertion remain.
3. `backing_linux_failed_mixed_permission_range_keeps_existing_writer_accounted`: the initial downgrade and final removal use first Pending plus explicit same-key completion; the upgrade reaches the original Busy seam before revoke. The untouched writable alias, truthful permission prefix, writable-mapping account, seal refusal, and final cleanup assertions remain.
4. `expansion_each_protection_batch_requires_fresh_exact_cpu_acks`: an additional same-key turn services the accepting CPU's ACK before the original outstanding-peer assertion. The original mask 1 expectation remains, and a new assertion confirms the same fence. Fresh/stale generation ACK checks and completion conditions remain.
5. `expansion_refused_later_batch_preserves_truthful_prefix_and_suffix`: assert that the accepted batch is initially incomplete, then resume the same key before the original completed-prefix assertion. All later failure, prefix/suffix permission, pin, exact-replay, and no-extra-publication assertions remain.

No original expected result was changed from an error to success. No assertion was deleted or replaced with a looser result set. The direct call arguments preserve the original request IDs and operation ranges. Added resumes use a separate host deadline input; this fixture does not model D01 CPU time, so these tests claim phase/custody correctness only.

## RED failure points retained

The original backing failures were two `unexpected pending call` assertions and one expected Access refusal that instead still observed Pending. The expanded failures were the outstanding ACK mask (actual 5 vs expected 1 before the new self-ACK continuation) and premature `batch_complete` expectation.

These are exactly the boundaries changed by the production phase split. The test changes advance to the former observation point instead of weakening its assertions.

Both negative controls still reached their original fault text:

- `Pending must finish one data row, one table path, one backing custody`
- `one unmap must not reclaim a second physical backing frame`

## Command and retained evidence

Both runs used the pinned Rust 1.95.0 toolchain environment and this unchanged test command from the repository root:

```bash
source /workspace/scratch/a7aee6c706d9/toolchain/env.sh
CYX_NATIVE_VM_EVIDENCE_DIR=<this-directory>/<red-or-green> \
  PYTHONPATH=. CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 -m unittest tests.host.test_mapped_backing_linux \
    tests.host.test_chromium_vm_expansion -v
```

`red-unittest.log` and `green-unittest.log` retain the complete Python output. Each `red/` or `green/` case directory retains its generated production-block `harness.rs`, `compile.log`, `run.log`, and input/command `receipt.json`. `baseline/` and `baseline-inputs.json` retain pre-edit test inputs. `caller-tests.patch` contains only this work's two-file diff. `summary.json` records results and source bindings.

Completed generated executables were hashed and deleted to preserve build space; their exact byte sizes and hashes are retained in `red-executable-cleanup.json` and `green-executable-cleanup.json`. Total released executable bytes: 95,938,928. All logs, generated Rust sources, input receipts, and pre-edit snapshots remain.

No commit, push, new guest run, full kernel build, budget change, or workload-oracle change was performed by this test-adaptation task. Gates outside these two suites remain the responsibility of the other validation work; none is claimed through this report.

## Independent review

The `runtime_evidence` reviewer independently read the two-file diff and the retained RED/GREEN logs, confirmed the original safety assertions and both negative-control fault sites, and reported no blocking finding. No additional compilation or guest run was performed for that review. The exact reviewed file hashes are recorded in `summary.json`.
