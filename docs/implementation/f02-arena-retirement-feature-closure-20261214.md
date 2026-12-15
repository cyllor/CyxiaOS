# F02 arena retirement harness feature closure

## Observed failure

The native-owner host-contract job for source
`96cb23c0785ea2fc5d3959d2e1a0376c8000bf66` ran 419 Python methods:
418 passed and `ArenaRetiredTests.test_actual_root_proof_wrapper_and_outer_remove`
failed. The exact terminal-root case received `Some(Err(Stale))` instead of
`Some(Ok(()))`.

Original job: <https://github.com/cyllor/CyxiaOS/actions/runs/49333783430/job/151809870716>.

The direct-rustc extraction harness enabled `v0303-group-arena-trial` only.
Cargo actually resolves arena -> native-fork-vm -> group-parallel. The extracted
production removal adapter is correctly guarded by group-parallel, so the
harness compiled the wrong branch. Rustc does not resolve Cargo feature edges.

## Change and verification

Pass the implied group-parallel configuration to the existing harness. Preserve
all six production-function behavior cases and three mutation rejection controls;
no production code, assertion, retirement proof or capacity is changed.

On parent `21b22870ed13e53d66ee786018c6c083b6197b50`, the targeted Python method
passed with Rust 1.95.0, including the six actual cases and the expected failures
for missing root identity, missing removal proof and promotion of stale removal.
The local output is retained in
`evidence/f02-arena-retirement-feature-closure-20261214/host.log`.

This is a host harness correction. It does not establish native execution,
physical retirement completion, budget conformance, or closure of F02-03.
