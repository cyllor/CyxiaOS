# Arena retirement HOST extraction integration repair

The integrated HOST run exposed a harness extraction error: the first same-name `root_retirement_complete` now belongs to the static fork configuration. The arena fixture extracted its body without that configuration, so all four unchanged variants failed to compile with unresolved `fork_retirement` (E0433).

The repair anchors extraction to the original adjacent `#[cfg(feature = "v0303-group-arena-trial")]` and retains that real cfg in the extracted item. The existing Rust invocation selects the arena feature. No production logic, expected result, seam, variant or negative control changed, and no fake fork module was introduced.

## Actual evidence

- `red.log` and `red.json`: unmodified module, return code 1, four compilation subfailures; the exact original fixture is `test_native_arena_retired.before.py`.
- `green.log` and `green.json`: repaired module, return code 0. One Python test ran its four existing variants: six actual Rust cases pass; each of the three mutant variants must fail its designated Rust assertion with exit 101 and one failed test. The exact repaired fixture is `test_native_arena_retired.after.py`.
- Production source remains the reviewed `c3fef2c7a0b73c3f34b612189507d696105842a6` before this test-only commit. This is an extraction repair, not additional Guest, physical TLB or D01 settlement evidence.
- No Guest execution, production modification or remote operation occurred. The fixed historical `validation/fork-supply-fix/` directory was not changed.
