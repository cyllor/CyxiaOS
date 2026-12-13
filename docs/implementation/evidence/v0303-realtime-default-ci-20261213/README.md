# PR #336 CI follow-up

The first remote CI exposed two module-order formatting differences and one historical default-feature expectation. This follow-up corrects those checks and refreshes the exact source digests. It does not change RT dispatch or accounting behavior.

The local full workspace has 3,484 passing tests, no failures and one existing ignored helper. The 219 development Python checks, 130 Chromium source checks and 87 source-binding/CDCF tests pass. Raw initial CI failures and the one local missing-PATH invocation are retained without editing. The source-fetch HTTP 429 remains an external fetch failure.

See `validation.json` for the exact original and compressed log hashes. Native qualification remains separate; earlier guest failures are retained in the original realtime-default evidence directory.
