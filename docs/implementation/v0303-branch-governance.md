# V0.30.3 Branch Governance Inventory & Protection Migration Checklist

- **Date:** 2026-12-09
- **Lane:** L8 (10-lane parallel V0.30.3 mainline build-out)
- **Canonical remote:** `github` → `https://github.com/cyllor/CyxiaOS.git` (the `origin` remote was removed with the V0.20 directory; `github` is the only remote).
- **Analysis base (mainline):** local `work/v0302-unified-cpu-refactor` @ `7b708213` ("docs(app-net): adopt the integrated slice-1 plan with preflight rulings P1-P7").
- **Method:** every branch tip was tested with `git merge-base --is-ancestor <branch> work/v0302-unified-cpu-refactor`. `ANCESTOR` = fully contained in mainline (merged → retirement candidate); `AHEAD` = carries commits not in mainline (active → keep), unless superseded by an integration topic.

> **Read-only inventory. Nothing is deleted, pushed, or mutated by this document.** All retirement and protection actions below are *recommendations* that require explicit user approval. Remote-mutating commands are flagged **REQUIRES EXPLICIT USER APPROVAL** and were **not executed**.

---

## 0. Snapshot caveats (read first)

1. **Live landscape.** This inventory was taken while the 10-lane parallel effort is actively creating/advancing branches (e.g. `l4-spawn-reconcile` and `work/v0303-unified-integration` appeared mid-inspection; several `worktree-agent-*` tips advanced between reads). Counts are a **point-in-time snapshot**; re-run the ancestry sweep immediately before acting.
2. **Stale remote-tracking ref / true github mainline differs.**
   - Local mainline tip: `7b708213`.
   - Last-fetched `github/work/v0302-unified-cpu-refactor` remote-tracking ref: `531181e1` ("Merge pull request #282 from cyllor/fix/r244-spawn-distinct-ofds") — local is 1 commit ahead of this ref.
   - **True github mainline tip (via read-only `git ls-remote`): `b45cf85c`.** This object is **not present locally**, so its exact relationship to `7b708213` cannot be verified without a fetch.
   - **Consequence:** ancestry here is relative to local `7b708213`. **Before retiring any branch or migrating protection, `git fetch github` and re-verify ancestry against the true github mainline `b45cf85c`.** A branch merged into `7b708213` is only guaranteed merged into github mainline if `7b708213` is an ancestor of `b45cf85c`.
3. **Mainline is NOT currently protected on github.** A read-only `gh api .../branches/work/v0302-unified-cpu-refactor/protection` returned **HTTP 404 "Branch not protected"**. There is therefore **no existing protection config to copy** — the "migration" is really *establishing* a protection baseline on the new mainline (and optionally the old one). See §8.

---

## 1. Classification summary

| Class | Local | github remote | Notes |
|---|---|---|---|
| (a) Mainline — current `work/v0302-unified-cpu-refactor` | 1 | 1 | local `7b708213`; github true tip `b45cf85c`; **unprotected** |
| (a) Mainline — future `work/v0303-unified-integration` | 1 | 0 | exists locally @ `7b708213`; **not yet pushed to github** |
| (b) v0303 integration topics | 3 | 3 | app-net, chromium, job-control |
| (c) Retire — openssh (superseded by job-control) | 0 | 1 | verified strict subset |
| (c) Retire — merged `fix/*` | 0 | 3 | ancestors of mainline |
| (c) Retire — merged `work/*` (excl. mainline self) | 1 | 164 | local `work/v0301-refactor-r01` merged; github has 164 merged work topics |
| (c) Additional fully-merged (other namespaces, optional) | 0 | 63 | includes release markers + default branch — confirm intent |
| (d) Active topics to keep (AHEAD, not integration/openssh) | 20 | 110 | see §5 |
| Parallel-lane scaffolding (`worktree-agent-*`, `l4-spawn-reconcile`) | 11 | 0 | ephemeral; orchestrator-managed; do not retire while lanes run |
| **Total branches** | **37** | **345** | remote = 231 merged + 114 active |

Remote ancestry tally: **231 ANCESTOR (merged) / 114 AHEAD (active)** = 345.
Local ancestry tally at detailed snapshot: **9 ANCESTOR / 28 AHEAD** = 37 (includes mainline, future mainline, and lane scaffolding among the ANCESTOR set).

---

## 2. (a) Mainline branches

| Branch | Local tip | github tip | Status |
|---|---|---|---|
| `work/v0302-unified-cpu-refactor` | `7b708213` | `b45cf85c` (true, via ls-remote); tracking ref stale @ `531181e1` | Current V0.30.2 mainline. **Not protected.** Keep. |
| `work/v0303-unified-integration` | `7b708213` | *absent* | Future V0.30.3 mainline. Just branched from mainline locally; **not yet on github**. Protection target once pushed (§8). |

The V0.30.3 mainline is intended to be the union of all validated work, built by merging the integration topics (§3) into `work/v0303-unified-integration` in order **app-net → chromium → job-control**. No version-named branch (e.g. `V0.30.3`) is used as mainline.

---

## 3. (b) V0.30.3 integration topics (being integrated — keep until merged)

| Branch | Local tip | github tip | ahead / behind mainline | Role |
|---|---|---|---|---|
| `work/v0303-app-net-slice1-01` | `e0504e67` | `e0504e67` | 14 / 16 | App network slice 1 (incl. DHCP). Merge **first**. |
| `work/v0303-chromium-port-foundation` | `04b7abe7` | `04b7abe7` | 14 / 12 | Chromium port foundation. Merge **second**. |
| `work/posix-job-control-v0303-20261209` | `ab662524` | `ab662524` | 3 / 6 | POSIX job control; **strict superset of openssh**. Merge **third**. |

All three are `AHEAD` of mainline (not yet merged) and present on both local and github. They are the integration set, **not** retirement candidates. Known conflict surfaces (from the integration plan): job-control embeds a drifted copy of app-net networking — reconcile with the **latest app-net as authority**; `spawn.rs` has real semantic overlap with mainline r244 OFD fix; chromium × app-net overlap only `kernel/Cargo.toml` and `production.rs`.

---

## 4. (c) Superseded / retirement candidates — **DO NOT DELETE (recommendations only)**

Ancestry was verified for every candidate below. Deletion of any branch (local or remote) **requires explicit user approval** and should only happen **after** the relevant work is confirmed merged into the *true* github mainline (see §0.2).

### 4.1 Superseded by integration: openssh (1 remote)

| Branch | Tip | Verification |
|---|---|---|
| `github/work/openssh-on-bash-v0303-20261208` | `81fcffcc` | `git merge-base --is-ancestor 81fcffcc ab662524` → **true**: openssh is a strict ancestor (subset) of `work/posix-job-control-v0303-20261209`. No local branch exists. |

**Recommendation:** retire after job-control is integrated into the V0.30.3 mainline. It is `AHEAD` of mainline itself (not merged), so it is retired by *supersession*, not by mainline-ancestry.

### 4.2 Merged `fix/*` (3 remote) — ancestors of mainline

```
fix/first-level-subsystems-20261024
fix/r244-spawn-distinct-ofds          (merged via PR #282 → mainline commit 531181e1)
fix/v020-v0199-contract-gaps
```

### 4.3 Merged `work/*` (164 remote, excluding mainline self) — ancestors of mainline

```
work/r184-v303-ledger-timer-rebind
work/r190-r157-timer-delivery-record
work/r224-ipc-receipt-dispatch
work/r227-ipc-receipt-parser
work/r230-ipc-boundary-dispatch
work/r234-network-stage-fixture
work/v012-native-integration
work/v020-all-eleven-gates-review
work/v020-audit-advice-causal-time
work/v020-audit-apply-evidence
work/v020-audit-arm-clock
work/v020-audit-console-receipts
work/v020-audit-cpu0-guards
work/v020-audit-device-epoch
work/v020-audit-durable-generations
work/v020-audit-fdt-boundary
work/v020-audit-file-component
work/v020-audit-frame-scan
work/v020-audit-gic-target-map
work/v020-audit-host-broker-link
work/v020-audit-ipc-custody
work/v020-audit-ipc-v3-receive
work/v020-audit-joint-ci
work/v020-audit-media-crc
work/v020-audit-native-regression
work/v020-audit-network-admission
work/v020-audit-optional-accounting
work/v020-audit-plan-generation-binding
work/v020-audit-receipt-index
work/v020-audit-recovery-custody
work/v020-audit-role-authorization
work/v020-audit-role-budget
work/v020-audit-role-isolation
work/v020-audit-role-launch-package
work/v020-audit-scheduler-boundary
work/v020-audit-security-finding-custody
work/v020-audit-snapshot-floor-proof
work/v020-audit-svc-spans
work/v020-audit-svc-trap-fixture
work/v020-audit-virtio-completion
work/v020-close-trust-recovery-learning
work/v020-d02-native-business-execution
work/v020-eight-role-audit-gates
work/v020-eight-role-budget-recovery-fix
work/v020-eight-role-live-adapters
work/v020-eight-role-native-next
work/v020-eight-role-service-integration
work/v020-five-round-integrated-closure
work/v020-fs-index-securitystate
work/v020-gap-ai-evidence
work/v020-gap-apply-report
work/v020-gap-cpu0-native-role-fixture
work/v020-gap-cpu0-topology
work/v020-gap-el0-roles
work/v020-gap-elf-pie
work/v020-gap-file-abi
work/v020-gap-fs-index-securitystate
work/v020-gap-local-link-closure
work/v020-gap-local-only
work/v020-gap-registration-retry
work/v020-gap-svc-register
work/v020-gap-x86-native-firmware
work/v020-hardening-registration
work/v020-integrated-eleven-gate-custody
work/v020-integrated-post100-frame-index
work/v020-integrated-post101-g4-custody
work/v020-integrated-post102-d08
work/v020-integrated-post103-d08-custody
work/v020-integrated-post104-d08-replay
work/v020-integrated-post105-verdict-key
work/v020-integrated-post106-protected-gates
work/v020-integrated-post97-meter-observation
work/v020-integrated-post99-media-diagnostics
work/v020-live-executor-and-model-gates
work/v020-mounted-recovery-frame-ledger
work/v020-multitask-production-integration
work/v020-native-assisted-control-chain
work/v020-native-control-safety
work/v020-native-desired-bank-recovery
work/v020-native-durable-role-epoch
work/v020-native-eight-role-candidate
work/v020-native-eight-role-integration
work/v020-native-eight-role-restart
work/v020-native-g0-guard
work/v020-native-integrate-next
work/v020-native-service-continuation
work/v020-recursive-production-gates
work/v020-replay-native-owners
work/v020-restore-and-unclaimed-closure
work/v020-snapshot-media-preflight
work/v020-snapshot-native-test-plan
work/v020-snapshot-restore-guard
work/v020-snapshot-retention-floor
work/v020-versioned-apply-and-recovery
work/v020-wave22-native-entry-guards
work/v0301-ci-bootstrap
work/v0301-merge-r19-feature-closure-01
work/v0301-merge-r20-net-peer-evidence-01
work/v0301-merge-r23-cpu0-counter
work/v0301-merge-r27-single-tls-fixture-migration-01
work/v0301-merge-r33-local-tcp-tests
work/v0301-merge-r34-tcp-ci-coverage
work/v0301-merge-r48-single-tcp-checkpoint-01
work/v0301-r100-d7-cross-operation-dispatch
work/v0301-r100-link-evidence-strict
work/v0301-r103-joint-io-window
work/v0301-r104-d15-serial-dispatch
work/v0301-r105-role-page-custody
work/v0301-r108-d7-custody-dispatch
work/v0301-r109-negative-startup-publication
work/v0301-r110-failed-lifecycle-capture
work/v0301-r111-d01-terminal-labels
work/v0301-r113-d01-positive-witness
work/v0301-r114-local-volume-test
work/v0301-r115-x86-page-wx
work/v0301-r116-d01-final-uart
work/v0301-r117-x86-runtime-serial-flags
work/v0301-r118-joint-uart-final-capture
work/v0301-r118-legacy-signer-relocation
work/v0301-r64-b3-prefix-identity-01
work/v0301-r65-ipc-dispatch-01
work/v0301-r65-single-offline-signature-01
work/v0301-r66-recovery-verifier-dispatch-01
work/v0301-r68-qemu-provenance-01
work/v0301-r69-f15-exhausted-free
work/v0301-r69-recovery-and-safety-dispatch
work/v0301-r70-ipc-retired-ack-01
work/v0301-r71-f13-file-auth-export
work/v0301-r72-dispatch-01
work/v0301-r72-hal-fdt-reserved-memory-01
work/v0301-r74-svc-role-recovery-witness
work/v0301-r75-witness-dispatch
work/v0301-r76-ipc-ai-dispatch
work/v0301-r77-vendor-source-custody-01
work/v0301-r78-dispatch-01
work/v0301-r79-ipc-admission-effect-01
work/v0301-r81-ai-finding-review-key-01
work/v0301-r82-f13-unknown-execution
work/v0301-r82-safety-dispatch
work/v0301-r83-fs-receipt-history
work/v0301-r84-f15-fixed-peer-witness
work/v0301-r85-hal-fdt-status-reservation-01
work/v0301-r86-dispatch-followups-01
work/v0301-r88-f15-fixed-content-witness
work/v0301-r89-dispatch
work/v0301-r89-f15-offline-peer-declaration
work/v0301-r90-ci-strict-witness
work/v0301-r90-net-identity-cap
work/v0301-r91-fp-direct-control-flow
work/v0301-r91-serial-dispatch
work/v0301-r94-shared-authority-dispatch
work/v0301-r95-fdt-ram-identity
work/v0301-r95-role-recovery-debit
work/v0301-r97-hal-timer-frequency
work/v0301-r99-hal-device-class
work/v0301-r99-recovery-roster
work/v0302-architecture-audit-docs-r2
work/v0302-r157-design-dispatch-sync
work/v0302-r172-cosmic-patch-serialization
work/v0302-r174-cosmic-deadline
work/v0302-r179-cdcf-ring-evidence
work/v0302-r180-cdcf-ci-preflight
work/v0302-r181-seed-failure-evidence
work/v0302-r203-port-rng-output-01
```

> The merged-work sweep also returns `work/v0302-unified-cpu-refactor` itself (trivial self-ancestor); it is the **mainline** and is excluded from retirement.

### 4.4 Local merged topic (1 local) — with a local/remote divergence caveat

| Branch | Local tip | github tip | Disposition |
|---|---|---|---|
| `work/v0301-refactor-r01` | `bf462ef5` (**ANCESTOR** of mainline) | `457fe3f2` (**AHEAD**, not merged) | Local snapshot is merged and may be retired; **the github branch carries unmerged commits and must be KEPT.** Do not retire the remote branch. |

### 4.5 Additional fully-merged branches outside `fix/*`/`work/*` (63 remote) — retirement OPTIONAL, confirm intent

These are also ancestors of mainline, but fall outside the task's explicit `fix/*`/`work/*` retirement scope. Many are historical/release markers. **Confirm intent before retiring; do not blanket-delete.**

**⚠ Special caution:**
- `m1-kernel` is the **github default branch** (`github/HEAD → github/m1-kernel`). **Do NOT delete the default branch.** Change the default branch first if it is to be retired.
- Root version branches (`CyxiaOS-V0.1 … V0.20`, `V0.20.1 … V0.20.4`) likely serve as **release markers**; retain unless the user confirms they are disposable.

```
# root (15) — release markers + default branch; confirm intent
CyxiaOS-V0.1
CyxiaOS-V0.11
CyxiaOS-V0.12
CyxiaOS-V0.13
CyxiaOS-V0.14
CyxiaOS-V0.15
CyxiaOS-V0.16
CyxiaOS-V0.19
CyxiaOS-V0.20
V0.20.1
V0.20.2
V0.20.3
V0.20.4
allmost-minimal
m1-kernel                              (github DEFAULT branch — do not delete)

# candidate/* (30)
candidate/main/r164-dispatch-physical-ai
candidate/main/r164-elf-entry-binding
candidate/main/r165-ipc-pair-payload
candidate/r44-ipc-receive-ack-01
candidate/r44-main-carrier-root-01
candidate/r44-rolling-dispatch-01
candidate/r45-f12-credit-slot-01
candidate/r46-tls-local-security-01
candidate/r47-hal-dtb-identity-01
candidate/r48-rolling-dispatch-01
candidate/r49-d01-evidence-prefix-01
candidate/r49-svc-tls-roster-01
candidate/r50-f12-final-gen-retirement-01
candidate/r50-single-tcp-checkpoint-01
candidate/r51-recovery-budget-01
candidate/r52-cpu-budget-conservation-01
candidate/r52-ipc-ack-wake-progress-01
candidate/r52-sync-v0300-target-history
candidate/r53-dispatch-02
candidate/r53-f12-root-version-custody-01
candidate/r53-hal-platform-identity-boundary-01
candidate/r53-phys-runtime-pool-custody-01
candidate/r53-recovery-budget-order-01
candidate/r54-f13-recovery-audit-watermark-01
candidate/r54-f13-recovery-audit-watermark-dispatch-01
candidate/r55-tls-d02-dispatch
candidate/r57-physical-d02-single-dispatch
candidate/r59-dispatch-credit-uart-01
candidate/r59-hal-static-mmio-aperture-01
candidate/r63-audit-custody-ci-01

# codex/* (7)
codex/cyxiaos-v0.1-complete-prototype
codex/cyxiaos-v0.11-complete-prototype
codex/v011-governance-image
codex/v011-governance-wire
codex/v012-complete-prototype-20261030
codex/v012-native-retry-20261028
codex/v014-a01-a16-parallel-gates

# integration/* (4)
integration/desktop-control-cluster-20261024
integration/el0-ai-smp-audit-20261024
integration/r158-v302-pr-profile
integration/r159-v302-registry-custody

# staging/* (2)
staging/governance-image-integration
staging/v013-audit-import-20261030

# docs/* (2)
docs/v0302-control-plane-attachment
docs/v0302-r2-r3-cdcf-sync-20261206

# verify/* (1)
verify/r157-cpu-timer-bounds-red-20261206

# integrate/* (1)
integrate/ai-control-20261024

# desktop/* (1)
desktop/native-wayland-pipeline-20261023
```

---

## 5. (d) Active topics to keep (AHEAD of mainline, not in integration set)

These carry commits not in mainline and are **not** retirement candidates. Keep until their work is merged or explicitly abandoned.

### 5.1 Active local topics (20, excluding lane scaffolding and integration topics)

```
CyxiaOS-V0.30
integrate/v030-a06-register-evidence-20261205
integrate/v030-frame-generation-20261205
integrate/v030-signed-echo-evidence-20261205
integrate/v030-timer-attempt-bound-20261205
integrate/v030-workspace-prs-20261205
work/process-vm-completion-20261209
work/v030-blockers-evidence-20261205
work/v030-blockers-local-20261205
work/v030-f13-admission-20261205
work/v030-g0-g1-contract-review-20261205
work/v030-r82-source-custody-20261205
work/v0301-findings-ci004-f11-f12-schema-d7-01
work/v0302-b03-b05-user-dispatch-20261205
work/v0302-custody-blockers-20261205
work/v0302-f12-cpu-custody-20261205
work/v0302-production-closure-20261205
work/v0302-r133-recovery-floor-20261204
work/v0302-resource-contracts-20261205
work/v0302-validated-slices-20261204
```

> Note: several of these local topics are checked out in evidence worktrees (§7). The count above lists the non-lane local `AHEAD` topics; the integration topics (§3) and lane scaffolding (§6) are accounted for separately.

### 5.2 Active github remote topics (110 to keep; 114 AHEAD minus 3 integration topics minus openssh)

The 3 integration topics (`work/v0303-app-net-slice1-01`, `work/v0303-chromium-port-foundation`, `work/posix-job-control-v0303-20261209`) and openssh (`work/openssh-on-bash-v0303-20261208`, retire by supersession) are listed in §3/§4.1. The remaining **110** active remote branches to keep:

```
CyxiaOS-V0.17
CyxiaOS-V0.18
CyxiaOS-V0.30
ci/r249-r54-audit-custody
codex/v011-d04-dependency-snapshot
codex/v011-file-probe-diagnostics
codex/v011-runtime-phase2
codex/v011-tls-exit-diagnostics
codex/v012-tools-20261030
codex/v013-preparation-credit-tail
debug/v0.14-native-prehash-budget
debug/v0.14-runtime-loop-verifier
debug/v014-runtime-loop-evidence-20261105
dev/v0301-offline-toolchain
docs/v0302-unified-cpu-design
fix/v0.17-host-regressions-20261122
infra/v0301-pr-ci-gate-20261130
infra/v0301-writer-probe-r39
infra/v0301-writer-probe-r39-20261130
integrate/r135-v0302-design-custody
integrate/r141-f09-checked-timer-slack
integrate/r141-h03-dispatch
integrate/r143-wsp-linked-stack
integrate/r145-f09-attempt-bound
integrate/v030-a06-register-evidence-20261205
integrate/v030-signed-echo-evidence-20261205
integrate/v030-timer-attempt-bound-20261205
integrate/v030-workspace-prs-20261205
integration/import-el0-20261024
integration/native-ai-control-20261024
staging/el0-ai-smp-source-objects-20261024
transfer/el0-ai-smp-audit-20261024
validation/r132-wire-legacy-host
work/bash-process-prerequisites-v1
work/process-vm-completion-20261209
work/protected-linux-process-chain-20261209
work/r130-net-reset-witness-custody
work/r131-legacy-wire-relocation
work/r131-net-terminal-custody
work/r133-cpu-recovery-floor
work/r133-echo-wire-custody
work/r134-legacy-retention-floor
work/r135-legacy-periodic-retention-floor
work/r136-f15-proof-reconciliation
work/r136-publisher-settlement-boundary
work/r137-v302-dispatch-review
work/r139-m14-preservation-review
work/r139-startup-seal-custody
work/r140-cpu-inventory
work/r148-register-local-attestation
work/r150-a06-register-capture-custody
work/r151-l2-f09-checked-slack
work/r189-cdcf-pci-seed-custody
work/r209-x86-ap-trampoline-alias
work/r219-fp-validation
work/r220-directed-validation
work/r221-sec-n-validation
work/r222-audit-custody-validation
work/r223-ap-permission-probe
work/r226-h04-validation
work/r226-pr271-storage
work/r228-heap-pool-validation
work/r229-scm-validation
work/r231-cdcf-host-cost
work/r231-fsync-validation
work/r232-seed-negative-diagnostic
work/r232-x86-accounting-probe
work/r233-x86-clock-guest
work/r234-network-piece-diagnostic
work/v013-repair-verification-20261030
work/v020-audit-freeze-persistence
work/v020-audit-role-fault-runtime
work/v020-audit-snapshot-clock
work/v020-gap-native-svc-el0
work/v020-integrated-post107-empty-verdict-binding
work/v0202-full-system-perf
work/v0203-architecture-remediation
work/v030-blockers-local-20261205
work/v030-f13-admission-20261205
work/v030-g0-g1-contract-review-20261205
work/v030-r82-source-custody-20261205
work/v0301-findings-ci004-f11-f12-schema-d7-01
work/v0301-merge-cpu0-role-page-custody-r107
work/v0301-merge-r102-link-evidence-strict
work/v0301-merge-r104-joint-io-window
work/v0301-r116-x86-ap-loader-range
work/v0301-r123-export-lineage
work/v0301-r123-stable-matrix-custody
work/v0301-r124-legacy-redo-custody
work/v0301-r62-d02-inventory-01
work/v0301-r73-g1-redo-epoch-custody-01
work/v0301-r88-d07-live-guard
work/v0301-r93-d01-network-preentry
work/v0301-refactor-r01
work/v0302-ar04-prewriter-busy-20261205
work/v0302-custody-blockers-20261205
work/v0302-production-closure-20261205
work/v0302-pte-revoke-progress-20261205
work/v0302-r121-design-custody
work/v0302-r125-legacy-v2-ci
work/v0302-r125-matrix-topic-closure
work/v0302-r125-pci-readback
work/v0302-r126-current-commit-custody
work/v0302-r127-elf-page-wx
work/v0302-r127-signed-refusal-witness
work/v0302-r129-ipc-revocation-progress
work/v0302-r132-elf-symbol-definition
work/v0302-r132-export-source-custody
work/v0302-r183-cdi-observation-deadline
work/v0302-transition-r120
```

> `work/v0301-refactor-r01` appears here because its **github** tip (`457fe3f2`) is AHEAD even though the local tip is merged (§4.4). Keep the remote branch.

---

## 6. Parallel-lane worktree branches (ephemeral scaffolding — not topic governance)

These 11 local branches back the active 10-lane worktrees. They are orchestrator-managed scaffolding, **not** retirement candidates while lanes are running. Several sit at mainline tip (`7b708213`, trivially ANCESTOR) only because the lane has not committed yet.

```
worktree-agent-01000b8   (7b708213)
worktree-agent-09b975f   (8930ab82)
worktree-agent-26401a1   (0dc37890)
worktree-agent-27f6593   (3da25bee)
worktree-agent-3db12bc   (7b708213; its worktree now checks out l4-spawn-reconcile)
worktree-agent-46c12ef   (7b708213)
worktree-agent-9bcf11e   (7b708213)
worktree-agent-ac9fc40   (7b708213; this lane L8)
worktree-agent-c4071d9   (0a8ac1ed)
worktree-agent-f7b2b50   (7b708213)
l4-spawn-reconcile       (1adc206d; lane L4 working branch, checked out in agent-3db12bc worktree)
```

**Disposition:** leave to the orchestrator; clean up only after the parallel effort concludes and each lane's work is merged or discarded.

---

## 7. (e) Worktree inventory & stale worktrees

Fresh `git worktree list` snapshot (20 worktrees):

| Worktree path | Branch / HEAD | Tip | Status |
|---|---|---|---|
| `/Users/robin/CyxiaOS-V0.30` | `work/v0302-unified-cpu-refactor` | `7b708213` | Primary repo (mainline). Keep. |
| `/private/tmp/cyx-f14-a-baseline.21WKkO/source` | detached | `a0f33594` | **STALE / prunable** — directory missing. |
| `/private/tmp/cyx-v030-a06.7ph1b2/source` | `work/v030-g0-g1-contract-review-20261205` | `79cc1e96` | Ephemeral evidence worktree (dir exists). |
| `/private/tmp/cyx-v030-frame.WLrgFU/source` | `work/v0302-resource-contracts-20261205` | `e1a3a639` | Ephemeral evidence worktree (dir exists). |
| `/private/tmp/cyx-v030-merge.695Q2E/source` | `work/v0302-production-closure-20261205` | `c15315df` | Ephemeral evidence worktree (dir exists). |
| `/private/tmp/cyx-v0302-pr224.dgxFs2/source` | `work/v0302-b03-b05-user-dispatch-20261205` | `86ccc4e8` | **STALE / prunable** — gitdir link broken (dir present but admin link invalid). |
| `/Users/robin/CyxiaOS-V0.30-r3-cdcf` | detached | `b06c713e` | Detached review worktree. Confirm intent. |
| `/Users/robin/CyxiaOS-V0.30.2-Code` | `work/v0302-validated-slices-20261204` | `85dd1aed` | V0.30.2 code worktree. Keep while referenced. |
| `/Users/robin/CyxiaOS-V0.30.3-Code` | `work/v0303-chromium-port-foundation` | `04b7abe7` | V0.30.3 chromium worktree (integration topic). Keep until merged. |
| `.qwen/worktrees/agent-01000b8` … `agent-f7b2b50` (10) | `worktree-agent-*` / `l4-spawn-reconcile` | various | Active 10-lane worktrees (§6). Keep while lanes run. |
| `.qwen/worktrees/v0303-app-net-slice1` | `work/v0303-app-net-slice1-01` | `e0504e67` | **App-net SDD worktree — retires after app-net integration.** |

**Stale-worktree cleanup (read-only dry-run already performed):** `git worktree prune --dry-run -v` reports two removable admin entries (`gitdir file points to non-existent location`), corresponding to the two prunable worktrees above.

- **Recommended (REQUIRES EXPLICIT USER APPROVAL, local-mutating — NOT executed):** `git worktree prune` to drop the broken admin links. This removes only worktree metadata, not working directories or branches.
- The app-net SDD worktree (`.qwen/worktrees/v0303-app-net-slice1`) should be removed **after** app-net is integrated into the V0.30.3 mainline (via `git worktree remove`, with approval).
- `/private/tmp/*` worktrees are ephemeral evidence worktrees; they can be pruned/removed once their evidence is no longer needed (with approval).

---

## 8. Branch protection migration checklist (github canonical remote)

**Context:** `github` is the only remote (`origin` removed). The current mainline `work/v0302-unified-cpu-refactor` is **not protected** (read-only GET returned HTTP 404). `work/v0303-unified-integration` exists locally but **not yet on github**. gh CLI 2.89.0 is installed and authenticated as `cyllor` (scopes: `repo`, `workflow`, `read:org`, `gist`).

> **Every remote-mutating command below is marked REQUIRES EXPLICIT USER APPROVAL and was NOT executed.** Read-only GET commands are safe and were used to establish current state.

### Prerequisites (before applying protection)
1. `git fetch github` and re-verify the true mainline tip (§0.2) — **read-only**.
2. Push `work/v0303-unified-integration` to github (done by the integration lane, **with approval**); protection can only target a branch that exists on github.
3. **Rebind CI to the new mainline.** `.github/workflows/v0302-development.yml` is the **only** workflow bound to the mainline branch name:
   - `pull_request.branches: ['work/v0302-unified-cpu-refactor']`
   - `push.branches: ['work/v0302-*']`
   Until these filters include `work/v0303-unified-integration` (and `work/v0303-*`), the required checks will not run on PRs to the new mainline and branch protection would block merges indefinitely. This rebind is a code change owned by the CI lane, not by this document.

### (a) READ current protection — read-only, safe
```bash
# Current mainline (result at inspection: HTTP 404 "Branch not protected")
gh api repos/cyllor/CyxiaOS/branches/work/v0302-unified-cpu-refactor/protection

# New mainline, once it exists on github (expect 404 until protection is applied)
gh api repos/cyllor/CyxiaOS/branches/work/v0303-unified-integration/protection

# If the repo uses rulesets instead of classic protection, also inspect:
gh api repos/cyllor/CyxiaOS/rulesets
```

### (b) APPLY protection to `work/v0303-unified-integration` — **REQUIRES EXPLICIT USER APPROVAL**

Because there is **no existing protection to mirror**, the payload below is a **recommended baseline** (not a copy). Required status checks are the job IDs of `v0302-development.yml` (`host`, `native-builds`, `reference-registers`); **confirm the exact check-run names from a live PR run before enforcing them**, and only enforce after the CI rebind (prerequisite 3) is merged.

```bash
# REQUIRES EXPLICIT USER APPROVAL — remote-mutating (PUT). NOT executed.
gh api --method PUT repos/cyllor/CyxiaOS/branches/work/v0303-unified-integration/protection \
  --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": ["host", "native-builds", "reference-registers"]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 1,
    "dismiss_stale_reviews": true
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "block_creations": false,
  "required_linear_history": false,
  "required_conversation_resolution": true
}
JSON
```

Notes on the baseline:
- `required_linear_history: false` — the repo merges PRs with merge commits (e.g. PR #282 → `531181e1`), so do not require linear history.
- `restrictions: null` — no push allow-list; combined with required PR reviews this blocks direct pushes to the protected mainline.
- Optionally add the `v0303-preparation.yml` check (`documentation-skills-and-auxiliary-models`) to `contexts` if design/docs gating is desired; it is path-triggered, so it only runs when those paths change.

```bash
# OPTIONAL: also protect the old mainline during transition — REQUIRES EXPLICIT USER APPROVAL. NOT executed.
gh api --method PUT repos/cyllor/CyxiaOS/branches/work/v0302-unified-cpu-refactor/protection \
  --input - <<'JSON'
{ "required_status_checks": null, "enforce_admins": true,
  "required_pull_request_reviews": { "required_approving_review_count": 1 },
  "restrictions": null, "allow_force_pushes": false, "allow_deletions": false }
JSON

# VERIFY after applying — read-only, safe
gh api repos/cyllor/CyxiaOS/branches/work/v0303-unified-integration/protection

# REMOVE protection (rollback) — REQUIRES EXPLICIT USER APPROVAL. NOT executed.
gh api --method DELETE repos/cyllor/CyxiaOS/branches/work/v0303-unified-integration/protection
```

---

## 9. Repository workflow (branch naming & merge policy)

- **Topic branches:** `work/v0303-rNN-<slug>` (round-numbered) or `work/<topic>-v0303-<date>` (dated). Push to `github`, then merge into mainline **via Pull Request**.
- **Mainline is protected** (once §8 is applied): direct pushes to the protected mainline are **rejected**; all changes land through PRs with required status checks and review.
- **Current gap:** the mainline is *not yet* protected (§0.3), so direct pushes are not currently rejected. Applying §8 closes this gap.
- **Integration order for V0.30.3:** app-net → chromium → job-control into `work/v0303-unified-integration`; openssh retires as a strict subset of job-control.
- **Retirement discipline:** verify ancestry against the *true* github mainline before deleting any branch; never delete the github default branch (`m1-kernel`) or release-marker branches without explicit confirmation.

---

## 10. Verification commands used (all read-only)

```bash
git branch -a
git worktree list
git worktree prune --dry-run -v
git remote -v
git rev-parse work/v0302-unified-cpu-refactor github/work/v0302-unified-cpu-refactor
git ls-remote github refs/heads/work/v0302-unified-cpu-refactor ...   # true github tips
git merge-base --is-ancestor <branch> work/v0302-unified-cpu-refactor  # per-branch ancestry
git merge-base --is-ancestor 81fcffcc ab662524                        # openssh ⊂ job-control
gh api repos/cyllor/CyxiaOS/branches/work/v0302-unified-cpu-refactor/protection  # → 404 not protected
```

*No branch was deleted, no push was made, and no remote-mutating command was executed in producing this inventory.*