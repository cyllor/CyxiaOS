//! Deterministic overload backpressure arbiter for the CPU0 control plane.
//!
//! WHY this exists: `Cpu0BudgetLedger` (role_budget_v0199) already enforces the
//! hard per-class / per-window caps and latches `ordinary_closed` on overrun,
//! but it does not encode the *design's deterministic drop ORDER* under
//! single-core overload. F11 §2.3 (compute row) fixes CPU0 as the only C core
//! with <=70ms/100ms of control accounting and an 8ms recovery reserve, and
//! mandates the order "固定恢复/控制器→安全建议→运营建议→训练" while forbidding
//! converting a business core to C or making the business hot path wait for a
//! model. F11 §5.3 (budget table, overload row) states the policy verbatim:
//! "先保留确定性控制/关键审计/恢复，再服务安全分析，最后运营 AI 与训练；暂停非必需
//! 分析、报告超限并保持固定单 C". SAD-00 §4.1 fixes 61.5ms mandatory + 8.5ms
//! conditional optional = 70ms and requires "未用可选额度不能挤占恢复" (unused
//! optional quota must never squeeze the recovery reserve).
//!
//! This module is that explicit policy object. It is a *pure predicate* over the
//! ledger's public accounting state; it never reserves, settles, mutates, or
//! blocks. `Admit` means "the backpressure policy permits attempting a reserve";
//! the ledger remains the hard-cap authority at actual reserve time (it can
//! still reject with `Exhausted`, e.g. the 2ms kernel-coordination envelope or
//! the 70ms total gate). The arbiter only ever drops advisory/optional work
//! (Optional, Operations, Security); Recovery / Decision / Coordination are
//! never policy-dropped under total pressure, so deterministic control,
//! critical audit and recovery survive overload.
//!
//! STRUCTURAL INVARIANT — no business-plane entry: the only public entry point
//! is `decide(&Cpu0BudgetLedger, Class, u64)` and `Class` has exactly the six
//! CPU0 *control* variants. There is no business class, no queue, no wait, and
//! no blocking API. The business hot path therefore never waits for a model:
//! overload drops advice/training (Optional/Operations/Security) while the
//! controller (Decision), coordination/audit (Coordination) and recovery
//! (Recovery) remain policy-admitted. See `preserved_classes_never_policy_dropped`.
//!
//! Defense-in-depth note: `CLASS_LIMITS` sums to exactly `LIMIT_NS` (70ms). With
//! every class inside its own limit, `total_spent + requested > LIMIT_NS` is
//! unreachable for a class that still has room, and the real ledger latches
//! `ordinary_closed` on any overrun. Steps 4 (priority drop) and 5 (recovery
//! reserve guard) are therefore conservative layers that bind on overrun /
//! synthetic states or if the class envelopes are ever rebalanced; they are
//! exercised directly through the pure policy in the unit tests.

use super::role_budget_v0199::{CLASS_LIMITS, Class, Cpu0BudgetLedger, LIMIT_NS};

/// Why the backpressure policy refused a control-class request.
///
/// Each variant maps to one documented decision step (see `policy`). The order
/// of evaluation is fixed and deterministic so that overload behaviour is
/// reproducible and auditable (F11 §5.3 overload row).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropReason {
    /// Step 2: ordinary admission is latched closed (`ordinary_closed`); only
    /// `Class::Recovery` may still be admitted. Everything else is refused
    /// until containment ends. F11 §2.3 exhaustion handling.
    WindowClosed,
    /// Step 4: the 70ms window would be exceeded, so advisory work is dropped
    /// in the design's deterministic order — Optional (training/Shadow/Canary/
    /// validation) first, Operations (运营 AI) next, Security (安全分析) last.
    /// Recovery/Decision/Coordination are never dropped with this reason.
    OverloadPriority,
    /// Step 3: the requested class would exceed its own `CLASS_LIMITS` envelope
    /// (checked), or the window total overflowed and cannot be represented.
    /// Fail-closed: the hard ledger cap is mirrored here as a policy refusal.
    ClassExhausted,
    /// Step 5: an Optional request would consume the UNUSED recovery reserve.
    /// SAD-00 §4.1 "未用可选额度不能挤占恢复": optional work is capped at
    /// `LIMIT_NS - (CLASS_LIMITS[Recovery] - spent(Recovery))`.
    RecoveryReserve,
    /// Step 1: a zero-length request is meaningless and rejected before any
    /// other check, regardless of window/class state.
    Invalid,
}

/// The arbiter's verdict for one control-class request.
///
/// `Admit` is permission to *attempt* a reserve, not a guarantee: the ledger
/// still applies its hard caps (total window, class envelope, kernel
/// coordination envelope, per-domain slots) at reserve time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Admit,
    Drop(DropReason),
}

/// The six CPU0 control classes in `Class` discriminant order, used to snapshot
/// the ledger's per-class spend into the fixed `[u64; 6]` layout the pure policy
/// expects. Index `i` always equals `CLASSES[i] as usize` (asserted in tests).
const CLASSES: [Class; 6] = [
    Class::Operations,
    Class::Security,
    Class::Decision,
    Class::Coordination,
    Class::Recovery,
    Class::Optional,
];

/// Stateless deterministic overload arbiter (F11 §2.3 / §5.3, SAD-00 §4.1).
///
/// A unit struct: the policy is a pure function of the ledger's public state,
/// so there is nothing to construct or own. Call `BackpressureArbiter::decide`.
pub struct BackpressureArbiter;

impl BackpressureArbiter {
    /// Decide whether `class` may attempt to reserve `requested_ns` of CPU0
    /// control time given the ledger's current window accounting.
    ///
    /// Reads only public ledger state (`spent`, `total_spent`,
    /// `ordinary_closed`) and delegates to the pure `policy`. An overflowed
    /// window total (`total_spent() == Err`) is conservatively saturated to
    /// `u64::MAX` so the checked gates in `policy` fail closed
    /// (`ClassExhausted`) for any positive request, while a zero request is
    /// still rejected first as `Invalid` — preserving the documented order.
    pub fn decide(ledger: &Cpu0BudgetLedger, class: Class, requested_ns: u64) -> Decision {
        let spent = CLASSES.map(|c| ledger.spent(c));
        let total = ledger.total_spent().unwrap_or(u64::MAX);
        policy(spent, total, ledger.ordinary_closed(), class, requested_ns)
    }
}

/// Pure overload policy (steps 1–5). Factored out so unit tests can drive exact
/// accounting states without ledger gymnastics; `decide` is a thin reader.
///
/// `spent` is the per-class window spend in `Class` discriminant order, `total`
/// the window total (or `u64::MAX` when it overflowed), `ordinary_closed` the
/// containment latch. The decision order is fixed and each step is documented:
///
/// 1. `requested_ns == 0` => `Invalid` (before any other check).
/// 2. `ordinary_closed` => only `Recovery` may pass; all else `WindowClosed`.
///    Recovery is still subject to its own class limit in step 3.
/// 3. Class envelope: `spent[class] + requested > CLASS_LIMITS[class]` (checked)
///    => `ClassExhausted`; an unrepresentable window total => `ClassExhausted`.
/// 4. Total-window pressure: `total + requested > LIMIT_NS` => drop advisory
///    work (`Optional`/`Operations`/`Security`) with `OverloadPriority`;
///    `Recovery`/`Decision`/`Coordination` are NEVER policy-dropped here (they
///    preserve deterministic control / critical audit / recovery). The hard
///    ledger gate still applies at actual reserve time.
/// 5. Optional recovery-reserve guard: even without total pressure, Optional
///    may not consume the unused recovery reserve; require
///    `total + requested <= LIMIT_NS - (CLASS_LIMITS[Recovery] - spent[Recovery])`
///    (saturating the unused reserve so a recovery overrun cannot underflow),
///    else `RecoveryReserve`.
/// 6. Otherwise `Admit`.
fn policy(
    spent: [u64; 6],
    total: u64,
    ordinary_closed: bool,
    class: Class,
    requested_ns: u64,
) -> Decision {
    // Step 1: a zero request is invalid regardless of window/class state.
    if requested_ns == 0 {
        return Decision::Drop(DropReason::Invalid);
    }

    // Step 2: containment closes ordinary admission; recovery alone survives.
    if ordinary_closed && class != Class::Recovery {
        return Decision::Drop(DropReason::WindowClosed);
    }

    // Step 3: the requested class must stay inside its own envelope (checked).
    let idx = class as usize;
    let class_after = match spent[idx].checked_add(requested_ns) {
        Some(v) => v,
        None => return Decision::Drop(DropReason::ClassExhausted),
    };
    if class_after > CLASS_LIMITS[idx] {
        return Decision::Drop(DropReason::ClassExhausted);
    }
    // An overflowed window total cannot be represented; fail closed.
    let total_after = match total.checked_add(requested_ns) {
        Some(v) => v,
        None => return Decision::Drop(DropReason::ClassExhausted),
    };

    // Step 4: deterministic priority drop under total-window pressure. Only
    // advisory work is sacrificed; deterministic control/audit/recovery pass.
    if total_after > LIMIT_NS {
        return match class {
            Class::Optional | Class::Operations | Class::Security => {
                Decision::Drop(DropReason::OverloadPriority)
            }
            Class::Recovery | Class::Decision | Class::Coordination => Decision::Admit,
        };
    }

    // Step 5: optional work must never eat the unused recovery reserve.
    if class == Class::Optional {
        let recovery = Class::Recovery as usize;
        // saturating_sub: a recovery overrun (spent > limit) leaves zero unused
        // reserve rather than underflowing the ceiling.
        let unused_recovery = CLASS_LIMITS[recovery].saturating_sub(spent[recovery]);
        let ceiling = match LIMIT_NS.checked_sub(unused_recovery) {
            Some(c) => c,
            None => return Decision::Drop(DropReason::RecoveryReserve),
        };
        if total_after > ceiling {
            return Decision::Drop(DropReason::RecoveryReserve);
        }
    }

    // Step 6: policy permits attempting the reserve (ledger keeps hard caps).
    Decision::Admit
}

#[cfg(test)]
mod tests {
    use super::super::role_budget_v0199::WINDOW_NS;
    use super::super::role_manifest_v0199::{
        CONTROL_CPU, NativeRole, NativeRoleManifest, PAGE_SIZE, PrivateRegion,
        REQUIRED_ONLINE_MASK, ROLES,
    };
    use super::super::{Error, Identity};
    use super::*;

    const MS: u64 = 1_000_000;

    /// Established manifest pattern (mirrors role_budget_v0199 in-file tests):
    /// a fully valid eight-role inventory so `reserve_role` can drive real
    /// Operations/Security/Decision/Optional spend through the ledger.
    fn manifest() -> NativeRoleManifest {
        NativeRoleManifest {
            online_mask: REQUIRED_ONLINE_MASK,
            members: core::array::from_fn(|i| NativeRole {
                role: ROLES[i],
                actor: Identity {
                    id: i as u64 + 1,
                    generation: 1,
                },
                ttbr0_root: 0x100000 + i as u64 * PAGE_SIZE,
                private_rw: PrivateRegion {
                    base: 0x200000 + i as u64 * 0x10000,
                    bytes: PAGE_SIZE,
                },
                caps: ROLES[i].allowed_caps(),
                control_ns_per_100ms: [
                    30_000_000, 8_000_000, 4_000_000, 3_500_000, 4_000_000, 3_000_000, 4_500_000,
                    3_000_000,
                ][i],
                cpu_mask: 1,
                thread_count: 1,
                endpoint_id: i as u64 + 1,
            }),
            other_protected_pool_bytes: 5 * 1024 * 1024,
            other_control_ns_per_100ms: 10_000_000,
        }
    }

    /// Reserve + settle a role turn for exactly `ns` (no overrun), returning the
    /// advanced clock cursor. Keeps every charge inside window 0.
    fn charge_role(
        q: &mut Cpu0BudgetLedger,
        m: &NativeRoleManifest,
        actor: Identity,
        class: Class,
        domain: u16,
        ns: u64,
        now: u64,
    ) -> u64 {
        let t = q
            .reserve_role(m, actor, CONTROL_CPU, class, domain, ns, now)
            .unwrap();
        let end = now + ns;
        q.settle(CONTROL_CPU, t, ns, end).unwrap();
        end
    }

    /// Reserve + settle a trusted kernel turn (Recovery/Coordination) for exactly
    /// `ns`, returning the advanced clock cursor.
    fn charge_kernel(q: &mut Cpu0BudgetLedger, class: Class, ns: u64, now: u64) -> u64 {
        let t = q.reserve_kernel(CONTROL_CPU, class, ns, now).unwrap();
        let end = now + ns;
        q.settle(CONTROL_CPU, t, ns, end).unwrap();
        end
    }

    // ---- pure policy unit tests (exact states, no ledger) ----

    #[test]
    fn zero_request_is_invalid_before_any_other_check() {
        // Step 1 wins over open/closed, class exhaustion and total overflow.
        assert_eq!(
            policy([0; 6], 0, false, Class::Operations, 0),
            Decision::Drop(DropReason::Invalid)
        );
        assert_eq!(
            policy([0; 6], 0, true, Class::Recovery, 0),
            Decision::Drop(DropReason::Invalid)
        );
        let mut spent = [0u64; 6];
        spent[0] = CLASS_LIMITS[0];
        assert_eq!(
            policy(spent, CLASS_LIMITS[0], false, Class::Operations, 0),
            Decision::Drop(DropReason::Invalid)
        );
        assert_eq!(
            policy([0; 6], u64::MAX, false, Class::Security, 0),
            Decision::Drop(DropReason::Invalid)
        );
    }

    #[test]
    fn closed_window_admits_only_recovery() {
        // Step 2: every non-Recovery class is WindowClosed even on an empty budget.
        for class in CLASSES {
            let d = policy([0; 6], 0, true, class, 1);
            if class == Class::Recovery {
                assert_eq!(d, Decision::Admit);
            } else {
                assert_eq!(d, Decision::Drop(DropReason::WindowClosed));
            }
        }
        // Recovery is still subject to its own class limit (step 3 after step 2).
        let mut spent = [0u64; 6];
        spent[Class::Recovery as usize] = CLASS_LIMITS[Class::Recovery as usize];
        assert_eq!(
            policy(
                spent,
                CLASS_LIMITS[Class::Recovery as usize],
                true,
                Class::Recovery,
                1
            ),
            Decision::Drop(DropReason::ClassExhausted)
        );
        // Recovery under synthetic total pressure is still policy-admitted.
        let spent = [40 * MS, 8 * MS, 7_500_000, 8 * MS, 0, 8_500_000];
        let total: u64 = spent.iter().sum();
        assert_eq!(
            policy(spent, total, true, Class::Recovery, MS),
            Decision::Admit
        );
    }

    #[test]
    fn class_gate_allows_exact_fit_and_drops_overrun() {
        for (i, class) in CLASSES.iter().enumerate() {
            let limit = CLASS_LIMITS[i];
            // Exact fit (spent + requested == limit) is admitted: drop is strict >.
            let mut spent = [0u64; 6];
            spent[i] = limit - 1;
            let total: u64 = spent.iter().sum();
            assert_eq!(policy(spent, total, false, *class, 1), Decision::Admit);
            // One nanosecond over the envelope is ClassExhausted.
            spent[i] = limit;
            let total: u64 = spent.iter().sum();
            assert_eq!(
                policy(spent, total, false, *class, 1),
                Decision::Drop(DropReason::ClassExhausted)
            );
            // Checked class overflow fails closed.
            spent[i] = u64::MAX;
            assert_eq!(
                policy(spent, u64::MAX, false, *class, 1),
                Decision::Drop(DropReason::ClassExhausted)
            );
        }
    }

    #[test]
    fn overflowed_window_total_fails_closed_as_class_exhausted() {
        // total_spent() Err is saturated to u64::MAX by decide(); any positive
        // request overflows the checked total gate => ClassExhausted.
        for class in CLASSES {
            assert_eq!(
                policy([0; 6], u64::MAX, false, class, 1),
                Decision::Drop(DropReason::ClassExhausted)
            );
            // Zero is still Invalid first (step 1 precedes step 3).
            assert_eq!(
                policy([0; 6], u64::MAX, false, class, 0),
                Decision::Drop(DropReason::Invalid)
            );
        }
    }

    #[test]
    fn overload_drops_advisory_but_preserves_deterministic_control() {
        // Step 4 needs total_after > 70ms while the requested class still has
        // room. Because CLASS_LIMITS sums to exactly 70ms, this only arises when
        // another class has overrun its envelope (synthetic here; the real ledger
        // would also latch ordinary_closed). The predicate must still drop in the
        // design order: Optional/Operations/Security sacrificed, control preserved.

        // Optional dropped (Security overrun pushes the window over 70ms).
        let spent = [30 * MS, 12 * MS, 7_500_000, 8 * MS, 8 * MS, 0];
        let total: u64 = spent.iter().sum();
        assert_eq!(
            policy(spent, total, false, Class::Optional, 5 * MS),
            Decision::Drop(DropReason::OverloadPriority)
        );
        // Operations dropped (Security overrun).
        let spent = [0, 20 * MS, 7_500_000, 8 * MS, 8 * MS, 8_500_000];
        let total: u64 = spent.iter().sum();
        assert_eq!(
            policy(spent, total, false, Class::Operations, 18_500_000),
            Decision::Drop(DropReason::OverloadPriority)
        );
        // Security dropped (Operations overrun).
        let spent = [35 * MS, 0, 7_500_000, 8 * MS, 8 * MS, 8_500_000];
        let total: u64 = spent.iter().sum();
        assert_eq!(
            policy(spent, total, false, Class::Security, 3_500_000),
            Decision::Drop(DropReason::OverloadPriority)
        );
        // Recovery / Decision / Coordination are NEVER policy-dropped under the
        // same total pressure (ledger hard gate still applies at reserve time).
        let spent = [40 * MS, 8 * MS, 7_500_000, 8 * MS, 0, 8_500_000];
        let total: u64 = spent.iter().sum();
        assert_eq!(
            policy(spent, total, false, Class::Recovery, MS),
            Decision::Admit
        );
        let spent = [40 * MS, 8 * MS, 0, 8 * MS, 0, 8_500_000];
        let total: u64 = spent.iter().sum();
        assert_eq!(
            policy(spent, total, false, Class::Decision, 6 * MS),
            Decision::Admit
        );
        let spent = [40 * MS, 8 * MS, 7_500_000, 0, 0, 8_500_000];
        let total: u64 = spent.iter().sum();
        assert_eq!(
            policy(spent, total, false, Class::Coordination, 6_500_000),
            Decision::Admit
        );
    }

    #[test]
    fn optional_never_consumes_the_unused_recovery_reserve() {
        // Step 5: ceiling = LIMIT_NS - (8ms - spent[Recovery]). With Recovery
        // unused (spent 0) the ceiling is 62ms. An Operations overrun lets the
        // window total sit between 62ms and 70ms so the guard binds.
        let spent = [35 * MS, 8 * MS, 7_500_000, 8 * MS, 0, 0];
        let total: u64 = spent.iter().sum(); // 58.5ms
        // 58.5 + 5 = 63.5ms > 62ms ceiling, <= 70ms => RecoveryReserve.
        assert_eq!(
            policy(spent, total, false, Class::Optional, 5 * MS),
            Decision::Drop(DropReason::RecoveryReserve)
        );
        // 58.5 + 3.5 = 62ms == ceiling => Admit (guard is strict >).
        assert_eq!(
            policy(spent, total, false, Class::Optional, 3_500_000),
            Decision::Admit
        );
        // The guard is Optional-only: Recovery may use its own reserve even when
        // the total sits above the optional ceiling.
        assert_eq!(
            policy(spent, total, false, Class::Recovery, 5 * MS),
            Decision::Admit
        );
        // A recovery overrun (spent > 8ms) saturates the unused reserve to 0, so
        // the ceiling rises to 70ms and never underflows.
        let spent = [30 * MS, 8 * MS, 7_500_000, 8 * MS, 10 * MS, 0];
        let total: u64 = spent.iter().sum(); // 63.5ms
        assert_eq!(
            policy(spent, total, false, Class::Optional, 6 * MS),
            Decision::Admit
        );
    }

    #[test]
    fn preserved_classes_never_policy_dropped() {
        // STRUCTURAL INVARIANT: there is no business-plane entry. CLASSES is
        // exactly the six control classes, index-aligned with Class discriminants.
        assert_eq!(CLASSES.len(), 6);
        for (i, c) in CLASSES.iter().enumerate() {
            assert_eq!(*c as usize, i);
        }
        // Across a grid of accounting states, Recovery/Decision/Coordination are
        // never dropped with OverloadPriority or RecoveryReserve, and any
        // OverloadPriority drop only ever hits Optional/Operations/Security.
        let states = [
            [0u64; 6],
            CLASS_LIMITS,
            [35 * MS, 8 * MS, 7_500_000, 8 * MS, 8 * MS, 8_500_000],
            [30 * MS, 12 * MS, 7_500_000, 8 * MS, 8 * MS, 0],
        ];
        for spent in states {
            let total: u64 = spent.iter().sum();
            for closed in [false, true] {
                for class in CLASSES {
                    for req in [1u64, MS, 8_500_000] {
                        let d = policy(spent, total, closed, class, req);
                        if matches!(
                            class,
                            Class::Recovery | Class::Decision | Class::Coordination
                        ) {
                            assert!(
                                !matches!(
                                    d,
                                    Decision::Drop(
                                        DropReason::OverloadPriority | DropReason::RecoveryReserve
                                    )
                                ),
                                "preserved class {class:?} policy-dropped: {d:?}"
                            );
                        }
                        if matches!(d, Decision::Drop(DropReason::OverloadPriority)) {
                            assert!(matches!(
                                class,
                                Class::Optional | Class::Operations | Class::Security
                            ));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn decision_order_precedence_is_fixed() {
        // Step 1 before step 2: zero + closed + Recovery => Invalid.
        assert_eq!(
            policy([0; 6], 0, true, Class::Recovery, 0),
            Decision::Drop(DropReason::Invalid)
        );
        // Step 2 before step 3: closed + class-exhausted Operations => WindowClosed.
        let mut spent = [0u64; 6];
        spent[0] = CLASS_LIMITS[0];
        assert_eq!(
            policy(spent, CLASS_LIMITS[0], true, Class::Operations, 1),
            Decision::Drop(DropReason::WindowClosed)
        );
        // Step 2 before the total gate: closed + overflowed total => WindowClosed.
        assert_eq!(
            policy([0; 6], u64::MAX, true, Class::Operations, 1),
            Decision::Drop(DropReason::WindowClosed)
        );
        // Open + class exhausted + overflowed total => ClassExhausted (step 3).
        assert_eq!(
            policy(spent, u64::MAX, false, Class::Operations, 1),
            Decision::Drop(DropReason::ClassExhausted)
        );
        // Recovery exempt from WindowClosed but still bound by its class limit.
        let mut spent = [0u64; 6];
        spent[Class::Recovery as usize] = CLASS_LIMITS[Class::Recovery as usize];
        assert_eq!(
            policy(
                spent,
                CLASS_LIMITS[Class::Recovery as usize],
                true,
                Class::Recovery,
                1
            ),
            Decision::Drop(DropReason::ClassExhausted)
        );
    }

    // ---- integration tests through the real Cpu0BudgetLedger ----

    #[test]
    fn arbiter_admit_is_permission_to_attempt_not_a_hard_cap() {
        let mut q = Cpu0BudgetLedger::new();
        let mut now = 1_000u64;
        // Recovery: exact remaining fit admitted, one ns over refused by both
        // the arbiter and the ledger.
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 4 * MS),
            Decision::Admit
        );
        now = charge_kernel(&mut q, Class::Recovery, 4 * MS, now);
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 4 * MS),
            Decision::Admit
        );
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 4 * MS + 1),
            Decision::Drop(DropReason::ClassExhausted)
        );
        assert_eq!(
            q.reserve_kernel(CONTROL_CPU, Class::Recovery, 4 * MS + 1, now),
            Err(Error::Exhausted)
        );
        // Coordination: class envelope is 8ms but the trusted kernel envelope is
        // only 2ms. The arbiter Admits (class not exhausted) yet the ledger's hard
        // kernel-coordination gate rejects — authority stays with the ledger.
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Coordination, 2 * MS),
            Decision::Admit
        );
        now = charge_kernel(&mut q, Class::Coordination, 2 * MS, now);
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Coordination, 1),
            Decision::Admit
        );
        assert_eq!(
            q.reserve_kernel(CONTROL_CPU, Class::Coordination, 1, now),
            Err(Error::Exhausted)
        );
        // Containment: Coordination becomes WindowClosed, Recovery stays admitted.
        q.close_ordinary();
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Coordination, 1),
            Decision::Drop(DropReason::WindowClosed)
        );
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 4 * MS),
            Decision::Admit
        );
        now = charge_kernel(&mut q, Class::Recovery, 4 * MS, now);
        assert_eq!(q.spent(Class::Recovery), 8 * MS);
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 1),
            Decision::Drop(DropReason::ClassExhausted)
        );
    }

    #[test]
    fn overrun_latches_closed_and_recovery_survives_the_next_window() {
        let mut q = Cpu0BudgetLedger::new();
        // An actual overrun is charged (never clamped) and latches ordinary_closed.
        let t = q
            .reserve_kernel(CONTROL_CPU, Class::Recovery, MS, 1_000)
            .unwrap();
        let s = q.settle(CONTROL_CPU, t, 2 * MS, 2_001_000).unwrap();
        assert!(s.overrun);
        assert!(q.ordinary_closed());
        assert_eq!(q.spent(Class::Recovery), 2 * MS);
        // All advisory/control classes except Recovery are WindowClosed.
        for class in [
            Class::Operations,
            Class::Security,
            Class::Decision,
            Class::Coordination,
            Class::Optional,
        ] {
            assert_eq!(
                BackpressureArbiter::decide(&q, class, 1),
                Decision::Drop(DropReason::WindowClosed)
            );
        }
        // Recovery continues within its own envelope.
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, MS),
            Decision::Admit
        );
        let r = q
            .reserve_kernel(CONTROL_CPU, Class::Recovery, MS, 2_001_000)
            .unwrap();
        q.settle(CONTROL_CPU, r, MS, 3_001_000).unwrap();
        assert_eq!(q.spent(Class::Recovery), 3 * MS);
        // The latch is sticky across aligned windows; recovery quota resets and
        // recovery keeps working while ordinary work stays closed.
        let next = WINDOW_NS + 1_000;
        let t2 = q
            .reserve_kernel(CONTROL_CPU, Class::Recovery, MS, next)
            .unwrap();
        q.settle(CONTROL_CPU, t2, MS, next + MS).unwrap();
        assert_eq!(q.aligned_window(), Some(1));
        assert!(q.ordinary_closed());
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Operations, 1),
            Decision::Drop(DropReason::WindowClosed)
        );
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 7 * MS),
            Decision::Admit
        );
    }

    #[test]
    fn advisory_and_recovery_jointly_conserve_the_window() {
        let m = manifest();
        let ops = m.members[0].actor; // Role::Operations -> Operations | Optional
        let sec = m.members[1].actor; // Role::Security
        let ctl = m.members[2].actor; // DeterministicController -> Decision
        let mut q = Cpu0BudgetLedger::new();
        let mut now = 1_000u64;

        // Optional may use its full 8.5ms conditional surplus ...
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Optional, 8_500_000),
            Decision::Admit
        );
        now = charge_role(&mut q, &m, ops, Class::Optional, 0, 8_500_000, now);
        // ... and that never squeezes the 8ms recovery reserve (SAD-00 §4.1).
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 8 * MS),
            Decision::Admit
        );
        now = charge_kernel(&mut q, Class::Recovery, 4 * MS, now);
        now = charge_role(&mut q, &m, ops, Class::Operations, 1, 2 * MS, now);
        now = charge_role(&mut q, &m, sec, Class::Security, 1, 2 * MS, now);
        now = charge_role(&mut q, &m, ctl, Class::Decision, 1, 500_000, now);
        assert!(!q.ordinary_closed());
        assert_eq!(q.total_spent(), Ok(17 * MS));

        // The controller (Decision) is policy-preserved while the window is open.
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Decision, 500_000),
            Decision::Admit
        );
        // The remaining recovery reserve is still admitted and reservable, so
        // Optional's full use did not consume it.
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 4 * MS),
            Decision::Admit
        );
        now = charge_kernel(&mut q, Class::Recovery, 4 * MS, now);
        assert_eq!(q.spent(Class::Recovery), 8 * MS);
        assert_eq!(q.total_spent(), Ok(21 * MS));

        // Containment latches ordinary admission closed.
        q.close_ordinary();
        for class in [
            Class::Operations,
            Class::Security,
            Class::Decision,
            Class::Coordination,
            Class::Optional,
        ] {
            assert_eq!(
                BackpressureArbiter::decide(&q, class, 1),
                Decision::Drop(DropReason::WindowClosed)
            );
        }
        // Recovery is exempt from WindowClosed; at its own limit it is
        // ClassExhausted, never WindowClosed.
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 1),
            Decision::Drop(DropReason::ClassExhausted)
        );
        // Recovery survives into the next aligned window even while closed.
        let next = WINDOW_NS + 1_000;
        let t = q
            .reserve_kernel(CONTROL_CPU, Class::Recovery, MS, next)
            .unwrap();
        q.settle(CONTROL_CPU, t, MS, next + MS).unwrap();
        assert_eq!(q.aligned_window(), Some(1));
        assert!(q.ordinary_closed());
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Operations, 1),
            Decision::Drop(DropReason::WindowClosed)
        );
        assert_eq!(
            BackpressureArbiter::decide(&q, Class::Recovery, 7 * MS),
            Decision::Admit
        );
    }
}
