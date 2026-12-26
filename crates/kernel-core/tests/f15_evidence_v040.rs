//! Host tests for the candidate-only F15 CandidateRegister /
//! BenchmarkManifest / EvidenceEvaluate pure model (R7.10).
//!
//! These are pure host-model tests: no native/EL1 path, no syscall, no
//! formal TestRegistry entry and no gate is claimed. The candidate register
//! is not connected to the formal TestRegistry; accepted only clears its own
//! local precondition and no formal number is issued.

use cyxia_kernel_core::control_plane::f15_candidate_v040::{
    AcceptanceIdentity, AggregateVerdict, BenchmarkError, BenchmarkId, BenchmarkManifestRegistry,
    BenchmarkSpec, BenchmarkVerdict, CandidateError, CandidateId, CandidateRecord,
    CandidateRegister, CandidateSpec, CandidateState, EvaluationIdentity, Evidence, EvidenceError,
    EvidenceEvaluate, EvidenceOrigin, EvidenceResult, F15_EVIDENCE_MODEL_VERSION, Fingerprint,
    InterfaceBinding, InterfaceBindings, MAX_CANDIDATES, MAX_INTERFACE_BINDINGS, MAX_MANIFESTS,
    MAX_RUNS_PER_SLOT, MAX_SLOTS, ProfileBinding, ProofClass, RegisterOutcome, RunPermit,
    ScopeState, SubmitOutcome, Threshold, Verdict,
};

const CANDIDATE: CandidateId = CandidateId::new(7);
const OTHER_CANDIDATE: CandidateId = CandidateId::new(8);
const BENCHMARK: BenchmarkId = BenchmarkId::new(9);
const GENERATION: u64 = 11;
const RUN: u64 = 100;

fn fp(byte: u8) -> Fingerprint {
    [byte; 32]
}

fn bindings() -> InterfaceBindings {
    let mut bindings = InterfaceBindings::new();
    bindings
        .push(InterfaceBinding::new(1, fp(0x41)))
        .expect("valid interface binding");
    bindings
        .push(InterfaceBinding::new(2, fp(0x42)))
        .expect("valid interface binding");
    bindings
}

fn candidate_spec(id: CandidateId) -> CandidateSpec {
    CandidateSpec {
        id,
        tree: fp(0x10),
        commit: fp(0x11),
        source_digest: fp(0x12),
        toolchain: fp(0x13),
        config: fp(0x14),
        profile: ProfileBinding::new(1, 1, 1),
        semantic_revision: 3,
        acceptance: AcceptanceIdentity::new(0x0f15, fp(0x15)),
        bindings: bindings(),
    }
}

fn candidate_record() -> CandidateRecord {
    let mut register = CandidateRegister::new();
    assert_eq!(
        register.register(candidate_spec(CANDIDATE)),
        Ok(RegisterOutcome::Inserted)
    );
    *register.record(CANDIDATE).expect("registered candidate")
}

fn benchmark_spec(candidate: &CandidateRecord) -> BenchmarkSpec {
    BenchmarkSpec {
        id: BENCHMARK,
        candidate: candidate.id(),
        candidate_digest: candidate.digest(),
        tree: candidate.tree(),
        profile: 2,
        environment: fp(0x21),
        workload: fp(0x22),
        baseline: fp(0x23),
        experiment: fp(0x24),
        seed: 0x55aa,
        samples: 100,
        warmup: 5,
        threshold: Some(Threshold::AtMost(1_000)),
    }
}

fn run_permit(candidate: &CandidateRecord) -> RunPermit {
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).expect("valid generation");
    assert_eq!(
        manifests.register(benchmark_spec(candidate), candidate),
        Ok(RegisterOutcome::Inserted)
    );
    manifests.begin_run(BENCHMARK).expect("registered manifest")
}

fn identity(candidate: &CandidateRecord, permit: &RunPermit) -> EvaluationIdentity {
    EvaluationIdentity::bind(candidate, permit, ProofClass::RuntimeQemu, fp(0x31))
        .expect("bound evaluation identity")
}

fn evidence(
    identity: EvaluationIdentity,
    slot: u16,
    run_id: u64,
    result: EvidenceResult,
) -> Evidence {
    Evidence::new(identity, slot, run_id, EvidenceOrigin::Original, result)
}

fn observed_evaluator(identity: EvaluationIdentity, slots: &[u16]) -> EvidenceEvaluate {
    let mut evaluate = EvidenceEvaluate::new(identity);
    for &slot in slots {
        evaluate
            .add_slot(slot, ScopeState::InScopeObserved)
            .expect("slot fits the model bound");
    }
    evaluate
}

#[test]
fn candidate_registers_full_identity_and_requires_explicit_acceptance() {
    assert_eq!(F15_EVIDENCE_MODEL_VERSION, 1);
    let mut register = CandidateRegister::new();
    assert!(register.is_empty());
    let spec = candidate_spec(CANDIDATE);
    assert_eq!(register.register(spec), Ok(RegisterOutcome::Inserted));
    assert_eq!(register.len(), 1);

    let record = *register.record(CANDIDATE).expect("registered record");
    assert_eq!(record.id(), CANDIDATE);
    assert_eq!(record.tree(), spec.tree);
    assert_eq!(record.commit(), spec.commit);
    assert_eq!(record.source_digest(), spec.source_digest);
    assert_eq!(record.toolchain(), spec.toolchain);
    assert_eq!(record.config(), spec.config);
    assert_eq!(record.profile(), spec.profile);
    assert_eq!(record.semantic_revision(), spec.semantic_revision);
    assert_eq!(record.acceptance(), spec.acceptance);
    assert_eq!(record.bindings(), &spec.bindings);
    assert_ne!(record.digest(), [0u8; 32]);

    assert_eq!(register.state(CANDIDATE), Some(CandidateState::Pending));
    assert_eq!(register.formal_registry_eligible(CANDIDATE), Ok(false));
    assert_eq!(register.accept(CANDIDATE), Ok(()));
    assert_eq!(register.state(CANDIDATE), Some(CandidateState::Accepted));
    assert_eq!(register.formal_registry_eligible(CANDIDATE), Ok(true));
    assert_eq!(register.accept(CANDIDATE), Ok(()));

    // An idempotent re-registration does not reset acceptance, and the
    // accepted candidate still has no formal TestRegistry number (this
    // register is not the formal registry).
    assert_eq!(register.register(spec), Ok(RegisterOutcome::Unchanged));
    assert_eq!(register.state(CANDIDATE), Some(CandidateState::Accepted));
    assert_eq!(register.formal_registry_eligible(CANDIDATE), Ok(true));
}

#[test]
fn candidate_duplicate_is_idempotent_only_for_the_same_digest() {
    let mut register = CandidateRegister::new();
    let spec = candidate_spec(CANDIDATE);
    assert_eq!(register.register(spec), Ok(RegisterOutcome::Inserted));
    let digest = register.record(CANDIDATE).unwrap().digest();
    assert_eq!(register.register(spec), Ok(RegisterOutcome::Unchanged));
    assert_eq!(register.len(), 1);
    assert_eq!(register.record(CANDIDATE).unwrap().digest(), digest);

    let mut changed_profile = spec;
    changed_profile.profile = ProfileBinding::new(2, 1, 1);
    assert_eq!(
        register.register(changed_profile),
        Err(CandidateError::Conflict)
    );

    let mut changed_tree = spec;
    changed_tree.tree = fp(0x99);
    assert_eq!(
        register.register(changed_tree),
        Err(CandidateError::Conflict)
    );

    let mut changed_source = spec;
    changed_source.source_digest = fp(0x98);
    assert_eq!(
        register.register(changed_source),
        Err(CandidateError::Conflict)
    );

    let mut changed_bindings = spec;
    let mut one_binding = InterfaceBindings::new();
    one_binding
        .push(InterfaceBinding::new(1, fp(0x91)))
        .unwrap();
    changed_bindings.bindings = one_binding;
    assert_eq!(
        register.register(changed_bindings),
        Err(CandidateError::Conflict)
    );

    assert_eq!(register.len(), 1);
    assert_eq!(register.record(CANDIDATE).unwrap().digest(), digest);
}

#[test]
fn candidate_rejects_incomplete_identity_and_bad_bindings() {
    let mut register = CandidateRegister::new();

    let mut empty = candidate_spec(CANDIDATE);
    empty.bindings = InterfaceBindings::new();
    assert_eq!(
        register.register(empty),
        Err(CandidateError::InvalidBinding)
    );

    let mut zero_tree = candidate_spec(CANDIDATE);
    zero_tree.tree = [0; 32];
    assert_eq!(register.register(zero_tree), Err(CandidateError::Invalid));

    let mut zero_profile = candidate_spec(CANDIDATE);
    zero_profile.profile = ProfileBinding::new(0, 1, 1);
    assert_eq!(
        register.register(zero_profile),
        Err(CandidateError::Invalid)
    );

    let mut zero_acceptance = candidate_spec(CANDIDATE);
    zero_acceptance.acceptance = AcceptanceIdentity::new(0, fp(0x15));
    assert_eq!(
        register.register(zero_acceptance),
        Err(CandidateError::Invalid)
    );

    let mut zero_revision = candidate_spec(CANDIDATE);
    zero_revision.semantic_revision = 0;
    assert_eq!(
        register.register(zero_revision),
        Err(CandidateError::Invalid)
    );

    assert!(register.is_empty());
    assert_eq!(register.accept(CANDIDATE), Err(CandidateError::Unknown));
    assert_eq!(
        register.formal_registry_eligible(CANDIDATE),
        Err(CandidateError::Unknown)
    );

    let mut bindings = InterfaceBindings::new();
    assert_eq!(
        bindings.push(InterfaceBinding::new(0, fp(1))),
        Err(CandidateError::InvalidBinding)
    );
    assert_eq!(
        bindings.push(InterfaceBinding::new(1, [0; 32])),
        Err(CandidateError::InvalidBinding)
    );
    assert_eq!(bindings.push(InterfaceBinding::new(1, fp(1))), Ok(()));
    assert_eq!(
        bindings.push(InterfaceBinding::new(1, fp(2))),
        Err(CandidateError::InvalidBinding)
    );
    for interface in 2..=MAX_INTERFACE_BINDINGS as u16 {
        assert_eq!(
            bindings.push(InterfaceBinding::new(interface, fp(interface as u8))),
            Ok(())
        );
    }
    assert_eq!(
        bindings.push(InterfaceBinding::new(9, fp(9))),
        Err(CandidateError::Capacity)
    );
    assert_eq!(bindings.len(), MAX_INTERFACE_BINDINGS);
}

#[test]
fn candidate_capacity_is_a_model_bound_and_duplicate_does_not_consume_it() {
    let mut register = CandidateRegister::new();
    for id in 1..=MAX_CANDIDATES as u32 {
        assert_eq!(
            register.register(candidate_spec(CandidateId::new(id))),
            Ok(RegisterOutcome::Inserted)
        );
    }
    assert_eq!(register.len(), MAX_CANDIDATES);
    assert_eq!(
        register.register(candidate_spec(CandidateId::new(MAX_CANDIDATES as u32 + 1))),
        Err(CandidateError::Capacity)
    );
    assert_eq!(
        register.register(candidate_spec(CandidateId::new(1))),
        Ok(RegisterOutcome::Unchanged)
    );
}

#[test]
fn manifest_must_be_registered_and_bound_to_a_candidate_before_run() {
    let candidate = candidate_record();
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).unwrap();
    assert!(manifests.is_empty());
    assert_eq!(manifests.begin_run(BENCHMARK), Err(BenchmarkError::Unknown));

    let spec = benchmark_spec(&candidate);
    assert_eq!(
        manifests.register(spec, &candidate),
        Ok(RegisterOutcome::Inserted)
    );
    assert_eq!(manifests.len(), 1);
    let manifest = *manifests.manifest(BENCHMARK).expect("current manifest");
    assert_eq!(manifest.id(), BENCHMARK);
    assert_eq!(manifest.candidate(), candidate.id());
    assert_eq!(manifest.candidate_digest(), candidate.digest());
    assert_eq!(manifest.tree(), candidate.tree());
    assert_eq!(manifest.profile(), spec.profile);
    assert_eq!(manifest.environment(), spec.environment);
    assert_eq!(manifest.workload(), spec.workload);
    assert_eq!(manifest.baseline(), spec.baseline);
    assert_eq!(manifest.experiment(), spec.experiment);
    assert_eq!(manifest.seed(), spec.seed);
    assert_eq!(manifest.samples(), spec.samples);
    assert_eq!(manifest.warmup(), spec.warmup);
    assert_eq!(manifest.threshold(), spec.threshold);
    assert_eq!(manifest.generation(), GENERATION);
    assert!(!manifest.observation_only());

    let permit = manifests.begin_run(BENCHMARK).expect("registered manifest");
    assert_eq!(permit.benchmark(), BENCHMARK);
    assert_eq!(permit.manifest_digest(), manifest.digest());
    assert_eq!(permit.candidate(), candidate.id());
    assert_eq!(permit.candidate_digest(), candidate.digest());
    assert_eq!(permit.tree(), candidate.tree());
    assert_eq!(permit.generation(), GENERATION);
    assert_eq!(permit.threshold(), spec.threshold);
    assert!(!permit.observation_only());
}

#[test]
fn manifest_requires_profile_environment_samples_and_identity_bindings() {
    let candidate = candidate_record();
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).unwrap();
    let good = benchmark_spec(&candidate);

    let mut missing_profile = good;
    missing_profile.profile = 0;
    assert_eq!(
        manifests.register(missing_profile, &candidate),
        Err(BenchmarkError::Invalid)
    );

    let mut missing_environment = good;
    missing_environment.environment = [0; 32];
    assert_eq!(
        manifests.register(missing_environment, &candidate),
        Err(BenchmarkError::Invalid)
    );

    let mut missing_workload = good;
    missing_workload.workload = [0; 32];
    assert_eq!(
        manifests.register(missing_workload, &candidate),
        Err(BenchmarkError::Invalid)
    );

    let mut zero_samples = good;
    zero_samples.samples = 0;
    assert_eq!(
        manifests.register(zero_samples, &candidate),
        Err(BenchmarkError::Invalid)
    );

    let mut wrong_digest = good;
    wrong_digest.candidate_digest = fp(0xee);
    assert_eq!(
        manifests.register(wrong_digest, &candidate),
        Err(BenchmarkError::IdentityMismatch)
    );

    let mut wrong_tree = good;
    wrong_tree.tree = fp(0xee);
    assert_eq!(
        manifests.register(wrong_tree, &candidate),
        Err(BenchmarkError::IdentityMismatch)
    );

    let mut wrong_candidate = good;
    wrong_candidate.candidate = OTHER_CANDIDATE;
    assert_eq!(
        manifests.register(wrong_candidate, &candidate),
        Err(BenchmarkError::IdentityMismatch)
    );

    assert!(manifests.is_empty());
    assert!(matches!(
        BenchmarkManifestRegistry::new(0),
        Err(BenchmarkError::Invalid)
    ));
}

#[test]
fn manifest_duplicate_is_idempotent_but_changing_the_threshold_conflicts() {
    let candidate = candidate_record();
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).unwrap();
    let spec = benchmark_spec(&candidate);
    assert_eq!(
        manifests.register(spec, &candidate),
        Ok(RegisterOutcome::Inserted)
    );
    let digest = manifests.manifest(BENCHMARK).unwrap().digest();
    assert_eq!(
        manifests.register(spec, &candidate),
        Ok(RegisterOutcome::Unchanged)
    );
    assert_eq!(manifests.len(), 1);

    let mut changed_threshold = spec;
    changed_threshold.threshold = Some(Threshold::AtMost(999));
    assert_eq!(
        manifests.register(changed_threshold, &candidate),
        Err(BenchmarkError::Conflict)
    );

    let mut removed_threshold = spec;
    removed_threshold.threshold = None;
    assert_eq!(
        manifests.register(removed_threshold, &candidate),
        Err(BenchmarkError::Conflict)
    );

    assert_eq!(manifests.manifest(BENCHMARK).unwrap().digest(), digest);
    assert_eq!(
        manifests.manifest(BENCHMARK).unwrap().threshold(),
        spec.threshold
    );
    assert_eq!(manifests.len(), 1);
}

#[test]
fn manifest_without_bound_threshold_is_observation_only_and_cannot_pass() {
    let candidate = candidate_record();
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).unwrap();
    let mut spec = benchmark_spec(&candidate);
    spec.threshold = None;
    assert_eq!(
        manifests.register(spec, &candidate),
        Ok(RegisterOutcome::Inserted)
    );
    let manifest = *manifests.manifest(BENCHMARK).unwrap();
    assert!(manifest.observation_only());
    assert_eq!(manifest.judge(Some(42)), BenchmarkVerdict::ObservationOnly);
    assert_eq!(manifest.judge(None), BenchmarkVerdict::ObservationOnly);
    assert_ne!(manifest.judge(Some(42)), BenchmarkVerdict::Pass);
    let permit = manifests.begin_run(BENCHMARK).unwrap();
    assert!(permit.observation_only());
    assert_eq!(permit.threshold(), None);
}

#[test]
fn bound_threshold_judge_requires_a_measurement_and_only_then_passes() {
    assert!(Threshold::AtLeast(100).holds(100));
    assert!(!Threshold::AtLeast(100).holds(99));
    assert!(Threshold::AtMost(100).holds(100));
    assert!(!Threshold::AtMost(100).holds(101));

    let candidate = candidate_record();
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).unwrap();
    let mut spec = benchmark_spec(&candidate);
    spec.threshold = Some(Threshold::AtMost(100));
    manifests.register(spec, &candidate).unwrap();
    let manifest = *manifests.manifest(BENCHMARK).unwrap();
    assert_eq!(manifest.judge(None), BenchmarkVerdict::NotRun);
    assert_eq!(manifest.judge(Some(100)), BenchmarkVerdict::Pass);
    assert_eq!(manifest.judge(Some(101)), BenchmarkVerdict::Fail);
    assert_eq!(spec.threshold, Some(Threshold::AtMost(100)));
}

#[test]
fn generation_advance_makes_old_manifests_stale_and_needs_new_registration() {
    let candidate = candidate_record();
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).unwrap();
    let spec = benchmark_spec(&candidate);
    manifests.register(spec, &candidate).unwrap();
    let first = manifests.begin_run(BENCHMARK).unwrap();
    assert_eq!(first.generation(), GENERATION);
    assert!(manifests.manifest(BENCHMARK).is_some());

    assert_eq!(
        manifests.advance_generation(GENERATION),
        Err(BenchmarkError::Stale)
    );
    assert_eq!(
        manifests.advance_generation(GENERATION - 1),
        Err(BenchmarkError::Stale)
    );
    manifests.advance_generation(GENERATION + 1).unwrap();
    assert_eq!(manifests.begin_run(BENCHMARK), Err(BenchmarkError::Stale));
    assert!(manifests.manifest(BENCHMARK).is_none());
    assert!(manifests.manifest_at(BENCHMARK, GENERATION).is_some());

    // A new generation is a new frozen plan, not a threshold edit.
    assert_eq!(
        manifests.register(spec, &candidate),
        Ok(RegisterOutcome::Inserted)
    );
    let second = manifests.begin_run(BENCHMARK).unwrap();
    assert_eq!(second.generation(), GENERATION + 1);
    assert_ne!(second.manifest_digest(), first.manifest_digest());
    assert!(manifests.manifest_at(BENCHMARK, GENERATION + 1).is_some());
    assert!(manifests.manifest_at(BENCHMARK, GENERATION).is_some());
}

#[test]
fn manifest_capacity_is_bounded() {
    let candidate = candidate_record();
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).unwrap();
    for id in 1..=MAX_MANIFESTS as u32 {
        let mut spec = benchmark_spec(&candidate);
        spec.id = BenchmarkId::new(id);
        assert_eq!(
            manifests.register(spec, &candidate),
            Ok(RegisterOutcome::Inserted)
        );
    }
    let mut extra = benchmark_spec(&candidate);
    extra.id = BenchmarkId::new(MAX_MANIFESTS as u32 + 1);
    assert_eq!(
        manifests.register(extra, &candidate),
        Err(BenchmarkError::Capacity)
    );
    let mut first = benchmark_spec(&candidate);
    first.id = BenchmarkId::new(1);
    assert_eq!(
        manifests.register(first, &candidate),
        Ok(RegisterOutcome::Unchanged)
    );
}

#[test]
fn missing_slot_is_not_run_and_a_pass_does_not_mask_it() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1, 2]);
    assert_eq!(evaluate.verdict(1), Some(Verdict::NotRun));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);

    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN, EvidenceResult::Holds)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));
    assert_eq!(evaluate.verdict(2), Some(Verdict::NotRun));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);

    // A reliable failure in the other slot is FAIL, never masked by the pass.
    assert_eq!(
        evaluate.submit(evidence(id, 2, RUN, EvidenceResult::Violates)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(2), Some(Verdict::Fail));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::Fail);
}

#[test]
fn malformed_belonging_evidence_is_fail_and_not_masked_by_pass() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1, 2]);
    evaluate
        .submit(evidence(id, 1, RUN, EvidenceResult::Holds))
        .unwrap();
    evaluate
        .submit(evidence(id, 2, RUN, EvidenceResult::Malformed))
        .unwrap();
    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));
    assert_eq!(evaluate.verdict(2), Some(Verdict::Fail));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::Fail);
}

#[test]
fn reliable_fail_is_sticky_and_a_retry_cannot_overwrite_it() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1]);
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN, EvidenceResult::Violates)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Fail));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::Fail);

    // A later run cannot replace the sealed reliable FAIL.
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN + 1, EvidenceResult::Holds)),
        Err(EvidenceError::FailureSealed)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Fail));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::Fail);

    // The exact same failing record is an idempotent duplicate.
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN, EvidenceResult::Violates)),
        Ok(SubmitOutcome::Unchanged)
    );

    // A different result even on the original run id is also refused.
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN, EvidenceResult::Malformed)),
        Err(EvidenceError::FailureSealed)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Fail));
}

#[test]
fn unknown_unsupported_and_undecided_evidence_never_pass() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    for (offset, result) in [
        EvidenceResult::Undecided,
        EvidenceResult::Unknown,
        EvidenceResult::Unsupported,
    ]
    .into_iter()
    .enumerate()
    {
        let mut evaluate = observed_evaluator(id, &[1]);
        assert_eq!(
            evaluate.submit(evidence(id, 1, RUN + offset as u64, result)),
            Ok(SubmitOutcome::Recorded)
        );
        assert_eq!(evaluate.verdict(1), Some(Verdict::NotRun));
        assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);
    }
}

#[test]
fn checker_crash_and_runner_lost_are_not_decisive_and_never_erase_a_pass() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1]);
    evaluate
        .submit(evidence(id, 1, RUN, EvidenceResult::Holds))
        .unwrap();
    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));

    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN + 1, EvidenceResult::CheckerCrash)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::Pass);

    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN + 2, EvidenceResult::RunnerLost)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));

    // Without any reliable pass, a crash/lost observation is NOT_RUN only.
    for (offset, result) in [EvidenceResult::CheckerCrash, EvidenceResult::RunnerLost]
        .into_iter()
        .enumerate()
    {
        let mut none = observed_evaluator(id, &[1]);
        assert_eq!(
            none.submit(evidence(id, 1, RUN + offset as u64, result)),
            Ok(SubmitOutcome::Recorded)
        );
        assert_eq!(none.verdict(1), Some(Verdict::NotRun));
        assert_eq!(none.aggregate(), AggregateVerdict::NotRun);
    }
}

#[test]
fn unknown_unsupported_and_undecided_cannot_erase_a_reliable_pass() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1]);
    evaluate
        .submit(evidence(id, 1, RUN, EvidenceResult::Holds))
        .unwrap();
    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));

    for (offset, result) in [
        EvidenceResult::Unknown,
        EvidenceResult::Unsupported,
        EvidenceResult::Undecided,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            evaluate.submit(evidence(id, 1, RUN + 1 + offset as u64, result)),
            Ok(SubmitOutcome::Recorded)
        );
        assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));
        assert_eq!(evaluate.aggregate(), AggregateVerdict::Pass);
    }

    // A new reliable violation still becomes the sticky FAIL.
    let mut failed = observed_evaluator(id, &[1]);
    failed
        .submit(evidence(id, 1, RUN, EvidenceResult::Holds))
        .unwrap();
    assert_eq!(
        failed.submit(evidence(id, 1, RUN + 1, EvidenceResult::Violates)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(failed.verdict(1), Some(Verdict::Fail));
    assert_eq!(failed.aggregate(), AggregateVerdict::Fail);
}

#[test]
fn known_belonging_identity_contradiction_is_fail_but_a_summary_is_not() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1]);
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN, EvidenceResult::ContradictsIdentity)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Fail));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::Fail);
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN + 1, EvidenceResult::Holds)),
        Err(EvidenceError::FailureSealed)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Fail));

    // A tool summary is not the original artifact, so even a contradicting
    // summary is non-decisive and cannot seal or yield FAIL.
    let mut summary = observed_evaluator(id, &[1]);
    let first = Evidence::new(
        id,
        1,
        RUN,
        EvidenceOrigin::ToolSummary,
        EvidenceResult::ContradictsIdentity,
    );
    assert_eq!(summary.submit(first), Ok(SubmitOutcome::Recorded));
    assert_eq!(summary.verdict(1), Some(Verdict::NotRun));
    assert_eq!(summary.aggregate(), AggregateVerdict::NotRun);
    assert_eq!(
        summary.submit(evidence(id, 1, RUN + 1, EvidenceResult::Holds)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(summary.verdict(1), Some(Verdict::Pass));
}

#[test]
fn per_slot_evidence_history_capacity_is_bounded() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1]);
    for offset in 0..MAX_RUNS_PER_SLOT {
        assert_eq!(
            evaluate.submit(evidence(
                id,
                1,
                RUN + offset as u64,
                EvidenceResult::Undecided
            )),
            Ok(SubmitOutcome::Recorded)
        );
    }
    assert_eq!(
        evaluate.submit(evidence(
            id,
            1,
            RUN + MAX_RUNS_PER_SLOT as u64,
            EvidenceResult::Holds
        )),
        Err(EvidenceError::Capacity)
    );

    // Duplicate/conflict lookup still runs before the capacity refusal.
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN, EvidenceResult::Undecided)),
        Ok(SubmitOutcome::Unchanged)
    );
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN, EvidenceResult::Holds)),
        Err(EvidenceError::Conflict)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::NotRun));
}

#[test]
fn scope_true_with_missing_mandatory_probe_is_not_measurable() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = EvidenceEvaluate::new(id);
    evaluate
        .add_slot(1, ScopeState::InScopeProbeMissing)
        .unwrap();
    assert_eq!(evaluate.verdict(1), Some(Verdict::NotMeasurable));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);

    // A "holds" observation cannot turn a missing probe into PASS.
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN, EvidenceResult::Holds)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::NotMeasurable));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);

    // A pass in a sibling slot does not mask the missing probe either.
    evaluate.add_slot(2, ScopeState::InScopeObserved).unwrap();
    assert_eq!(
        evaluate.submit(evidence(id, 2, RUN, EvidenceResult::Holds)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(2), Some(Verdict::Pass));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);

    // A reliable fail is still FAIL even with the probe missing.
    assert_eq!(
        evaluate.submit(evidence(id, 1, RUN + 1, EvidenceResult::Violates)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Fail));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::Fail);
}

#[test]
fn not_applicable_slots_are_excluded_but_unknown_scope_blocks() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);

    let mut only_not_applicable = EvidenceEvaluate::new(id);
    only_not_applicable
        .add_slot(1, ScopeState::NotApplicable)
        .unwrap();
    assert_eq!(only_not_applicable.verdict(1), Some(Verdict::NotRun));
    assert_eq!(only_not_applicable.aggregate(), AggregateVerdict::NotRun);

    let mut mixed = EvidenceEvaluate::new(id);
    mixed.add_slot(1, ScopeState::NotApplicable).unwrap();
    mixed.add_slot(2, ScopeState::InScopeObserved).unwrap();
    mixed
        .submit(evidence(id, 2, RUN, EvidenceResult::Holds))
        .unwrap();
    assert_eq!(mixed.verdict(1), Some(Verdict::NotRun));
    assert_eq!(mixed.verdict(2), Some(Verdict::Pass));
    assert_eq!(mixed.aggregate(), AggregateVerdict::Pass);

    let mut unknown = EvidenceEvaluate::new(id);
    unknown.add_slot(1, ScopeState::Unknown).unwrap();
    unknown
        .submit(evidence(id, 1, RUN, EvidenceResult::Holds))
        .unwrap();
    assert_eq!(unknown.verdict(1), Some(Verdict::NotRun));
    assert_eq!(unknown.aggregate(), AggregateVerdict::NotRun);
}

#[test]
fn evidence_from_another_tree_is_unbound_and_cannot_be_spliced() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);

    let mut other_register = CandidateRegister::new();
    let mut other_spec = candidate_spec(OTHER_CANDIDATE);
    other_spec.tree = fp(0xee);
    other_register.register(other_spec).unwrap();
    let other = *other_register.record(OTHER_CANDIDATE).unwrap();
    assert_ne!(other.tree(), candidate.tree());
    assert_ne!(other.digest(), candidate.digest());

    let mut evaluate = observed_evaluator(id, &[1, 2]);
    evaluate
        .submit(evidence(id, 1, RUN, EvidenceResult::Holds))
        .unwrap();

    // Evidence bound to another candidate/tree is not this identity.
    let mut foreign = id;
    foreign.candidate = other.id();
    foreign.candidate_digest = other.digest();
    foreign.tree = other.tree();
    assert_eq!(
        evaluate.submit(evidence(foreign, 2, RUN, EvidenceResult::Holds)),
        Err(EvidenceError::Unbound)
    );

    // Even a lone wrong tree (or candidate digest) cannot be spliced in.
    let mut wrong_tree = id;
    wrong_tree.tree = fp(0xcc);
    assert_eq!(
        evaluate.submit(evidence(wrong_tree, 2, RUN, EvidenceResult::Holds)),
        Err(EvidenceError::Unbound)
    );
    let mut wrong_digest = id;
    wrong_digest.candidate_digest = fp(0xcd);
    assert_eq!(
        evaluate.submit(evidence(wrong_digest, 2, RUN, EvidenceResult::Holds)),
        Err(EvidenceError::Unbound)
    );

    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));
    assert_eq!(evaluate.verdict(2), Some(Verdict::NotRun));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);
}

#[test]
fn evidence_generation_proof_class_and_judge_are_bound() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1]);

    let mut stale = id;
    stale.generation = GENERATION + 1;
    assert_eq!(
        evaluate.submit(evidence(stale, 1, RUN, EvidenceResult::Holds)),
        Err(EvidenceError::Stale)
    );

    let mut wrong_proof_class = id;
    wrong_proof_class.proof_class = ProofClass::ModelCheck;
    assert_eq!(
        evaluate.submit(evidence(wrong_proof_class, 1, RUN, EvidenceResult::Holds)),
        Err(EvidenceError::Unbound)
    );

    let mut wrong_judge = id;
    wrong_judge.judge = fp(0xfe);
    assert_eq!(
        evaluate.submit(evidence(wrong_judge, 1, RUN, EvidenceResult::Holds)),
        Err(EvidenceError::Unbound)
    );

    let mut wrong_manifest_digest = id;
    wrong_manifest_digest.manifest_digest = fp(0xfd);
    assert_eq!(
        evaluate.submit(evidence(
            wrong_manifest_digest,
            1,
            RUN,
            EvidenceResult::Holds
        )),
        Err(EvidenceError::Unbound)
    );

    assert_eq!(evaluate.verdict(1), Some(Verdict::NotRun));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);
}

#[test]
fn a_tool_summary_is_not_the_original_artifact_and_never_passes() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1]);

    let summary = Evidence::new(
        id,
        1,
        RUN,
        EvidenceOrigin::ToolSummary,
        EvidenceResult::Holds,
    );
    assert_eq!(evaluate.submit(summary), Ok(SubmitOutcome::Recorded));
    assert_eq!(evaluate.verdict(1), Some(Verdict::NotRun));
    assert_eq!(evaluate.aggregate(), AggregateVerdict::NotRun);

    // A summary violation is not a reliable FAIL either; a later original
    // holding observation can still pass this single-slot evaluation.
    let mut second = observed_evaluator(id, &[1]);
    let summary_violation = Evidence::new(
        id,
        1,
        RUN,
        EvidenceOrigin::ToolSummary,
        EvidenceResult::Violates,
    );
    assert_eq!(
        second.submit(summary_violation),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(second.verdict(1), Some(Verdict::NotRun));
    assert_eq!(
        second.submit(evidence(id, 1, RUN + 1, EvidenceResult::Holds)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(second.verdict(1), Some(Verdict::Pass));
}

#[test]
fn same_run_resubmission_is_idempotent_and_a_changed_result_conflicts() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = observed_evaluator(id, &[1]);

    assert_eq!(
        evaluate.submit(evidence(id, 1, 5, EvidenceResult::Holds)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(
        evaluate.submit(evidence(id, 1, 5, EvidenceResult::Holds)),
        Ok(SubmitOutcome::Unchanged)
    );
    assert_eq!(
        evaluate.submit(evidence(id, 1, 5, EvidenceResult::Unknown)),
        Err(EvidenceError::Conflict)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));

    assert_eq!(
        evaluate.submit(evidence(id, 1, 6, EvidenceResult::Holds)),
        Ok(SubmitOutcome::Recorded)
    );
    assert_eq!(evaluate.verdict(1), Some(Verdict::Pass));
}

#[test]
fn evidence_slot_capacity_and_duplicate_slot_are_checked() {
    let candidate = candidate_record();
    let permit = run_permit(&candidate);
    let id = identity(&candidate, &permit);
    let mut evaluate = EvidenceEvaluate::new(id);
    for slot in 1..=MAX_SLOTS as u16 {
        evaluate
            .add_slot(slot, ScopeState::InScopeObserved)
            .unwrap();
    }
    assert_eq!(
        evaluate.add_slot(MAX_SLOTS as u16 + 1, ScopeState::InScopeObserved),
        Err(EvidenceError::Capacity)
    );
    assert_eq!(evaluate.add_slot(1, ScopeState::InScopeObserved), Ok(()));
    assert_eq!(
        evaluate.add_slot(1, ScopeState::Unknown),
        Err(EvidenceError::Conflict)
    );
    assert_eq!(
        evaluate.add_slot(0, ScopeState::InScopeObserved),
        Err(EvidenceError::InvalidSlot)
    );
    assert_eq!(
        evaluate.submit(evidence(id, 99, RUN, EvidenceResult::Holds)),
        Err(EvidenceError::UnknownSlot)
    );
    assert_eq!(
        evaluate.submit(evidence(id, 1, 0, EvidenceResult::Holds)),
        Err(EvidenceError::InvalidRun)
    );
    assert_eq!(evaluate.slot_count(), MAX_SLOTS);
}

#[test]
fn one_candidate_manifest_and_evidence_pass_without_a_formal_registry_number() {
    let mut candidates = CandidateRegister::new();
    let spec = candidate_spec(CANDIDATE);
    candidates.register(spec).unwrap();
    assert_eq!(candidates.formal_registry_eligible(CANDIDATE), Ok(false));
    candidates.accept(CANDIDATE).unwrap();
    assert_eq!(candidates.formal_registry_eligible(CANDIDATE), Ok(true));

    let candidate = *candidates.record(CANDIDATE).unwrap();
    let mut manifests = BenchmarkManifestRegistry::new(GENERATION).unwrap();
    assert_eq!(
        manifests.register(benchmark_spec(&candidate), &candidate),
        Ok(RegisterOutcome::Inserted)
    );
    let permit = manifests.begin_run(BENCHMARK).unwrap();
    let id = identity(&candidate, &permit);
    let mut evaluate = EvidenceEvaluate::new(id);
    evaluate.add_slot(1, ScopeState::InScopeObserved).unwrap();
    evaluate
        .submit(evidence(id, 1, RUN, EvidenceResult::Holds))
        .unwrap();
    assert_eq!(evaluate.aggregate(), AggregateVerdict::Pass);
    // This PASS is a pure model result only; acceptance and the model's
    // verdict allocate no formal TestRegistry number and change no gate.
}
