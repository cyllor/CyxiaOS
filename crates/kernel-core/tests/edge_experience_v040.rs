//! Host tests for the candidate-only F14 EdgeExperienceView pure model
//! (R7.10). These exercise a pure source model boundary only: no native/QEMU
//! path, no syscall, no gate and no runtime measurement is claimed.

use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::security::edge_experience_v040::{
    ClockDomain, ClockQuality, EdgeExperienceView, ExperienceMetric, MAX_REQUESTS,
    MAX_TOKENS_PER_REQUEST, MetricState, ProbeKind, ProbeSet, QuantileGate, RequestId, RequestKey,
    ScopeExclusion, Selection, TerminalKind, Timestamp, Unmeasurable, ViewError, ViewScope,
};

const SUBJECT: Identity = Identity {
    id: 22,
    generation: 4,
};
const OTHER_SUBJECT: Identity = Identity {
    id: 33,
    generation: 5,
};
const PROBE_OWNER: Identity = Identity {
    id: 9,
    generation: 2,
};

const SCOPE: ViewScope = ViewScope {
    subject: SUBJECT,
    scope: 1,
};
const OTHER_SCOPE: ViewScope = ViewScope {
    subject: OTHER_SUBJECT,
    scope: 2,
};

const CLOCK_A: ClockDomain = ClockDomain(1);
const CLOCK_B: ClockDomain = ClockDomain(2);

const GATE: QuantileGate = QuantileGate::AtLeast(1);

const ALL_METRICS: [ExperienceMetric; 8] = [
    ExperienceMetric::TtftArrival,
    ExperienceMetric::TtftAdmitted,
    ExperienceMetric::TpotRequestMean,
    ExperienceMetric::Itl,
    ExperienceMetric::FirstValidByte,
    ExperienceMetric::FirstValidFrame,
    ExperienceMetric::CorrectCompletion,
    ExperienceMetric::InputToPresentation,
];

fn ts(ns: u64) -> Timestamp {
    Timestamp::new(ns, CLOCK_A, ClockQuality::Exact)
}

fn ts_on(ns: u64, clock: ClockDomain) -> Timestamp {
    Timestamp::new(ns, clock, ClockQuality::Exact)
}

fn ts_quality(ns: u64, quality: ClockQuality) -> Timestamp {
    Timestamp::new(ns, CLOCK_A, quality)
}

fn req(id: u64) -> RequestKey {
    RequestKey::new(SCOPE, RequestId::new(id))
}

fn probes(kinds: &[ProbeKind]) -> ProbeSet {
    let mut set = ProbeSet::new();
    for kind in kinds {
        set.bind(*kind, PROBE_OWNER, 1)
            .expect("valid probe binding");
    }
    set
}

fn all_probes() -> ProbeSet {
    probes(&[
        ProbeKind::Arrival,
        ProbeKind::Admission,
        ProbeKind::TokenDelivery,
        ProbeKind::TerminalOutcome,
        ProbeKind::FirstValidByte,
        ProbeKind::FirstValidFrame,
        ProbeKind::InputCapture,
        ProbeKind::Presentation,
    ])
}

fn selected_view(probe_set: ProbeSet) -> EdgeExperienceView {
    EdgeExperienceView::new(SCOPE, Selection::Selected, probe_set).expect("valid selected view")
}

fn measured(samples: u32) -> MetricState {
    MetricState::Measured { samples }
}

#[test]
fn selected_scope_missing_required_probe_is_not_measurable_not_na_or_zero() {
    let mut view = selected_view(ProbeSet::new());
    let key = req(1);
    view.record_offered(key, ts(1_000)).unwrap();
    view.record_valid_token(key, ts(1_500)).unwrap();
    view.record_valid_token(key, ts(1_600)).unwrap();

    let report = view.report(GATE);
    assert_eq!(
        report.ttft_arrival.state,
        MetricState::NotMeasurable(Unmeasurable::MissingProbe(ProbeKind::Arrival))
    );
    assert_eq!(
        report.ttft_admitted.state,
        MetricState::NotMeasurable(Unmeasurable::MissingProbe(ProbeKind::Admission))
    );
    assert_eq!(
        report.tpot_request_mean.state,
        MetricState::NotMeasurable(Unmeasurable::MissingProbe(ProbeKind::TokenDelivery))
    );
    assert_eq!(
        report.itl.state,
        MetricState::NotMeasurable(Unmeasurable::MissingProbe(ProbeKind::TokenDelivery))
    );
    for metric in ALL_METRICS {
        let view = view.metric(metric, GATE);
        assert!(
            matches!(view.state, MetricState::NotMeasurable(_)),
            "{metric:?} must not be N/A or numeric without probes"
        );
        assert_eq!(view.quantiles, None);
    }
    // Counts are retained regardless of missing observability.
    assert_eq!(report.counts.offered, 1);
    assert_eq!(report.counts.first_valid_token, 1);

    // Only TokenDelivery is bound: TPOT/ITL become measurable, arrival TTFT
    // still reports the specific missing probe.
    let mut partial = selected_view(probes(&[ProbeKind::TokenDelivery]));
    partial.record_offered(key, ts(1_000)).unwrap();
    partial.record_valid_token(key, ts(1_500)).unwrap();
    partial.record_valid_token(key, ts(1_600)).unwrap();
    let report = partial.report(GATE);
    assert_eq!(
        report.ttft_arrival.state,
        MetricState::NotMeasurable(Unmeasurable::MissingProbe(ProbeKind::Arrival))
    );
    assert_eq!(report.tpot_request_mean.state, measured(1));
    assert_eq!(report.tpot_request_mean.quantiles.unwrap().p50_ns, 100);
    assert_eq!(report.itl.state, measured(1));
}

#[test]
fn not_selected_requires_a_source_bound_basis_and_unknown_scope_is_not_run() {
    for exclusion in [
        ScopeExclusion::new(
            Identity {
                id: 0,
                generation: 1,
            },
            1,
            1,
        ),
        ScopeExclusion::new(PROBE_OWNER, 0, 1),
        ScopeExclusion::new(PROBE_OWNER, 1, 0),
    ] {
        assert_eq!(
            EdgeExperienceView::new(SCOPE, Selection::NotSelected(exclusion), ProbeSet::new())
                .err(),
            Some(ViewError::InvalidScopeExclusion)
        );
    }

    let exclusion = ScopeExclusion::new(PROBE_OWNER, 9, 2);
    let mut excluded =
        EdgeExperienceView::new(SCOPE, Selection::NotSelected(exclusion), ProbeSet::new()).unwrap();
    excluded.record_offered(req(1), ts(100)).unwrap();
    excluded.record_valid_token(req(1), ts(200)).unwrap();
    let report = excluded.report(GATE);
    assert_eq!(report.selection, Selection::NotSelected(exclusion));
    for metric in ALL_METRICS {
        let view = excluded.metric(metric, GATE);
        assert_eq!(view.state, MetricState::NotApplicable);
        assert_eq!(view.quantiles, None);
    }
    assert_eq!(report.counts.offered, 1);

    let unknown = EdgeExperienceView::new(SCOPE, Selection::Unknown, ProbeSet::new()).unwrap();
    for metric in ALL_METRICS {
        assert_eq!(unknown.metric(metric, GATE).state, MetricState::NotRun);
    }

    assert_eq!(
        EdgeExperienceView::new(
            ViewScope {
                subject: Identity {
                    id: 0,
                    generation: 1,
                },
                scope: 1,
            },
            Selection::Selected,
            ProbeSet::new(),
        )
        .err(),
        Some(ViewError::InvalidViewScope)
    );
    assert_eq!(
        EdgeExperienceView::new(
            ViewScope {
                subject: SUBJECT,
                scope: 0,
            },
            Selection::Selected,
            ProbeSet::new(),
        )
        .err(),
        Some(ViewError::InvalidViewScope)
    );
}

#[test]
fn single_token_produces_no_tpot_or_itl() {
    let mut view = selected_view(all_probes());
    let key = req(1);
    view.record_offered(key, ts(1_000)).unwrap();
    view.record_admitted(key, ts(1_100)).unwrap();
    view.record_valid_token(key, ts(1_500)).unwrap();

    let report = view.report(GATE);
    assert_eq!(report.ttft_arrival.state, measured(1));
    assert_eq!(report.ttft_arrival.quantiles.unwrap().p50_ns, 500);
    assert_eq!(report.ttft_admitted.state, measured(1));
    assert_eq!(report.ttft_admitted.quantiles.unwrap().p50_ns, 400);
    assert_eq!(report.tpot_request_mean.state, MetricState::NoSamples);
    assert_eq!(report.tpot_request_mean.quantiles, None);
    assert_eq!(report.itl.state, MetricState::NoSamples);
    assert_eq!(report.itl.quantiles, None);
    assert_eq!(report.counts.first_valid_token, 1);

    view.record_valid_token(key, ts(1_650)).unwrap();
    let report = view.report(GATE);
    assert_eq!(report.tpot_request_mean.state, measured(1));
    assert_eq!(report.tpot_request_mean.quantiles.unwrap().p50_ns, 150);
    assert_eq!(report.itl.state, measured(1));
    assert_eq!(report.itl.quantiles.unwrap().p50_ns, 150);
}

#[test]
fn one_request_key_binds_all_facts_and_other_subjects_are_not_projected() {
    let mut view = selected_view(all_probes());
    let key = req(1);
    view.record_offered(key, ts(1_000)).unwrap();
    assert_eq!(
        view.record_offered(key, ts(1_100)),
        Err(ViewError::DuplicateRequest)
    );

    let same_request_other_subject = RequestKey::new(OTHER_SCOPE, RequestId::new(1));
    assert_eq!(
        view.record_offered(same_request_other_subject, ts(1_000)),
        Err(ViewError::OutsideViewScope)
    );
    assert_eq!(
        view.record_valid_token(RequestKey::new(SCOPE, RequestId::new(0)), ts(1_100)),
        Err(ViewError::InvalidRequestKey)
    );
    assert_eq!(
        view.record_valid_token(RequestKey::new(SCOPE, RequestId::new(2)), ts(1_100)),
        Err(ViewError::RequestNotFound)
    );
    let same_request_other_scope = RequestKey::new(ViewScope::new(SUBJECT, 2), RequestId::new(1));
    assert_eq!(
        view.record_valid_token(same_request_other_scope, ts(1_100)),
        Err(ViewError::OutsideViewScope)
    );
    assert_eq!(view.counts().offered, 1);
    assert_eq!(view.counts().first_valid_token, 0);

    let other = selected_view(all_probes());
    assert_eq!(other.counts().offered, 0);
    assert_eq!(
        other.metric(ExperienceMetric::TtftArrival, GATE).state,
        MetricState::NoSamples
    );
}

#[test]
fn arrival_admitted_first_valid_and_terminal_are_reported_separately() {
    let mut view = selected_view(all_probes());
    let key = req(1);
    view.record_offered(key, ts(1_000)).unwrap();
    view.record_admitted(key, ts(1_300)).unwrap();
    view.record_first_valid_byte(key, ts(1_400)).unwrap();
    view.record_first_valid_frame(key, ts(1_450)).unwrap();
    view.record_valid_token(key, ts(1_800)).unwrap();
    view.record_valid_token(key, ts(1_900)).unwrap();
    view.record_valid_token(key, ts(2_100)).unwrap();
    view.record_terminal(key, TerminalKind::Success, ts(2_500))
        .unwrap();

    let report = view.report(GATE);
    assert_eq!(report.ttft_arrival.state, measured(1));
    assert_eq!(report.ttft_arrival.quantiles.unwrap().p50_ns, 800);
    assert_eq!(report.ttft_admitted.state, measured(1));
    assert_eq!(report.ttft_admitted.quantiles.unwrap().p50_ns, 500);
    assert_eq!(report.tpot_request_mean.state, measured(1));
    assert_eq!(report.tpot_request_mean.quantiles.unwrap().p50_ns, 150);
    let itl = report.itl.quantiles.unwrap();
    assert_eq!(itl.samples, 2);
    assert_eq!(itl.p50_ns, 100);
    assert_eq!(itl.p95_ns, 200);
    assert_eq!(itl.p99_ns, 200);
    assert_eq!(itl.max_ns, 200);
    assert_eq!(report.correct_completion.state, measured(1));
    assert_eq!(report.correct_completion.quantiles.unwrap().p50_ns, 1_500);
    assert_eq!(report.first_valid_byte.quantiles.unwrap().p50_ns, 400);
    assert_eq!(report.first_valid_frame.quantiles.unwrap().p50_ns, 450);

    let counts = report.counts;
    assert_eq!(counts.offered, 1);
    assert_eq!(counts.admitted, 1);
    assert_eq!(counts.first_valid_token, 1);
    assert_eq!(counts.first_valid_byte, 1);
    assert_eq!(counts.first_valid_frame, 1);
    assert_eq!(counts.correct_terminal, 1);
}

#[test]
fn all_outcomes_censoring_and_loss_counts_are_retained() {
    let mut view = selected_view(all_probes());
    let outcomes: [(u64, Option<u64>, Option<(TerminalKind, u64)>); 8] = [
        (1, Some(1_500), Some((TerminalKind::Success, 2_000))),
        (2, Some(1_600), Some((TerminalKind::Partial, 2_100))),
        (3, Some(1_700), Some((TerminalKind::Fail, 2_200))),
        (4, None, Some((TerminalKind::Denied, 2_300))),
        (5, None, Some((TerminalKind::Timeout, 2_400))),
        (6, None, Some((TerminalKind::Cancel, 2_500))),
        (7, None, Some((TerminalKind::Unknown, 2_600))),
        (8, Some(1_500), None),
    ];
    for (id, token, terminal) in outcomes {
        let key = req(id);
        view.record_offered(key, ts(1_000)).unwrap();
        if let Some(token) = token {
            view.record_valid_token(key, ts(token)).unwrap();
        }
        if let Some((kind, at)) = terminal {
            view.record_terminal(key, kind, ts(at)).unwrap();
        }
    }
    view.record_offered(req(9), ts(1_000)).unwrap();
    view.record_censored(req(9)).unwrap();

    let missing = req(10);
    view.record_offered(missing, ts(1_000)).unwrap();
    view.record_valid_token(missing, ts(1_500)).unwrap();
    view.record_terminal(missing, TerminalKind::Success, ts(2_800))
        .unwrap();
    view.record_measurement_missing(missing).unwrap();
    view.record_observation_loss(3).unwrap();

    let report = view.report(GATE);
    let counts = report.counts;
    assert_eq!(counts.offered, 10);
    assert_eq!(counts.admitted, 0);
    assert_eq!(counts.first_valid_token, 5);
    assert_eq!(counts.correct_terminal, 2);
    assert_eq!(counts.partial, 1);
    assert_eq!(counts.fail, 1);
    assert_eq!(counts.denied, 1);
    assert_eq!(counts.timeout, 1);
    assert_eq!(counts.cancel, 1);
    assert_eq!(counts.unknown, 1);
    assert_eq!(counts.still_inflight, 1);
    assert_eq!(counts.censored, 1);
    assert_eq!(counts.measurement_missing, 1);
    assert_eq!(counts.observation_lost, 3);

    let accounted = counts.correct_terminal
        + counts.partial
        + counts.fail
        + counts.denied
        + counts.timeout
        + counts.cancel
        + counts.unknown
        + counts.still_inflight
        + counts.censored;
    assert_eq!(accounted, counts.offered);

    assert_eq!(report.correct_completion.state, measured(2));
    assert_eq!(report.correct_completion.quantiles.unwrap().p50_ns, 1_000);
    assert_eq!(report.correct_completion.quantiles.unwrap().max_ns, 1_800);
    assert_eq!(report.ttft_arrival.state, measured(5));
}

#[test]
fn nearest_rank_quantiles_need_a_caller_sample_gate() {
    let mut view = selected_view(all_probes());
    for (index, sample) in [10u64, 20, 30, 40].iter().enumerate() {
        let key = req(index as u64 + 1);
        view.record_offered(key, ts(1_000)).unwrap();
        view.record_valid_token(key, ts(1_000 + sample)).unwrap();
    }

    let unbound = view.metric(ExperienceMetric::TtftArrival, QuantileGate::Unbound);
    assert_eq!(unbound.state, MetricState::SampleGateUnbound { samples: 4 });
    assert_eq!(unbound.quantiles, None);

    let insufficient = view.metric(ExperienceMetric::TtftArrival, QuantileGate::AtLeast(5));
    assert_eq!(
        insufficient.state,
        MetricState::InsufficientSamples {
            samples: 4,
            minimum: 5
        }
    );
    assert_eq!(insufficient.quantiles, None);

    let measured_view = view.metric(ExperienceMetric::TtftArrival, QuantileGate::AtLeast(4));
    assert_eq!(measured_view.state, measured(4));
    let summary = measured_view.quantiles.unwrap();
    assert_eq!(summary.samples, 4);
    assert_eq!(summary.p50_ns, 20);
    assert_eq!(summary.p95_ns, 40);
    assert_eq!(summary.p99_ns, 40);
    assert_eq!(summary.max_ns, 40);

    // A zero gate is normalised to one sample; it never makes an empty
    // distribution into a numeric zero.
    assert_eq!(
        view.metric(ExperienceMetric::TtftArrival, QuantileGate::AtLeast(0))
            .state,
        measured(4)
    );
}

#[test]
fn different_clock_domains_are_not_compared() {
    let mut view = selected_view(all_probes());
    let first = req(1);
    view.record_offered(first, ts_on(1_000, CLOCK_A)).unwrap();
    view.record_admitted(first, ts_on(1_100, CLOCK_B)).unwrap();
    view.record_valid_token(first, ts_on(1_500, CLOCK_A))
        .unwrap();

    let report = view.report(GATE);
    assert_eq!(report.ttft_arrival.state, measured(1));
    assert_eq!(report.ttft_arrival.quantiles.unwrap().p50_ns, 500);
    assert_eq!(
        report.ttft_admitted.state,
        MetricState::NotMeasurable(Unmeasurable::DifferentClockDomain)
    );
    assert_eq!(report.ttft_admitted.quantiles, None);

    // Adding another eligible request whose endpoints are in different
    // domains makes the whole arrival distribution not measurable; it is
    // never silently reduced to the comparable subset.
    let second = req(2);
    view.record_offered(second, ts_on(2_000, CLOCK_B)).unwrap();
    view.record_valid_token(second, ts_on(2_500, CLOCK_A))
        .unwrap();
    let report = view.report(GATE);
    assert_eq!(
        report.ttft_arrival.state,
        MetricState::NotMeasurable(Unmeasurable::DifferentClockDomain)
    );
    assert_eq!(report.ttft_arrival.quantiles, None);
}

#[test]
fn missing_clock_quality_is_not_measurable() {
    let mut unknown_quality = selected_view(all_probes());
    unknown_quality
        .record_offered(req(1), ts_quality(1_000, ClockQuality::Unknown))
        .unwrap();
    unknown_quality
        .record_valid_token(req(1), ts(1_500))
        .unwrap();
    let report = unknown_quality.report(GATE);
    assert_eq!(
        report.ttft_arrival.state,
        MetricState::NotMeasurable(Unmeasurable::MissingClockQuality)
    );
    assert_eq!(report.ttft_arrival.quantiles, None);

    let mut unknown_admitted = selected_view(all_probes());
    unknown_admitted.record_offered(req(1), ts(1_000)).unwrap();
    unknown_admitted
        .record_admitted(req(1), ts_quality(1_100, ClockQuality::Unknown))
        .unwrap();
    unknown_admitted
        .record_valid_token(req(1), ts(1_500))
        .unwrap();
    let report = unknown_admitted.report(GATE);
    assert_eq!(report.ttft_arrival.state, measured(1));
    assert_eq!(
        report.ttft_admitted.state,
        MetricState::NotMeasurable(Unmeasurable::MissingClockQuality)
    );
    assert_eq!(report.ttft_admitted.quantiles, None);
}

#[test]
fn quality_is_preserved_as_the_worst_endpoint_and_never_upgraded() {
    let mut view = selected_view(all_probes());
    let first = req(1);
    view.record_offered(first, ts(1_000)).unwrap();
    view.record_valid_token(first, ts_quality(1_500, ClockQuality::Sampled))
        .unwrap();
    let report = view.report(GATE);
    assert_eq!(report.ttft_arrival.state, measured(1));
    assert_eq!(
        report.ttft_arrival.quantiles.unwrap().quality,
        ClockQuality::Sampled
    );

    let second = req(2);
    view.record_offered(second, ts(1_000)).unwrap();
    view.record_valid_token(second, ts_quality(1_700, ClockQuality::Estimated))
        .unwrap();
    let report = view.report(GATE);
    assert_eq!(report.ttft_arrival.state, measured(2));
    assert_eq!(
        report.ttft_arrival.quantiles.unwrap().quality,
        ClockQuality::Estimated
    );
}

#[test]
fn desktop_latency_requires_trusted_input_and_presentation_probes() {
    let mut view = selected_view(all_probes());
    let key = req(1);
    view.record_offered(key, ts(1_000)).unwrap();
    view.record_input(key, ts(1_100)).unwrap();
    view.record_presentation(key, ts(1_500)).unwrap();
    let report = view.report(GATE);
    assert_eq!(report.input_to_presentation.state, measured(1));
    assert_eq!(report.input_to_presentation.quantiles.unwrap().p50_ns, 400);

    let mut no_presentation = selected_view(probes(&[ProbeKind::InputCapture]));
    no_presentation.record_offered(key, ts(1_000)).unwrap();
    no_presentation.record_input(key, ts(1_100)).unwrap();
    no_presentation.record_presentation(key, ts(1_500)).unwrap();
    let report = no_presentation.report(GATE);
    assert_eq!(
        report.input_to_presentation.state,
        MetricState::NotMeasurable(Unmeasurable::MissingProbe(ProbeKind::Presentation))
    );
    assert_eq!(report.input_to_presentation.quantiles, None);

    let mut no_input = selected_view(probes(&[ProbeKind::Presentation]));
    no_input.record_offered(key, ts(1_000)).unwrap();
    no_input.record_input(key, ts(1_100)).unwrap();
    no_input.record_presentation(key, ts(1_500)).unwrap();
    let report = no_input.report(GATE);
    assert_eq!(
        report.input_to_presentation.state,
        MetricState::NotMeasurable(Unmeasurable::MissingProbe(ProbeKind::InputCapture))
    );
    assert_eq!(report.input_to_presentation.quantiles, None);
}

#[test]
fn first_valid_bytes_and_frames_do_not_stand_in_for_tokens() {
    let mut view = selected_view(all_probes());
    let key = req(1);
    view.record_offered(key, ts(1_000)).unwrap();
    view.record_first_valid_byte(key, ts(1_200)).unwrap();
    view.record_first_valid_frame(key, ts(1_300)).unwrap();

    let report = view.report(GATE);
    assert_eq!(report.ttft_arrival.state, MetricState::NoSamples);
    assert_eq!(report.ttft_arrival.quantiles, None);
    assert_eq!(report.first_valid_byte.state, measured(1));
    assert_eq!(report.first_valid_byte.quantiles.unwrap().p50_ns, 200);
    assert_eq!(report.first_valid_frame.state, measured(1));
    assert_eq!(report.first_valid_frame.quantiles.unwrap().p50_ns, 300);
    assert_eq!(report.counts.first_valid_token, 0);
    assert_eq!(report.counts.first_valid_byte, 1);
    assert_eq!(report.counts.first_valid_frame, 1);

    view.record_valid_token(key, ts(1_600)).unwrap();
    let report = view.report(GATE);
    assert_eq!(report.ttft_arrival.state, measured(1));
    assert_eq!(report.ttft_arrival.quantiles.unwrap().p50_ns, 600);
    assert_ne!(report.ttft_arrival.quantiles.unwrap().p50_ns, 200);
}

#[test]
fn duplicates_capacity_and_conflicts_are_explicit() {
    let mut view = selected_view(all_probes());
    let key = req(1);
    assert_eq!(
        view.record_offered(RequestKey::new(SCOPE, RequestId::new(0)), ts(1)),
        Err(ViewError::InvalidRequestKey)
    );
    assert_eq!(
        view.record_offered(key, Timestamp::new(1, ClockDomain(0), ClockQuality::Exact)),
        Err(ViewError::InvalidClockDomain)
    );
    view.record_offered(key, ts(1_000)).unwrap();
    assert_eq!(
        view.record_offered(key, ts(1_000)),
        Err(ViewError::DuplicateRequest)
    );
    assert_eq!(
        view.record_offered(
            RequestKey::new(ViewScope::new(OTHER_SUBJECT, 1), RequestId::new(9)),
            ts(1_000)
        ),
        Err(ViewError::OutsideViewScope)
    );
    assert_eq!(
        view.record_valid_token(RequestKey::new(SCOPE, RequestId::new(77)), ts(1_100)),
        Err(ViewError::RequestNotFound)
    );

    view.record_admitted(key, ts(1_100)).unwrap();
    assert_eq!(
        view.record_admitted(key, ts(1_200)),
        Err(ViewError::DuplicateAdmission)
    );
    view.record_first_valid_byte(key, ts(1_200)).unwrap();
    assert_eq!(
        view.record_first_valid_byte(key, ts(1_300)),
        Err(ViewError::DuplicateFirstValidByte)
    );
    view.record_first_valid_frame(key, ts(1_300)).unwrap();
    assert_eq!(
        view.record_first_valid_frame(key, ts(1_400)),
        Err(ViewError::DuplicateFirstValidFrame)
    );
    view.record_input(key, ts(1_250)).unwrap();
    assert_eq!(
        view.record_input(key, ts(1_260)),
        Err(ViewError::DuplicateInput)
    );
    view.record_presentation(key, ts(1_600)).unwrap();
    assert_eq!(
        view.record_presentation(key, ts(1_650)),
        Err(ViewError::DuplicatePresentation)
    );

    for index in 0..MAX_TOKENS_PER_REQUEST {
        view.record_valid_token(key, ts(2_000 + index as u64))
            .unwrap();
    }
    assert_eq!(
        view.record_valid_token(key, ts(3_000)),
        Err(ViewError::TokenCapacity)
    );

    view.record_terminal(key, TerminalKind::Success, ts(4_000))
        .unwrap();
    assert_eq!(
        view.record_terminal(key, TerminalKind::Success, ts(4_000)),
        Err(ViewError::DuplicateTerminal)
    );
    assert_eq!(view.record_censored(key), Err(ViewError::TerminalRecorded));

    let censored = req(2);
    view.record_offered(censored, ts(1_000)).unwrap();
    view.record_censored(censored).unwrap();
    assert_eq!(
        view.record_terminal(censored, TerminalKind::Unknown, ts(2_000)),
        Err(ViewError::AlreadyCensored)
    );

    let total = MAX_REQUESTS as u64;
    for id in 3..=total {
        view.record_offered(req(id), ts(1_000)).unwrap();
    }
    assert_eq!(
        view.record_offered(req(total + 1), ts(1_000)),
        Err(ViewError::Capacity)
    );
    assert_eq!(view.recorded_requests(), MAX_REQUESTS);
    let counts = view.counts();
    assert_eq!(counts.offered, total);
    assert_eq!(counts.admitted, 1);
    assert_eq!(counts.first_valid_token, 1);
    assert_eq!(counts.correct_terminal, 1);
    assert_eq!(counts.censored, 1);
    assert_eq!(counts.still_inflight, total - 2);
}

#[test]
fn observation_loss_is_retained_and_cannot_silently_overflow() {
    let mut view = selected_view(all_probes());
    view.record_offered(req(1), ts(1_000)).unwrap();
    view.record_observation_loss(3).unwrap();
    view.record_observation_loss(0).unwrap();
    assert_eq!(view.counts().observation_lost, 3);
    assert_eq!(view.report(GATE).counts.observation_lost, 3);

    let mut full = selected_view(all_probes());
    full.record_observation_loss(u64::MAX).unwrap();
    assert_eq!(
        full.record_observation_loss(1),
        Err(ViewError::LossCounterExhausted)
    );
    assert_eq!(full.counts().observation_lost, u64::MAX);
}

#[test]
fn empty_output_is_explicit_and_inconsistent_facts_are_atomic() {
    let mut view = selected_view(ProbeSet::new());
    let key = |id| RequestKey::new(SCOPE, RequestId::new(id));
    for id in 1..=5 {
        view.record_offered(key(id), ts(1)).unwrap();
    }
    view.record_byte_stream_outcome(key(1), TerminalKind::Fail, ts(7), 0, None)
        .unwrap();
    assert_eq!(
        view.record_valid_token(key(1), ts(3)),
        Err(ViewError::ConflictingOutput)
    );
    view.record_byte_stream_outcome(key(2), TerminalKind::Unknown, ts(7), 0, None)
        .unwrap();
    view.record_byte_stream_outcome(key(3), TerminalKind::Partial, ts(7), 8, None)
        .unwrap();
    view.record_first_valid_frame(key(4), ts(4)).unwrap();
    assert_eq!(
        view.record_byte_stream_outcome(key(4), TerminalKind::Success, ts(7), 0, None),
        Err(ViewError::ConflictingOutput)
    );
    view.record_terminal(key(5), TerminalKind::Success, ts(7))
        .unwrap();
    let counts = view.counts();
    assert_eq!(
        (counts.offered, counts.zero_output, counts.still_inflight),
        (5, 1, 1)
    );
    assert_eq!(
        (
            counts.first_valid_byte,
            counts.measurement_missing,
            counts.unknown
        ),
        (0, 1, 1)
    );
}

#[test]
fn lifecycle_is_subject_bound_and_does_not_infer_delivery_or_execution() {
    use cyxia_kernel_core::security::edge_experience_v040::RequestProgress::*;
    let mut view = selected_view(ProbeSet::new());
    let key = req(1);
    view.record_offered(key, ts(1)).unwrap();
    assert_eq!(view.observation(key).unwrap().progress, Unknown);
    view.record_progress(key, Queued).unwrap();
    view.record_admitted(key, ts(2)).unwrap();
    assert_eq!(view.observation(key).unwrap().progress, Queued);
    for progress in [Running, Waiting, Running, Cancelling] {
        view.record_progress(key, progress).unwrap();
        assert_eq!(view.observation(key).unwrap().progress, progress);
    }
    assert!(view.record_progress(key, Running).is_err());
    assert!(view.record_progress(key, Terminal).is_err());
    assert_eq!(view.counts().still_inflight, 1);
    view.record_first_valid_byte(key, ts(6)).unwrap();
    view.record_terminal(key, TerminalKind::Cancel, ts(7))
        .unwrap();
    let seen = view.observation(key).unwrap();
    assert_eq!(
        (seen.progress, seen.first_valid_byte, seen.first_valid_token),
        (Terminal, Some(ts(6)), None)
    );
    assert_eq!(seen.terminal.unwrap().kind, TerminalKind::Cancel);
    assert_eq!(
        view.record_progress(key, Waiting),
        Err(ViewError::TerminalRecorded)
    );
    let other = RequestKey::new(OTHER_SCOPE, key.request);
    assert_eq!(view.observation(other), Err(ViewError::OutsideViewScope));
    assert_eq!(view.observation(req(2)), Err(ViewError::RequestNotFound));
}

#[test]
fn unknown_and_censored_requests_keep_separate_denominators() {
    use cyxia_kernel_core::security::edge_experience_v040::RequestProgress::*;
    let mut view = selected_view(ProbeSet::new());
    for id in [1, 2] {
        view.record_offered(req(id), ts(1)).unwrap();
        view.record_progress(req(id), Waiting).unwrap();
    }
    view.record_censored(req(1)).unwrap();
    view.record_terminal(req(2), TerminalKind::Unknown, ts(7))
        .unwrap();
    assert_eq!(view.observation(req(1)).unwrap().progress, Unknown);
    assert!(view.observation(req(1)).unwrap().censored);
    assert_eq!(
        view.record_progress(req(1), Running),
        Err(ViewError::AlreadyCensored)
    );
    let unknown = view.observation(req(2)).unwrap();
    assert_eq!(unknown.progress, Unknown);
    assert!(!unknown.censored);
    assert_eq!(unknown.terminal.unwrap().kind, TerminalKind::Unknown);
    assert_eq!(
        (
            view.counts().unknown,
            view.counts().censored,
            view.counts().zero_output
        ),
        (1, 1, 0)
    );
}
