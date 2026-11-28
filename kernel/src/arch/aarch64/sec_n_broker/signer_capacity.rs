//! Standalone test-key Signer assay. The sealed EL0 Verifier supplies each
//! CertificateVerify transcript via the ordinary admission-bound broker.
use super::*;
use core::task::Poll;
use cyxia_contracts::tls_signer::{
    CAPACITY_TEST_JOBS, SIGN_TIMEOUT_NS, SIGNATURE_BYTES, WIRE_BYTES,
};

const SIGNER_CAPACITY_JOBS_PER_SECOND: u64 = 16;
const RELEASE_INTERVAL_NS: u64 = 1_000_000_000 / SIGNER_CAPACITY_JOBS_PER_SECOND;
const MAX_RELEASE_LATENESS_NS: u64 = 1_000_000;
const MAX_VERIFIER_ENTRIES: usize = 512;
const VIRTUAL_SOURCE_IPV4: u32 = u32::from_be_bytes([127, 0, 0, 1]);

#[derive(Clone, Copy)]
#[repr(C)]
struct Sample {
    // Scheduled release, Verifier request, Signer issue, first dispatch,
    // completion, CPU, virtual TLS completion, credit retirement, in flight.
    times: [u64; 9],
    request: [u8; WIRE_BYTES],
    signature: [u8; SIGNATURE_BYTES],
}

impl Sample {
    const EMPTY: Self = Self {
        times: [0; 9],
        request: [0; WIRE_BYTES],
        signature: [0; SIGNATURE_BYTES],
    };
}

#[repr(C)]
struct Evidence {
    // Wire version, target jobs, rate, interval, deadline, completed jobs.
    header: [u64; 6],
    samples: [Sample; CAPACITY_TEST_JOBS],
}

#[used]
#[unsafe(no_mangle)]
static mut V020_SIGNER_CAPACITY_EVIDENCE: Evidence = Evidence {
    header: [0; 6],
    samples: [Sample::EMPTY; CAPACITY_TEST_JOBS],
};

struct NoWire;
impl Port for NoWire {
    fn send(&mut self, _: &[u8]) -> Result<(), device::Error> {
        Err(device::Error::Device)
    }

    fn receive(&mut self, _: &mut [u8; device::MTU]) -> Result<Option<usize>, device::Error> {
        Err(device::Error::Device)
    }
}

#[derive(Clone, Copy)]
#[repr(u64)]
enum Failure {
    Clock = 2,
    VerifierTrap,
    VerifierOperation,
    Authorization,
    Schedule,
    Signature,
    Retirement,
    EntryBudget,
    Release,
}

fn exercise(
    root: u64,
    context: &mut user::Context,
    owner: &mut signer::Signer<'_>,
    entropy: &mut EntropyFill<'_>,
    generation: u64,
    scheduled_ns: u64,
) -> Result<Sample, Failure> {
    bind_connection(true, generation, VIRTUAL_SOURCE_IPV4, now_ns());
    let deadline_ns = scheduled_ns
        .checked_add(SIGN_TIMEOUT_NS)
        .ok_or(Failure::Clock)?;
    let mut completed = None;
    for _ in 0..MAX_VERIFIER_ENTRIES {
        if now_ns() >= deadline_ns {
            return Err(Failure::Clock);
        }
        step(context, root, GUEST_ASID, ticks_at_ns(deadline_ns));
        if context.kind == 9 {
            continue;
        }
        if context.kind != 8 || context.esr >> 26 != 0x15 || context.esr & 0xffff != 0x43 {
            return Err(Failure::VerifierTrap);
        }
        let op = shared_read(OFF_OP);
        if !allowed(op, shared_read(OFF_LEN), shared_read(OFF_ARG0)) {
            return Err(Failure::VerifierOperation);
        }
        match op {
            OP_TLS_CERTIFICATE_VERIFY if completed.is_none() => {
                let (connection, expires, transcript) =
                    certificate_verify_request().ok_or(Failure::Authorization)?;
                if connection != generation {
                    return Err(Failure::Authorization);
                }
                let prepared_ns = now_ns();
                if prepared_ns > scheduled_ns {
                    report(
                        "V020_SIGNER_CAPACITY_LATE",
                        generation,
                        scheduled_ns,
                        prepared_ns,
                    );
                    return Err(Failure::Schedule);
                }
                while now_ns() < scheduled_ns {
                    core::hint::spin_loop();
                }
                if !owner.begin_certificate_verify(generation, expires, transcript) {
                    return Err(Failure::Authorization);
                }
                let in_flight = owner.pending_count();
                if in_flight != 1 {
                    return Err(Failure::Authorization);
                }
                let signature = loop {
                    if let Poll::Ready(reply) = owner.poll_certificate_verify(deadline_ns) {
                        break reply.ok_or(Failure::Signature)?;
                    }
                    if now_ns() >= deadline_ns {
                        return Err(Failure::Signature);
                    }
                };
                let times = owner.signing_times(generation).ok_or(Failure::Signature)?;
                let request = owner.signed_request(generation).ok_or(Failure::Signature)?;
                if times
                    .started_ns
                    .checked_sub(scheduled_ns)
                    .ok_or(Failure::Clock)?
                    > MAX_RELEASE_LATENESS_NS
                {
                    report(
                        "V020_SIGNER_CAPACITY_LATE",
                        generation,
                        scheduled_ns,
                        times.started_ns,
                    );
                    return Err(Failure::Release);
                }
                if (
                    times.boot_epoch,
                    times.verifier_generation,
                    times.key_generation,
                    times.expires_ns,
                ) != (
                    request.boot_epoch,
                    request.verifier_generation,
                    request.key_generation,
                    request.expires_ns,
                ) {
                    return Err(Failure::Authorization);
                }
                certificate_verify_reply(Some(signature));
                completed = Some(Sample {
                    times: [
                        scheduled_ns,
                        prepared_ns,
                        times.started_ns,
                        times.first_dispatch_ns,
                        times.finished_ns,
                        times.cpu_ns,
                        0,
                        0,
                        in_flight,
                    ],
                    request: request.encode(),
                    signature,
                });
            }
            OP_ENTROPY | OP_TIME | OP_POLL | OP_ADMISSION_GRANTED | OP_TLS_AUTHENTICATED => {
                broker(&mut NoWire, entropy, None, Some(owner));
                if shared_read(OFF_STATUS) != ST_OK {
                    return Err(Failure::VerifierOperation);
                }
            }
            OP_YIELD => {
                let mut sample = completed.ok_or(Failure::Retirement)?;
                // The sealed fixture yields after both TLS peers validate the
                // actual handshake and drop their in-memory transport state.
                if unsafe { TLS_AUTHENTICATED_EPOCH } != generation || owner.pending_count() != 0 {
                    return Err(Failure::Retirement);
                }
                sample.times[6] = now_ns();
                if !owner.retire(generation) {
                    return Err(Failure::Retirement);
                }
                sample.times[7] = now_ns();
                reply(0, ST_OK);
                return Ok(sample);
            }
            _ => return Err(Failure::VerifierOperation),
        }
    }
    Err(Failure::EntryBudget)
}

pub(crate) fn run(identity: BootIdentity<'_>, entropy: &mut EntropyFill<'_>) -> ! {
    assert_eq!(cpu::slot(), 0);
    // SAFETY: this standalone diagnostic owns CPU0. The ordinary diagnostic
    // entry has not initialized the local execution counter.
    #[cfg(not(feature = "unified-runtime"))]
    unsafe {
        timer::init_cpu_accounting();
    }
    let layout = load_guest();
    reset_guest_data(&layout);
    let mut context = fresh_context(&layout);
    let root = phys(guest_memory().root as u64);
    let mut owner = signer::Signer::load(identity);
    stage_connection(
        identity,
        LOCAL_NODE,
        false,
        0,
        VIRTUAL_SOURCE_IPV4,
        now_ns(),
    );
    report(
        "V020_SIGNER_CAPACITY_VERIFIER",
        u64::from(GUEST_ASID),
        layout.used_frames as u64,
        0,
    );
    let first = now_ns()
        .checked_add(2 * RELEASE_INTERVAL_NS)
        .expect("fixture clock");
    let evidence = core::ptr::addr_of_mut!(V020_SIGNER_CAPACITY_EVIDENCE);
    // SAFETY: this one-shot CPU0 fixture is the sole writer. QMP reads a
    // stopped guest after the terminal marker, before the process exits.
    unsafe {
        core::ptr::addr_of_mut!((*evidence).header).write_volatile([
            1,
            CAPACITY_TEST_JOBS as u64,
            SIGNER_CAPACITY_JOBS_PER_SECOND,
            RELEASE_INTERVAL_NS,
            SIGN_TIMEOUT_NS,
            0,
        ]);
    }
    report(
        "V020_SIGNER_CAPACITY_START",
        CAPACITY_TEST_JOBS as u64,
        RELEASE_INTERVAL_NS,
        SIGN_TIMEOUT_NS,
    );
    let mut failure = None;
    for index in 0..CAPACITY_TEST_JOBS {
        let generation = index as u64 + 1;
        let release = first
            .checked_add(index as u64 * RELEASE_INTERVAL_NS)
            .expect("fixture release");
        let sample = match exercise(root, &mut context, &mut owner, entropy, generation, release) {
            Ok(sample) => sample,
            Err(error) => {
                failure = Some((generation, error, now_ns()));
                break;
            }
        };
        unsafe {
            core::ptr::addr_of_mut!((*evidence).samples)
                .cast::<Sample>()
                .add(index)
                .write_volatile(sample);
            core::ptr::addr_of_mut!((*evidence).header)
                .cast::<u64>()
                .add(5)
                .write_volatile(generation);
        }
    }
    // SAFETY: the Verifier is stopped and its saved context is private.
    unsafe { core::ptr::write_volatile(&mut context, user::Context::empty()) };
    discard_guest_session(&layout, identity.boot_epoch());
    owner.discard();
    if let Some((generation, error, observed_ns)) = failure {
        report(
            "V020_SIGNER_CAPACITY_FAIL",
            generation,
            error as u64,
            observed_ns,
        );
    } else {
        report(
            "V020_SIGNER_CAPACITY_DONE",
            CAPACITY_TEST_JOBS as u64,
            SIGNER_CAPACITY_JOBS_PER_SECOND,
            1,
        );
    }
    loop {
        timer::idle();
    }
}
