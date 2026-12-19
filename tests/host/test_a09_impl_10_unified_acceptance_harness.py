"""PREPARATION_ONLY host acceptance harness for the A09 unified CPU pool.

This file is an *acceptance / integration check carrier* for the A09 direction,
not production code and not a formal acceptance result.

Status and scope
----------------
* PREPARATION_ONLY.  Nothing here imports kernel code, changes a production
  path, adds a syscall/feature/wire field, or modifies a formal gate.  The
  default legacy fixed-CPU0 path is unchanged.
* Host model only.  It does not prove real CPU stop, TLB/DMA/IRQ visibility,
  weak-memory ordering, native PMU accounting, SMP preemption, or that a
  control role is not starved.  Actual QEMU / device A53 acceptance is UNKNOWN
  and has not been run (the model simulates these events).
* The model deliberately uses candidate-local semantic names and synthetic
  values (CPU ids, generations, feature bits, partitions, ns).  They are not
  DeploymentProfile values and not a frozen G1 wire/field encoding.
* Semantics follow the A09-02 eligibility candidate, the A09-04 lifecycle /
  linearisation candidate, and the A09-06 qualification vectors/oracle
  preparation, plus the design text they quote (F02:70/72/84/88, F12:36/406).
  It is independent of their uncommitted files: no import, no shared state.
  It is therefore *not* the formal independent oracle; that gap stays OPEN.

What the harness ties together (the "end-to-end" part)
------------------------------------------------------
* ``Eligible(t) = (online & healthy & admitted) & affinity(t) &
  feature_compatible(t) & partition_allowed(t)``; CPU0 has no special case.
* One dispatch ticket has exactly one owner (object, owner_epoch, cpu,
  cpu_generation) and one CPU has at most one in-flight ticket.
* Movement requires reserve -> close new dispatch -> reliable StopProof ->
  drain -> one owner_epoch commit; timeout/ACK/observation is not a StopProof.
* Only selected EXEC intervals are charged, each exactly once, into one
  subject ledger that accumulates across CPUs; WAIT/STEAL are wall facts,
  unknown metering is retained and never released as zero.
* 1/2/4 CPU topologies, CPU0 business, empty eligible set, sparse CPU ids and
  generation exhaustion are exercised through the same predicates.

Integration contrast
--------------------
The default build still ships the fixed V0.19.9 CPU0 boundary.  The
default-off ``unified-cpu-pool`` candidate feature adds a *separate*
eligibility model; it does not replace or relax the default gate.  The
contrast tests below model both paths and require them to disagree on CPU0 by
design.  A CPU0 rejection from ``default_authorize_business_core`` is the
expected default contract, not a harness failure.  The corresponding Rust
contrast test is compiled only with the explicit feature
(``cargo test -p cyxia-kernel-core --features unified-cpu-pool --test
v0303_unified_cpu_legacy_contrast``); the default test command must not pass
that feature.

Run from the worktree root through the repository wrapper:

    git cyx-run python3 -B -m unittest \
        tests.host.test_a09_impl_10_unified_acceptance_harness -v
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
import unittest


STATUS = "PREPARATION_ONLY"
ACTUAL_ACCEPTANCE = "UNKNOWN"

# Candidate-local model constants.  Not frozen G1 fields, not profile values.
UNIFIED_PROFILE_VERSION = 1
MAX_GENERATION = (1 << 64) - 1

BASE = 1 << 0
FP = 1 << 1
SIMD = 1 << 2
ATOMICS = 1 << 3
CRYPTO = 1 << 4
KNOWN_FEATURES = (1 << 5) - 1
UNKNOWN_FEATURE = 1 << 63

PART_A = 2
PART_B = 9

PLATFORM_MANAGEMENT = "platform_management"
RECOVERY_AUTHORITY = "recovery_authority"

# Only protected platform evidence can act as a stop proof.  These names are
# candidate symbols, not a frozen StopProof wire kind.
STOP_PROOF_KINDS = frozenset({"protected_reset", "protected_quiesce"})
# Everything here is explicitly NOT a stop proof (F02:72/84, F12:36, F12:406).
NON_STOP_FACTS = frozenset(
    {
        "timeout",
        "ack",
        "offline_observation",
        "draining_observation",
        "suspect_observation",
        "epoch_change",
    }
)

EXEC = "EXEC"
WAIT = "WAIT"
STEAL = "STEAL"
PHASES = (EXEC, WAIT, STEAL)


class Denied(Exception):
    """Fail-closed model denial; ``code`` mirrors the candidate denial names."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Workload:
    """Workload constraints that can only narrow the eligible intersection."""

    required_features: int = BASE | FP
    affinity: frozenset[int] | None = None
    partitions: frozenset[int] | None = None


@dataclass(frozen=True)
class CpuRecord:
    cpu: int
    generation: int
    online: str = "Online"  # Online | Offline | Unknown
    health: str = "Healthy"  # Healthy | Unhealthy | Draining | Suspect | Unknown
    admission: str = "Admitted"  # Admitted | NotAdmitted | Unknown
    isa: int | None = BASE | FP | ATOMICS
    partition: int = PART_A


@dataclass(frozen=True)
class Eligible:
    version: int
    cpu: int
    profile_generation: int
    cpu_generation: int


@dataclass(frozen=True)
class StopProof:
    """Synthetic protected stop evidence.

    ``kind`` is a candidate-local symbol.  Timeout, ACK and raw observations
    are represented as StopProof objects in negative tests only to show that
    the verifier refuses them; they are never minted as evidence by the model.
    """

    proof_id: str
    kind: str
    boot_epoch: int
    cpu: int
    cpu_generation: int
    object_generation: int | None = None
    owner_epoch: int | None = None
    verified: bool = True


@dataclass
class Owner:
    object_id: str
    object_generation: int
    owner_epoch: int
    cpu: int
    cpu_generation: int
    state: str = "STABLE"  # STABLE | TRANSFER_PENDING
    no_new_dispatch: bool = False
    pending_refs: int = 0
    pending_tlb_ack: int = 0
    pending_dma: int = 0
    consumed_ns: int = 0
    debt_ns: int = 0
    cycle_anchor_ns: int = 0


@dataclass(frozen=True)
class TransferResult:
    object_generation: int
    old_owner_epoch: int
    new_owner_epoch: int
    old_cpu: int
    old_cpu_generation: int
    new_cpu: int
    new_cpu_generation: int


@dataclass
class DispatchTicket:
    ticket_id: int
    object_id: str
    object_generation: int
    owner_epoch: int
    cpu: int
    cpu_generation: int
    profile_generation: int
    request_key: str
    charged_ns: int = 0
    settled: bool = False
    unknown: bool = False


@dataclass(frozen=True)
class Interval:
    ticket_id: int
    cpu: int
    start_ns: int
    end_ns: int
    phase: str

    @property
    def duration_ns(self) -> int:
        return self.end_ns - self.start_ns


@dataclass(frozen=True)
class Snapshot:
    version: int
    generation: int
    records: dict[int, CpuRecord]
    topology_epoch: int = 0
    config_epoch: int = 0

    @classmethod
    def build(
        cls,
        generation: int,
        rows: list[CpuRecord],
        *,
        version: int = UNIFIED_PROFILE_VERSION,
        topology_epoch: int = 0,
        config_epoch: int = 0,
    ) -> "Snapshot":
        if version != UNIFIED_PROFILE_VERSION:
            raise Denied("UnsupportedVersion")
        if generation == 0:
            raise Denied("ZeroProfileGeneration")
        seen: set[int] = set()
        for row in rows:
            if row.generation == 0:
                raise Denied("ZeroCpuGeneration")
            if row.cpu in seen:
                raise Denied("DuplicateCpu")
            seen.add(row.cpu)
        return cls(
            version=version,
            generation=generation,
            records={row.cpu: row for row in rows},
            topology_epoch=topology_epoch,
            config_epoch=config_epoch,
        )

    def authorize(
        self,
        cpu: int,
        profile_generation: int,
        cpu_generation: int,
        workload: Workload | None = None,
    ) -> Eligible:
        """Evaluate the candidate eligibility predicate; fail closed."""
        workload = workload or Workload()
        if profile_generation == 0:
            raise Denied("ZeroProfileGeneration")
        if profile_generation != self.generation:
            raise Denied("StaleProfileGeneration")
        if cpu_generation == 0:
            raise Denied("ZeroCpuGeneration")
        record = self.records.get(cpu)
        if record is None:
            raise Denied("UnknownCpu")
        if cpu_generation != record.generation:
            raise Denied("StaleCpuGeneration")
        if record.online == "Offline":
            raise Denied("Offline")
        if record.online != "Online":
            raise Denied("OnlineUnknown")
        if record.health == "Unhealthy":
            raise Denied("Unhealthy")
        if record.health == "Draining":
            raise Denied("Draining")
        if record.health == "Suspect":
            raise Denied("Suspect")
        if record.health != "Healthy":
            raise Denied("HealthUnknown")
        if record.admission == "NotAdmitted":
            raise Denied("NotAdmitted")
        if record.admission != "Admitted":
            raise Denied("AdmissionUnknown")
        if record.isa is None:
            raise Denied("CapabilityUnknown")
        if record.isa & ~KNOWN_FEATURES:
            raise Denied("CapabilityUnclassified")
        if workload.required_features & ~KNOWN_FEATURES:
            raise Denied("UnknownIsaRequirement")
        if record.isa & workload.required_features != workload.required_features:
            raise Denied("IsaIncompatible")
        if workload.affinity is not None and cpu not in workload.affinity:
            raise Denied("AffinityDenied")
        if (
            workload.partitions is not None
            and record.partition not in workload.partitions
        ):
            raise Denied("PartitionDenied")
        return Eligible(
            version=self.version,
            cpu=cpu,
            profile_generation=profile_generation,
            cpu_generation=cpu_generation,
        )

    def eligible(self, workload: Workload | None = None) -> tuple[Eligible, ...]:
        workload = workload or Workload()
        out = []
        for cpu, record in sorted(self.records.items()):
            try:
                out.append(
                    self.authorize(
                        cpu, self.generation, record.generation, workload
                    )
                )
            except Denied:
                pass
        return tuple(out)

    def eligible_ids(self, workload: Workload | None = None) -> list[int]:
        return [item.cpu for item in self.eligible(workload)]


def topology(ids, *, first_generation: int = 100) -> list[CpuRecord]:
    """Build a synthetic topology; ids are opaque and may be sparse."""
    return [
        CpuRecord(cpu=cpu, generation=first_generation + cpu) for cpu in ids
    ]


def select_cpu(snapshot: Snapshot, workload: Workload | None = None) -> int:
    """Choose the first eligible CPU or fail with the explicit empty-set code."""
    eligible = snapshot.eligible(workload)
    if not eligible:
        raise Denied("NoEligibleCpu")
    return eligible[0].cpu


# The default V0.19.9 fixed four-vCPU path, mirrored from
# cpu0_v0199::{ONLINE, CONTROL_MASK, BUSINESS_MASK} and
# security::process::authorize_business_core.  This is a contrast model for
# the default build, not the unified candidate path.
FIXED_ONLINE = 0b1111
FIXED_CONTROL_CPU = 0
FIXED_CONTROL_MASK = 0b0001
FIXED_BUSINESS_MASK = 0b1110
FIXED_LAST_CPU = 3


def default_authorize_business_core(
    cpu: int,
    core_generation: int,
    business_mask: int,
    healthy_mask: int,
    draining_mask: int,
    quarantined_mask: int,
) -> None:
    """Model the default fixed path's deliberate CPU0/bounds rejection.

    Returning normally means the default path authorized the placement.
    ``Denied("Unauthorized")`` is the ordinary, expected default result for
    CPU0 (and for malformed fixed masks).  Tests must not call that rejection
    a failure: the default path is intentionally unchanged by the
    default-off unified candidate feature.
    """
    if cpu == FIXED_CONTROL_CPU or cpu < 0 or cpu > FIXED_LAST_CPU:
        raise Denied("Unauthorized")
    if (
        core_generation == 0
        or business_mask & ~FIXED_BUSINESS_MASK != 0
        or healthy_mask & ~FIXED_ONLINE != 0
        or draining_mask & ~FIXED_ONLINE != 0
        or quarantined_mask & ~FIXED_ONLINE != 0
        or (
            (1 << cpu)
            & business_mask
            & healthy_mask
            & ~draining_mask
            & ~quarantined_mask
            == 0
        )
    ):
        raise Denied("Unauthorized")


class Model:
    """Small in-memory integration model: eligibility + owner + StopProof +
    dispatch ticketing + actual-CPU interval accounting.

    The model holds exactly one ``DispatchTicket`` per object and one per CPU
    at a time, so "unique owner" is enforced by construction and by explicit
    transition rules.  It is not a scheduler and does not model real time,
    capacity reservation, callback latency, IRQ routing or starvation.
    """

    def __init__(
        self,
        *,
        rows: list[CpuRecord] | None = None,
        boot_epoch: int = 7,
        generation: int = 17,
        topology_epoch: int = 3,
        config_epoch: int = 5,
    ):
        rows = topology((0, 7, 40)) if rows is None else rows
        self.boot_epoch = boot_epoch
        self.snapshot = Snapshot.build(
            generation,
            rows,
            topology_epoch=topology_epoch,
            config_epoch=config_epoch,
        )
        self.used_generations = {(row.cpu, row.generation) for row in rows}
        self.closed_generations: set[tuple[int, int]] = set()
        self.retired_generations: set[tuple[int, int]] = set()
        self.owners: dict[str, Owner] = {}
        self.tickets: list[DispatchTicket] = []
        self.active: dict[str, DispatchTicket] = {}
        self.cpu_busy: dict[int, DispatchTicket] = {}
        self.intervals: list[Interval] = []
        self.consumed_proofs: set[str] = set()
        self.transfers: list[TransferResult] = []
        self.charged_by_cpu: dict[int, int] = defaultdict(int)
        self.charged_by_object: dict[str, int] = defaultdict(int)
        self.limits_ns: dict[str, int] = {}
        self.pending_transfer: dict[str, tuple[int, int, Workload]] = {}
        self.non_stop_observations: list[tuple[str, str]] = []
        self.proof_serial = 0

    # ---- setup -------------------------------------------------------------
    def add_owner(
        self,
        object_id: str,
        *,
        cpu: int,
        owner_epoch: int = 1,
        object_generation: int = 1,
        cpu_generation: int | None = None,
        **fields,
    ) -> Owner:
        if object_id in self.owners:
            raise Denied("DuplicateObject")
        record = self.snapshot.records.get(cpu)
        if record is None:
            raise Denied("UnknownCpu")
        if owner_epoch <= 0:
            raise Denied("ZeroOwnerEpoch")
        if cpu_generation is None:
            cpu_generation = record.generation
        self.owners[object_id] = Owner(
            object_id=object_id,
            object_generation=object_generation,
            owner_epoch=owner_epoch,
            cpu=cpu,
            cpu_generation=cpu_generation,
            **fields,
        )
        return self.owners[object_id]

    def owner(self, object_id: str) -> Owner:
        try:
            return self.owners[object_id]
        except KeyError:
            raise Denied("UnknownObject")

    def set_subject_limit(self, object_id: str, limit_ns: int) -> None:
        """One synthetic subject ledger limit, shared by every CPU."""
        if limit_ns <= 0:
            raise Denied("InvalidLimit")
        self.limits_ns[object_id] = limit_ns

    def observe_non_stop(self, object_id: str, kind: str) -> None:
        """Record a timeout/ACK/observation.  It never changes an owner."""
        if kind not in NON_STOP_FACTS:
            raise Denied("UnknownObservation")
        self.owner(object_id)
        self.non_stop_observations.append((object_id, kind))

    # ---- eligibility snapshot publication ----------------------------------
    def publish(
        self,
        changes: dict[int, dict[str, object]] | None = None,
        *,
        topology_epoch: int | None = None,
        config_epoch: int | None = None,
        authority: str = PLATFORM_MANAGEMENT,
    ) -> Snapshot:
        if authority not in (PLATFORM_MANAGEMENT, RECOVERY_AUTHORITY):
            raise Denied("NotAuthority")
        if self.snapshot.generation >= MAX_GENERATION:
            raise Denied("GenerationExhausted")
        records = dict(self.snapshot.records)
        for cpu, patch in (changes or {}).items():
            record = records.get(cpu)
            if record is None:
                raise Denied("UnknownCpu")
            if "generation" in patch:
                raise Denied("GenerationRequiresRegistration")
            updated = replace(record, **patch)
            was_closed = (
                record.health in ("Draining", "Suspect", "Unhealthy", "Unknown")
                or record.online in ("Offline", "Unknown")
            )
            if updated.online == "Online" and (
                (cpu, record.generation) in self.retired_generations
                or (
                    was_closed
                    and (cpu, record.generation) in self.closed_generations
                )
            ):
                raise Denied("StaleCpuGeneration")
            records[cpu] = updated
            if (
                updated.health in ("Draining", "Suspect", "Unhealthy")
                or updated.online == "Offline"
            ):
                self.closed_generations.add((cpu, record.generation))
        self.snapshot = Snapshot.build(
            self.snapshot.generation + 1,
            list(records.values()),
            topology_epoch=(
                self.snapshot.topology_epoch
                if topology_epoch is None
                else topology_epoch
            ),
            config_epoch=(
                self.snapshot.config_epoch
                if config_epoch is None
                else config_epoch
            ),
        )
        return self.snapshot

    def add_cpu(
        self,
        cpu: int,
        generation: int,
        *,
        reservations_ok: bool = True,
        config_admitted: bool = True,
        authority: str = PLATFORM_MANAGEMENT,
        **record_fields,
    ) -> Snapshot:
        if authority not in (PLATFORM_MANAGEMENT, RECOVERY_AUTHORITY):
            raise Denied("NotAuthority")
        if generation == 0:
            raise Denied("ZeroCpuGeneration")
        if (cpu, generation) in self.used_generations:
            raise Denied("StaleCpuGeneration")
        old = self.snapshot.records.get(cpu)
        if old is not None and old.online != "Offline":
            raise Denied("CpuAlreadyPresent")
        if not reservations_ok:
            raise Denied("ReservationUnavailable")
        if not config_admitted:
            raise Denied("NotAdmitted")
        if self.snapshot.generation >= MAX_GENERATION:
            raise Denied("GenerationExhausted")
        record = CpuRecord(cpu=cpu, generation=generation, **record_fields)
        records = dict(self.snapshot.records)
        records[cpu] = record
        self.snapshot = Snapshot.build(
            self.snapshot.generation + 1,
            list(records.values()),
            topology_epoch=self.snapshot.topology_epoch,
            config_epoch=self.snapshot.config_epoch,
        )
        self.used_generations.add((cpu, generation))
        return self.snapshot

    @staticmethod
    def next_generation(old: int) -> int | None:
        """No wrap: an exhausted generation space cannot allocate another."""
        if old >= MAX_GENERATION:
            return None
        return old + 1

    # ---- LP-D: dispatch admission -----------------------------------------
    def dispatch(
        self,
        object_id: str,
        *,
        cpu: int | None = None,
        workload: Workload | None = None,
        expected_owner_epoch: int | None = None,
        request_key: str | None = None,
    ) -> DispatchTicket:
        owner = self.owner(object_id)
        if object_id in self.active:
            raise Denied("AlreadyDispatched")
        if owner.no_new_dispatch or owner.state != "STABLE":
            raise Denied("OwnerFenced")
        if (
            expected_owner_epoch is not None
            and expected_owner_epoch != owner.owner_epoch
        ):
            raise Denied("StaleOwnerEpoch")
        target = owner.cpu if cpu is None else cpu
        if target != owner.cpu:
            raise Denied("NotOwner")
        record = self.snapshot.records.get(target)
        if record is None:
            raise Denied("UnknownCpu")
        if owner.cpu_generation != record.generation:
            raise Denied("StaleCpuGeneration")
        if target in self.cpu_busy:
            raise Denied("CpuBusy")
        eligible = self.snapshot.authorize(
            target,
            self.snapshot.generation,
            owner.cpu_generation,
            workload or Workload(),
        )
        ticket = DispatchTicket(
            ticket_id=len(self.tickets) + 1,
            object_id=object_id,
            object_generation=owner.object_generation,
            owner_epoch=owner.owner_epoch,
            cpu=eligible.cpu,
            cpu_generation=eligible.cpu_generation,
            profile_generation=eligible.profile_generation,
            request_key=request_key or f"r{len(self.tickets) + 1}",
        )
        self.tickets.append(ticket)
        self.active[object_id] = ticket
        self.cpu_busy[target] = ticket
        return ticket

    # ---- actual-CPU interval accounting ------------------------------------
    def record(
        self,
        ticket: DispatchTicket,
        *,
        cpu: int,
        start_ns: int,
        end_ns: int,
        phase: str = EXEC,
    ) -> Interval:
        if ticket not in self.tickets:
            raise Denied("UnknownTicket")
        if ticket.settled:
            raise Denied("TicketAlreadySettled")
        if self.active.get(ticket.object_id) is not ticket:
            raise Denied("TicketNotActive")
        if phase not in PHASES:
            raise Denied("UnknownPhase")
        if ticket.cpu != cpu:
            raise Denied("WrongCpu")
        record = self.snapshot.records.get(cpu)
        if record is None or record.generation != ticket.cpu_generation:
            raise Denied("StaleCpuGeneration")
        if (
            not isinstance(start_ns, int)
            or not isinstance(end_ns, int)
            or start_ns < 0
            or end_ns <= start_ns
        ):
            raise Denied("MeasurementInconsistent")
        for existing in self.intervals:
            if (
                existing.cpu == cpu
                and start_ns < existing.end_ns
                and existing.start_ns < end_ns
            ):
                raise Denied("CpuTickOverlap")
        delta = end_ns - start_ns
        if phase == EXEC:
            limit = self.limits_ns.get(ticket.object_id)
            if limit is not None and self.charged_by_object[ticket.object_id] + delta > limit:
                raise Denied("SubjectBudgetExceeded")
        interval = Interval(ticket.ticket_id, cpu, start_ns, end_ns, phase)
        self.intervals.append(interval)
        if phase == EXEC:
            ticket.charged_ns += delta
            self.charged_by_cpu[cpu] += delta
            self.charged_by_object[ticket.object_id] += delta
        return interval

    def mark_unknown(self, ticket: DispatchTicket) -> DispatchTicket:
        """Retain an unmeasured obligation; do not release it as zero."""
        if ticket not in self.tickets:
            raise Denied("UnknownTicket")
        if ticket.settled:
            raise Denied("TicketAlreadySettled")
        ticket.unknown = True
        return ticket

    def settle(
        self, ticket: DispatchTicket, *, allow_unknown_resolution: bool = False
    ) -> DispatchTicket:
        if ticket not in self.tickets:
            raise Denied("UnknownTicket")
        if ticket.settled:
            raise Denied("TicketAlreadySettled")
        if self.active.get(ticket.object_id) is not ticket:
            raise Denied("TicketNotActive")
        if ticket.unknown:
            if not allow_unknown_resolution or ticket.charged_ns == 0:
                raise Denied("MeasurementUnknown")
            ticket.unknown = False
        ticket.settled = True
        self.active.pop(ticket.object_id, None)
        if self.cpu_busy.get(ticket.cpu) is ticket:
            del self.cpu_busy[ticket.cpu]
        self.owners[ticket.object_id].consumed_ns += ticket.charged_ns
        return ticket

    def exec_intervals(self, ticket: DispatchTicket | None = None) -> list[Interval]:
        return [
            item
            for item in self.intervals
            if item.phase == EXEC
            and (ticket is None or item.ticket_id == ticket.ticket_id)
        ]

    def exec_total_from_intervals(self, ticket: DispatchTicket | None = None) -> int:
        return sum(item.duration_ns for item in self.exec_intervals(ticket))

    # ---- LP-T: owner transfer behind a reliable StopProof ------------------
    def begin_transfer(
        self,
        object_id: str,
        target_cpu: int,
        *,
        workload: Workload | None = None,
    ) -> Eligible:
        owner = self.owner(object_id)
        if object_id in self.active:
            raise Denied("DispatchStillActive")
        if owner.no_new_dispatch or owner.state != "STABLE":
            raise Denied("OwnerFenced")
        if target_cpu == owner.cpu:
            raise Denied("MigrationTargetIsOwner")
        record = self.snapshot.records.get(target_cpu)
        if record is None:
            raise Denied("UnknownCpu")
        workload = workload or Workload()
        eligible = self.snapshot.authorize(
            target_cpu, self.snapshot.generation, record.generation, workload
        )
        self.pending_transfer[object_id] = (
            target_cpu,
            record.generation,
            workload,
        )
        owner.state = "TRANSFER_PENDING"
        owner.no_new_dispatch = True
        return eligible

    def proof_for(
        self,
        owner_or_id: str | Owner,
        *,
        kind: str = "protected_reset",
        proof_id: str | None = None,
        verified: bool = True,
        boot_epoch: int | None = None,
        cpu: int | None = None,
        cpu_generation: int | None = None,
        object_generation: int | None = None,
        owner_epoch: int | None = None,
    ) -> StopProof:
        owner = (
            self.owner(owner_or_id)
            if isinstance(owner_or_id, str)
            else owner_or_id
        )
        self.proof_serial += 1
        return StopProof(
            proof_id=proof_id or f"proof-{self.proof_serial}",
            kind=kind,
            boot_epoch=self.boot_epoch if boot_epoch is None else boot_epoch,
            cpu=owner.cpu if cpu is None else cpu,
            cpu_generation=(
                owner.cpu_generation
                if cpu_generation is None
                else cpu_generation
            ),
            object_generation=(
                owner.object_generation
                if object_generation is None
                else object_generation
            ),
            owner_epoch=(
                owner.owner_epoch if owner_epoch is None else owner_epoch
            ),
            verified=verified,
        )

    def _stop_proof_denial(
        self, proof: StopProof | None, owner: Owner
    ) -> str | None:
        if proof is None:
            return "StopProofMissing"
        if proof.kind not in STOP_PROOF_KINDS:
            return "StopProofNotReliable"
        if not proof.verified:
            return "StopProofUnverified"
        if proof.proof_id in self.consumed_proofs:
            return "StopProofConsumed"
        if proof.boot_epoch != self.boot_epoch:
            return "StaleStopProof"
        if proof.cpu != owner.cpu or proof.cpu_generation != owner.cpu_generation:
            return "StaleStopProof"
        if proof.object_generation not in (None, owner.object_generation):
            return "StaleStopProof"
        if proof.owner_epoch not in (None, owner.owner_epoch):
            return "StaleStopProof"
        return None

    def commit_transfer(
        self, object_id: str, proof: StopProof | None
    ) -> TransferResult:
        owner = self.owner(object_id)
        pending = self.pending_transfer.get(object_id)
        if owner.state != "TRANSFER_PENDING" or pending is None:
            raise Denied("TransferNotReserved")
        denial = self._stop_proof_denial(proof, owner)
        if denial is not None:
            raise Denied(denial)
        if owner.pending_refs or owner.pending_tlb_ack or owner.pending_dma:
            raise Denied("DrainIncomplete")
        target_cpu, target_generation, workload = pending
        record = self.snapshot.records.get(target_cpu)
        if record is None:
            raise Denied("UnknownCpu")
        if record.generation != target_generation:
            raise Denied("StaleTargetGeneration")
        if owner.owner_epoch >= MAX_GENERATION:
            raise Denied("GenerationExhausted")
        self.snapshot.authorize(
            target_cpu, self.snapshot.generation, target_generation, workload
        )
        old_epoch = owner.owner_epoch
        old_cpu = owner.cpu
        old_generation = owner.cpu_generation
        owner.owner_epoch = old_epoch + 1
        owner.cpu = target_cpu
        owner.cpu_generation = target_generation
        owner.state = "STABLE"
        owner.no_new_dispatch = False
        self.consumed_proofs.add(proof.proof_id)
        del self.pending_transfer[object_id]
        result = TransferResult(
            object_generation=owner.object_generation,
            old_owner_epoch=old_epoch,
            new_owner_epoch=owner.owner_epoch,
            old_cpu=old_cpu,
            old_cpu_generation=old_generation,
            new_cpu=target_cpu,
            new_cpu_generation=target_generation,
        )
        self.transfers.append(result)
        return result


# The facets a reviewer asked the I10 acceptance carrier to exercise.  This is
# a preparation checklist, not a formal TestRegistry or Verdict:
# if any referenced test disappears, the meta test below fails.
REQUIRED_PREPARATION_FACETS = {
    "unified_eligibility": (
        "test_e01_eligibility_formula_for_1_2_4_cpu_topologies",
        "test_e02_cpu0_and_sparse_ids_use_the_same_denial_predicate",
    ),
    "feature_unified_vs_default_fixed_contrast": (
        "test_feature_contrast_unified_candidate_admits_cpu0_while_default_fixed_path_denies",
        "test_feature_contrast_default_fixed_path_keeps_cpu1_to_cpu3_and_fails_closed",
    ),
    "cpu0_business": (
        "test_e02_cpu0_and_sparse_ids_use_the_same_denial_predicate",
        "test_t01_one_cpu_runs_control_role_and_business_under_same_formula",
        "test_t02_two_cpu_cpu0_business_with_control_on_other_cpu",
    ),
    "topology_1_2_4_cpu": (
        "test_e01_eligibility_formula_for_1_2_4_cpu_topologies",
        "test_t01_one_cpu_runs_control_role_and_business_under_same_formula",
        "test_t02_two_cpu_cpu0_business_with_control_on_other_cpu",
        "test_t03_four_cpu_concurrent_owners_and_cross_cpu_conservation",
    ),
    "empty_eligible_set": (
        "test_e03_empty_eligible_set_yields_no_dispatch",
    ),
    "sparse_cpu_ids": (
        "test_e02_cpu0_and_sparse_ids_use_the_same_denial_predicate",
        "test_e03_empty_eligible_set_yields_no_dispatch",
    ),
    "generation_exhaustion": (
        "test_e04_generation_zero_stale_duplicate_and_exhaustion_are_rejected",
        "test_b05_owner_profile_and_cpu_generation_exhaustion_deny_transfer",
    ),
    "unique_owner": (
        "test_o01_single_owner_per_object_and_per_cpu_is_enforced",
        "test_o04_old_epoch_old_generation_and_replayed_proof_are_rejected",
        "test_t03_four_cpu_concurrent_owners_and_cross_cpu_conservation",
    ),
    "billing_conservation": (
        "test_b01_exec_intervals_are_charged_once_and_cross_cpu_summed",
        "test_b02_wait_and_steal_are_not_charged_as_cpu",
        "test_b03_unknown_metering_is_retained_not_zero",
        "test_b04_double_settle_overlap_and_wrong_cpu_are_rejected",
    ),
    "stop_proof_is_not_timeout_or_ack": (
        "test_o02_transfer_order_reliable_stop_proof_and_binding",
        "test_o03_timeout_ack_and_observation_are_not_stop_proofs",
    ),
}


class UnifiedAcceptanceHarness(unittest.TestCase):
    def test_meta_preparation_only_status_and_required_facets_are_live(self):
        self.assertEqual(STATUS, "PREPARATION_ONLY")
        self.assertEqual(ACTUAL_ACCEPTANCE, "UNKNOWN")
        for facet, names in REQUIRED_PREPARATION_FACETS.items():
            with self.subTest(facet=facet):
                self.assertTrue(names)
                for name in names:
                    method = getattr(type(self), name, None)
                    self.assertTrue(
                        callable(method),
                        msg=f"required preparation facet {facet!r} lost test {name!r}",
                    )
                    self.assertTrue(name.startswith("test_"))

    # ---- eligibility ------------------------------------------------------
    def test_e01_eligibility_formula_for_1_2_4_cpu_topologies(self):
        for ids in ((0,), (0, 3), (0, 1, 2, 3)):
            with self.subTest(ids=ids):
                snapshot = Snapshot.build(17, topology(ids))
                eligible = snapshot.eligible()
                self.assertEqual([item.cpu for item in eligible], list(ids))
                for item in eligible:
                    self.assertEqual(item.version, UNIFIED_PROFILE_VERSION)
                    self.assertEqual(item.profile_generation, 17)
                    self.assertEqual(
                        item.cpu_generation, snapshot.records[item.cpu].generation
                    )
        # Sparse, non-contiguous locators are ordinary members of the same set.
        sparse = Snapshot.build(17, topology((7,)))
        self.assertEqual(sparse.eligible_ids(), [7])
        mixed = Snapshot.build(17, topology((3, 19, 40)))
        self.assertEqual(mixed.eligible_ids(), [3, 19, 40])
        # Every gate can only narrow the A-set.
        narrowed = mixed.eligible(
            Workload(affinity=frozenset({19}), partitions=frozenset({PART_A}))
        )
        self.assertEqual([item.cpu for item in narrowed], [19])

    def test_e02_cpu0_and_sparse_ids_use_the_same_denial_predicate(self):
        # CPU0 is ordinary once it satisfies every gate.
        self.assertEqual(
            Snapshot.build(17, topology((0,))).eligible_ids(), [0]
        )
        self.assertEqual(
            Snapshot.build(17, topology((7,))).eligible_ids(), [7]
        )
        cases = (
            ("Offline", {"online": "Offline"}),
            ("OnlineUnknown", {"online": "Unknown"}),
            ("Unhealthy", {"health": "Unhealthy"}),
            ("Draining", {"health": "Draining"}),
            ("Suspect", {"health": "Suspect"}),
            ("HealthUnknown", {"health": "Unknown"}),
            ("NotAdmitted", {"admission": "NotAdmitted"}),
            ("AdmissionUnknown", {"admission": "Unknown"}),
            ("CapabilityUnknown", {"isa": None}),
            ("CapabilityUnclassified", {"isa": BASE | UNKNOWN_FEATURE}),
        )
        for cpu in (0, 7):
            for expected, patch in cases:
                with self.subTest(cpu=cpu, expected=expected):
                    record = replace(
                        CpuRecord(cpu=cpu, generation=100 + cpu), **patch
                    )
                    snapshot = Snapshot.build(17, [record])
                    with self.assertRaises(Denied) as denied:
                        snapshot.authorize(
                            cpu, snapshot.generation, record.generation
                        )
                    self.assertEqual(denied.exception.code, expected)
                    self.assertEqual(snapshot.eligible_ids(), [])
        # Workload-side gates give the same code to CPU0 and a sparse CPU.
        for cpu in (0, 7):
            snapshot = Snapshot.build(17, topology((cpu,)))
            with self.subTest(cpu=cpu, gate="affinity"):
                with self.assertRaises(Denied) as denied:
                    snapshot.authorize(
                        cpu,
                        snapshot.generation,
                        snapshot.records[cpu].generation,
                        Workload(affinity=frozenset()),
                    )
                self.assertEqual(denied.exception.code, "AffinityDenied")
            with self.subTest(cpu=cpu, gate="partition"):
                with self.assertRaises(Denied) as denied:
                    snapshot.authorize(
                        cpu,
                        snapshot.generation,
                        snapshot.records[cpu].generation,
                        Workload(partitions=frozenset({PART_B})),
                    )
                self.assertEqual(denied.exception.code, "PartitionDenied")
            with self.subTest(cpu=cpu, gate="features"):
                with self.assertRaises(Denied) as denied:
                    snapshot.authorize(
                        cpu,
                        snapshot.generation,
                        snapshot.records[cpu].generation,
                        Workload(required_features=SIMD),
                    )
                self.assertEqual(denied.exception.code, "IsaIncompatible")
        # A CPU0 that satisfies all gates is dispatched by the same path.
        model = Model(rows=topology((0,)))
        model.add_owner("business", cpu=0)
        ticket = model.dispatch("business", request_key="r-cpu0")
        self.assertEqual(ticket.cpu, 0)
        self.assertEqual(ticket.owner_epoch, 1)

    def test_feature_contrast_unified_candidate_admits_cpu0_while_default_fixed_path_denies(
        self,
    ):
        # The same healthy, admitted, generation-matched CPU0 has two
        # different answers under the two explicitly separated paths.
        snapshot = Snapshot.build(17, topology((0,)))
        cpu0_record = snapshot.records[0]
        eligible = snapshot.authorize(
            0, snapshot.generation, cpu0_record.generation
        )
        self.assertEqual(eligible.cpu, 0)
        self.assertEqual(eligible.cpu_generation, cpu0_record.generation)
        with self.assertRaises(Denied) as denied:
            default_authorize_business_core(
                0, 7, FIXED_BUSINESS_MASK, FIXED_ONLINE, 0, 0
            )
        self.assertEqual(denied.exception.code, "Unauthorized")
        # An all-ones mask must not weaken the default CPU0 rejection either.
        with self.assertRaises(Denied):
            default_authorize_business_core(0, 7, 0b1111, 0b1111, 0, 0)

    def test_feature_contrast_default_fixed_path_keeps_cpu1_to_cpu3_and_fails_closed(
        self,
    ):
        # Default fixed path: CPU1-3 are the only business CPUs with the
        # V0.19.9 masks.  This is the baseline that the candidate feature must
        # leave untouched, not a failing legacy case.
        for cpu in (1, 2, 3):
            with self.subTest(allowed_cpu=cpu):
                default_authorize_business_core(
                    cpu, 1, FIXED_BUSINESS_MASK, FIXED_BUSINESS_MASK, 0, 0
                )
        for cpu in (0, 4, 63, 64, 0xFFFF):
            with self.subTest(denied_cpu=cpu):
                with self.assertRaises(Denied) as denied:
                    default_authorize_business_core(
                        cpu, 1, FIXED_BUSINESS_MASK, FIXED_BUSINESS_MASK, 0, 0
                    )
                self.assertEqual(denied.exception.code, "Unauthorized")
        for name, args in (
            ("zero generation", (1, 0, 0b1110, 0b1110, 0, 0)),
            ("business outside mask", (1, 1, 0b1111, 0b1111, 0, 0)),
            ("draining", (1, 1, 0b1110, 0b1110, 0b0010, 0)),
            ("quarantined", (1, 1, 0b1110, 0b1110, 0, 0b0010)),
        ):
            with self.subTest(rejection=name):
                with self.assertRaises(Denied):
                    default_authorize_business_core(*args)

    def test_e03_empty_eligible_set_yields_no_dispatch(self):
        all_closed = [
            replace(row, health="Draining") for row in topology((0, 3))
        ]
        snapshot = Snapshot.build(17, all_closed)
        self.assertEqual(snapshot.eligible_ids(), [])
        with self.assertRaises(Denied) as denied:
            select_cpu(snapshot)
        self.assertEqual(denied.exception.code, "NoEligibleCpu")

        model = Model(rows=topology((0, 3)))
        model.add_owner("T", cpu=0)
        model.publish({0: {"online": "Offline"}, 3: {"online": "Offline"}})
        with self.assertRaises(Denied) as denied:
            model.dispatch("T")
        self.assertEqual(denied.exception.code, "Offline")
        self.assertEqual(model.tickets, [])

        # Empty affinity / partition sets allow none.
        snapshot = Snapshot.build(17, topology((0, 3)))
        for workload in (
            Workload(affinity=frozenset()),
            Workload(partitions=frozenset()),
            Workload(affinity=frozenset({999})),
            Workload(partitions=frozenset({999})),
        ):
            with self.subTest(workload=workload):
                self.assertEqual(snapshot.eligible_ids(workload), [])
                with self.assertRaises(Denied):
                    select_cpu(snapshot, workload)

    def test_e04_generation_zero_stale_duplicate_and_exhaustion_are_rejected(self):
        with self.assertRaises(Denied) as denied:
            Snapshot.build(17, topology((0,)), version=2)
        self.assertEqual(denied.exception.code, "UnsupportedVersion")
        with self.assertRaises(Denied) as denied:
            Snapshot.build(0, topology((0,)))
        self.assertEqual(denied.exception.code, "ZeroProfileGeneration")
        with self.assertRaises(Denied) as denied:
            Snapshot.build(17, [CpuRecord(cpu=0, generation=0)])
        self.assertEqual(denied.exception.code, "ZeroCpuGeneration")
        with self.assertRaises(Denied) as denied:
            Snapshot.build(17, topology((0,)) + topology((0,)))
        self.assertEqual(denied.exception.code, "DuplicateCpu")

        snapshot = Snapshot.build(17, topology((0, 7)))
        record = snapshot.records[7]
        for profile_generation, cpu_generation, expected in (
            (0, record.generation, "ZeroProfileGeneration"),
            (16, record.generation, "StaleProfileGeneration"),
            (17, 0, "ZeroCpuGeneration"),
            (17, record.generation + 1, "StaleCpuGeneration"),
            (17, record.generation, "UnknownCpu"),
        ):
            with self.subTest(expected=expected):
                cpu = 999 if expected == "UnknownCpu" else 7
                with self.assertRaises(Denied) as denied:
                    snapshot.authorize(
                        cpu, profile_generation, cpu_generation
                    )
                self.assertEqual(denied.exception.code, expected)

        # An idle hot-add needs a fresh generation; a used generation is rejected.
        model = Model(rows=topology((0, 3)))
        model.publish({3: {"online": "Offline"}})
        with self.assertRaises(Denied) as denied:
            model.add_cpu(3, 103)
        self.assertEqual(denied.exception.code, "StaleCpuGeneration")
        model.add_cpu(3, 203)
        self.assertEqual(model.snapshot.records[3].generation, 203)
        self.assertEqual(model.snapshot.eligible_ids(), [0, 3])
        model.publish({3: {"online": "Offline"}})
        with self.assertRaises(Denied) as denied:
            model.add_cpu(3, 303, reservations_ok=False)
        self.assertEqual(denied.exception.code, "ReservationUnavailable")
        with self.assertRaises(Denied) as denied:
            model.add_cpu(9, 42, config_admitted=False)
        self.assertEqual(denied.exception.code, "NotAdmitted")
        # A closed generation cannot be re-onlined without a new generation.
        model.publish({0: {"health": "Suspect"}})
        with self.assertRaises(Denied) as denied:
            model.publish({0: {"health": "Healthy"}})
        self.assertEqual(denied.exception.code, "StaleCpuGeneration")

    def test_e05_unknown_states_and_unclassified_features_fail_closed(self):
        snapshot = Snapshot.build(17, topology((0,)))
        record = snapshot.records[0]
        with self.assertRaises(Denied) as denied:
            snapshot.authorize(
                0,
                snapshot.generation,
                record.generation,
                Workload(required_features=UNKNOWN_FEATURE),
            )
        self.assertEqual(denied.exception.code, "UnknownIsaRequirement")
        # Unknown capability denies even an empty feature requirement.
        for fields in (
            {"online": "Unknown"},
            {"health": "Unknown"},
            {"admission": "Unknown"},
            {"isa": None},
        ):
            with self.subTest(fields=fields):
                closed = Snapshot.build(17, [replace(record, **fields)])
                with self.assertRaises(Denied):
                    closed.authorize(0, closed.generation, record.generation)

    # ---- unique owner / StopProof ----------------------------------------
    def test_o01_single_owner_per_object_and_per_cpu_is_enforced(self):
        model = Model(rows=topology((0, 3)))
        model.add_owner("A", cpu=0)
        model.add_owner("B", cpu=3)
        ticket = model.dispatch("A")
        self.assertEqual(ticket.cpu, 0)
        # No second in-flight owner for the same object.
        with self.assertRaises(Denied) as denied:
            model.dispatch("A")
        self.assertEqual(denied.exception.code, "AlreadyDispatched")
        # A second object cannot share the same CPU while A is in flight.
        model.add_owner("C", cpu=0)
        with self.assertRaises(Denied) as denied:
            model.dispatch("C")
        self.assertEqual(denied.exception.code, "CpuBusy")
        # B on another CPU is fine: CPU0 is not a global exclusive control slot.
        ticket_b = model.dispatch("B")
        self.assertEqual(ticket_b.cpu, 3)
        self.assertNotEqual(ticket.ticket_id, ticket_b.ticket_id)
        # After A returns, the same owner can be admitted again (single owner,
        # not single-use object).
        model.record(ticket, cpu=0, start_ns=0, end_ns=10)
        model.settle(ticket)
        again = model.dispatch("A")
        self.assertNotEqual(again.ticket_id, ticket.ticket_id)
        self.assertEqual(again.owner_epoch, ticket.owner_epoch)

    def test_o02_transfer_order_reliable_stop_proof_and_binding(self):
        model = Model(rows=topology((0, 3)))
        model.add_owner(
            "T",
            cpu=0,
            owner_epoch=4,
            object_generation=11,
            consumed_ns=1000,
            debt_ns=7,
            cycle_anchor_ns=55,
        )
        ticket = model.dispatch("T")
        with self.assertRaises(Denied) as denied:
            model.begin_transfer("T", 3)
        self.assertEqual(denied.exception.code, "DispatchStillActive")
        model.record(ticket, cpu=0, start_ns=0, end_ns=100)
        model.settle(ticket)

        model.begin_transfer("T", 3)
        with self.assertRaises(Denied) as denied:
            model.dispatch("T")
        self.assertEqual(denied.exception.code, "OwnerFenced")
        with self.assertRaises(Denied) as denied:
            model.commit_transfer("T", None)
        self.assertEqual(denied.exception.code, "StopProofMissing")

        # A correctly bound proof commits exactly one owner_epoch.
        proof = model.proof_for("T")
        result = model.commit_transfer("T", proof)
        owner = model.owner("T")
        self.assertEqual(result.old_owner_epoch, 4)
        self.assertEqual(result.new_owner_epoch, 5)
        self.assertEqual(owner.owner_epoch, 5)
        self.assertEqual(owner.cpu, 3)
        self.assertEqual(owner.cpu_generation, model.snapshot.records[3].generation)
        self.assertEqual(owner.object_generation, 11)
        self.assertEqual(owner.consumed_ns, 1100)
        self.assertEqual(owner.debt_ns, 7)
        self.assertEqual(owner.cycle_anchor_ns, 55)
        self.assertFalse(owner.no_new_dispatch)
        self.assertEqual(owner.state, "STABLE")
        self.assertEqual(owner.consumed_ns, 1100)

        # The proof is single-use and cannot commit another transfer.
        model.begin_transfer("T", 0)
        with self.assertRaises(Denied) as denied:
            model.commit_transfer("T", proof)
        self.assertEqual(denied.exception.code, "StopProofConsumed")
        self.assertEqual(model.owner("T").cpu, 3)

    def test_o03_timeout_ack_and_observation_are_not_stop_proofs(self):
        model = Model(rows=topology((0, 3)))
        model.add_owner("T", cpu=0, owner_epoch=2, object_generation=9)
        ticket = model.dispatch("T")
        model.record(ticket, cpu=0, start_ns=0, end_ns=10)
        model.settle(ticket)
        model.begin_transfer("T", 3)
        before = (
            model.owner("T").owner_epoch,
            model.owner("T").cpu,
            model.owner("T").cpu_generation,
            model.owner("T").state,
        )
        for kind in (
            "timeout",
            "ack",
            "offline_observation",
            "draining_observation",
            "suspect_observation",
            "epoch_change",
        ):
            with self.subTest(kind=kind):
                model.observe_non_stop("T", kind)
                forged = model.proof_for("T", kind=kind)
                with self.assertRaises(Denied) as denied:
                    model.commit_transfer("T", forged)
                self.assertEqual(
                    denied.exception.code, "StopProofNotReliable"
                )
                after = (
                    model.owner("T").owner_epoch,
                    model.owner("T").cpu,
                    model.owner("T").cpu_generation,
                    model.owner("T").state,
                )
                self.assertEqual(after, before)
        # A merely "verified flag" proof of an invalid kind is still refused.
        with self.assertRaises(Denied) as denied:
            model.commit_transfer("T", model.proof_for("T", kind="timeout"))
        self.assertEqual(denied.exception.code, "StopProofNotReliable")
        # The same state accepts only the protected proof and then moves once.
        result = model.commit_transfer("T", model.proof_for("T"))
        self.assertEqual(result.new_cpu, 3)
        self.assertEqual(result.new_owner_epoch, 3)

    def test_o04_old_epoch_old_generation_and_replayed_proof_are_rejected(self):
        model = Model(rows=topology((0, 3)))
        model.add_owner("T", cpu=0, owner_epoch=4, object_generation=11)
        model.begin_transfer("T", 3)

        wrong = (
            ("stale boot", lambda: model.proof_for("T", boot_epoch=6)),
            ("stale cpu", lambda: model.proof_for("T", cpu=7)),
            (
                "stale cpu generation",
                lambda: model.proof_for("T", cpu_generation=999),
            ),
            (
                "stale object generation",
                lambda: model.proof_for("T", object_generation=10),
            ),
            ("stale owner epoch", lambda: model.proof_for("T", owner_epoch=3)),
        )
        for label, make in wrong:
            with self.subTest(label=label):
                with self.assertRaises(Denied) as denied:
                    model.commit_transfer("T", make())
                self.assertEqual(denied.exception.code, "StaleStopProof")
                self.assertEqual(model.owner("T").cpu, 0)
        with self.assertRaises(Denied) as denied:
            model.commit_transfer("T", model.proof_for("T", verified=False))
        self.assertEqual(denied.exception.code, "StopProofUnverified")
        owner = model.owner("T")
        owner.pending_tlb_ack = 1
        with self.assertRaises(Denied) as denied:
            model.commit_transfer("T", model.proof_for("T"))
        self.assertEqual(denied.exception.code, "DrainIncomplete")
        owner.pending_tlb_ack = 0

        result = model.commit_transfer("T", model.proof_for("T"))
        self.assertEqual(result.old_owner_epoch, 4)
        self.assertEqual(result.new_owner_epoch, 5)
        # Old owner_epoch / old placement / old generation cannot authorize.
        with self.assertRaises(Denied) as denied:
            model.dispatch("T", expected_owner_epoch=4)
        self.assertEqual(denied.exception.code, "StaleOwnerEpoch")
        with self.assertRaises(Denied) as denied:
            model.dispatch("T", cpu=0)
        self.assertEqual(denied.exception.code, "NotOwner")
        # Attempting authorization against the old CPU generation fails stale.
        with self.assertRaises(Denied) as denied:
            model.snapshot.authorize(
                3,
                model.snapshot.generation,
                model.owner("T").cpu_generation - 1,
            )
        self.assertEqual(denied.exception.code, "StaleCpuGeneration")
        # A second commit without a pending transfer cannot happen.
        with self.assertRaises(Denied) as denied:
            model.commit_transfer("T", model.proof_for("T"))
        self.assertEqual(denied.exception.code, "TransferNotReserved")

    # ---- topology integration ---------------------------------------------
    def test_t01_one_cpu_runs_control_role_and_business_under_same_formula(self):
        for sole_cpu in (0, 7):
            with self.subTest(sole_cpu=sole_cpu):
                model = Model(rows=topology((sole_cpu,)))
                model.add_owner("role.control", cpu=sole_cpu)
                model.add_owner("business.main", cpu=sole_cpu)
                self.assertEqual(model.snapshot.eligible_ids(), [sole_cpu])
                # The model has no role/class placement API: both objects use
                # the same snapshot predicate and the same dispatch path.
                business = model.dispatch("business.main")
                self.assertEqual(business.cpu, sole_cpu)
                model.record(
                    business, cpu=sole_cpu, start_ns=0, end_ns=400
                )
                model.settle(business)
                control = model.dispatch("role.control")
                self.assertEqual(control.cpu, sole_cpu)
                model.record(
                    control, cpu=sole_cpu, start_ns=400, end_ns=500
                )
                model.settle(control)
                self.assertEqual(model.charged_by_object["business.main"], 400)
                self.assertEqual(model.charged_by_object["role.control"], 100)
                self.assertEqual(model.charged_by_cpu[sole_cpu], 500)
        # This is host sequencing only: real preemption / starvation freedom
        # and the single final-dispatch point remain native/QEMU obligations.

    def test_t02_two_cpu_cpu0_business_with_control_on_other_cpu(self):
        model = Model(rows=topology((0, 3)))
        model.add_owner("business", cpu=0)
        model.add_owner("control", cpu=3)
        business = model.dispatch("business")
        control = model.dispatch("control")
        self.assertEqual((business.cpu, control.cpu), (0, 3))
        model.record(business, cpu=0, start_ns=0, end_ns=120)
        model.record(control, cpu=3, start_ns=0, end_ns=30)
        model.settle(business)
        model.settle(control)
        self.assertEqual(model.charged_by_object["business"], 120)
        self.assertEqual(model.charged_by_object["control"], 30)
        self.assertEqual(model.charged_by_cpu[0], 120)
        self.assertEqual(model.charged_by_cpu[3], 30)
        # Both are ordinary dispatched owners; neither CPU is a control-only
        # slot in the eligibility model.
        self.assertEqual(model.snapshot.eligible_ids(), [0, 3])
        self.assertEqual(
            [item.object_id for item in model.tickets],
            ["business", "control"],
        )

    def test_t03_four_cpu_concurrent_owners_and_cross_cpu_conservation(self):
        model = Model(rows=topology((0, 1, 2, 3)))
        for index, cpu in enumerate((0, 3, 2, 1)):
            model.add_owner(f"T{index}", cpu=cpu, owner_epoch=1)
        tickets = [model.dispatch(f"T{index}") for index in range(4)]
        self.assertEqual([t.cpu for t in tickets], [0, 3, 2, 1])
        self.assertEqual(len({t.ticket_id for t in tickets}), 4)
        with self.assertRaises(Denied) as denied:
            model.dispatch("T0")
        self.assertEqual(denied.exception.code, "AlreadyDispatched")
        # Concurrent owner-bound intervals on distinct CPUs do not collide and
        # are charged only to their own CPU and subject.
        for index, ticket in enumerate(tickets):
            model.record(
                ticket,
                cpu=ticket.cpu,
                start_ns=1000 + index * 10,
                end_ns=1000 + index * 10 + 50,
            )
        for ticket in tickets:
            model.settle(ticket)
        self.assertEqual(model.exec_total_from_intervals(), 200)
        self.assertEqual(sum(model.charged_by_cpu.values()), 200)
        self.assertEqual(sum(model.charged_by_object.values()), 200)
        # Migrate one task and keep accumulating into the same subject ledger.
        model.begin_transfer("T0", 1)
        moved = model.commit_transfer("T0", model.proof_for("T0"))
        self.assertEqual(moved.new_cpu, 1)
        second = model.dispatch("T0")
        self.assertEqual(second.cpu, 1)
        model.record(second, cpu=1, start_ns=2000, end_ns=2030)
        model.settle(second)
        self.assertEqual(model.charged_by_object["T0"], 80)
        self.assertEqual(model.charged_by_cpu[0], 50)
        self.assertEqual(model.charged_by_cpu[1], 50 + 30)
        self.assertEqual(sum(model.charged_by_cpu.values()), 230)
        self.assertEqual(model.owner("T0").consumed_ns, 80)

    # ---- billing conservation ---------------------------------------------
    def test_b01_exec_intervals_are_charged_once_and_cross_cpu_summed(self):
        model = Model(rows=topology((0, 3)))
        model.add_owner(
            "T",
            cpu=0,
            owner_epoch=4,
            object_generation=11,
            consumed_ns=1000,
            debt_ns=7,
            cycle_anchor_ns=55,
        )
        model.set_subject_limit("T", 150)
        first = model.dispatch("T", request_key="r1")
        model.record(first, cpu=0, start_ns=0, end_ns=100)
        model.settle(first)
        self.assertEqual(model.owner("T").consumed_ns, 1100)
        self.assertEqual(model.charged_by_object["T"], 100)
        self.assertEqual(model.charged_by_cpu[0], 100)

        model.begin_transfer("T", 3)
        result = model.commit_transfer("T", model.proof_for("T"))
        self.assertEqual(result.new_owner_epoch, 5)
        self.assertEqual(result.object_generation, 11)
        owner = model.owner("T")
        self.assertEqual(owner.consumed_ns, 1100)
        self.assertEqual(owner.debt_ns, 7)
        self.assertEqual(owner.cycle_anchor_ns, 55)

        second = model.dispatch("T", request_key="r2")
        self.assertEqual(second.cpu, 3)
        # The subject ledger is shared across CPUs: 100 + 60 > 150 is refused
        # even though each CPU alone has plenty of headroom.
        with self.assertRaises(Denied) as denied:
            model.record(second, cpu=3, start_ns=200, end_ns=260)
        self.assertEqual(denied.exception.code, "SubjectBudgetExceeded")
        self.assertEqual(model.charged_by_object["T"], 100)
        self.assertEqual(model.charged_by_cpu[3], 0)
        model.record(second, cpu=3, start_ns=200, end_ns=240)
        model.settle(second)
        self.assertEqual(model.charged_by_object["T"], 140)
        self.assertEqual(model.charged_by_cpu, {0: 100, 3: 40})
        self.assertEqual(model.exec_total_from_intervals(), 140)
        self.assertEqual(
            model.charged_by_cpu[0] + model.charged_by_cpu[3], 140
        )
        self.assertEqual(model.owner("T").consumed_ns, 1140)
        # Remaining + consumed = one synthetic subject limit; no per-CPU copy.
        remaining = 150 - model.charged_by_object["T"]
        self.assertEqual(model.charged_by_object["T"] + remaining, 150)
        self.assertEqual(owner.owner_epoch, 5)
        self.assertEqual(owner.debt_ns, 7)
        self.assertEqual(owner.cycle_anchor_ns, 55)

    def test_b02_wait_and_steal_are_not_charged_as_cpu(self):
        model = Model(rows=topology((0,)))
        model.add_owner("T", cpu=0)
        ticket = model.dispatch("T")
        model.record(ticket, cpu=0, start_ns=100, end_ns=140, phase=EXEC)
        model.record(ticket, cpu=0, start_ns=140, end_ns=170, phase=WAIT)
        model.record(ticket, cpu=0, start_ns=170, end_ns=190, phase=STEAL)
        self.assertEqual(ticket.charged_ns, 40)
        self.assertEqual(model.charged_by_cpu[0], 40)
        self.assertEqual(model.charged_by_object["T"], 40)
        wall = sum(
            item.duration_ns
            for item in model.intervals
            if item.ticket_id == ticket.ticket_id
        )
        self.assertEqual(wall, 90)
        self.assertEqual(wall, 40 + 30 + 20)
        model.settle(ticket)
        self.assertEqual(model.owner("T").consumed_ns, 40)
        self.assertEqual(model.exec_total_from_intervals(ticket), 40)

    def test_b03_unknown_metering_is_retained_not_zero(self):
        model = Model(rows=topology((0,)))
        model.add_owner("T", cpu=0)
        ticket = model.dispatch("T")
        model.mark_unknown(ticket)
        # Unknown is not zero: the obligation stays and blocks reuse.
        with self.assertRaises(Denied) as denied:
            model.dispatch("T")
        self.assertEqual(denied.exception.code, "AlreadyDispatched")
        with self.assertRaises(Denied) as denied:
            model.begin_transfer("T", 0)
        self.assertEqual(denied.exception.code, "DispatchStillActive")
        with self.assertRaises(Denied) as denied:
            model.settle(ticket)
        self.assertEqual(denied.exception.code, "MeasurementUnknown")
        self.assertEqual(model.charged_by_object["T"], 0)
        self.assertFalse(ticket.settled)
        # Only a late reliable EXEC measurement can settle the original ticket.
        model.record(ticket, cpu=0, start_ns=0, end_ns=25)
        model.settle(ticket, allow_unknown_resolution=True)
        self.assertEqual(model.charged_by_object["T"], 25)
        self.assertEqual(model.owner("T").consumed_ns, 25)
        self.assertEqual(model.exec_total_from_intervals(ticket), 25)
        self.assertFalse(ticket.unknown)

    def test_b04_double_settle_overlap_and_wrong_cpu_are_rejected(self):
        model = Model(rows=topology((0, 3)))
        model.add_owner("A", cpu=0)
        model.add_owner("B", cpu=0)
        ticket = model.dispatch("A")
        model.record(ticket, cpu=0, start_ns=0, end_ns=10)
        with self.assertRaises(Denied) as denied:
            model.record(ticket, cpu=0, start_ns=6, end_ns=20)
        self.assertEqual(denied.exception.code, "CpuTickOverlap")
        with self.assertRaises(Denied) as denied:
            model.record(ticket, cpu=3, start_ns=0, end_ns=5)
        self.assertEqual(denied.exception.code, "WrongCpu")
        # Touching intervals are allowed and charged exactly once.
        model.record(ticket, cpu=0, start_ns=10, end_ns=20)
        self.assertEqual(model.charged_by_object["A"], 20)
        model.settle(ticket)
        with self.assertRaises(Denied) as denied:
            model.settle(ticket)
        self.assertEqual(denied.exception.code, "TicketAlreadySettled")
        with self.assertRaises(Denied) as denied:
            model.record(ticket, cpu=0, start_ns=20, end_ns=30)
        self.assertEqual(denied.exception.code, "TicketAlreadySettled")
        # A different object cannot double-charge overlapping CPU ticks.
        other = model.dispatch("B")
        with self.assertRaises(Denied) as denied:
            model.record(other, cpu=0, start_ns=15, end_ns=25)
        self.assertEqual(denied.exception.code, "CpuTickOverlap")
        self.assertEqual(model.charged_by_object["A"], 20)
        self.assertEqual(model.charged_by_object["B"], 0)

    def test_b05_owner_profile_and_cpu_generation_exhaustion_deny_transfer(self):
        model = Model(rows=topology((0, 3)))
        model.add_owner(
            "T", cpu=0, owner_epoch=MAX_GENERATION, object_generation=11
        )
        model.begin_transfer("T", 3)
        with self.assertRaises(Denied) as denied:
            model.commit_transfer("T", model.proof_for("T"))
        self.assertEqual(denied.exception.code, "GenerationExhausted")
        owner = model.owner("T")
        self.assertEqual(owner.owner_epoch, MAX_GENERATION)
        self.assertEqual(owner.cpu, 0)
        self.assertEqual(owner.object_generation, 11)

        self.assertEqual(Model.next_generation(MAX_GENERATION), None)
        self.assertEqual(
            Model.next_generation(MAX_GENERATION - 1), MAX_GENERATION
        )
        # A CPU at its last generation can be retired but cannot wrap around
        # and reuse that generation.
        exhausted = Model(rows=topology((0,)), generation=17)
        exhausted.publish({0: {"online": "Offline"}})
        exhausted.add_cpu(0, MAX_GENERATION)
        self.assertEqual(
            exhausted.snapshot.records[0].generation, MAX_GENERATION
        )
        exhausted.publish({0: {"online": "Offline"}})
        with self.assertRaises(Denied) as denied:
            exhausted.add_cpu(0, MAX_GENERATION)
        self.assertEqual(denied.exception.code, "StaleCpuGeneration")

        # Snapshot generation exhaustion stops publication instead of wrapping.
        last = Model(rows=topology((0,)), generation=MAX_GENERATION)
        with self.assertRaises(Denied) as denied:
            last.publish({0: {"health": "Draining"}})
        self.assertEqual(denied.exception.code, "GenerationExhausted")
        with self.assertRaises(Denied) as denied:
            last.add_cpu(1, 1)
        self.assertEqual(denied.exception.code, "GenerationExhausted")


if __name__ == "__main__":
    unittest.main()
