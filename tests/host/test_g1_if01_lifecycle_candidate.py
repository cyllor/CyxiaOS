"""Candidate host model for G1-IF-01 lifecycle_and_linearization.

This file is preparation material for the A09 lifecycle/linearization gap.  It
is a pure-Python abstraction of the predicates in
``docs/implementation/g1-if01-lifecycle-linearization-20261219.md``.  It is NOT
a production scheduler, NOT a frozen G1 contract, and does NOT establish real
CPU stop, weak-memory, TLB/DMA/IRQ visibility, cache maintenance or native
budget evidence.  No production path imports or calls this code.

The vectors cover at least eight positive and eight negative cases; see the
``test_lc_p*``/``test_lc_n*`` methods below.  The model deliberately keeps
three notions separate: eligibility snapshot, owner epoch/location, and
protected stop proof.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import unittest

# Candidate feature bits (the Rust candidate model's KNOWN set has five bits).
BASE = 1 << 0
FP = 1 << 1
SIMD = 1 << 2
ATOMICS = 1 << 3
CRYPTO = 1 << 4
KNOWN_FEATURES = (1 << 5) - 1
UNKNOWN_FEATURE = 1 << 63
PART_A = 2
PART_B = 9
MAX_GENERATION = (1 << 64) - 1

PLATFORM_MANAGEMENT = "platform_management"
RECOVERY_AUTHORITY = "recovery_authority"


class Denied(Exception):
    """A fail-closed model denial; ``reason`` mirrors candidate names."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Eligible:
    version: int
    cpu: int
    profile_generation: int
    cpu_generation: int


@dataclass(frozen=True)
class CpuRecord:
    cpu: int
    generation: int
    online: str = "Online"
    health: str = "Healthy"
    admission: str = "Admitted"
    isa: int | None = BASE | FP | ATOMICS
    partition: int = PART_A


@dataclass(frozen=True)
class StopProof:
    proof_id: str
    boot_epoch: int
    cpu: int
    cpu_generation: int
    object_generation: int | None = None
    owner_epoch: int | None = None
    verified: bool = True
    kind: str = "reset"


@dataclass
class DispatchTicket:
    object_generation: int
    owner_epoch: int
    cpu: int
    cpu_generation: int
    profile_generation: int
    request_key: str
    settled: bool = False
    settled_cost: int = 0


@dataclass
class Owner:
    object_id: str
    object_generation: int
    owner_epoch: int
    cpu: int
    cpu_generation: int
    state: str = "STABLE"  # STABLE | FENCED | TRANSFER_PENDING | RETIRED
    no_new_dispatch: bool = False
    pending_refs: int = 0
    pending_tlb_ack: int = 0
    pending_dma: int = 0
    consumed: int = 0
    debt: int = 0
    cycle_anchor: int = 0


@dataclass(frozen=True)
class TransferResult:
    object_generation: int
    old_owner_epoch: int
    new_owner_epoch: int
    old_cpu: int
    old_cpu_generation: int
    new_cpu: int
    new_cpu_generation: int


def lifecycle_class(record: CpuRecord | None) -> str:
    """The candidate effective-class predicate (not a frozen taxonomy)."""
    if record is None:
        return "UNKNOWN"
    if (
        record.online == "Unknown"
        or record.health == "Unknown"
        or record.admission == "Unknown"
    ):
        return "UNKNOWN"
    if record.health == "Unhealthy":
        return "HARD_FAIL"
    if record.health == "Suspect":
        return "SUSPECT"
    if record.online == "Offline":
        return "OFFLINE"
    if record.health == "Draining":
        return "DRAINING"
    if (
        record.online == "Online"
        and record.health == "Healthy"
        and record.admission == "Admitted"
    ):
        return "ONLINE"
    if record.admission == "NotAdmitted":
        return "NOT_ADMITTED"
    return "UNKNOWN"


@dataclass(frozen=True)
class Snapshot:
    generation: int
    records: dict[int, CpuRecord] = field(default_factory=dict)
    topology_epoch: int = 0
    config_epoch: int = 0

    def authorize(
        self,
        cpu: int,
        profile_generation: int,
        cpu_generation: int,
        *,
        required_features: int = FP,
        affinity: set[int] | None = None,
        partitions: set[int] | None = None,
    ) -> Eligible:
        """Mirror the Rust candidate's gate order and denial names."""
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
        if required_features & ~KNOWN_FEATURES:
            raise Denied("UnknownIsaRequirement")
        if (record.isa & required_features) != required_features:
            raise Denied("IsaIncompatible")
        if affinity is not None and cpu not in affinity:
            raise Denied("AffinityDenied")
        if partitions is not None and record.partition not in partitions:
            raise Denied("PartitionDenied")
        return Eligible(
            version=1,
            cpu=record.cpu,
            profile_generation=self.generation,
            cpu_generation=record.generation,
        )


def _baseline_records() -> dict[int, CpuRecord]:
    return {
        0: CpuRecord(cpu=0, generation=100),
        7: CpuRecord(cpu=7, generation=107),
        40: CpuRecord(cpu=40, generation=140),
    }


class Model:
    """Small in-memory candidate for the three separate lifecycle predicates."""

    def __init__(
        self,
        *,
        boot_epoch: int = 7,
        generation: int = 17,
        topology_epoch: int = 3,
        config_epoch: int = 5,
        records: dict[int, CpuRecord] | None = None,
    ):
        records = _baseline_records() if records is None else dict(records)
        self.boot_epoch = boot_epoch
        self.snapshot = Snapshot(
            generation=generation,
            records=records,
            topology_epoch=topology_epoch,
            config_epoch=config_epoch,
        )
        self.used_generations: set[tuple[int, int]] = {
            (cpu, record.generation) for cpu, record in records.items()
        }
        self.retired_generations: set[tuple[int, int]] = set()
        self.released_generations: set[tuple[int, int]] = set()
        # Generation instances that have been closed by a drain/fault/offline
        # event.  A same-generation flat re-online is rejected.
        self.closed_generations: set[tuple[int, int]] = set()
        self.owners: dict[str, Owner] = {}
        self.tickets: list[DispatchTicket] = []
        self.transfers: list[TransferResult] = []
        self.consumed_proofs: set[str] = set()
        self.ledger: dict[tuple[int, int, str], int] = {}
        self.control_plane_attached = False

    # ---- baseline owners -------------------------------------------------
    def add_baseline_owners(self) -> None:
        self.owners["T"] = Owner(
            object_id="T",
            object_generation=11,
            owner_epoch=4,
            cpu=7,
            cpu_generation=107,
            consumed=1000,
            debt=7,
            cycle_anchor=55,
        )
        self.owners["S"] = Owner(
            object_id="S",
            object_generation=21,
            owner_epoch=2,
            cpu=0,
            cpu_generation=100,
            consumed=2000,
            debt=3,
            cycle_anchor=77,
        )

    def owner(self, object_id: str) -> Owner:
        try:
            return self.owners[object_id]
        except KeyError:
            raise Denied("UnknownObject")

    def record(self, cpu: int) -> CpuRecord | None:
        return self.snapshot.records.get(cpu)

    def lifecycle(self, cpu: int) -> str:
        return lifecycle_class(self.snapshot.records.get(cpu))

    def eligible_cpus(self) -> list[int]:
        result = []
        for cpu, record in self.snapshot.records.items():
            try:
                self.snapshot.authorize(
                    cpu,
                    self.snapshot.generation,
                    record.generation,
                    required_features=FP,
                    affinity=None,
                    partitions={PART_A},
                )
            except Denied:
                continue
            result.append(cpu)
        return sorted(result)

    # ---- protected-ish mutations (candidate model only) -----------------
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
        records = dict(self.snapshot.records)
        changes = changes or {}
        for cpu, patch in changes.items():
            record = records.get(cpu)
            if record is None:
                raise Denied("UnknownCpu")
            if "generation" in patch:
                raise Denied("GenerationRequiresRegistration")
            new_record = replace(record, **patch)
            was_closed = (
                record.health in ("Draining", "Suspect", "Unhealthy", "Unknown")
                or record.online in ("Offline", "Unknown")
            )
            if new_record.online == "Online" and (
                (cpu, record.generation) in self.retired_generations
                or (
                    was_closed
                    and (cpu, record.generation) in self.closed_generations
                )
            ):
                raise Denied("StaleCpuGeneration")
            records[cpu] = new_record
            closed = (
                new_record.health in ("Draining", "Suspect", "Unhealthy")
                or new_record.online == "Offline"
            )
            if closed:
                self.closed_generations.add((cpu, record.generation))
        self.snapshot = Snapshot(
            generation=self.snapshot.generation + 1,
            records=records,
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
        **record_fields: object,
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
        record = CpuRecord(cpu=cpu, generation=generation, **record_fields)
        records = dict(self.snapshot.records)
        records[cpu] = record
        self.snapshot = Snapshot(
            generation=self.snapshot.generation + 1,
            records=records,
            topology_epoch=self.snapshot.topology_epoch,
            config_epoch=self.snapshot.config_epoch,
        )
        self.used_generations.add((cpu, generation))
        return self.snapshot

    def fence_object(self, object_id: str, state: str = "FENCED") -> Owner:
        owner = self.owner(object_id)
        if owner.state == "RETIRED":
            raise Denied("OwnerRetired")
        owner.state = state
        owner.no_new_dispatch = True
        return owner

    # ---- LP-D: dispatch admission ----------------------------------------
    def dispatch(
        self,
        object_id: str,
        *,
        cpu: int | None = None,
        profile_generation: int | None = None,
        cpu_generation: int | None = None,
        required_features: int = FP,
        affinity: set[int] | None = None,
        partitions: set[int] | None = None,
        expected_owner_epoch: int | None = None,
        request_key: str | None = None,
    ) -> DispatchTicket:
        owner = self.owner(object_id)
        if cpu is None:
            cpu = owner.cpu
        if profile_generation is None:
            profile_generation = self.snapshot.generation
        if cpu_generation is None:
            record = self.snapshot.records.get(cpu)
            cpu_generation = record.generation if record is not None else 1
        eligible = self.snapshot.authorize(
            cpu,
            profile_generation,
            cpu_generation,
            required_features=required_features,
            affinity=affinity,
            partitions=partitions,
        )
        if owner.no_new_dispatch or owner.state != "STABLE":
            raise Denied("OwnerFenced")
        if (
            expected_owner_epoch is not None
            and expected_owner_epoch != owner.owner_epoch
        ):
            raise Denied("StaleOwnerEpoch")
        if (
            owner.cpu != eligible.cpu
            or owner.cpu_generation != eligible.cpu_generation
        ):
            raise Denied("NotOwner")
        ticket = DispatchTicket(
            object_generation=owner.object_generation,
            owner_epoch=owner.owner_epoch,
            cpu=eligible.cpu,
            cpu_generation=eligible.cpu_generation,
            profile_generation=eligible.profile_generation,
            request_key=request_key or f"r{len(self.tickets) + 1}",
        )
        self.tickets.append(ticket)
        return ticket

    def settle_ticket(self, ticket: DispatchTicket, cost: int) -> tuple[int, int, str]:
        if ticket not in self.tickets:
            raise Denied("UnknownTicket")
        if ticket.settled:
            raise Denied("TicketAlreadySettled")
        ticket.settled = True
        ticket.settled_cost = cost
        key = (
            ticket.object_generation,
            ticket.owner_epoch,
            ticket.request_key,
        )
        self.ledger[key] = self.ledger.get(key, 0) + cost
        return key

    # ---- LP-T: owner transfer -------------------------------------------
    def _proof_denial(
        self,
        proof: StopProof | None,
        *,
        cpu: int,
        cpu_generation: int,
        owner: Owner | None = None,
    ) -> str | None:
        if proof is None or not proof.verified:
            return "StopProofMissing"
        if proof.proof_id in self.consumed_proofs:
            return "StopProofConsumed"
        if proof.boot_epoch != self.boot_epoch:
            return "StaleStopProof"
        if proof.cpu != cpu or proof.cpu_generation != cpu_generation:
            return "StaleStopProof"
        if owner is not None:
            if proof.object_generation not in (None, owner.object_generation):
                return "StaleStopProof"
            if proof.owner_epoch not in (None, owner.owner_epoch):
                return "StaleStopProof"
        return None

    def transfer(
        self,
        object_id: str,
        target_cpu: int,
        proof: StopProof | None,
        *,
        profile_generation: int | None = None,
        target_cpu_generation: int | None = None,
        required_features: int = FP,
        affinity: set[int] | None = None,
        partitions: set[int] | None = None,
        expected_owner_epoch: int | None = None,
    ) -> TransferResult:
        owner = self.owner(object_id)
        if owner.owner_epoch == MAX_GENERATION:
            raise Denied("GenerationExhausted")
        if (
            expected_owner_epoch is not None
            and expected_owner_epoch != owner.owner_epoch
        ):
            raise Denied("StaleOwnerEpoch")
        if (
            not owner.no_new_dispatch
            or owner.state not in ("FENCED", "TRANSFER_PENDING")
        ):
            raise Denied("NotFenced")
        reason = self._proof_denial(
            proof,
            cpu=owner.cpu,
            cpu_generation=owner.cpu_generation,
            owner=owner,
        )
        if reason is not None:
            raise Denied(reason)
        if (
            owner.pending_refs
            or owner.pending_tlb_ack
            or owner.pending_dma
        ):
            raise Denied("DrainIncomplete")
        if profile_generation is None:
            profile_generation = self.snapshot.generation
        if target_cpu_generation is None:
            record = self.snapshot.records.get(target_cpu)
            if record is None:
                raise Denied("UnknownCpu")
            target_cpu_generation = record.generation
        target = self.snapshot.authorize(
            target_cpu,
            profile_generation,
            target_cpu_generation,
            required_features=required_features,
            affinity=affinity,
            partitions=partitions,
        )

        old_epoch = owner.owner_epoch
        old_cpu = owner.cpu
        old_generation = owner.cpu_generation
        owner.owner_epoch = old_epoch + 1
        owner.cpu = target.cpu
        owner.cpu_generation = target.cpu_generation
        owner.state = "STABLE"
        owner.no_new_dispatch = False
        self.consumed_proofs.add(proof.proof_id)
        result = TransferResult(
            object_generation=owner.object_generation,
            old_owner_epoch=old_epoch,
            new_owner_epoch=owner.owner_epoch,
            old_cpu=old_cpu,
            old_cpu_generation=old_generation,
            new_cpu=target.cpu,
            new_cpu_generation=target.cpu_generation,
        )
        self.transfers.append(result)
        return result

    # ---- LP-R: retirement / release -------------------------------------
    def retire_cpu(
        self,
        cpu: int,
        cpu_generation: int,
        proof: StopProof | None,
        *,
        topology_epoch: int | None = None,
        authority: str = PLATFORM_MANAGEMENT,
    ) -> Snapshot:
        if authority not in (PLATFORM_MANAGEMENT, RECOVERY_AUTHORITY):
            raise Denied("NotAuthority")
        record = self.snapshot.records.get(cpu)
        if record is None:
            raise Denied("UnknownCpu")
        if record.generation != cpu_generation:
            raise Denied("StaleCpuGeneration")
        if (cpu, cpu_generation) in self.retired_generations:
            raise Denied("AlreadyRetired")
        reason = self._proof_denial(
            proof, cpu=cpu, cpu_generation=cpu_generation
        )
        if reason is not None:
            raise Denied(reason)
        for owner in self.owners.values():
            if (
                owner.cpu == cpu
                and owner.cpu_generation == cpu_generation
                and owner.state != "RETIRED"
            ):
                raise Denied("DrainIncomplete")
        records = dict(self.snapshot.records)
        records[cpu] = replace(record, online="Offline")
        self.snapshot = Snapshot(
            generation=self.snapshot.generation + 1,
            records=records,
            topology_epoch=(
                self.snapshot.topology_epoch
                if topology_epoch is None
                else topology_epoch
            ),
            config_epoch=self.snapshot.config_epoch,
        )
        self.closed_generations.add((cpu, cpu_generation))
        self.retired_generations.add((cpu, cpu_generation))
        self.released_generations.add((cpu, cpu_generation))
        self.consumed_proofs.add(proof.proof_id)
        return self.snapshot

    # ---- explicitly non-authoritative boundaries ------------------------
    def next_generation(self, old: int) -> int | None:
        """No wrap: an exhausted generation space cannot allocate another."""
        if old >= MAX_GENERATION:
            return None
        return old + 1

    def control_plane_attach_detach(self) -> None:
        """ATTACH/DETACH is an observation-session toggle, not ownership."""
        self.control_plane_attached = not self.control_plane_attached


def baseline() -> Model:
    model = Model()
    model.add_baseline_owners()
    return model


class LifecycleCandidateTests(unittest.TestCase):
    # ---- positive vectors ------------------------------------------------
    def test_lc_p01_cpu0_is_ordinary_eligible(self):
        model = baseline()
        eligible = model.snapshot.authorize(0, 17, 100)
        self.assertEqual(eligible.cpu, 0)
        self.assertEqual(eligible.cpu_generation, 100)
        self.assertEqual(eligible.profile_generation, 17)
        self.assertEqual(eligible.version, 1)
        self.assertEqual(model.lifecycle(0), "ONLINE")
        ticket = model.dispatch("S", cpu=0, expected_owner_epoch=2)
        self.assertEqual((ticket.owner_epoch, ticket.cpu, ticket.cpu_generation), (2, 0, 100))
        self.assertEqual(model.owner("S").owner_epoch, 2)
        self.assertEqual(model.owner("S").consumed, 2000)

    def test_lc_p02_planned_offline_requires_lp_r(self):
        model = baseline()
        model.publish({40: {"health": "Draining"}})
        self.assertEqual(model.lifecycle(40), "DRAINING")
        with self.assertRaises(Denied) as ctx:
            model.snapshot.authorize(40, model.snapshot.generation, 140)
        self.assertEqual(ctx.exception.reason, "Draining")
        with self.assertRaises(Denied) as ctx:
            model.retire_cpu(40, 140, None)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        self.assertNotIn((40, 140), model.released_generations)
        proof = StopProof("retire-40", 7, 40, 140)
        model.retire_cpu(40, 140, proof)
        self.assertIn((40, 140), model.retired_generations)
        self.assertIn((40, 140), model.released_generations)
        self.assertEqual(model.lifecycle(40), "OFFLINE")
        with self.assertRaises(Denied) as ctx:
            model.snapshot.authorize(40, model.snapshot.generation, 140)
        self.assertEqual(ctx.exception.reason, "Offline")

    def test_lc_p03_owner_transfer_with_stop_proof(self):
        model = baseline()
        model.fence_object("T")
        model.publish({7: {"health": "Draining"}})
        proof = StopProof("stop-7-t4", 7, 7, 107, object_generation=11, owner_epoch=4)
        result = model.transfer("T", 40, proof, expected_owner_epoch=4)
        self.assertEqual((result.old_owner_epoch, result.new_owner_epoch), (4, 5))
        owner = model.owner("T")
        self.assertEqual((owner.owner_epoch, owner.cpu, owner.cpu_generation), (5, 40, 140))
        self.assertEqual((owner.consumed, owner.debt, owner.cycle_anchor), (1000, 7, 55))
        self.assertEqual(owner.state, "STABLE")
        model.dispatch("T", cpu=40, expected_owner_epoch=5)
        with self.assertRaises(Denied) as ctx:
            model.dispatch("T", cpu=40, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "StaleOwnerEpoch")

    def test_lc_p04_hot_add_uses_new_generation(self):
        model = baseline()
        model.publish({40: {"health": "Draining"}})
        model.retire_cpu(40, 140, StopProof("retire-40-p04", 7, 40, 140))
        model.add_cpu(40, 141, reservations_ok=True, config_admitted=True)
        self.assertEqual(model.lifecycle(40), "ONLINE")
        eligible = model.snapshot.authorize(40, model.snapshot.generation, 141)
        self.assertEqual(eligible.cpu_generation, 141)
        with self.assertRaises(Denied) as ctx:
            model.snapshot.authorize(40, model.snapshot.generation, 140)
        self.assertEqual(ctx.exception.reason, "StaleCpuGeneration")
        self.assertEqual(model.owner("T").owner_epoch, 4)

    def test_lc_p05_cpu0_loss_with_proof_is_ordinary_transfer(self):
        model = baseline()
        model.publish({0: {"health": "Suspect"}})
        self.assertEqual(model.lifecycle(0), "SUSPECT")
        model.fence_object("S")
        proof = StopProof("stop-0-s2", 7, 0, 100, object_generation=21, owner_epoch=2)
        result = model.transfer("S", 40, proof, expected_owner_epoch=2)
        self.assertEqual((result.old_owner_epoch, result.new_owner_epoch), (2, 3))
        owner = model.owner("S")
        self.assertEqual((owner.owner_epoch, owner.cpu, owner.cpu_generation), (3, 40, 140))
        self.assertEqual(owner.consumed, 2000)

    def test_lc_p06_guest_pause_with_protected_stop_proof(self):
        model = baseline()
        model.fence_object("T")
        model.publish({7: {"health": "Draining"}})
        proof = StopProof(
            "hypervisor-fence-vcpu-7-gen107",
            7,
            7,
            107,
            object_generation=11,
            owner_epoch=4,
            kind="hypervisor_fence",
        )
        result = model.transfer("T", 40, proof, expected_owner_epoch=4)
        self.assertEqual(result.new_owner_epoch, 5)
        self.assertEqual(model.owner("T").consumed, 1000)  # paused wall time not charged
        self.assertEqual(model.owner("T").cycle_anchor, 55)

    def test_lc_p07_old_obligation_settles_once_after_transfer(self):
        model = baseline()
        old_ticket = model.dispatch("T", cpu=7, expected_owner_epoch=4)
        model.fence_object("T")
        model.publish({7: {"health": "Draining"}})
        proof = StopProof("stop-7-p07", 7, 7, 107, object_generation=11, owner_epoch=4)
        model.transfer("T", 40, proof, expected_owner_epoch=4)
        self.assertIn(old_ticket, model.tickets)
        self.assertEqual(old_ticket.owner_epoch, 4)
        key = model.settle_ticket(old_ticket, 37)
        self.assertEqual(key, (11, 4, old_ticket.request_key))
        self.assertEqual(model.ledger[key], 37)
        with self.assertRaises(Denied) as ctx:
            model.settle_ticket(old_ticket, 37)
        self.assertEqual(ctx.exception.reason, "TicketAlreadySettled")
        new_ticket = model.dispatch("T", cpu=40, expected_owner_epoch=5)
        self.assertNotEqual(new_ticket.request_key, old_ticket.request_key)
        self.assertEqual(model.ledger[key], 37)
        self.assertEqual(model.owner("T").consumed, 1000)

    def test_lc_p08_unrelated_snapshot_generation_advance(self):
        model = baseline()
        model.publish({40: {"health": "Draining"}})
        with self.assertRaises(Denied) as ctx:
            model.snapshot.authorize(7, 17, 107)
        self.assertEqual(ctx.exception.reason, "StaleProfileGeneration")
        eligible = model.snapshot.authorize(7, model.snapshot.generation, 107)
        self.assertEqual(eligible.cpu, 7)
        ticket = model.dispatch("T", cpu=7, expected_owner_epoch=4)
        self.assertEqual(ticket.profile_generation, model.snapshot.generation)
        self.assertEqual(model.owner("T").owner_epoch, 4)
        self.assertEqual(model.owner("T").consumed, 1000)

    # ---- negative vectors ------------------------------------------------
    def test_lc_n01_suspect_does_not_transfer_without_proof(self):
        model = baseline()
        model.owner("T").pending_refs = 2
        model.publish({7: {"health": "Suspect"}})
        self.assertEqual(model.lifecycle(7), "SUSPECT")
        with self.assertRaises(Denied) as ctx:
            model.snapshot.authorize(7, model.snapshot.generation, 107)
        self.assertEqual(ctx.exception.reason, "Suspect")
        with self.assertRaises(Denied) as ctx:
            model.dispatch("T", cpu=7)
        self.assertEqual(ctx.exception.reason, "Suspect")
        model.fence_object("T")
        with self.assertRaises(Denied) as ctx:
            model.transfer("T", 40, None, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        owner = model.owner("T")
        self.assertEqual((owner.owner_epoch, owner.cpu, owner.cpu_generation), (4, 7, 107))
        self.assertEqual(owner.pending_refs, 2)
        self.assertNotIn((7, 107), model.released_generations)

    def test_lc_n02_draining_closes_new_dispatch_only(self):
        model = baseline()
        old_ticket = model.dispatch("T", cpu=7, expected_owner_epoch=4)
        model.publish({7: {"health": "Draining"}})
        with self.assertRaises(Denied) as ctx:
            model.dispatch("T", cpu=7, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "Draining")
        self.assertIn(old_ticket, model.tickets)
        self.assertEqual(model.owner("T").owner_epoch, 4)
        self.assertNotIn((7, 107), model.released_generations)

    def test_lc_n03_planned_offline_without_proof_or_refs(self):
        model = baseline()
        model.owner("S").pending_refs = 1
        model.publish({0: {"health": "Draining"}})
        with self.assertRaises(Denied) as ctx:
            model.retire_cpu(0, 100, None)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        with self.assertRaises(Denied) as ctx:
            model.retire_cpu(0, 100, StopProof("retire-0-n03", 7, 0, 100))
        self.assertEqual(ctx.exception.reason, "DrainIncomplete")
        self.assertNotIn((0, 100), model.retired_generations)
        self.assertNotIn((0, 100), model.released_generations)
        self.assertEqual(model.owner("S").owner_epoch, 2)

    def test_lc_n04_hard_fail_retains_even_after_offline_observation(self):
        model = baseline()
        model.publish({0: {"health": "Unhealthy"}})
        self.assertEqual(model.lifecycle(0), "HARD_FAIL")
        with self.assertRaises(Denied) as ctx:
            model.snapshot.authorize(0, model.snapshot.generation, 100)
        self.assertEqual(ctx.exception.reason, "Unhealthy")
        model.publish({0: {"online": "Offline"}})
        self.assertEqual(model.lifecycle(0), "HARD_FAIL")
        with self.assertRaises(Denied) as ctx:
            model.snapshot.authorize(0, model.snapshot.generation, 100)
        self.assertEqual(ctx.exception.reason, "Offline")
        model.fence_object("S")
        with self.assertRaises(Denied) as ctx:
            model.transfer("S", 40, None, expected_owner_epoch=2)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        self.assertEqual(model.owner("S").owner_epoch, 2)
        self.assertNotIn((0, 100), model.released_generations)

    def test_lc_n05_unknown_stale_and_empty_denials(self):
        simple = baseline()
        with self.subTest(axis="online unknown"):
            m = baseline()
            m.publish({7: {"online": "Unknown"}})
            with self.assertRaises(Denied) as ctx:
                m.snapshot.authorize(7, m.snapshot.generation, 107)
            self.assertEqual(ctx.exception.reason, "OnlineUnknown")
        with self.subTest(axis="health unknown"):
            m = baseline()
            m.publish({7: {"health": "Unknown"}})
            with self.assertRaises(Denied) as ctx:
                m.snapshot.authorize(7, m.snapshot.generation, 107)
            self.assertEqual(ctx.exception.reason, "HealthUnknown")
        with self.subTest(axis="admission unknown"):
            m = baseline()
            m.publish({7: {"admission": "Unknown"}})
            with self.assertRaises(Denied) as ctx:
                m.snapshot.authorize(7, m.snapshot.generation, 107)
            self.assertEqual(ctx.exception.reason, "AdmissionUnknown")
        with self.subTest(axis="capability"):
            for record, required, reason in (
                (None, FP, "CapabilityUnknown"),
                (UNKNOWN_FEATURE, FP, "CapabilityUnclassified"),
                (BASE | FP, UNKNOWN_FEATURE, "UnknownIsaRequirement"),
                (BASE, FP, "IsaIncompatible"),
            ):
                m = baseline()
                m.publish({7: {"isa": record}})
                with self.assertRaises(Denied) as ctx:
                    m.snapshot.authorize(
                        7, m.snapshot.generation, 107, required_features=required
                    )
                self.assertEqual(ctx.exception.reason, reason)
        with self.subTest(axis="generations"):
            with self.assertRaises(Denied) as ctx:
                simple.snapshot.authorize(7, 0, 107)
            self.assertEqual(ctx.exception.reason, "ZeroProfileGeneration")
            with self.assertRaises(Denied) as ctx:
                simple.snapshot.authorize(7, 17, 0)
            self.assertEqual(ctx.exception.reason, "ZeroCpuGeneration")
            with self.assertRaises(Denied) as ctx:
                simple.snapshot.authorize(7, 17, 108)
            self.assertEqual(ctx.exception.reason, "StaleCpuGeneration")
            with self.assertRaises(Denied) as ctx:
                simple.snapshot.authorize(99, 17, 1)
            self.assertEqual(ctx.exception.reason, "UnknownCpu")
            with self.assertRaises(Denied) as ctx:
                simple.snapshot.authorize(7, 16, 107)
            self.assertEqual(ctx.exception.reason, "StaleProfileGeneration")
            empty = Snapshot(generation=17, records={})
            with self.assertRaises(Denied) as ctx:
                empty.authorize(7, 17, 107)
            self.assertEqual(ctx.exception.reason, "UnknownCpu")
        with self.subTest(axis="affinity and partition"):
            with self.assertRaises(Denied) as ctx:
                simple.snapshot.authorize(7, 17, 107, affinity={0})
            self.assertEqual(ctx.exception.reason, "AffinityDenied")
            with self.assertRaises(Denied) as ctx:
                simple.snapshot.authorize(7, 17, 107, partitions={PART_B})
            self.assertEqual(ctx.exception.reason, "PartitionDenied")

    def test_lc_n06_target_eligibility_is_not_stop_proof(self):
        model = baseline()
        model.publish({7: {"health": "Suspect"}})
        with self.assertRaises(Denied) as ctx:
            model.dispatch("T", cpu=40, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "NotOwner")
        model.fence_object("T")
        with self.assertRaises(Denied) as ctx:
            model.transfer("T", 40, None, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        owner = model.owner("T")
        self.assertEqual((owner.owner_epoch, owner.cpu, owner.cpu_generation), (4, 7, 107))
        self.assertNotIn((7, 107), model.released_generations)

    def test_lc_n07_duplicate_transfer_and_old_key(self):
        model = baseline()
        model.fence_object("T")
        model.publish({7: {"health": "Draining"}})
        proof = StopProof("stop-7-n07", 7, 7, 107, object_generation=11, owner_epoch=4)
        result = model.transfer("T", 40, proof, expected_owner_epoch=4)
        self.assertEqual(result.new_owner_epoch, 5)
        with self.assertRaises(Denied) as ctx:
            model.dispatch("T", cpu=40, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "StaleOwnerEpoch")
        model.fence_object("T")
        with self.assertRaises(Denied) as ctx:
            model.transfer("T", 40, proof, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "StaleOwnerEpoch")
        with self.assertRaises(Denied) as ctx:
            model.transfer("T", 40, proof, expected_owner_epoch=5)
        self.assertEqual(ctx.exception.reason, "StopProofConsumed")
        self.assertEqual(len(model.transfers), 1)
        self.assertEqual(model.owner("T").owner_epoch, 5)
        old = DispatchTicket(11, 4, 7, 107, 17, "old")
        model.tickets.append(old)
        key = model.settle_ticket(old, 5)
        self.assertEqual(key[1], 4)
        with self.assertRaises(Denied) as ctx:
            model.settle_ticket(old, 5)
        self.assertEqual(ctx.exception.reason, "TicketAlreadySettled")

    def test_lc_n08_stale_snapshot_toctou(self):
        model = baseline()
        model.snapshot.authorize(7, 17, 107)
        model.publish({7: {"health": "Suspect"}})
        with self.assertRaises(Denied) as ctx:
            model.dispatch("T", cpu=7, profile_generation=17, cpu_generation=107)
        self.assertEqual(ctx.exception.reason, "StaleProfileGeneration")
        with self.assertRaises(Denied) as ctx:
            model.dispatch("T", cpu=7)
        self.assertEqual(ctx.exception.reason, "Suspect")
        self.assertEqual(model.tickets, [])
        self.assertEqual(model.owner("T").owner_epoch, 4)

        # The other ordering: LP-D commits first, then the close publishes.
        second = baseline()
        ticket = second.dispatch("T", cpu=7, expected_owner_epoch=4)
        second.publish({7: {"health": "Suspect"}})
        self.assertIn(ticket, second.tickets)
        self.assertEqual(ticket.owner_epoch, 4)
        with self.assertRaises(Denied):
            second.dispatch("T", cpu=7, expected_owner_epoch=4)

    def test_lc_n09_hotplug_reuse_and_capacity(self):
        model = baseline()
        model.publish({40: {"health": "Draining"}})
        model.retire_cpu(40, 140, StopProof("retire-40-n09", 7, 40, 140))
        with self.assertRaises(Denied) as ctx:
            model.publish({40: {"online": "Online", "health": "Healthy"}})
        self.assertEqual(ctx.exception.reason, "StaleCpuGeneration")
        with self.assertRaises(Denied) as ctx:
            model.add_cpu(40, 140)
        self.assertEqual(ctx.exception.reason, "StaleCpuGeneration")
        with self.assertRaises(Denied) as ctx:
            model.add_cpu(41, 141, reservations_ok=False)
        self.assertEqual(ctx.exception.reason, "ReservationUnavailable")
        with self.assertRaises(Denied) as ctx:
            model.add_cpu(42, 142, config_admitted=False)
        self.assertEqual(ctx.exception.reason, "NotAdmitted")
        self.assertIsNone(model.next_generation(MAX_GENERATION))
        self.assertEqual(model.next_generation(MAX_GENERATION - 1), MAX_GENERATION)
        model.add_cpu(40, 141)
        self.assertEqual(model.snapshot.authorize(40, model.snapshot.generation, 141).cpu, 40)

    def test_lc_n10_cpu0_loss_without_proof_no_failover(self):
        model = baseline()
        model.publish({0: {"health": "Suspect"}})
        model.fence_object("S")
        with self.assertRaises(Denied) as ctx:
            model.transfer("S", 40, None, expected_owner_epoch=2)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        owner = model.owner("S")
        self.assertEqual((owner.owner_epoch, owner.cpu, owner.cpu_generation), (2, 0, 100))
        model.publish({7: {"online": "Offline"}, 40: {"online": "Offline"}})
        self.assertEqual(model.eligible_cpus(), [])
        self.assertNotIn((0, 100), model.released_generations)

    def test_lc_n11_guest_pause_without_proof(self):
        model = baseline()
        model.owner("T").pending_dma = 1
        model.publish({7: {"health": "Suspect"}})
        with self.assertRaises(Denied) as ctx:
            model.dispatch("T", cpu=7)
        self.assertEqual(ctx.exception.reason, "Suspect")
        model.fence_object("T")
        with self.assertRaises(Denied) as ctx:
            model.transfer("T", 40, None, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        with self.assertRaises(Denied) as ctx:
            model.publish({7: {"online": "Online", "health": "Healthy"}})
        self.assertEqual(ctx.exception.reason, "StaleCpuGeneration")
        with self.assertRaises(Denied) as ctx:
            model.retire_cpu(7, 107, None)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        owner = model.owner("T")
        self.assertEqual((owner.owner_epoch, owner.pending_dma), (4, 1))
        self.assertNotIn((7, 107), model.released_generations)

    def test_lc_n12_control_plane_attach_detach_is_not_stop_proof(self):
        model = baseline()
        before = (
            model.snapshot.generation,
            model.snapshot.topology_epoch,
            model.snapshot.config_epoch,
            model.owner("T").owner_epoch,
            model.owner("S").owner_epoch,
        )
        model.control_plane_attach_detach()
        model.control_plane_attach_detach()
        after = (
            model.snapshot.generation,
            model.snapshot.topology_epoch,
            model.snapshot.config_epoch,
            model.owner("T").owner_epoch,
            model.owner("S").owner_epoch,
        )
        self.assertEqual(before, after)
        model.fence_object("S")
        with self.assertRaises(Denied) as ctx:
            model.transfer("S", 40, None, expected_owner_epoch=2)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        self.assertEqual(model.released_generations, set())

    def test_lc_n13_forged_authority_and_proof_rejected(self):
        model = baseline()
        generation = model.snapshot.generation
        with self.assertRaises(Denied) as ctx:
            model.publish({7: {"health": "Draining"}}, authority="task")
        self.assertEqual(ctx.exception.reason, "NotAuthority")
        self.assertEqual(model.snapshot.generation, generation)
        with self.assertRaises(Denied) as ctx:
            model.add_cpu(40, 141, authority="task")
        self.assertEqual(ctx.exception.reason, "NotAuthority")
        model.fence_object("T")
        forged = StopProof(
            "forged",
            7,
            7,
            107,
            object_generation=11,
            owner_epoch=4,
            verified=False,
        )
        with self.assertRaises(Denied) as ctx:
            model.transfer("T", 40, forged, expected_owner_epoch=4)
        self.assertEqual(ctx.exception.reason, "StopProofMissing")
        self.assertEqual(model.owner("T").owner_epoch, 4)
        self.assertEqual(model.owner("T").cpu, 7)
        self.assertEqual(model.released_generations, set())


if __name__ == "__main__":
    unittest.main()
