"""Execute the actual bounded observer and retain malformed optional captures.

These tests exercise observation/callback semantics, not native CPU cost or
the protected Guest oracle. The real AArch64 build owns its metadata charge.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(os.environ.get("CYXIA_TEST_ROOT", Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(ROOT / "tools"))
import v0303_linux_process_fixture as fixture
from tests.host.test_scratch_block_metered import CASES, DRAIN_CASES, SEAM, function, observer_module
from tests.host import test_linux_process_fixture as linux_fixture_tests


CLOCKS = r'''
extern crate self as cyxia_arch_aarch64;
extern crate self as cyxia_kernel_core;
mod security { pub(crate) type Error = crate::SecurityError; }
mod cpu {
    pub static CPU: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    pub fn slot() -> usize { CPU.load(std::sync::atomic::Ordering::Relaxed) }
}
mod timer {
    use std::sync::atomic::{AtomicU64,Ordering};
    pub static WALL: AtomicU64 = AtomicU64::new(1000);
    pub static CPU: AtomicU64 = AtomicU64::new(100);
    pub static READS: AtomicU64 = AtomicU64::new(0);
    pub fn ticks() -> u64 { READS.fetch_add(1,Ordering::Relaxed); WALL.fetch_add(10,Ordering::Relaxed) }
    pub fn cpu_ticks() -> u64 { READS.fetch_add(1,Ordering::Relaxed); CPU.fetch_add(5,Ordering::Relaxed) }
    pub fn frequency() -> u64 { 1_000_000_000 }
}
'''


OBSERVER_CASES = r'''
#[cfg(test)] mod tests {
    use super::*;
    fn reset() {
        for word in &RECORD { word.store(0,Ordering::Relaxed); }
        cpu::CPU.store(0,Ordering::Relaxed);
        timer::WALL.store(1000,Ordering::Relaxed);
        timer::CPU.store(100,Ordering::Relaxed);
        timer::READS.store(0,Ordering::Relaxed);
    }
    fn snapshot() -> [u64;32] { std::array::from_fn(get) }
    #[test] fn saturated_ordinals_and_regressed_clocks_survive_the_same_refusal() {
        reset(); assert!(enter()); request(1,8); before(Work::Poll,u64::MAX);
        checkpoint_exit(checkpoint_enter(true),None);
        put(ORDINAL,u64::MAX-1);
        put(POLL_ORDINAL,u64::MAX);
        timer::CPU.store(2,Ordering::Relaxed);
        assert!(checkpoint_enter(true));
        assert_eq!(get(FLAGS)&EXIT_VALID,0);
        timer::CPU.store(1,Ordering::Relaxed);
        checkpoint_exit(true,Some(SecurityError::Budget));
        assert_eq!((get(ORDINAL),get(POLL_ORDINAL)),(u64::MAX,u64::MAX));
        let flags=OBSERVATION_UNCERTAIN|CLOCK_UNCERTAIN|PREVIOUS_VALID|ENTRY_VALID|EXIT_VALID;
        assert_eq!(get(FLAGS)&flags,flags);
        assert_eq!((get(ENTRY+1),get(EXIT+1),get(ACTIVE),get(FROZEN)),(2,1,0,1));
        assert_eq!((get(2)&1,get(2)),(0,get(31)));
    }
    #[test] fn inner_samples_keep_both_cpu_endpoints_and_outer_wall_brackets() {
        reset(); assert!(enter()); request(1,8); before(Work::Poll,u64::MAX);
        let start=timer::READS.load(Ordering::Relaxed);
        for _ in 0..15 {
            let observed=checkpoint_enter(true);
            checkpoint_exit(observed,None);
        }
        assert_eq!(timer::READS.load(Ordering::Relaxed)-start,30);
        assert_eq!((get(1),get(ORDINAL),get(POLL_ORDINAL)),(4,15,15));
        for at in [PREVIOUS, ENTRY, EXIT] {
            assert_eq!((get(at),get(at+2)),(0,0));
        }
        assert_eq!(get(PREVIOUS+1),get(EXIT+1));
        assert_eq!(get(EXIT+1)-get(ENTRY+1),5);
        after(Work::Poll);
        assert!(get(WORK_ENTRY+2)<get(WORK_EXIT));
        assert!(get(WORK_ENTRY+1)<get(ENTRY+1) && get(EXIT+1)<get(WORK_EXIT+1));
    }
    #[test] fn first_refusal_retains_prior_return_and_exact_inner_boundary() {
        reset(); assert_eq!(METADATA_BYTES,256); assert!(enter()); request(1,6176);
        let observed=checkpoint_enter(true); checkpoint_exit(observed,None);
        let previous=[get(PREVIOUS),get(PREVIOUS+1),get(PREVIOUS+2)];
        before(Work::Poll,u64::MAX);
        let reads=timer::READS.load(Ordering::Relaxed);
        queue_stage(11);
        assert_eq!(timer::READS.load(Ordering::Relaxed),reads,"Board stage hook read a clock");
        let observed=checkpoint_enter(true);
        checkpoint_exit(observed,Some(SecurityError::Budget));
        assert_eq!([get(PREVIOUS),get(PREVIOUS+1),get(PREVIOUS+2)],previous);
        assert_eq!((get(ACTIVE),get(FROZEN),get(5),get(6)),(0,1,1,6176));
        assert_eq!((get(PHASE),get(DRIVER_STAGE),get(ORDINAL),get(POLL_ORDINAL)),(6,11,2,1));
        assert_eq!((get(27),get(28)),(1,SecurityError::Budget as u64));
        assert!(get(ENTRY+1)>=previous[1] && get(EXIT+1)>=get(ENTRY+1));
        assert_eq!(get(2),get(31)); assert_eq!(get(2)%2,0);
        let frozen=snapshot(); let reads=timer::READS.load(Ordering::Relaxed);
        after(Work::Poll); leave(true); assert!(!enter()); request(3,0);
        before(Work::Acknowledge,0); queue_stage(20);
        let observed=checkpoint_enter(true); checkpoint_exit(observed,None);
        assert_eq!(snapshot(),frozen,"later work replaced first refusal");
        assert_eq!(timer::READS.load(Ordering::Relaxed),reads);
    }
    #[test] fn budget_steps_copy_existing_samples_only_inside_one_callback() {
        reset();
        let prior=snapshot(); let reads=timer::READS.load(Ordering::Relaxed);
        recovery_budget_step(1,50,100);
        assert_eq!(snapshot(),prior); assert_eq!(timer::READS.load(Ordering::Relaxed),reads);
        assert!(enter()); before(Work::Poll,u64::MAX);
        let prior=snapshot(); recovery_budget_step(1,50,100); assert_eq!(snapshot(),prior);
        assert!(checkpoint_enter(true));
        let reads=timer::READS.load(Ordering::Relaxed);
        for (stage,a,b) in [(1,50,120),(6,0,0),(2,2000,0),(3,130,0),(4,0,0),(5,160,0)] {
            recovery_budget_step(stage,a,b);
        }
        assert_eq!(timer::READS.load(Ordering::Relaxed),reads,"budget observer read a new clock");
        assert_eq!([get(12),get(14),get(15),get(17),get(18),get(20)], [50,120,2000,130,160,63]);
        assert_eq!(get(2),get(31)); assert_eq!(get(2)%2,0);
        let prior=snapshot(); cpu::CPU.store(1,Ordering::Relaxed);
        recovery_budget_step(1,999,1000); assert_eq!(snapshot(),prior);
        cpu::CPU.store(0,Ordering::Relaxed);
        checkpoint_exit(true,None);
        let prior=snapshot(); recovery_budget_step(1,999,1000); assert_eq!(snapshot(),prior);
        assert!(checkpoint_enter(true));
        assert_eq!([get(12),get(14),get(15),get(17),get(18),get(20)], [0;6]);
        recovery_budget_step(1,120,140);
        checkpoint_exit(true,Some(SecurityError::Unknown));
        let prior=snapshot(); let reads=timer::READS.load(Ordering::Relaxed);
        recovery_budget_step(5,999,0); assert_eq!(snapshot(),prior);
        assert_eq!(timer::READS.load(Ordering::Relaxed),reads);
    }
    #[test] fn scopes_reset_previous_success_ordinals_and_queue_labels() {
        reset(); assert!(enter()); request(1,8);
        before(Work::Poll,0); queue_stage(18);
        let observed=checkpoint_enter(true); checkpoint_exit(observed,None);
        after(Work::Poll); before(Work::Acknowledge,0); after(Work::Acknowledge);
        let observed=checkpoint_enter(true);
        assert_eq!((get(DRIVER_STAGE),get(POLL_ORDINAL)),(0,0));
        checkpoint_exit(observed,None); leave(true);
        assert!(enter()); request(2,16);
        assert_eq!(get(FLAGS)&PREVIOUS_VALID,0);
        assert_eq!((get(ORDINAL),get(POLL_ORDINAL),get(DRIVER_STAGE)),(0,0,0));
        let observed=checkpoint_enter(true); checkpoint_exit(observed,Some(SecurityError::Unknown));
        assert_eq!(get(FLAGS)&PREVIOUS_VALID,0,"invented a prior successful checkpoint");
    }
    #[test] fn begin_scalar_boundaries_keep_original_storage_and_refusal() {
        for stage in 36..=40 {
            reset(); assert_eq!(core::mem::size_of_val(&RECORD),256);
            assert!(enter()); request(1,5216); before(Work::Begin,0);
            let reads=timer::READS.load(Ordering::Relaxed);
            queue_stage(stage);
            assert_eq!(timer::READS.load(Ordering::Relaxed),reads);
            let observed=checkpoint_enter(true);
            checkpoint_exit(observed,Some(SecurityError::Budget));
            assert_eq!((get(PHASE),get(DRIVER_STAGE),get(ORDINAL),get(POLL_ORDINAL)),(2,stage,1,0));
            assert_eq!(get(FLAGS)&WORK_EXIT_VALID,0);
            assert_eq!((get(ACTIVE),get(FROZEN),get(27),get(28)),(0,1,1,SecurityError::Budget as u64));
            let frozen=snapshot(); let reads=timer::READS.load(Ordering::Relaxed);
            after(Work::Begin); queue_stage(40); leave(true);
            assert_eq!(snapshot(),frozen);
            assert_eq!(timer::READS.load(Ordering::Relaxed),reads);
        }
        reset(); assert!(enter()); before(Work::Begin,0); queue_stage(40);
        after(Work::Begin);
        assert_eq!((get(PHASE),get(DRIVER_STAGE),get(POLL_ORDINAL)),(3,0,0));
    }
    #[test] fn drain_scalar_boundaries_freeze_without_inventing_a_poll_or_completed_work() {
        for stage in 29..=31 {
            reset(); assert_eq!(core::mem::size_of_val(&RECORD),256);
            assert!(enter()); request(1,10856);
            let observed=checkpoint_enter(true); checkpoint_exit(observed,None);
            before(Work::Drain,u64::MAX);
            let reads=timer::READS.load(Ordering::Relaxed);
            queue_stage(stage);
            assert_eq!(timer::READS.load(Ordering::Relaxed),reads);
            let observed=checkpoint_enter(true);
            checkpoint_exit(observed,Some(SecurityError::Budget));
            assert_eq!((get(PHASE),get(DRIVER_STAGE),get(ORDINAL),get(POLL_ORDINAL)),(4,stage,2,0));
            assert_ne!(get(FLAGS)&WORK_ENTRY_VALID,0);
            assert_eq!(get(FLAGS)&WORK_EXIT_VALID,0);
            assert_eq!((get(ACTIVE),get(FROZEN),get(27),get(28)),(0,1,1,SecurityError::Budget as u64));
            let frozen=snapshot(); let reads=timer::READS.load(Ordering::Relaxed);
            after(Work::Drain); queue_stage(11); before(Work::Poll,0); leave(true);
            assert_eq!(snapshot(),frozen);
            assert_eq!(timer::READS.load(Ordering::Relaxed),reads);
        }
    }
    #[test] fn drain_return_retains_last_stage_until_next_outer_work() {
        reset(); assert!(enter()); request(2,0); before(Work::Drain,u64::MAX);
        for stage in 29..=31 {
            queue_stage(stage); let observed=checkpoint_enter(true);
            assert_eq!((get(DRIVER_STAGE),get(POLL_ORDINAL)),(stage,0));
            checkpoint_exit(observed,None);
        }
        after(Work::Drain);
        assert_eq!((get(PHASE),get(DRIVER_STAGE),get(POLL_ORDINAL)),(5,31,0));
        let observed=checkpoint_enter(true); checkpoint_exit(observed,Some(SecurityError::Budget));
        assert_eq!((get(PHASE),get(DRIVER_STAGE),get(ORDINAL),get(POLL_ORDINAL)),(5,31,4,0));
        for stage in 29..=31 {
            reset(); assert!(enter()); request(1,0); before(Work::Drain,u64::MAX);
            queue_stage(stage); after(Work::Drain);
            assert_eq!((get(PHASE),get(DRIVER_STAGE)),(5,stage));
            before(Work::Poll,u64::MAX);
            assert_eq!((get(PHASE),get(DRIVER_STAGE),get(POLL_ORDINAL)),(6,0,0));
        }
    }
    #[test] fn inactive_and_other_cpus_cannot_write_or_sample() {
        reset(); queue_stage(11); before(Work::Begin,0); assert_eq!(snapshot(),[0;32]);
        assert_eq!(timer::READS.load(Ordering::Relaxed),0);
        cpu::CPU.store(1,Ordering::Relaxed); assert!(!enter());
        assert_eq!(snapshot(),[0;32]); cpu::CPU.store(0,Ordering::Relaxed);
        assert!(enter()); request(1,0); before(Work::Poll,0); let original=snapshot();
        let reads=timer::READS.load(Ordering::Relaxed);
        cpu::CPU.store(1,Ordering::Relaxed);
        queue_stage(20); request(3,0); before(Work::Begin,1); after(Work::Poll);
        let observed=checkpoint_enter(true); checkpoint_exit(observed,Some(SecurityError::Budget));
        leave(true); assert!(!enter()); assert_eq!(snapshot(),original);
        assert_eq!(timer::READS.load(Ordering::Relaxed),reads);
        cpu::CPU.store(0,Ordering::Relaxed);
    }
    #[test] fn clock_regression_is_recorded_without_changing_callback_error() {
        reset(); assert!(enter()); request(1,0);
        let observed=checkpoint_enter(true);
        timer::CPU.store(0,Ordering::Relaxed); timer::WALL.store(0,Ordering::Relaxed);
        checkpoint_exit(observed,Some(SecurityError::Budget));
        assert_ne!(get(FLAGS)&CLOCK_UNCERTAIN,0);
        assert_eq!(get(28),SecurityError::Budget as u64);
        assert_eq!(get(FROZEN),1);
    }
    #[test] fn every_outer_operation_has_separate_before_and_after_brackets() {
        reset(); assert!(enter()); request(1,0);
        for work in [Work::Begin,Work::Drain,Work::Poll,Work::Copy,Work::Acknowledge] {
            before(work,0); assert_eq!(get(PHASE),work as u64*2);
            assert_eq!(get(FLAGS)&WORK_EXIT_VALID,0);
            after(work); assert_eq!(get(PHASE),work as u64*2+1);
            assert_eq!(get(FLAGS)&(WORK_ENTRY_VALID|WORK_EXIT_VALID),24);
            assert!(get(WORK_EXIT+1)>get(WORK_ENTRY+1));
        }
    }
}
'''


class ScratchBlockObservationTests(unittest.TestCase):
    def test_actual_observer_and_completion_callers(self):
        source = (ROOT / "kernel/src/arch/aarch64/scratch_blk.rs").read_text()
        actual = "\n".join(function(source, name) for name in
                           ("operation", "drive_metered", "complete", "issue_flush"))
        program = SEAM + CLOCKS + observer_module(True, OBSERVER_CASES) + actual + CASES
        self.run_rust(program)

    def test_actual_explicit_drain_caller_with_observation_enabled(self):
        source = (ROOT / "kernel/src/arch/aarch64/scratch_blk.rs").read_text()
        actual = "\n".join(function(source, name) for name in
                           ("operation", "drive_metered", "transfer", "complete"))
        self.run_rust(SEAM + CLOCKS + observer_module(True) + actual + DRAIN_CASES)

    def test_default_profile_keeps_actual_callback_flow_without_clock_reads(self):
        source = (ROOT / "kernel/src/arch/aarch64/scratch_blk.rs").read_text()
        actual = "\n".join(function(source, name) for name in
                           ("operation", "drive_metered", "transfer", "complete", "issue_flush"))
        program = SEAM + CLOCKS + observer_module(False) + actual + CASES + r'''
#[test] fn disabled_observer_has_no_clock_cost() {
    let mut device=ScratchBlock::default(); let mut calls=0;
    let result=drive_metered(&mut device,&mut ||{calls+=1;Ok(())},|d,c|issue_flush(d,c));
    assert_eq!(result,Ok(())); assert_eq!(calls,8);
    let mut device=ScratchBlock::default(); let mut calls=0;
    let result=drive_metered(&mut device,&mut ||{calls+=1;Ok(())},|d,c|
        transfer(d,0,None,&mut [0;BLOCK_BYTES],c));
    assert_eq!(result,Ok(())); assert_eq!(calls,20);
    assert_eq!(timer::READS.load(std::sync::atomic::Ordering::Relaxed),0);
}
'''
        self.run_rust(program)

    def run_rust(self, program):
        with tempfile.TemporaryDirectory(prefix="cyx-block-observer-") as temporary:
            directory = Path(temporary)
            source, binary = directory / "probe.rs", directory / "probe"
            source.write_text(program)
            built = subprocess.run([os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                                    str(source), "-o", str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary), "--test-threads=1", "--nocapture"], capture_output=True,
                                 text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            print(ran.stdout)


def refusal_words():
    words = [0] * 32
    for index, value in {0: fixture.BLOCK_BUDGET_OBSERVATION_MAGIC, 1: 1, 2: 4, 4: 1, 5: 1,
                         6: 6176, 7: (1 << 64) - 1, 8: 6, 9: 18, 10: 12, 11: 9,
                         27: 1, 28: 6, 29: 1_000_000_000, 30: 1 | 2 | 4 | 8, 31: 4}.items():
        words[index] = value
    words[12:21] = [100, 10, 102, 200, 50, 202, 300, 60, 302]
    words[21:24] = [110, 12, 112]
    return words


class BlockObservationDecodeTests(unittest.TestCase):
    def test_v4_reuses_budget_samples_without_fabricating_inner_wall_time(self):
        words = refusal_words(); words[1] = 4
        words[12], words[14], words[15] = 100, 260, 9000
        words[17], words[18], words[20] = 270, 310, 63
        words[16], words[19] = 250, 330
        result = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
        self.assertFalse(result["clock_uncertain"])
        self.assertFalse(result["intervals"]["checkpoint_callback"]["wall_observed"])
        self.assertEqual(result["intervals"]["checkpoint_callback"]["cpu_ns"], 80)
        budget = result["recovery_callback"]
        self.assertFalse(budget["authoritative"])
        self.assertEqual(budget["decision_wall_ns"], 9000)
        self.assertEqual(budget["intervals"]["callback_entry_to_decision"]["cpu_ns"], 10)
        self.assertEqual(budget["intervals"]["grant_used_at_decision"]["cpu_ns"], 160)
        self.assertEqual(budget["intervals"]["decision_to_settlement"]["cpu_ns"], 10)
        self.assertEqual(budget["intervals"]["settlement_to_new_grant"]["cpu_ns"], 40)
        self.assertNotIn("callback_entry_wall_before", result)
        self.assertNotIn("completed", result)

    def test_v4_absent_steps_and_regression_remain_unknown(self):
        words = refusal_words(); words[1] = 4
        for index in (12, 14, 15, 17, 18, 20):
            words[index] = 0
        result = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
        self.assertIsNone(result["recovery_callback"]["decision_cpu"])
        self.assertFalse(result["recovery_callback"]["intervals"]["callback_entry_to_decision"]["observed"])
        words[12], words[14], words[20] = 100, words[16] - 1, 1
        result = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
        interval = result["recovery_callback"]["intervals"]["callback_entry_to_decision"]
        self.assertTrue(result["clock_uncertain"])
        self.assertTrue(interval["clock_uncertain"])
        self.assertNotIn("cpu_ns", interval)
        words[20] = 256
        with self.assertRaisesRegex(ValueError, "unknown Recovery"):
            fixture.decode_block_budget_observation(struct.pack("<32Q", *words))

    def test_v3_begin_stages_are_bounded_and_never_poll_or_publication_proof(self):
        boundaries = {
            36: "status_checked_before_capacity",
            37: "complete_capacity_snapshot_before_retry_or_prepare",
            38: "queue_validated_before_prior_batch_flush",
            39: "prior_batch_settled_before_private_preparation",
            40: "private_request_recorded_before_atomic_publication",
        }
        for stage, boundary in boundaries.items():
            words = refusal_words()
            words[1] = 3
            words[7:12] = [0, 2, stage, 1, 0]
            for at in (12, 15, 18):
                words[at] = words[at + 2] = 0
            with self.subTest(stage=stage):
                decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
                self.assertEqual(decoded["begin_checkpoint_boundary"], boundary)
                self.assertIsNone(decoded["poll_checkpoint_boundary"])
                self.assertFalse(decoded["authoritative"])
                self.assertNotIn("completed", decoded)
                self.assertNotIn("published", decoded)
            for version, phase, changed_stage, poll in (
                    (3, 6, stage, 0), (3, 4, stage, 0), (3, 3, stage, 0),
                    (3, 2, stage, 1), (1, 2, stage, 0), (2, 2, stage, 0),
                    (3, 2, 41, 0), (3, 2, (1 << 64) - 1, 0)):
                bad = words.copy()
                bad[1] = version
                bad[8:12] = [phase, changed_stage, 1, poll]
                with self.subTest(version=version, phase=phase, stage=changed_stage, poll=poll), self.assertRaises(ValueError):
                    fixture.decode_block_budget_observation(struct.pack("<32Q", *bad))

    def test_v3_cpu_only_inner_intervals_never_fabricate_wall_times(self):
        words = refusal_words()
        words[1] = 3
        words[9:12] = [34, 34, 29]
        for at in (12, 15, 18):
            words[at] = words[at + 2] = 0
        decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
        self.assertEqual(decoded["poll_checkpoint_boundary"], "block_response_validated")
        self.assertFalse(decoded["authoritative"])
        for name, ns in (("work_since_previous_checkpoint", 40), ("checkpoint_callback", 10)):
            interval = decoded["intervals"][name]
            self.assertEqual(interval["cpu_ns"], ns)
            self.assertFalse(interval["wall_observed"])
            self.assertNotIn("wall_lower_ns", interval)
            self.assertNotIn("wall_upper_ns", interval)
        for at in (12, 14, 15, 17, 18, 20):
            bad = words.copy()
            bad[at] = 1
            with self.assertRaises(ValueError):
                fixture.decode_block_budget_observation(struct.pack("<32Q", *bad))
        backwards = words.copy()
        backwards[19] = backwards[16] - 1
        decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *backwards))
        self.assertTrue(decoded["clock_uncertain"])
        self.assertNotIn("cpu_ns", decoded["intervals"]["checkpoint_callback"])
        words[8:12] = [5, 31, 7, 0]
        words[24:27] = [310, 90, 312]
        words[30] |= 16
        result = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
        outer = result["intervals"]["last_outer_operation"]
        self.assertEqual((outer["cpu_ns"], outer["wall_lower_ns"], outer["wall_upper_ns"]),
                         (78, 198, 202))

    def test_v2_retry_ordinals_decode_by_stage_including_second_capacity_check(self):
        # Seven retries at each capacity check can move the final response
        # boundary to ordinal 29. The old 1..13 map cannot describe this.
        boundaries = ((0, 1, "block_entry_before_capacity"),
                      (32, 2, "block_status_checked_before_capacity"),
                      (33, 3, "complete_capacity_snapshot_checked"),
                      (33, 10, "complete_capacity_snapshot_checked"),
                      (11, 11, "queue_status_checked"),
                      (14, 14, "empty_irq_ack_done"),
                      (17, 16, "used_element_validated"),
                      (35, 17, "zero_length_payload_sync_skipped"),
                      (18, 17, "payload_acquired"),
                      (19, 18, "queue_completion_published"),
                      (20, 19, "completion_irq_ack_done"),
                      (32, 20, "block_status_checked_before_capacity"),
                      (33, 28, "complete_capacity_snapshot_checked"),
                      (34, 29, "block_response_validated"))
        for stage, ordinal, boundary in boundaries:
            words = refusal_words()
            words[1] = 2
            words[9:12] = [stage, ordinal + 7, ordinal]
            with self.subTest(stage=stage, ordinal=ordinal):
                decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
                self.assertEqual(decoded["poll_checkpoint_boundary"], boundary)
                self.assertFalse(decoded["authoritative"])
                self.assertFalse(decoded["ordinals_are_request_identities"])
                self.assertNotIn("completed", decoded)

    def test_v2_does_not_reinterpret_v1_or_accept_malformed_new_boundaries(self):
        legacy = refusal_words()
        legacy[9:12] = [20, 19, 12]
        decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *legacy))
        self.assertEqual(decoded["poll_checkpoint_boundary"], "block_capacity_rechecked")
        for version, phase, stage, ordinal in ((4, 6, 33, 3), (3, 6, 33, 3), (1, 6, 33, 3),
                                               (1, 6, 18, 14), (2, 6, 33, 30),
                                               (2, 4, 32, 0), (2, 7, 35, 0)):
            words = refusal_words()
            words[1] = version
            words[8:12] = [phase, stage, ordinal + 7, ordinal]
            with self.subTest(version=version, phase=phase, stage=stage, ordinal=ordinal), self.assertRaises(ValueError):
                fixture.decode_block_budget_observation(struct.pack("<32Q", *words))

    def test_bounded_zero_read_accepts_eight_parts_only_at_read_transfer_boundaries(self):
        # Four 4 KiB blocks use eight 2 KiB READ chains. Begin, copy and ACK
        # retain one chain ordinal; drain and poll retain the MAX sentinel.
        for phase in (2, 3, 8, 9, 10, 11):
            for part in range(8):
                words = refusal_words()
                words[7:10] = [part, phase, 0]
                words[11] = 0
                decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
                self.assertEqual((decoded["operation_kind"], decoded["part_ordinal"]), (1, part))
                self.assertFalse(decoded["authoritative"])
                self.assertFalse(decoded["ordinals_are_request_identities"])
        for kind, part, phase in ((0, 2, 2), (2, 2, 8), (3, 7, 11),
                                 (1, 8, 2), (1, (1 << 64) - 2, 11),
                                 (1, 2, 0), (1, 3, 4), (1, 7, 5),
                                 (1, 2, 6), (1, 7, 7)):
            words = refusal_words()
            words[5] = kind
            words[7:10] = [part, phase, 0]
            words[11] = 0
            with self.subTest(kind=kind, part=part, phase=phase), self.assertRaisesRegex(
                    ValueError, "invalid block observation fields"):
                fixture.decode_block_budget_observation(struct.pack("<32Q", *words))

    def test_v4_whole_range_read_coordinates_remain_non_authoritative(self):
        # Captured #435 provider zero-scan ordinal 7328 from sector 64.
        # v4 alone can represent range-sized chains; older records retain limits.
        words = refusal_words()
        words[1] = 4
        words[3:7] = [1, 0, 1, 64]
        words[7:12] = [7328, 3, 0, 227004, 0]
        for index in (12, 14, 15, 17, 18, 20, 27, 28):
            words[index] = 0
        for part in (8, 7328, 262127):
            good = words.copy()
            good[7] = part
            result = fixture.decode_block_budget_observation(struct.pack("<32Q", *good))
            self.assertEqual(result["part_ordinal"], part)
            self.assertFalse(result["authoritative"])
            self.assertFalse(result["ordinals_are_request_identities"])
        for index, value in ((7, 262128), (6, 65), (6, 1048576),
                             (5, 2), (8, 4), (1, 3), (7, (1 << 64) - 2)):
            bad = words.copy()
            bad[index] = value
            with self.subTest(index=index, value=value), self.assertRaisesRegex(
                    ValueError, "invalid block observation fields"):
                fixture.decode_block_budget_observation(struct.pack("<32Q", *bad))

    def test_explicit_drain_boundaries_are_not_poll_ordinals_or_publication_proof(self):
        for stage, boundary in ((29, "status_checked_before_capacity"),
                                (30, "complete_capacity_snapshot_before_retry_or_publish"),
                                (31, "capacity_matched_before_atomic_queue_drain")):
            words = refusal_words(); words[8] = 4; words[9] = stage; words[11] = 0
            decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
            self.assertEqual(decoded["outer_phase_name"], "drain_before")
            self.assertEqual(decoded["drain_checkpoint_boundary"], boundary)
            self.assertIsNone(decoded["poll_checkpoint_boundary"])
            self.assertFalse(decoded["intervals"]["last_outer_operation"]["observed"])
            self.assertFalse(decoded["authoritative"])
            self.assertEqual(decoded["static_bytes"], 256)
            self.assertNotIn("completed", decoded)
            words[8] = 5; words[30] |= 16; words[24:27] = [160, 35, 162]
            decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
            self.assertEqual(decoded["drain_checkpoint_boundary"], "explicit_drain_returned")
            self.assertTrue(decoded["intervals"]["last_outer_operation"]["observed"])
            self.assertNotIn("published", decoded)
            words[4] = 0; words[27] = 0; words[28] = 0
            decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
            self.assertEqual(decoded["outer_phase_name"], "drain_after")
            self.assertFalse(decoded["frozen"])
            self.assertNotIn("completed", decoded)
        for phase, stage, ordinal in ((6, 29, 0), (4, 30, 1), (4, 11, 0), (5, 0, 1)):
            words = refusal_words(); words[8] = phase; words[9] = stage; words[11] = ordinal
            with self.assertRaisesRegex(ValueError, "inconsistent block observation boundary"):
                fixture.decode_block_budget_observation(struct.pack("<32Q", *words))

    def test_refusal_splits_work_and_callback_without_promoting_custody(self):
        decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *refusal_words()))
        self.assertFalse(decoded["authoritative"])
        self.assertFalse(decoded["ordinals_are_request_identities"])
        self.assertEqual(decoded["error_domain_name"], "SecurityError")
        self.assertEqual(decoded["poll_checkpoint_boundary"], "payload_acquired")
        self.assertEqual(decoded["intervals"]["work_since_previous_checkpoint"]["cpu_ns"], 40)
        self.assertEqual(decoded["intervals"]["checkpoint_callback"]["cpu_ns"], 10)
        self.assertFalse(decoded["intervals"]["last_outer_operation"]["observed"])
        self.assertTrue(decoded["callback_exit_follows_refusal"])
        self.assertNotIn("completed", decoded)
        skipped = refusal_words(); skipped[9] = 17
        decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *skipped))
        self.assertEqual(decoded["poll_checkpoint_boundary"], "zero_length_payload_sync_skipped")

    def test_missing_prior_return_and_uncertain_clocks_never_become_zero_cost(self):
        words = refusal_words(); words[30] &= ~1
        decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
        self.assertFalse(decoded["intervals"]["work_since_previous_checkpoint"]["observed"])
        for index in (19, 29):
            words = refusal_words(); words[index] = 0
            decoded = fixture.decode_block_budget_observation(struct.pack("<32Q", *words))
            self.assertTrue(decoded["clock_uncertain"])
            self.assertNotIn("cpu_ns", decoded["intervals"]["checkpoint_callback"])

    def capture(self, raw, *, missing=False, extent=256):
        load = {"type": 1, "flags": 6, "va": 0x1000, "pa": 0x2000, "mem": 4096}
        def locate(_elf, name, _loads):
            if missing or name != fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL:
                raise ValueError("missing symbol " + name)
            return {"va": 0x1100, "pa": 0x2100, "size": extent}
        with patch.object(fixture, "symbol", side_effect=locate):
            return fixture.capture_failure_startup_observations(b"exact-elf", {"segments": [load]},
                                                               lambda *_: raw)

    def test_absent_profile_records_not_linked_without_capture_error(self):
        captured, errors = self.capture(b"", missing=True)
        self.assertEqual(captured[fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL],
                         {"authoritative": False, "capture_status": "NOT_LINKED_IN_EXACT_ELF"})
        self.assertNotIn(fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL, errors)

    def test_malformed_record_retains_raw_hash_and_original_terminal_failure(self):
        raw = bytes([0xff]) * 256
        captured, errors = self.capture(raw)
        name = fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL
        self.assertTrue(captured[name]["complete"])
        self.assertNotIn("observation", captured[name])
        self.assertIn("header", errors[name])
        runner = linux_fixture_tests.LinuxProcessTerminalRunTests(methodName="runTest")
        panic = linux_fixture_tests.LinuxProcessCaptureTests.frame(b"PANIC_STOP\n")
        with patch.object(fixture, "capture_failure_startup_observations", return_value=(captured, errors)):
            result, _, _ = runner.run_fixture([panic])
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("PANIC_STOP", result["error"])
        self.assertEqual(result["failure_startup_observation_errors"], errors)

    def test_partial_sequence_invalid_domain_and_extent_are_diagnostic_errors(self):
        for index, value in ((2, 3), (27, 2), (28, 8), (11, 14), (30, 128)):
            with self.subTest(index=index):
                words = refusal_words(); words[index] = value
                captured, errors = self.capture(struct.pack("<32Q", *words))
                self.assertIn(fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL, errors)
                self.assertIn(fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL, captured)
        captured, errors = self.capture(bytes(264), extent=264)
        self.assertNotIn(fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL, captured)
        self.assertIn(fixture.BLOCK_BUDGET_OBSERVATION_SYMBOL, errors)


if __name__ == "__main__":
    unittest.main()
