import unittest
from tools import ci_native_observations as obs


class NativeObservations(unittest.TestCase):
    def test_optional_sessions_and_denials_do_not_imply_model_effects(self):
        sample = obs.realtime(
            'V0303_SIGNED_ATTACHMENT a=1 b=3 c=77\n'
            'V020_SIGNED_RESIDENT_PROGRESS a=12 b=3 c=769\n'
            'V0302_SIGNED_SOURCE_DETACHED a=6 b=3 c=5046273\n'
            'V0302_SIGNED_SOURCE_REATTACHED a=6 b=4 c=5046274\n')
        self.assertEqual(sample['attachment'], dict(enabled=1, endpoint_mask=3, boot_epoch=77))
        self.assertEqual(sample['role_denials'], [dict(window=12, role_mask=3)])
        self.assertEqual(sample['source_changes'], [
            dict(role=6, generation=3, boot_epoch=77, attached=False),
            dict(role=6, generation=4, boot_epoch=77, attached=True)])
        self.assertNotIn('applied', sample)

    def test_skipped_jobs_and_loss_do_not_manufacture_completion(self):
        sample = obs.realtime(
            'V040_SIGNED_ROLE_LOAD a=140 b=5 c=22\n'
            'RT_ADMIT a=2 b=258 c=50\nRT_ANCHOR a=2 b=100 c=2\n'
            'RT_MISSED a=2 b=100 c=2\nRT_TRACE_LOST a=2 b=3 c=0\n'
            'RT_RELEASE a=2 b=200 c=220\nRT_COMPLETE a=2 b=213 c=250\n'
            'RT_RELEASE a=2 b=250 c=270\nRT_STOP a=2 b=2 c=11\n'
            'RT_MISSED a=0 b=800 c=1\n')
        self.assertEqual(sample['role_load'], dict(mask=140, detached=5, boot_epoch=22))
        self.assertEqual(sample['first_release_delta_ns'], 100)
        self.assertEqual(sample['rt_loss_watermark'], 3)
        self.assertEqual(sample['rt_missed'], [
            dict(slot=2, first_nominal_ns=100, count=2),
            dict(slot=0, first_nominal_ns=800, count=1)])
        observed = sample['rt_by_slot']['2']
        self.assertEqual((observed['released'], observed['completed'], observed['missed'],
                          observed['stopped'], observed['loss_watermark']), (2, 1, 2, 1, 3))
        self.assertEqual(observed['first_completion_ns'], 213)
        self.assertEqual(sample['rt_by_slot']['0']['completed'], 0)
        self.assertNotIn('first_completion_ns', sample['rt_by_slot']['0'])

    def test_cpu0_and_migration(self):
        rows = obs.realtime('RT_ANCHOR a=0 b=42 c=10\nRT_RELEASE a=0 b=2000000042 c=3800000042\n'
                            'V020_SIGNED_RESIDENT_OVERRUN a=0 b=3579121 c=3486033\n')
        self.assertEqual(rows['first_release_delta_ns'], 2_000_000_000)
        self.assertEqual(rows['overruns'][0]['excess_ns'], 93088)

    def test_only_post_stop_progress_counts(self):
        rows = obs.realtime('V020_SIGNED_BUSINESS_PROGRESS a=1 b=0 c=1\nRT_STOP a=2 b=7 c=26649648\n'
                            'V020_SIGNED_BUSINESS_PROGRESS a=1694 b=25 c=32139\n'
                            'V020_SIGNED_BUSINESS_PROGRESS a=1694 b=25 c=40421\n')
        self.assertEqual(rows['post_stop']['unchanged'], ['a'])
        self.assertEqual(rows['post_stop']['samples'], 2)
        self.assertNotIn('post_stop', obs.realtime('RT_STOP a=2 b=7 c=3\n'))

    def test_loss_is_a_watermark_not_a_sum(self):
        row = obs.realtime('RT_TRACE_LOST a=2 b=20 c=0\nRT_TRACE_LOST a=2 b=358 c=0\n')
        self.assertEqual(row['rt_loss_watermark'], 358)
        self.assertFalse(row['anchor_seen'])

    def test_diagnostic_cannot_pass_a_standard_run(self):
        row = obs.detail({'status': 'FAIL', 'diagnostic_only': True,
                          'diagnostic': {'actual_ns': 2121056, 'reserved_ns': 2000000, 'vm_result': 94},
                          'terminal_observations': {'cpu_2': {'reason': 0x5344089d}}})
        self.assertEqual(row['status'], 'FAIL')
        self.assertTrue(row['diagnostic_only'])
        self.assertEqual(row['unfinished_exit_cpus'], ['cpu_2'])
        self.assertEqual(row['excess_ns'], 121056)

    def test_reported_validator_preserves_actual_loss_metadata_without_a_new_verdict(self):
        # Actual periodic verifier schema: an intact chain with bounded loss.
        trace = dict(observed=True, lost=194, bound=4096, reports=11,
                     last_loss_position=50, resyncs=[], resync_release_ns=None, tolerated=True)
        result = obs.detail({'status': 'PASS', 'verdict': {'trace_loss': trace}})
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['reported_validator'], dict(
            source='run.json', authoritative=False, replayed=False, trace_loss=trace, error=None))
        self.assertIsNot(result['reported_validator']['trace_loss'], trace)
        resync = dict(trace, resyncs=[dict(position=9, release_ns=200, lost=1)],
                      resync_release_ns=200)
        self.assertEqual(obs.detail({'status': 'PASS', 'verdict': {'trace_loss': resync}})
                         ['reported_validator']['trace_loss'], resync)

    def test_reported_validator_preserves_failure_reason_without_inventing_loss(self):
        result = obs.detail({'status': 'FAIL', 'failure_class': 'GUEST_CONTRACT',
                             'error': 'missed RT release without dispatch'})
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['failure_class'], 'GUEST_CONTRACT')
        self.assertEqual(result['reported_validator'], dict(
            source='run.json', authoritative=False, replayed=False, trace_loss=None,
            error='missed RT release without dispatch'))

    def test_reported_validator_malformed_or_missing_is_unknown(self):
        trace = dict(observed=True, lost=194, bound=4096, reports=11,
                     last_loss_position=50, resyncs=[], resync_release_ns=None, tolerated=True)
        for value in (None, {}, dict(trace, lost=True), dict(trace, lost=-1),
                      dict(trace, tolerated=1), dict(trace, resyncs=[None]),
                      dict(trace, resyncs=[dict(position=1, lost=1)]),
                      dict(trace, last_loss_position='50')):
            with self.subTest(value=value):
                result = obs.detail({'status': 'FAIL', 'verdict': {'trace_loss': value},
                                     'error': ['not', 'text']})
                self.assertEqual(result['status'], 'FAIL')
                self.assertEqual(result['reported_validator']['trace_loss'], None)
                self.assertEqual(result['reported_validator']['error'], None)
        for run in ({}, {'verdict': []}, {'status': 'PASS', 'error': 'not a failure'},
                    {'status': 'FAIL', 'error': '  '}):
            with self.subTest(run=run):
                reported = obs.detail(run)['reported_validator']
                self.assertIsNone(reported['trace_loss'])
                self.assertIsNone(reported['error'])

    def test_dedicated_runner_requires_headroom(self):
        self.assertTrue(obs.capacity(6, 'max 100000'))
        self.assertFalse(obs.capacity(6, '400000 100000'))
        self.assertFalse(obs.capacity(4, 'max 100000'))
        self.assertFalse(obs.capacity(8, ''))

    def test_budget_off_correlates_only_a_retired_general_slot(self):
        sample = {'elapsed_ms': 37374, 'retired_mask': 6, 'retire_reason': [0, 0x1006, 0x4006, 0],
                  'scheduler_budget_error': [[], [4000000, 4136467, 1, 37141859632], [], []],
                  'general_budget_detail': [[], [1000000, 100000, 2321164931, 4136467, 0, 0, 1, 0], [], []]}
        timer = {'slot': 1, 'deadline_tick': 2321164931, 'guest_deadline_to_vector_ns': 3094336,
                 'recalc_host_ns': 3984000, 'ambiguity': 0}
        actual = obs.retired_general([sample, sample], [timer])
        self.assertEqual(len(actual), 1)
        self.assertEqual(actual[0]['excess_ns'], 136467)
        self.assertEqual(actual[0]['guest_deadline_to_vector_ns'], 3094336)
        self.assertEqual(actual[0]['recalc_host_ns'], 3984000)
        ambiguous = obs.retired_general([sample], [dict(timer, ambiguity=2)])[0]
        self.assertNotIn('recalc_host_ns', ambiguous)
        missing = obs.retired_general([sample], [dict(timer, deadline_tick=1)])[0]
        self.assertNotIn('guest_deadline_to_vector_ns', missing)
        self.assertEqual(obs.retired_general([dict(sample, retired_mask=4)], []), [])
        self.assertEqual(obs.retired_general([dict(sample, scheduler_budget_error=[])], []), [])

    def test_dedicated_host_separates_main_and_all_vcpus_and_verifies_readback(self):
        from tools import verify_v0303_realtime_default as rt
        from unittest.mock import patch
        rows = [dict(tid=i+20, comm=f'CPU {i}/TCG') for i in (3, 0, 2, 1)]
        masks = {10: {0, 1, 2, 3, 4, 5, 6}}
        def assign(tid, mask):
            masks[tid] = mask
        with patch.object(rt.os, 'sched_getaffinity', side_effect=masks.__getitem__, create=True), \
                patch.object(rt.os, 'sched_setaffinity', side_effect=assign, create=True), \
                patch.object(rt, 'core_siblings', side_effect=lambda cpu: (0 if cpu == 1 else cpu)):
            self.assertEqual(rt.pin_timing_threads(10, rows), {'main': 0, 'vcpu0': 2, 'vcpu1': 3,
                                                             'vcpu2': 4, 'vcpu3': 5})
            with self.assertRaises(ValueError):
                rt.pin_timing_threads(10, rows)
        with patch.object(rt.os, 'sched_getaffinity', return_value=set(range(6)), create=True), \
                patch.object(rt.os, 'sched_setaffinity', create=True), \
                patch.object(rt, 'core_siblings', side_effect=lambda cpu: cpu):
            with self.assertRaises(ValueError):
                rt.pin_timing_threads(10, rows)

    def test_hosted_tcg_workers_use_distinct_allowed_cpus_without_pinning_main(self):
        from unittest.mock import patch
        from tools import verify_v0303_realtime_default as rt
        rows = [dict(tid=i+20, comm=f'CPU {i}/TCG') for i in (2, 1, 3, 0)]
        masks = {}
        with patch.object(rt.os, 'sched_getaffinity', side_effect=masks.__getitem__, create=True), \
                patch.object(rt.os, 'sched_setaffinity', side_effect=masks.__setitem__, create=True):
            with self.assertRaises(ValueError):
                rt.bind_tcg_threads(10, rows, [2, 4, 6])
            with self.assertRaises(ValueError):
                rt.bind_tcg_threads(10, rows + rows[:1], [2, 4, 6, 8])
            self.assertEqual(masks, {})
            self.assertEqual(rt.bind_tcg_threads(10, rows, [2, 4, 6, 8]),
                             {'vcpu0': 2, 'vcpu1': 4, 'vcpu2': 6, 'vcpu3': 8})
            self.assertEqual(masks, {20: {2}, 21: {4}, 22: {6}, 23: {8}})

    def test_failed_binding_invalidates_timing_treatment(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from tools import verify_v0303_realtime_default as rt
        vcpus = [dict(comm=f'CPU {i}/TCG', tid=20+i, nice=0) for i in range(4)]
        def snapshot(nice):
            return dict(available=True, threads=[dict(tid=10, comm='qemu', nice=nice), *vcpus])
        for runner, valid in [('self-hosted', False), ('github-hosted', False), ('local', True)]:
            result = {}
            with patch.dict(rt.os.environ, CYXIA_RT_RUNNER=runner), \
                    patch.object(rt, 'thread_nice_snapshot', side_effect=[snapshot(0), snapshot(-10)]), \
                    patch.object(rt.os, 'sched_getaffinity', return_value=set(range(4)), create=True), \
                    patch.object(rt, 'bind_tcg_threads', side_effect=OSError('no affinity')) as hosted, \
                    patch.object(rt, 'pin_timing_threads', side_effect=OSError('no affinity')) as pin, \
                    patch.object(rt.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as renice:
                self.assertEqual(rt.renice_main_after_vcpu_ready(10, result), valid)
            self.assertEqual(result['qemu_treatment_valid'], valid)
            self.assertEqual(pin.called, runner == 'self-hosted')
            self.assertEqual(hosted.called, runner == 'github-hosted')
            self.assertEqual(renice.called, valid)

    def test_qmp_workers_are_ready_owned_and_sorted_before_affinity(self):
        from unittest.mock import Mock, patch
        from tools import verify_v0303_realtime_default as rt
        rows = [{'cpu-index': n, 'thread-id': n + 20} for n in (2, 0, 3, 1)]
        result = {}
        qmp = Mock()
        qmp.execute.side_effect = [[], rows[:3], rows]
        with patch.object(rt.Path, 'is_dir', return_value=True) as exists, \
                patch.object(rt.os, 'sched_getaffinity', return_value={2, 1, 3, 0}, create=True), \
                patch.object(rt, 'bind_worker_ids', return_value={'vcpu0': 0}) as bind:
            rt.bind_qmp_workers(qmp, 10, rt.time.monotonic() + 10, result, dedicated=False)
            bind.assert_called_once_with(10, [20, 21, 22, 23], [0, 1, 2, 3], dedicated=False)
            self.assertEqual(result['qemu_vcpu_tids'][3], 23)
            self.assertEqual(exists.call_count, 4)
            self.assertEqual(qmp.execute.call_count, 3)
            qmp.execute.assert_called_with('query-cpus-fast')
            bind.reset_mock()
            exists.return_value = False
            qmp.execute.side_effect = [rows, rows[:3]+rows[:1], [{'cpu-index': -1, 'thread-id': 5}]]
            for _ in range(3):
                with self.assertRaises(ValueError):
                    rt.bind_qmp_workers(qmp, 10, rt.time.monotonic()+1, result, dedicated=False)
            with self.assertRaises(ValueError):
                rt.bind_qmp_workers(qmp, 10, 0, result, dedicated=False)
            bind.assert_not_called()
