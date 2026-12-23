"""Host-only fixtures for the network applet probe. No guest result is claimed."""
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

import os_cosmic_network_probe as subject


def scanout():
    return bytearray(subject.WIDTH * subject.HEIGHT * 3)


def checks(**overrides):
    values = dict(core_children_alive=True, original_panel_alive_before=True,
                  original_panel_alive_after_input=True,
                  initial_processes_alive_after_input=True, panel_children_unchanged=True,
                  desktop_identity_installed=True, no_identity_missing_diagnostics=True,
                  no_abnormal_exits=True, no_panel_swap_failures=True,
                  teardown_reclaimed=True, popup_cycles_matched=True,
                  popup_anchor_observed=True, wifi_toggle_roundtrip_observed=True)
    values.update(overrides)
    return values


def good_result(**overrides):
    value = dict(status='FAIL', ui_status=None, network_status='NOT_VERIFIED',
                 popup_attempted=True, checks=checks(), network_function_verified=False,
                 full_os_verified=False, cosmic_session_verified=False)
    value.update(overrides)
    return value


class PixelEvidence(unittest.TestCase):
    def test_identical_scanout_has_no_change(self):
        data = scanout()
        self.assertEqual(subject.changed_pixels(data, bytes(data), step=1), 0)

    def test_only_pixels_inside_the_requested_rectangle_count(self):
        previous = scanout()
        current = scanout()
        at = 3 * (100 * subject.WIDTH + 100)
        current[at:at + 3] = b'\xff\xff\xff'
        self.assertEqual(subject.changed_pixels(previous, current, (90, 90, 120, 120), step=1), 1)
        self.assertEqual(subject.changed_pixels(previous, current, (200, 200, 220, 220), step=1), 0)

    def test_tolerance_rejects_a_near_identical_pixel(self):
        previous = scanout()
        current = scanout()
        current[3 * (100 * subject.WIDTH + 100)] = 12
        bounds = (90, 90, 120, 120)
        self.assertEqual(subject.changed_pixels(previous, current, bounds, step=1), 0)
        current[3 * (100 * subject.WIDTH + 100)] = 13
        self.assertEqual(subject.changed_pixels(previous, current, bounds, step=1), 1)

    def test_wrong_scanout_length_is_rejected(self):
        with self.assertRaises(ValueError):
            subject.changed_pixels(b'\0' * 3, b'\0' * 3, (0, 0, 1, 1), step=1)

    def test_popup_threshold_requires_a_real_block_of_change(self):
        previous = bytes(scanout())
        current = scanout()
        for y in range(96, 304):
            for x in range(96, 304):
                at = 3 * (y * subject.WIDTH + x)
                current[at:at + 3] = b'\xff\xff\xff'
        self.assertTrue(subject.popup_visible(previous, current))
        self.assertFalse(subject.popup_visible(previous, bytes(scanout())))


class AccentSwitch(unittest.TestCase):
    def fill(self, data, x, y, width, height, rgb):
        for row in range(y, y + height):
            for column in range(x, x + width):
                at = 3 * (row * subject.WIDTH + column)
                data[at:at + 3] = bytes(rgb)

    def test_accent_toggle_finds_the_largest_pill(self):
        data = scanout()
        self.fill(data, 100, 60, 48, 24, (99, 208, 223))
        self.fill(data, 500, 60, 10, 10, (99, 208, 223))       # too small
        self.fill(data, 600, 100, 100, 100, (150, 100, 120))   # wrong shape
        toggle = subject.accent_toggle(data, (0, 44, 1024, 620))
        self.assertIsNotNone(toggle)
        self.assertEqual(toggle['bbox'], [100, 60, 148, 84])
        self.assertEqual(toggle['pixels'], 48 * 24)
        self.assertTrue(100 <= toggle['click'][0] < 148)
        self.assertTrue(60 <= toggle['click'][1] < 84)

    def test_grey_switch_has_no_accent_toggle(self):
        data = scanout()
        self.fill(data, 100, 60, 48, 24, (68, 68, 68))
        self.assertIsNone(subject.accent_toggle(data, (0, 44, 1024, 620)))

    def test_toggle_off_drops_accent_count_and_on_restores_it(self):
        data = scanout()
        self.fill(data, 100, 60, 48, 24, (99, 208, 223))
        self.assertEqual(subject.accent_count(data, (100, 60, 148, 84)), 48 * 24)
        self.fill(data, 100, 60, 48, 24, (68, 68, 68))
        self.assertEqual(subject.accent_count(data, (100, 60, 148, 84)), 0)

    def test_changed_bbox_marks_the_changed_block(self):
        previous = scanout()
        current = scanout()
        self.fill(current, 300, 100, 20, 20, (255, 255, 255))
        bbox = subject.changed_bbox(previous, bytes(current), (0, 44, 1024, 620), step=4)
        self.assertEqual(bbox, [300, 100, 317, 117])


class IdentityEvidence(unittest.TestCase):
    def manifest(self, **overrides):
        value = dict(features=['os-runtime', 'cosmic-network-applet-v1'],
                     external_inputs={subject.NETWORK_ELF: 'x', subject.DESKTOP_PATH: 'x',
                                      subject.ICON_PATH: 'x'})
        value.update(overrides)
        return value

    def test_network_feature_is_autodetected(self):
        identity = subject.network_identity(self.manifest())
        self.assertEqual(identity['selected_features'], ['cosmic-network-applet-v1'])
        self.assertTrue(subject.identity_installed(identity))

    def test_missing_feature_or_asset_is_not_installed(self):
        self.assertFalse(subject.identity_installed(
            subject.network_identity(self.manifest(features=['os-runtime']))))
        inputs = {subject.NETWORK_ELF: 'x', subject.DESKTOP_PATH: 'x'}
        self.assertFalse(subject.identity_installed(
            subject.network_identity(self.manifest(external_inputs=inputs))))
        self.assertFalse(subject.network_identity(
            self.manifest(features=['os-runtime']), ['cosmic-network-applet-v1'])['feature_present'])

    def test_start_log_and_nmrs_error_lines_are_separate_evidence(self):
        raw = (b'Starting network applet with version 1.10.0\r\n'
               b"error: \"nmrs init: ...\"\r\n"
               b'tip: nmrs retry\r\n'
               b'unrelated line\r\n')
        self.assertEqual(subject.START_LOG.findall(raw), [b'1.10.0'])
        errors = subject.network_error_lines(raw)
        self.assertEqual(len(errors), 2)
        self.assertTrue(all(b'error' in line or b'nmrs' in line for line in errors))
        self.assertNotIn(b'Starting network applet with version 1.10.0', errors)


class SourceDrift(unittest.TestCase):
    def test_reports_changed_added_and_removed_without_gating(self):
        drift = subject.source_drift({'a': '1', 'b': '2', 'c': '3'},
                                     {'a': '1', 'b': 'X', 'd': '4'})
        self.assertEqual(drift['changed'], ['b'])
        self.assertEqual(drift['added'], ['d'])
        self.assertEqual(drift['removed'], ['c'])
        self.assertEqual((drift['changed_count'], drift['added_count'],
                          drift['removed_count']), (1, 1, 1))


class Verdict(unittest.TestCase):
    def test_ui_pass_is_never_an_overall_pass(self):
        result = subject._classify(good_result())
        self.assertEqual(result['status'], 'NOT_VERIFIED')
        self.assertEqual(result['ui_status'], 'PASS')
        self.assertEqual(result['network_status'], 'NOT_VERIFIED')
        self.assertFalse(result['network_function_verified'])

    def test_hard_check_failure_is_red(self):
        result = subject._classify(good_result(checks=checks(teardown_reclaimed=False)))
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['ui_status'], 'FAIL')
        self.assertIn('teardown_reclaimed', result['status_reason'])

    def test_abnormal_exit_or_panel_replacement_is_red(self):
        for key in ('no_abnormal_exits', 'original_panel_alive_after_input',
                    'panel_children_unchanged', 'popup_cycles_matched'):
            result = subject._classify(good_result(checks=checks(**{key: False})))
            self.assertEqual(result['status'], 'FAIL', key)
            self.assertEqual(result['ui_status'], 'FAIL', key)

    def test_popup_without_toggle_evidence_is_not_a_pass(self):
        result = subject._classify(
            good_result(checks=checks(wifi_toggle_roundtrip_observed=False)))
        self.assertEqual(result['status'], 'NOT_VERIFIED')
        self.assertEqual(result['ui_status'], 'NOT_VERIFIED')
        self.assertIn('wifi_toggle_roundtrip_observed', result['status_reason'])

    def test_popup_without_anchor_evidence_is_not_a_pass(self):
        result = subject._classify(
            good_result(checks=checks(popup_anchor_observed=False)))
        self.assertEqual(result['status'], 'NOT_VERIFIED')
        self.assertEqual(result['ui_status'], 'NOT_VERIFIED')
        self.assertIn('popup_anchor_observed', result['status_reason'])

    def test_serial_log_checks_are_no_longer_verdict_inputs(self):
        # v3's unobservable serial lines cannot be the only route to a PASS;
        # they no longer appear in the verdict at all, and the new direct UI
        # evidence is required instead.
        self.assertNotIn('network_identity_start_log_observed', subject.SOFT_CHECKS)
        self.assertNotIn('popup_network_error_evidence', subject.SOFT_CHECKS)
        self.assertEqual(subject.SOFT_CHECKS,
                         ('popup_anchor_observed', 'wifi_toggle_roundtrip_observed'))

    def test_missing_network_x_leaves_popup_not_verified(self):
        result = subject._classify(good_result(popup_attempted=False,
                                              checks=checks(popup_cycles_matched=False,
                                                            popup_anchor_observed=False,
                                                            wifi_toggle_roundtrip_observed=False)))
        self.assertEqual(result['status'], 'NOT_VERIFIED')
        self.assertEqual(result['ui_status'], 'NOT_VERIFIED')
        self.assertIn('popup_attempted', result['status_reason'])

    def test_positive_network_status_is_rejected(self):
        with self.assertRaises(ValueError):
            subject._classify(good_result(network_status='PASS'))


class FakeConsole:
    def __init__(self):
        self.raw = bytearray(b'cyxia:/> ')
        self.commands = []
        self.sock = self

    def sendall(self, data):
        self.raw.extend(b'error: "expected nmrs error"\r\nkilled; pages reclaimed\r\ncyxia:/> ')

    def until(self, pattern, start=0, timeout=30):
        match = re.search(pattern, self.raw[start:], re.MULTILINE)
        if not match:
            raise TimeoutError(pattern)
        return match


class PartialCapture(unittest.TestCase):
    def test_expected_applet_error_does_not_break_a_probe_command(self):
        console = FakeConsole()
        subject.command(console, 'posix list')
        self.assertEqual(len(console.commands), 1)
        subject.command(console, 'posix kill 3', [rb'killed; pages reclaimed'])

    def test_later_error_preserves_the_red_partial_record(self):
        class Qmp:
            transcript = [{'command': 'fixture-not-a-real-guest'}]

        with tempfile.TemporaryDirectory(dir='/private/tmp') as directory:
            output = Path(directory)
            with patch.object(subject, '_interaction',
                              side_effect=RuntimeError('later fixture failure')):
                with self.assertRaises(RuntimeError):
                    subject.interaction(None, Qmp(), output)
            value = json.loads((output / 'network-result.json').read_text())
            self.assertEqual(value['status'], 'FAIL')
            self.assertEqual(value['error'], 'later fixture failure')
            self.assertFalse(value['full_os_verified'])
            self.assertFalse(value['cosmic_session_verified'])
            self.assertFalse(value['network_function_verified'])
            self.assertEqual(json.loads((output / 'network-qmp.json').read_text()), Qmp.transcript)


if __name__ == '__main__':
    unittest.main()
