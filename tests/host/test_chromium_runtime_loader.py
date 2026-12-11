"""Check receipt and glibc diagnostic handling without claiming native execution."""
import contextlib
import io
import json
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest

from tools import chromium_runtime_loader as loader


class GlibcLoaderReportTests(unittest.TestCase):
    main = '/app/content_shell'
    provider = '/lib/libnss3.so'

    def test_zero_exit_with_missing_version_is_rejected(self):
        error = f"{self.main}: {self.provider}: version `NSS_3.30' not found (required by {self.main})\n"
        result = CompletedProcess([], 0, '', error)
        scenario = {'selected': self.main}
        with self.assertRaisesRegex(ValueError, 'Missing dynamic loader requirement'):
            loader.check_observation(result, scenario, {self.main, self.provider})
        self.assertEqual(scenario['missing_requirements']['versions'], [
            {'provider': self.provider, 'required_by': self.main, 'version': 'NSS_3.30'}])

    def test_version_trace_and_physical_mapping_must_refer_to_registered_objects(self):
        output = f'\tlinux-vdso.so.1 (0x4000)\n\tlibnss3.so => {self.provider} (0x3000)\n'
        trace = f"    42:\tchecking for version `NSS_3.30' in file {self.provider} [0] required by file {self.main} [0]\n"
        observed = CompletedProcess([], 0, output, trace)
        self.assertEqual(loader.check_observation(observed, {'selected': self.main}, {self.main, self.provider}),
                         ([self.provider], {(self.main, self.provider, 'NSS_3.30')}))
        with self.assertRaisesRegex(ValueError, 'unpackaged ELF'):
            loader.check_observation(observed, {'selected': self.main}, {self.main})

    def test_package_absence_has_its_own_non_success_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            output = base / 'loader.json'
            with contextlib.redirect_stderr(io.StringIO()):
                result = loader.main([str(base / 'missing'), '--package-receipt', str(base / 'not-produced.json'),
                                      '--output', str(output)])
            self.assertEqual(result, 3)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'PENDING_PACKAGE')
            self.assertFalse(report['browser_entrypoint_executed'])
            self.assertNotIn('scenarios', report)
