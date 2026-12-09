"""Regression for the actual Linux VM compile-only CI admission step.

Synthetic receipts exercise the consumer, not guest execution or signing.
"""
import json
from pathlib import Path
from contextlib import chdir
import tempfile
import textwrap
import unittest
from types import SimpleNamespace


WORKFLOW = Path(__file__).resolve().parents[2] / '.github/workflows/chromium-port-foundation.yml'
VALID = {
    'schema_version': 1,
    'status': 'COMPILE_ONLY_NOT_BOOT_AUTHORIZED',
    'with_task_services': True,
    'with_file_owner': True,
    'lifecycle_package_signature': 'NOT_CREATED',
    'boot_authorized': False,
    'boot_image_created': False,
    'guest_execution': False,
}
# The producer's CLI prints a smaller object than it writes to receipt.json.
SUMMARY = {
    'status': VALID['status'],
    'guest_execution': False,
    'catalog': 'file-owner-fixture/catalog',
    'receipt': 'file-owner-fixture/receipt.json',
    'signature_checks': 5,
    'business_elf_machine': 183,
}


class CompileReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workflow = WORKFLOW.read_text(encoding='utf-8')
        start = "          python3 -B - <<'PY_CHECK_FIXTURE'\n"
        end = '\n          PY_CHECK_FIXTURE'
        if workflow.count(start) != 1 or workflow.count(end) != 1:
            raise AssertionError('CI fixture gate must be uniquely identifiable')
        cls.gate = textwrap.dedent(workflow.split(start, 1)[1].split(end, 1)[0])

    def check_gate(self, receipt, summary=SUMMARY):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'artifacts/chromium-native'
            root.mkdir(parents=True)
            (root / 'file-owner-fixture.json').write_text(json.dumps(summary), encoding='utf-8')
            fixture_dir = root / 'file-owner-fixture'
            fixture_dir.mkdir()
            if receipt is not None:
                (fixture_dir / 'receipt.json').write_text(json.dumps(receipt), encoding='utf-8')
            with chdir(directory):
                try:
                    exec(compile(self.gate, str(WORKFLOW), 'exec'), {})
                except Exception as error:
                    return SimpleNamespace(returncode=1, stderr=repr(error))
            return SimpleNamespace(returncode=0, stderr='')

    def test_full_receipt_with_real_stdout_summary_shape(self):
        result = self.check_gate(VALID)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_summary_cannot_replace_missing_receipt(self):
        result = self.check_gate(None, summary=VALID)
        self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_missing_fields_fail_closed(self):
        for name in VALID:
            with self.subTest(name=name):
                receipt = dict(VALID)
                del receipt[name]
                self.assertNotEqual(self.check_gate(receipt, summary=VALID).returncode, 0)

    def test_changed_fields_fail_closed(self):
        for name, value in VALID.items():
            invalid = ([not value, int(value), 'true', None] if type(value) is bool
                       else [True, 2, None] if name == 'schema_version'
                       else ['UNEXPECTED', None])
            for candidate in invalid:
                with self.subTest(name=name, value=candidate):
                    receipt = dict(VALID, **{name: candidate})
                    self.assertNotEqual(self.check_gate(receipt, summary=VALID).returncode, 0)

    def test_non_object_receipt_fails_closed(self):
        for receipt in ([], 'invalid', False):
            with self.subTest(receipt=receipt):
                self.assertNotEqual(self.check_gate(receipt, summary=VALID).returncode, 0)


if __name__ == '__main__':
    unittest.main()
