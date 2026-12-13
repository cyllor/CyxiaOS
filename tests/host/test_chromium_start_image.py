"""Isolated launch image integrity and guest evidence, never deployment approval."""
from pathlib import Path
import tempfile
import unittest
from tools import chromium_start_image as v5


class BrowserStartImageTests(unittest.TestCase):
    def test_bounds(self):
        self.assertEqual(v5.layout(5334, 873203774)[1], 213185)
        self.assertLessEqual(v5.layout(5334, 873203774)[2], v5.CAPACITY)
        for count, size in [(0, 5), (6001, 10), (8, 0), (3, v5.CAPACITY)]:
            with self.assertRaises(ValueError):
                v5.layout(count, size)

    def test_names(self):
        for path in ('/../foo', 'bad', '/app/a/../b', '/app/a//b', '/app/./b',
                     '/app/' + 'x'*190, '/app/xx\0y'):
            with self.assertRaises(ValueError):
                v5.encode_name(path)
        self.assertEqual(v5.encode_name(v5.ENTRY), v5.ENTRY.encode())

    def test_not_an_execution_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad"
            bad.write_bytes(b"\0" * v5.PAGE)
            with self.assertRaises(ValueError):
                v5.verify(bad)
