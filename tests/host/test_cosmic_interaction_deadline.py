"""Exercise actual interaction deadline expressions using an injected clock.

These host checks are not guest interaction or physical timing evidence.
"""
import ast
import math
from pathlib import Path
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
SITES = {
    'os_cosmic_time_probe.py': {'capture_until'},
    'os_cosmic_workspace_probe.py': {'open_tiling', 'transition', 'close_and_recover'},
}


class CosmicInteractionDeadline(unittest.TestCase):
    def test_deadline_uses_unrounded_elapsed_at_each_site(self):
        for file, expected in SITES.items():
            path = ROOT / 'tools' / file
            tree = ast.parse(path.read_text(), filename=str(path))
            found = set()
            for function in ast.walk(tree):
                if not isinstance(function, ast.FunctionDef) or function.name not in expected:
                    continue
                found.add(function.name)
                assignments = [node for node in function.body if isinstance(node, ast.Assign)
                               and any(isinstance(target, ast.Name) and target.id == 'elapsed'
                                       for target in node.targets)]
                self.assertEqual(len(assignments), 1)
                calc = compile(ast.Module(body=assignments, type_ignores=[]), str(path), 'exec')
                fields = {node.arg: node.value for node in ast.walk(function)
                          if isinstance(node, ast.keyword)
                          and node.arg in {'within_deadline', 'elapsed_seconds'}}
                self.assertEqual(set(fields), {'within_deadline', 'elapsed_seconds'})
                verdict = compile(ast.Expression(fields['within_deadline']), str(path), 'eval')
                reported = compile(ast.Expression(fields['elapsed_seconds']), str(path), 'eval')
                for duration in (14.9999, math.nextafter(15., -math.inf), 15.,
                                 math.nextafter(15., math.inf), 15.000001, 15.00049, 15.0005, 16.):
                    for matched in (False, True):
                        with self.subTest(file=file, site=function.name, duration=duration, matched=matched):
                            scope = dict(time=SimpleNamespace(monotonic=lambda: duration),
                                         started=0., matched=matched)
                            exec(calc, scope)
                            self.assertEqual(eval(verdict, scope), matched and duration <= 15.)
                            self.assertEqual(eval(reported, scope), duration)
            self.assertEqual(found, expected)


if __name__ == '__main__':
    unittest.main()
