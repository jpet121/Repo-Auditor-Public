import tempfile
import unittest
from pathlib import Path
from benchmark.calibrate import run
from repo_auditor.delivery import scan, health


class Calibration(unittest.TestCase):
    def test_paired_cases(self):
        cases = list(run(scan, health))
        self.assertEqual(101, len(cases))
        for group, name, expected, observed in cases:
            with self.subTest(group=group, case=name):
                self.assertEqual(expected, observed)

    def test_safety_and_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root/'main.py').write_text('print(2)')
            (root/'README.md').write_text('[a](main.py) [b](main.py) [c](absent)')
            data = scan(root)
            self.assertEqual(health(data)['components']['documentation'],5)
            data['test'] = dict(snapshot='stale', status='passed', test_hash=data['files']['main.py']['sha256'])
            self.assertEqual(health(data)['components']['execution'],0)
            data['test']['snapshot'] = data['snapshot']
            self.assertEqual(health(data)['components']['execution'],35)
            data['test']['test_hash'] = 'unrelated'
            self.assertLess(health(data)['components']['execution'],35)
            (root/'main.py').write_text('return 1')
            (root/'private.env').write_text('token=example123')
            result = health(scan(root))
            self.assertEqual(result['components']['privacy'],0)
            self.assertEqual(result['components']['cleanliness'],0)
            self.assertFalse(result['ready'])
            self.assertIn('Credential risk',result['vetoes'])

    def test_possible_reexport(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root/'__init__.py').write_text('import math')
            item = scan(root)['findings'][0]
            self.assertEqual((item['priority'],item['context']), ('context','possible re-export'))
