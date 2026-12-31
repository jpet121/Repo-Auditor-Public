import tempfile
from pathlib import Path
import unittest

from repo_auditor.delivery import scan, health, eligible, issue_label
from benchmark.run import check_controls


class FieldTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def put(self, path, text):
        file = self.root/path
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_text(text, encoding='utf8')

    def test_original_controls(self):
        for key, expected, observed in check_controls(self.root):
            with self.subTest(key=key):
                self.assertEqual(expected, observed)

    def test_exports_and_defaults(self):
        self.put('api.py', 'import math\nfrom os import path\nfrom sys import argv as argv\n__all__ = ["path"]\ndef f(math=math.pi): return math')
        self.assertFalse(scan(self.root)['findings'])

    def test_references(self):
        self.put('manual/readme.md','[see][ID]\n[id]: ../topic.md "title"\n[see folder](../manual/)\n[bad](../../missing)\n```\n[not](real)\n```')
        self.put('topic.md','hello')
        result = scan(self.root)
        self.assertEqual(['../../missing'], [x['target'] for x in result['findings']])
        self.assertIn('topic.md',result['references'])

    def test_context_and_score(self):
        self.put('tests/fixtures/invalid.py','return 1')
        self.put('dist/app.js','const x = 1')
        self.put('examples/demo.py','x = 1')
        self.put('tests/test_x.py','assert True')
        self.put('README.md','password: exampleonly')
        data = scan(self.root)
        self.assertEqual({'fixture','generated','example','test','documentation'},
                         {v['context'] for v in data['files'].values()})
        risk, syntax = data['findings']
        self.assertEqual('review',risk['priority'])
        self.assertIn('documentation',issue_label(risk))
        self.assertIn('Credential risk',health(data)['vetoes'])
        self.assertEqual('context',syntax['priority'])
        self.put('main.py','return 2')
        self.assertEqual(15,health(data)['score']-health(scan(self.root))['score'])

    def test_empty_and_grouped(self):
        for name in ['a','b','c','d','e']:
            self.put(name,'' if name in 'ab' else 'matching')
        data = scan(self.root)
        self.assertEqual([2,3],sorted(map(len,data['duplicate_groups'].values())))
        self.assertEqual([3,3],[f['copies'] for f in data['findings']])
        self.assertFalse({'a','b'} & set(eligible(data,'Aggressive')))

    def test_stubs(self):
        self.put('api.pyi','def foo(:')
        self.assertEqual('Syntax',scan(self.root)['findings'][0]['category'])

    def test_footnotes_and_explicit_anchor(self):
        self.put('notes.md','Text[^1] [here](#tag)\n[^1]: Some words.\n## Heading {#tag}')
        self.assertEqual([],scan(self.root)['findings'])

    def test_compiler_error_preserves_other_findings(self):
        self.put('invalid.py','return 1\nprint(1)')
        self.assertEqual({'Syntax','Unreachable'},{f['category'] for f in scan(self.root)['findings']})
