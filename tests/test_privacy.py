import json
import shutil
import tempfile
import unittest
from pathlib import Path

from benchmark.privacy_cases import cases, CREDIT, PRIVATE, MARKER, CONTACT
from repo_auditor.delivery import scan, health, export, eligible
from repo_auditor.evidence_checks import candidate


class Privacy(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name).resolve()
        self.root=self.base/'project'
        self.root.mkdir()

    def test_controls(self):
        rows=list(cases(scan,health))
        self.assertGreaterEqual(len(rows),44)
        for name,expected,observed,reason in rows:
            with self.subTest(name=name):
                self.assertEqual(expected,observed,reason)

    def test_export(self):
        (self.root/'LICENSE').write_text(CREDIT+'\n'+PRIVATE+'\n'+MARKER)
        data=scan(self.root)
        self.assertEqual({'Public metadata','Personal data','Credential risk'},
                         {r['category'] for r in data['findings']})
        self.assertEqual({'Personal data','Credential risk'},set(health(data)['vetoes']))
        out=self.base/'out'
        export(data,out)
        for f in out.iterdir():
            content=f.read_text(encoding='utf8')
            for value in (CONTACT,PRIVATE,MARKER):
                self.assertNotIn(value,content)
        self.assertIn('copyright attribution',(out/'report.csv').read_text())

    def test_release_boundaries(self):
        (self.root/'LICENSE').write_text(CREDIT)
        (self.root/'sessions.py').write_text('pass')
        data=scan(self.root)
        self.assertFalse(health(data)['vetoes'])
        self.assertFalse(eligible(data,'Distribution'))
        z=Path(shutil.make_archive(str(self.base/'payload'),'zip',self.root))
        result=candidate(self.root,data,z)
        self.assertEqual(result['status'],'incomplete')
        self.assertIn('confirm attribution and distribution rights',result['missing_evidence'])
        data['private']=True
        self.assertEqual(candidate(self.root,data,z)['status'],'blocked')

    def test_no_filename_bypass(self):
        for name in ('LICENSE','History.md','sessions.py','test_credential.py','package.json','demo.png'):
            (self.root/name).write_text(MARKER)
        data=scan(self.root)
        self.assertEqual(6,len({f['path'] for f in data['findings'] if f['category']=='Credential risk'}))

    def test_same_line_different_values(self):
        (self.root/'docs.md').write_text('name@example.org and '+PRIVATE+'\napi_key: YOUR_API_KEY and token=abcdefg')
        data=scan(self.root)
        self.assertEqual({'Personal data','Credential risk'},set(health(data)['vetoes']))
