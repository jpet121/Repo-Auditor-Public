import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from repo_auditor.evidence_checks import BuiltSite, candidate
from repo_auditor.inspect_project import scan
from repo_auditor.integrity import exercise


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()
        self.root = self.folder/'project'
        self.root.mkdir()
        self.script = self.root/'main.py'
        self.script.write_text('assert 6*7 == 42')
        (self.root/'LICENSE').write_text('Fixture license')
        self.zip = Path(shutil.make_archive(str(self.folder/'candidate'),'zip',self.root))

    def test_dynamic_bindings(self):
        for expression in ("globals()['ma'+'th']", "locals().get('math')", "vars()['math']",
                           "getattr(sys.modules[__name__],'math')", "__all__=[]; __all__.append('math')",
                           "__all__=[]; __all__.extend(['math'])"):
            with self.subTest(expression=expression):
                self.script.write_text('import math\n'+expression)
                self.assertNotIn('Unused import',{x['category'] for x in scan(self.root)['findings']})

    def test_calls_are_not_run(self):
        self.script.write_text("import math\nfrom importlib import import_module as load\nload(mod)\nload('os')\nexec('raise Exception()')\nglobals()[key]")
        data = scan(self.root)
        self.assertEqual({x['kind'] for x in data['files']['main.py']['runtime_sites']},
                         {'computed import','literal import','exec','namespace lookup'})
        self.assertIn('Unused import',{x['category'] for x in data['findings']})
        self.assertEqual(3,sum(x['category']=='Runtime review' for x in data['findings']))

    @unittest.skipUnless(sys.platform=='linux','Linux isolated tracing')
    def test_trace(self):
        self.script.write_text("import importlib\nname='math'\nmodule=importlib.import_module(name)\nif False:\n exec('pass')\nassert module.isqrt(9)==3")
        data=scan(self.root)
        result=exercise(self.root,'main.py',data['snapshot'],trace=True)
        self.assertEqual(result['status'],'passed')
        self.assertEqual({s['kind']:s['reached'] for s in result['observations']['sites']},
                         {'computed import':True,'exec':False})
        self.assertEqual(scan(self.root)['snapshot'],data['snapshot'])

    def test_site(self):
        site=self.folder/'site'
        (site/'guide').mkdir(parents=True)
        (site/'guide/index.html').write_text('<h2 id="section">Demo</h2>')
        (site/'index.html').write_text('<a href="guide/#section">Guide</a>')
        built=BuiltSite(site)
        for link,status in [('guide.md#section','present'),('guide.md#bad','missing anchor'),
                            ('absent.md','missing page'),('../secret','outside site'),
                            ('masked-123','redacted'),('https://example.org','external')]:
            self.assertEqual(built.check('index.md',link),status)

    def test_candidate_evidence(self):
        data=scan(self.root)
        self.assertEqual(candidate(self.root,data,self.zip)['status'],'incomplete')
        data['test']=dict(snapshot=data['snapshot'],test_hash=data['files']['main.py']['sha256'],status='passed')
        result=candidate(self.root,data,self.zip)
        self.assertEqual(result['status'],'checks passed')
        self.assertFalse(result['ready'])
        data['test']['status']='failed'
        self.assertEqual(candidate(self.root,data,self.zip)['status'],'blocked')
        self.script.write_text('pass')
        with self.assertRaises(ValueError):
            candidate(self.root,data,self.zip)

    def test_changed_archive(self):
        for key, value in [('main.py','pass'),('unexpected.txt','extra'),('LICENSE','changed')]:
            with self.subTest(key=key), tempfile.TemporaryDirectory() as d:
                path=Path(d)/'test.zip'
                with zipfile.ZipFile(path,'w') as z:
                    z.writestr(key,value)
                self.assertEqual(candidate(self.root,scan(self.root),path)['archive_integrity'],'mismatch')
        self.zip.write_bytes(b'not an archive')
        self.assertEqual(candidate(self.root,scan(self.root),self.zip)['status'],'blocked')
