import io
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from repo_auditor.delivery import approve, compare, create, digest, eligible, export, manifest, restore, scan, unpack
from repo_auditor.public_read import download, repositories

class Workflows(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base/'Sample Ω'
        self.root.mkdir()
        self.dest=self.base/'copy'
        self.put('README.md','Start here')

    def put(self,key,text):
        path=self.root/key
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(text,encoding='utf8')

    def plan(self,level='Standard'):
        report=scan(self.root)
        return approve(self.root,report,level,eligible(report,level),self.dest)

    def test_clean_AT01_24_25_28(self):
        report=scan(self.root)
        self.assertEqual(report,scan(self.root))
        self.assertEqual(report['findings'],[])
        self.assertEqual(self.plan()['omit'],[])

    def test_archive_AT02_03_05_18_29(self):
        for key in ('archive/outdated.txt','archive/NOTICE','tests/required.txt','shared/data.txt'):
            self.put(key,'identical')
        before=scan(self.root)
        plan=self.plan()
        self.assertEqual(plan['omit'],['archive/outdated.txt'])
        self.assertEqual(sum(f['category']=='Duplicate' for f in before['findings']),3)
        create(plan,digest(plan))
        self.assertEqual(scan(self.root),before)
        after=scan(self.dest/'project')
        self.assertEqual(set(after['files']),set(before['files'])-set(plan['omit']))
        self.assertFalse(eligible(after,'Standard'))
        restored=restore(self.root,self.dest,self.base/'restored')
        self.assertEqual(restored['manifest'],manifest(before))

    def test_mask_AT06_07_08_09(self):
        canary='gh'+'p_'+'Z'*30
        self.put('=formula.md','[bad](missing) '+canary+' /ho'+'me/fiction/book')
        self.put('main.py','import missingpackage')
        report=scan(self.root)
        self.assertTrue({'Credential risk','Personal data','Broken link','Dependency'}<={i['category'] for i in report['findings']})
        export(report,self.dest)
        for path in self.dest.iterdir():
            self.assertNotIn(canary,path.read_text(encoding='utf8'))
        self.assertIn("'=formula",(self.dest/'report.csv').read_text(encoding='utf8'))

    def test_AT12_13_22(self):
        self.put('main.py','print(1)')
        plan=self.plan('Distribution')
        data=create(plan,digest(plan))
        self.assertFalse(compare(self.dest/'release.zip',data['manifest']))
        with zipfile.ZipFile(self.base/'bad.zip','w') as z:
            z.writestr('debug.log','noise')
        delta=compare(self.base/'bad.zip',data['manifest'])
        self.assertEqual(delta['main.py'],'missing')
        self.assertEqual(delta['debug.log'],'extra')

    def test_regression_AT16_17_19_23(self):
        self.put('archive/old.txt','essential')
        plan=self.plan()
        with self.assertRaises(ValueError):
            create(plan,digest(plan),lambda folder:(folder/'archive/old.txt').exists())
        self.assertFalse(self.dest.exists())
        self.assertTrue((self.root/'archive/old.txt').exists())
        self.put('unsaved','change')
        with self.assertRaises(ValueError):
            create(plan,digest(plan))
        plan=self.plan()
        create(plan,digest(plan))
        with self.assertRaises(ValueError):
            create(plan,digest(plan))
        (self.dest/'project/unsaved').write_text('new')
        with self.assertRaises(ValueError):
            restore(self.root,self.dest,self.base/'restored')

    def test_simulated_AT20_21(self):
        row=dict(private=False,visibility='public',full_name='demo/a',owner=dict(login='demo'))
        private=dict(row,private=True,full_name='demo/b')
        def service(url):
            self.assertIn('/users/'+'demo/repos?',url)
            return [row]+[private]*99 if url.endswith('page=1') else [dict(row,full_name='demo/c')]
        self.assertEqual(repositories('demo',['demo/c'],service),['demo/a'])
        with self.assertRaises(ValueError):
            download('demo/b',self.dest,lambda url:private if url.endswith('/demo/b') else {})
        responses=iter([row,dict(sha='a'*40),b'',dict(sha='b'*40)])
        with self.assertRaises(ValueError):
            download('demo/a',self.dest,lambda url:next(responses) if '/demo/a' in url else {})
        self.assertFalse(self.dest.exists())

    def test_routes_AT04_14_26_27(self):
        self.put('app1/main.py','import shared')
        self.put('app2/main.py','import shared')
        self.put('shared.py','value=2')
        self.put('.skills/route.md','[stage](../stage.md)')
        self.put('stage.md','Read the template')
        self.put('plugins/dynamic.py','value=2')
        self.put('tests/fixture','2')
        self.put('test.py','import importlib, pathlib\nassert importlib.import_module("plugins.dynamic").value==int(pathlib.Path("tests/fixture").read_text())')
        plan=self.plan('Distribution')
        self.assertFalse(plan['omit'])
        create(plan,digest(plan))
        unpack(self.dest/'release.zip',self.base/'installed')
        import subprocess
        import sys
        subprocess.run([sys.executable,'-B','test.py'],cwd=self.base/'installed',check=True)
        self.assertEqual(manifest(scan(self.root)),manifest(scan(self.base/'installed')))

    def test_escape(self):
        for name in ('../escape','C:/drive','folder/../../escape','a\\b','CON'):
            buffer=io.BytesIO()
            with zipfile.ZipFile(buffer,'w') as z:
                z.writestr(name.replace(chr(92),'!'),'danger')
            if chr(92) in name:
                buffer=io.BytesIO(buffer.getvalue().replace(b'a!b',name.encode()))
            with self.assertRaises(ValueError):
                unpack(buffer,self.dest)
        if os.name=='posix':
            (self.root/'link').symlink_to(self.base)
            self.assertEqual(scan(self.root)['gaps'],['link'])
