import shutil
import tempfile
import unittest
from pathlib import Path

from repo_auditor.delivery import scan
from repo_auditor.evidence_checks import candidate


class Published(unittest.TestCase):
    def test_source_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base/'payload'
            root.mkdir()
            (root/'README.md').write_text('# Use _this_ method\n[here](#use-this-method)\n[demo](examples/demo.js)')
            data = scan(root)
            archive = Path(shutil.make_archive(str(base/'payload'),'zip',root))
            source = {'README.md': data['files']['README.md']['sha256'], 'examples/demo.js':'f'*64}
            for index in [None, {}, {'README.md':source['README.md']}, dict(source, **{'README.md':'0'*64})]:
                result = candidate(root,data,archive,source_index=index,docs_required=True)
                self.assertEqual(result['status'],'blocked')
                self.assertEqual(result['unresolved_links'],1)
            result = candidate(root,data,archive,source_index=source)
            self.assertEqual(result['status'],'incomplete')
            self.assertFalse(result['ready'])
            self.assertEqual(result['source_only_links'],1)

    def test_missing_fragment_stays_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base/'payload'
            root.mkdir()
            (root/'README.md').write_text('[x](notes.md#gone)')
            data = scan(root)
            archive = Path(shutil.make_archive(str(base/'payload'),'zip',root))
            source = {'README.md':data['files']['README.md']['sha256'],'notes.md':'f'*64}
            self.assertEqual(candidate(root,data,archive,source_index=source,docs_required=True)['status'],'blocked')

    def test_release_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/'src'
            root.mkdir()
            (root/'README.md').write_text('[example](missing.md)')
            data=scan(root)
            archive=Path(shutil.make_archive(str(root),'zip',root))
            result=candidate(root,data,archive)
            self.assertEqual(result['status'],'incomplete')
            self.assertEqual(result['unresolved_links'],1)
            self.assertTrue(result['advisories'])
            self.assertFalse(result['blockers'])
            self.assertEqual(candidate(root,data,archive,docs_required=True)['status'],'blocked')
            stages=dict(build='pass',install='pass',smoke='pass')
            with self.assertRaises(ValueError):
                candidate(root,data,archive,evidence=dict(snapshot=data['snapshot'],stages=stages))
            for receipt in [{'snapshot':'stale','stages':stages}, {},
                            dict(snapshot=data['snapshot'],stages={'install':'pass','smoke':'maybe'})]:
                with self.assertRaises(ValueError):
                    candidate(root,data,archive,evidence=receipt)

    def test_rendered_defect(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/'src'
            root.mkdir()
            (root/'README.md').write_text('# Demo')
            data=scan(root)
            archive=Path(shutil.make_archive(str(root),'zip',root))
            data['built_site']=dict(snapshot=data['snapshot'],site_gaps=0,checks=[dict(status='missing anchor')])
            self.assertTrue(candidate(root,data,archive)['advisories'])
            self.assertEqual(candidate(root,data,archive,docs_required=True)['status'],'blocked')
