import tempfile
import unittest
from pathlib import Path
from repo_auditor.delivery import approve, create, digest, health, scan
from repo_auditor.public_read import repositories

class Safety(unittest.TestCase):
    def test_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'root'
            root.mkdir()
            (root/'config.env').write_text('personal')
            report=scan(root)
            self.assertFalse(health(report)['ready'])
            self.assertEqual(health(report)['score'],15)
            with self.assertRaises(ValueError):
                approve(root,report,'Distribution',[],root/'inside')
            plan=approve(root,report,'Distribution',[],Path(tmp)/'outside')
            with self.assertRaises(ValueError):
                create(plan,digest(plan))
            with self.assertRaises(ValueError):
                create(plan,'altered')
            (Path(tmp)/('.audit-'+digest(str(root))[:20])).mkdir()
            with self.assertRaises(FileExistsError):
                create(plan,digest(plan))

    def test_partial_listing(self):
        def get(url):
            if url.endswith('page=1'):
                return [dict(private=True)]*100
            raise OSError
        with self.assertRaises(OSError):
            repositories('owner',get=get)

    def test_platform_launcher(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            launcher=Path(tmp)/'start.sh'
            launcher.write_bytes(b'#!/bin/sh\n')
            launcher.chmod(0o644)
            self.assertEqual(bool(scan(Path(tmp))['findings']),os.name=='posix')
            launcher.write_bytes(b'#!/bin/sh\r\n')
            self.assertTrue(scan(Path(tmp))['findings'])
