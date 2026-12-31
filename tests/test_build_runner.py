import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from repo_auditor import build_signing as signing
from repo_auditor.delivery import scan
from repo_auditor.evidence_checks import candidate


class BuildRunner(unittest.TestCase):
    def test_native(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            (root/'a.h').write_text('#ifndef A_H\n#define B_H\n#endif\n')
            (root/'x.cpp').write_text('#include "A.h"\n')
            (root/'x.go').write_text('package main\n//go:embed absent.txt\nvar data string\n')
            def issues():
                return {f['category'] for f in scan(root)['findings']}
            expected={'Header guard mismatch','Local include case mismatch','Go embed target missing'}
            self.assertTrue(expected<=issues())
            (root/'a.h').write_text('#ifndef A_H\n#define A_H\n#endif\n')
            (root/'x.cpp').write_text('#include "a.h"\n')
            (root/'absent.txt').write_text('data')
            self.assertFalse(expected & issues())

    @unittest.skipUnless(sys.platform=='linux','Linux signing provider')
    def test_authentication_and_failures(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name).resolve()
        root=base/'src'
        root.mkdir()
        (root/'main.c').write_text('int main(void){return 0;}')
        archive=Path(shutil.make_archive(str(base/'package'),'zip',root))
        data=scan(root)
        folder=base/'keys'
        with patch.multiple(signing,HOME=folder,PRIVATE=folder/'sign.pem',PUBLIC=folder/'verify.pem'):
            for stage in ('build','install','smoke'):
                stages=dict(build='pass',install='pass',smoke='pass')
                stages[stage]='fail'
                record=signing.sign(dict(snapshot=data['snapshot'],stages=stages,log_sha256='0'*64))
                result=candidate(root,data,archive,evidence=record)
                self.assertEqual(result['blockers'],[stage+' failed'])
                self.assertTrue(result['authenticated_build'])
                with self.assertRaises(ValueError):
                    signing.verify(record,data['snapshot'],b'altered')
                with self.assertRaises(ValueError):
                    signing.verify(record,'different')
                stages[stage]='pass'
                with self.assertRaises(ValueError):
                    candidate(root,data,archive,evidence=record)
