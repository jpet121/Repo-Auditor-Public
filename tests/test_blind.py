import tempfile
import unittest
from pathlib import Path
from repo_auditor.delivery import scan, health


class IndependentExamples(unittest.TestCase):
    def test_mixed_content(self):
        cases = [
            ('sample.py','proxy="socks5://<username>:<password>@proxy"'),
            ('sample.py','has_cookie = "cookie" in headers'),
            ('schema.d.ts','export type Tag<T, Token = unknown> = Wrapper<Token>;'),
            ('sample.py','currentToken = tokens[i]'),
            ('sample.py','"""\n:param allow_token: Disable to quote.\n"""'),
            ('README.md', 'git clone git@github.com:org/project'),
            ('app.js','const token = request.headers.authorization;'),
            ('lexer.js','let token = handlers[state]()'),
            ('example.md','-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----'),
            ('README.md','* [LinkedIn Profile](https://linkedin.com/in/author)'),
            ('CREDITS.md','Contributed by Example Person <demo@project.test>'),
            ('app.py','class Container:\n    _token: object'),
            ('README.md','  v8@5.1.281.103'),
            ('guide.md','<img src="https://assets.test/img/button@2x.png">'),
        ]
        with tempfile.TemporaryDirectory() as folder:
            for i,(name,body) in enumerate(cases):
                with self.subTest(name=name,i=i):
                    root=Path(folder).resolve()/str(i)
                    root.mkdir()
                    p=root/name
                    p.write_text(body)
                    self.assertFalse(health(scan(root))['vetoes'])
                    p.write_text(body+'\npassword="canary-123456"')
                    self.assertIn('Credential risk',health(scan(root))['vetoes'])
                    p.write_text(body+'\nprivate recipient: user@client.test')
                    self.assertIn('Personal data',health(scan(root))['vetoes'])

    def test_opaque_material(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            for sample in ['-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----',
                           '[status](https://service.test/badge.svg?token=unverified)',
                           '-----BEGIN RSA PRIVATE KEY-----\n...\nQUJD\n-----END RSA PRIVATE KEY-----']:
                (root/'README.md').write_text(sample)
                self.assertIn('Credential risk',health(scan(root))['vetoes'])
            (root/'README.md').write_text('')
            p=root/'demo.dist-info'
            p.mkdir()
            (root/'module.py').write_bytes(b'x')
            (p/'RECORD').write_text('module.py,sha256=ghp_'+'B'*39+',1')
            self.assertIn('Credential risk',health(scan(root))['vetoes'])
