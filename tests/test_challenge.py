import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import app


class Challenge(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / 'sample'
        self.root.mkdir()
        self.script = self.root / 'main.py'
        self.script.write_text('pass')
        self.dest = self.base / 'batch'
        self.calls = []
        self.status = Mock()
        self.choose = self.enterContext(patch.object(app, 'choose', return_value=self.dest))
        self.enterContext(patch.object(app, "open_file", self.choose))
        self.enterContext(patch.object(app.msg, 'askyesno', return_value=True))
        self.enterContext(patch.object(app.msg, 'showwarning'))
        self.enterContext(patch.object(app.ask, 'askstring', return_value='org'))
        self.enterContext(patch.object(app, 'repositories', return_value=['org/a']))
        self.enterContext(patch.object(app, 'download', self.download))

    def download(self, name, project):
        self.calls.append(name)
        project.mkdir()
        (project / 'empty').mkdir()
        (project / 'file').write_text('ok')
        return '0' * 40

    def batch(self, resume=True):
        app.batch(lambda: self.dest, self.status, resume)

    def start(self):
        self.batch(False)
        self.calls.clear()
        return self.dest / 'org.a' / 'project'

    def pending(self):
        path = self.dest / 'batch.json'
        job = app.tx.load(path)
        job['names'].append('org/b')
        path.unlink()
        app.tx.save(path, job)

    def test_folder_and_control(self):
        p = self.start()
        self.batch()
        self.assertEqual(self.calls, [])
        (p / 'empty').rmdir()
        self.batch()
        self.assertEqual(self.calls, ['org/a'])

    def test_gap(self):
        p = self.start()
        try:
            (p / 'link').symlink_to(self.script)
        except OSError as exc:
            self.skipTest(str(exc))
        self.batch()
        self.assertEqual(self.calls, ['org/a'])

    def test_repeated_recovery(self):
        p = self.start()
        (p / 'file').write_text('bad')
        self.batch()
        self.pending()
        self.batch()
        self.assertEqual(self.calls, ['org/a', 'org/b'])
        self.assertEqual((p / 'file').read_text(), 'bad')
        replacement, = [f for f in self.dest.glob('org.a*/project/file') if f.parent != p]
        replacement.write_text('bad again')
        self.batch()
        self.batch()
        self.assertEqual(self.calls, ['org/a', 'org/b', 'org/a'])
        self.assertEqual(replacement.read_text(), 'bad again')

    def test_missing(self):
        p = self.start()
        record = p.parent / 'completed.json'
        original = record.read_bytes()
        shutil.rmtree(p)
        self.pending()
        self.batch()
        self.batch()
        self.assertEqual(self.calls, ['org/a', 'org/b'])
        self.assertEqual(record.read_bytes(), original)

    def test_resume_filters(self):
        saved = self.base / 'saved'
        app.tx.checkpoint(self.root, app.core.scan(self.root, ['*.py']), saved)
        self.choose.return_value = saved / 'review.json'
        entry = Mock()
        entry.get.return_value = 'old'
        entry.delete.side_effect = lambda *_: setattr(entry.get, 'return_value', '')
        entry.insert.side_effect = lambda i, s: setattr(entry.get, 'return_value', s)
        with patch.object(app, 'actions') as actions:
            table = Mock()
            table.get_children.return_value = ()
            app.controls(Mock(), Mock(), table, entry, Mock(), Mock(), Mock(), Mock())
        current, _, _, load = actions.call_args.args[3:7]
        load('resume')
        self.assertEqual(entry.get(), '*.py')
        load('again')
        self.assertEqual(current()[1]['gaps'], ['main.py'])
        entry.get.return_value = ''
        load('again')
        self.assertFalse(current()[1]['gaps'])

    def run_button(self, report):
        self.choose.return_value = self.script
        button = Mock()
        with patch.object(app.tk, 'Menu'), patch.object(app.ttk, 'Menubutton'):
            app.more(Mock(), Mock(), lambda: (self.root, report), Mock(), self.status, button)
        return button.call_args.args[2]

    def test_snapshot(self):
        report = app.core.scan(self.root)
        run = self.run_button(report)
        def check(root, entry, expected=None):
            if expected and app.core.scan(root)['snapshot'] != expected:
                raise ValueError('changed')
            return dict(status='passed')
        with patch.object(app, 'exercise', side_effect=check) as exercise:
            run()
            self.assertEqual(report['test']['status'], 'passed')
            self.script.write_text('print(1)')
            with self.assertRaises(ValueError):
                run()
            exercise.assert_called_with(self.root, 'main.py', report['snapshot'])

    def test_exclusions(self):
        with patch.object(app, 'exercise', return_value=dict(status='passed')) as exercise:
            for pattern in ('*.py', '*.unused'):
                with self.assertRaises(ValueError):
                    self.run_button(app.core.scan(self.root, [pattern]))()
            exercise.assert_not_called()

    def test_legacy_record(self):
        project = self.start()
        path = project.parent / 'completed.json'
        data = app.tx.load(path)
        path.unlink()
        app.tx.save(path, dict(sha=data['sha'], manifest=data['manifest']))
        self.batch()
        app.msg.showwarning.assert_called_once()
        self.assertEqual(self.calls, ['org/a'])
        self.assertTrue(project.is_dir())

    def test_linked_root(self):
        project = self.start()
        other = self.base / 'other'
        project.rename(other)
        try:
            project.symlink_to(other, target_is_directory=True)
        except OSError as exc:
            self.skipTest(str(exc))
        with self.assertRaises(ValueError):
            self.batch()
        self.assertFalse(self.calls)

    @unittest.skipUnless(app.os.name == 'posix', 'Linux runner')
    def test_real_runner(self):
        report = app.core.scan(self.root)
        run = self.run_button(report)
        run()
        self.assertEqual(report['test']['status'], 'passed')
        self.script.write_text('pass # changed')
        with self.assertRaises(ValueError):
            run()

    def test_legacy_linked_root(self):
        project = self.start()
        record = project.parent / 'completed.json'
        saved = app.tx.load(record)
        record.unlink()
        app.tx.save(record, dict(sha=saved['sha'], manifest=saved['manifest']))
        batch = self.dest / 'batch.json'
        original = record.read_bytes(), batch.read_bytes()
        target = self.base / 'other project'
        project.rename(target)
        if app.os.name == 'nt':
            import subprocess
            subprocess.run(['cmd.exe', '/d', '/c', 'mklink', '/J',
                            str(project), str(target)], check=True)
            self.assertTrue(project.is_junction())
        else:
            project.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'Linked project folder'):
            self.batch()
        app.msg.showwarning.assert_not_called()
        self.assertEqual(self.calls, [])
        self.assertEqual((record.read_bytes(), batch.read_bytes()), original)
        self.assertEqual((target / 'file').read_text(), 'ok')
