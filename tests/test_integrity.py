import os
import struct
import sys
import unittest
import tempfile
from pathlib import Path
from repo_auditor.integrity import events, exercise, verdict

@unittest.skipUnless(sys.platform=='linux','Linux watcher')
class Watch(unittest.TestCase):
    def test_overflow(self):
        r,w=os.pipe()
        try:
            os.set_blocking(r,False)
            os.write(w,struct.pack('iIII',-1,0x4000,0,0))
            self.assertEqual(events(r,{})[1],['Event loss'])
            self.assertEqual(events(r,{}),([],[]))
        finally:
            os.close(r)
            os.close(w)

    def test_AT10_11_15_16(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            paths=['.codex-plugin/plugin.json','.mcp.json','hooks/hooks.json']
            for key in paths:
                path=root/key
                path.parent.mkdir(exist_ok=True)
                path.write_text('{}')
            script=root/'test.py'
            for restore in [False,True]:
                script.write_text(f'from pathlib import Path\nfor p in {paths!r}:\n Path(p).write_text("changed")\n if {restore}: Path(p).write_text("{{}}")')
                result=exercise(root,'test.py')
                self.assertEqual(result.get('exit'),0,result)
                self.assertEqual(result['status'],'failed')
                self.assertEqual(result['observed'],sorted('project/'+p for p in paths))
                self.assertEqual(verdict(result,result),'pre-existing failure')
                for key in paths:
                    self.assertEqual((root/key).read_text(),'{}')
            script.write_text('from pathlib import Path\nimport shutil\nshutil.copytree(".","/tmp/copy")\nPath("/tmp/copy/.mcp.json").write_text("x")\nassert Path(".mcp.json").exists()')
            clean=exercise(root,'test.py')
            self.assertEqual(clean['status'],'passed',clean)
            (root/'.mcp.json').unlink()
            self.assertEqual(verdict(clean,exercise(root,'test.py')),'regression')
