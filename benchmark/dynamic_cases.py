"""Check runtime binding safeguards on fixed, self-contained Python examples."""
import argparse
import csv
from pathlib import Path
import sys
import tempfile

CASES = [
    ("global lookup", "assert globals()['math'].isqrt(49)==7", False),
    ("local mapping", "assert locals().get('math').sqrt(49)==7", False),
    ("vars", "assert vars()['math'].sqrt(49)==7", False),
    ("module attribute", "import sys\nassert getattr(sys.modules[__name__], 'math').sqrt(49)==7", False),
    ("concatenation", "assert globals()['ma'+'th'].sqrt(49)==7", False),
    ("export append", "__all__=[]\n__all__.append('math')", False),
    ("export extend", "__all__=[]\n__all__.extend(['math'])", False),
    ("other key", "other=1\nassert globals()['other']==1", True),
    ("mapping write", "globals()['math']=None", True),
    ("independent import", "import importlib\nassert importlib.import_module('math').sqrt(49)==7", True),
]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('output')
    parser.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[1])
    args=parser.parse_args()
    sys.path.insert(0,str(args.source.resolve()))
    from repo_auditor.inspect_project import scan
    with open(args.output,'x',newline='') as out, tempfile.TemporaryDirectory() as folder:
        w=csv.writer(out)
        w.writerow(['case','expected_unused','observed_unused','pass'])
        root=Path(folder).resolve()
        for name,body,unused in CASES:
            (root/'main.py').write_text('import math\n'+body)
            report=scan(root)
            seen=any(f['line']==1 and f['category']=='Unused import' for f in report['findings'])
            w.writerow([name,unused,seen,unused==seen])


if __name__=='__main__':
    main()
