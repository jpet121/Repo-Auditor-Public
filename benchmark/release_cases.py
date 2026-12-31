"""Black-box tests of the CLI against independently constructed ZIPs.

Only the fixed scripts below are executed. Run on a non-root Linux host with
Bubblewrap, using the bundled interpreter. Never pass a project to this suite.
"""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

APP = Path(__file__).resolve().parents[1]/'app.py'
CASES = [
    ('intact','checks passed'),
    ('script fails','blocked'),
    ('changed payload','blocked'),
    ('missing license file in ZIP','blocked'),
    ('extra file','blocked'),
    ('no test supplied','incomplete'),
    ('no license in project','incomplete'),
    ('source syntax error','blocked'),
    ('example credential','blocked'),
    ('bad archive','blocked'),
    ('unresolved dynamic call','incomplete'),
]


def exercise_case(folder, name):
    project = _create_project(folder, name)
    path = _make_candidate(folder, name, project)
    out = folder / "review"
    args = [sys.executable, "-B", str(APP), str(project), "--candidate", str(path), "--out", str(out)]
    if name != "no test supplied":
        args += ["--candidate-test", "smoke.py"]
    proc = subprocess.run(args, capture_output=True, text=True, timeout=65)
    if not (out / "report.json").is_file():
        raise RuntimeError(proc.stderr)
    result = json.loads((out / "report.json").read_text())["candidate"]
    return result["status"], result["archive_integrity"], proc.returncode, result["ready"]


def main():
    with Path(sys.argv[1]).open('x',newline='') as output:
        w=csv.writer(output)
        w.writerow(['case','expected','observed','archive_integrity','exit','published_ready','pass'])
        successes=0
        for name, expected in CASES:
            with tempfile.TemporaryDirectory() as folder:
                status,integrity,code,ready=exercise_case(Path(folder),name)
            passed = status==expected and not ready and code==(0 if expected=='checks passed' else 2)
            w.writerow([name,expected,status,integrity,code,ready,passed])
            successes+=passed
    if successes!=len(CASES):
        raise SystemExit('Review failed controls')


def _create_project(folder, name):
    project = folder / "project"
    project.mkdir()
    (project / "README.md").write_text("# Demo")
    if name != "no license in project":
        (project / "LICENSE").write_text("License fixture")
    (project / "main.py").write_text("return 0" if name == "source syntax error" else "answer = 42")
    if name == "example credential":
        (project / "examples.txt").write_text("password=demonstration")
    if name == "unresolved dynamic call":
        (project / "plugin.py").write_text("def plugin(name): return __import__(name)")
    script = (
        "raise AssertionError()"
        if name == "script fails"
        else "import runpy\nassert runpy.run_path('main.py')['answer']==42"
    )
    (project / "smoke.py").write_text(script)

    return project


def _make_candidate(folder, name, project):
    path = folder / "candidate.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for file in project.iterdir():
            if name == "missing license file in ZIP" and file.name == "LICENSE":
                continue
            if name == "changed payload" and file.name == "main.py":
                archive.writestr(file.name, "answer = 0")
            else:
                archive.write(file, file.name)
        if name == "extra file":
            archive.writestr("unexpected.txt", "additional file")
    if name == "bad archive":
        path.write_bytes(b"bad archive")

    return path

if __name__=='__main__':
    main()
