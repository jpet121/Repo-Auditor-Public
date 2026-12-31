"""Run with bundled Linux Python 3.14. Never import or execute a corpus project."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from collections import Counter

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from repo_auditor.inspect_project import scan
from repo_auditor.delivery import health

PROBES = {
    'broken.md': ('[file](missing-abc.md)', 'Broken link'),
    'reference.md': ('[file][ref]\n\n[ref]: missing-abc.md', 'Broken link'),
    'directory.md': ('[folder](subfolder/)', ''),
    'future.py': ('from __future__ import annotations', ''),
    'bad.py': ('def bad(:', 'Syntax'),
    'scope.py': ('import math\ndef f(math): return math', 'Unused import'),
    'unused.py': ('import math', 'Unused import'),
    'conflict.txt': ('<<<<<<< HEAD\na\n=======\nb\n>>>>>>> main', 'Conflict'),
    'return.py': ('return 42', 'Syntax'),
    'dead.py': ('def f():\n return 1\n print(2)', 'Unreachable'),
}


def check_controls(root):
    for name, (text, _) in PROBES.items():
        with (root/name).open('x') as out:
            out.write(text+'\n')
    (root/'subfolder').mkdir()
    (root/'subfolder/file').write_text('control')
    results = scan(root)['findings']
    for name, (_, expected) in PROBES.items():
        observed = '|'.join(f['category'] for f in results if f['path'] == name)
        yield name, expected or 'none', observed or 'none'


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def snapshot(row, temp, cache):
    repo = row['repository']
    name = repo.split('/')[1]
    archive = (cache or temp)/(name+'.tgz')
    if not cache:
        ref = 'heads/master' if repo == 'golang/example' else 'tags/'+row['ref']
        url = 'https://codeload.github.com/'+repo+'/tar.gz/refs/'+ref
        with urllib.request.urlopen(url, timeout=90) as src, archive.open('xb') as dest:
            shutil.copyfileobj(src, dest)
    with archive.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == row['archive_sha256'], repo+' archive drift')
        stream.seek(0)
        with tarfile.open(fileobj=stream) as tar:
            tar.extractall(temp/'src', filter='data')
    return next((temp/'src').iterdir())


def audit(root, row, out):
    data = scan(root)
    fs = data["findings"]
    repo = row["repository"]
    name = repo.split("/")[1]
    require(
        len(data["files"]) == int(row["files"]) and len(data["gaps"]) == int(row["gaps"]),
        repo + " coverage changed",
    )
    counts = _verify_files(data, fs, repo, root)
    _verify_findings(counts, fs, repo, root)
    if name == "bat":
        lines = {f["line"] for f in fs if f["path"] == "doc/README-zh.md" and f["category"] == "Broken link"}
        require({448, 647, 670} <= lines, "lost real bat links")
    (out / (name + ".json")).write_text(json.dumps(fs, ensure_ascii=False), encoding="utf8")
    (out / (name + ".score")).write_text(json.dumps(health(data)))
    return len(fs), sum(f["priority"] == "context" for f in fs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--archives", type=Path)
    args = parser.parse_args()
    out = args.output
    out.mkdir()
    with (HERE / "baseline.csv").open() as src, (out / "comparison.csv").open("w", newline="") as results, (
        out / "controls.csv"
    ).open("w", newline="") as controls:
        summary = csv.writer(results)
        probes = csv.writer(controls)
        summary.writerow(["repository", "files", "before", "after", "context_only", "delta"])
        probes.writerow(["repo", "probe", "expected", "observed"])
        rows = list(csv.DictReader(src))
        require(len(rows) == 27, "incomplete corpus")
        for row in rows:
            repo = row["repository"]
            print(repo, flush=True)
            _audit_archive(args, out, probes, repo, row, summary)
    print("PASS: 27 archives, 30 controls")


def _verify_files(data, fs, repo, root):
    flags = {f["path"] for f in fs if f["category"] == "Syntax"}
    counts = Counter()
    for key in data["files"]:
        path = root / key
        raw = path.read_bytes()
        counts[hashlib.sha256(raw).digest()] += 1
        if path.suffix in {".py", ".pyw", ".pyi"}:
            try:
                compile(raw, key, "exec", dont_inherit=True)
            except SyntaxError:
                require(key in flags, (repo, key, "missed compile error"))
            else:
                require(key not in flags, (repo, key, "unexpected syntax warning"))

    return counts


def _verify_link(f, path, repo):
    if f["category"] == "Broken link":
        target = f["target"]
        if not target.startswith(("/", "masked-")) and "#" not in target:
            require(not (path.parent / target).is_dir(), (repo, f))


def _verify_findings(counts, fs, repo, root):
    for f in fs:
        path = root / f["path"]
        if f["category"] == "Unused import":
            line = path.read_text(errors="replace").split("\n")[f["line"] - 1]
            require(not line.strip().startswith("from __future__ import "), (repo, f))
        _verify_link(f, path, repo)
        if f["category"] == "Duplicate":
            raw = path.read_bytes()
            require(raw and counts[hashlib.sha256(raw).digest()] > 1, (repo, f))


def _audit_archive(args, out, probes, repo, row, summary):
    with tempfile.TemporaryDirectory() as folder:
        root = snapshot(row, Path(folder), args.archives)
        total, contextual = audit(root, row, out)
        summary.writerow([repo, row["files"], row["findings"], total, contextual, total - int(row["findings"])])
        if repo in {"pallets/click", "expressjs/express", "spf13/cobra"}:
            for key, expected, actual in check_controls(root):
                probes.writerow([repo, key, expected, actual])
                require(expected == actual, (repo, key, expected, actual))


if __name__=='__main__':
    main()
