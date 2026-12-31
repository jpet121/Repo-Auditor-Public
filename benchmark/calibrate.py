"""Deterministic paired controls. Supply the previous application via --source."""
import argparse
import csv
from pathlib import Path
import sys
import tempfile

SCOPES = [
    ('global binding', 'def init():\n global math\n import math\ndef use(): return math.pi', []),
    ('assignment', 'import math\ndef f():\n math=1\n return math', [1]),
    ('sibling', 'def f():\n import math\ndef g(math): return math', [2]),
    ('nested shadow', 'import math\ndef f():\n import math\n return math.pi', [1]),
    ('closure', 'def f():\n import math\n def g(): return math.pi\n return g', []),
    ('nonlocal', 'def f():\n import math\n def g():\n  nonlocal math\n  return math.pi', []),
    ('global', 'import math\ndef f():\n global math\n return math.pi', []),
    ('class shadow', 'import math\nclass C:\n math=1\n x=math', [1]),
    ('class method global', 'import math\nclass C:\n math=1\n def f(self): return math.pi', []),
    ('comprehension', 'import math\nx=[math for math in range(3)]', [1]),
    ('lambda', 'import math\nx=lambda math: math', [1]),
    ('generator', 'import math\nx=sum(math for math in range(3))', [1]),
    ('pattern', 'import math\ndef f(arg):\n match arg:\n  case [math]: return math', [1]),
    ('except target', 'import math\ndef f():\n try: pass\n except Exception as math: print(math)', [1]),
    ('loop', 'import math\ndef f(xs):\n for math in xs: print(math)', [1]),
    ('default', 'import math\ndef f(math=math.pi): return math', []),
    ('postponed', 'from __future__ import annotations\nimport os\ndef f(x: os.PathLike): pass', []),
    ('forward reference', 'import os\ndef f(x: "os.PathLike"): pass', []),
    ('explicit export', 'import math\n__all__ = ["math"]', []),
    ('suppression', 'import math  # noqa: F401', []),
    ('other suppression', 'import math  # noqa: E999', [1]),
]

DOCS = [
    ('repeated heading', 'README.md', '# Heading\n# Heading\n[x](#heading-1)', {}, 'ok'),
    ('setext', 'README.md', 'Heading\n=======\n[x](#heading)', {}, 'ok'),
    ('root relative', 'docs/t.md', '[x](/guide.md)', {'guide.md':'yes'}, 'ok'),
    ('mkdocs route', 'docs/t.md', '[x](guide/)', {'mkdocs.yml':'site_name: Site','docs/guide.md':'# Guide'}, 'ok'),
    ('mkdocs html', 'docs/t.md', '[x](guide.html)', {'mkdocs.yml':'site_name: Site','docs/guide.md':'# Guide'}, 'ok'),
    ('localized slug', 'docs/t.md', '# Über uns\n[x](#uber-uns)', {'mkdocs.yml':'site_name: Site'}, 'ok'),
    ('sphinx label', 'docs/t.md', '[x](demo-label)', {'docs/conf.py':'','docs/z.md':'(demo-label)=\n# Details'}, 'ok'),
    ('generated page', 'docs/t.md', '[x](auto.md)', {'mkdocs.yml':'site_name: Site','scripts/generate_docs.py':'Section("Overview","auto.md",generated=True)'}, 'Generated target unverified'),
    ('api plugin', 'docs/t.md', '[x](api.md#lib.Func)', {'mkdocs.yml':'site_name: Site','docs/api.md':'::: lib'}, 'Generated target unverified'),
    ('translation', 'docs/fr/docs/t.md', '[x](guide.md)', {'docs/fr/mkdocs.yml':'site_name: Site','docs/en/docs/guide.md':'# Guide'}, 'Translation fallback unverified'),
    ('missing page', 'docs/t.md', '[x](absent.md)', {'mkdocs.yml':'site_name: Site'}, 'Broken link'),
    ('missing anchor', 'docs/t.md', '[x](#missing)', {'mkdocs.yml':'site_name: Site'}, 'Broken link'),
    ('ordinary site', 'README.md', '[x](guide.html)', {'guide.md':'# Guide'}, 'Broken link'),
    ('code fence', 'README.md', '```\n# No\n```\n[x](#no)', {}, 'Broken link'),
]


def run(scan, health):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()

        def project(name, files):
            path = root / name
            for entry, content in files.items():
                dest = path / entry
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf8")
            return scan(path)

        yield from _scope_cases(project)
        yield from _documentation_cases(project)
        yield from _score_cases(project, health)


def _scope_cases(project):
    for name, text, expected in SCOPES:
        data = project(name, {"main.py": text})
        actual = sorted(f["line"] for f in data["findings"] if f["category"] == "Unused import")
        yield "scope", name, expected, actual


def _documentation_cases(project):
    for name, entry, text, extra, expected in DOCS:
        data = project(name, {entry: text, **extra})
        actual = [
            f["category"]
            for f in data["findings"]
            if f["path"] == entry and (f["category"] == "Broken link" or "unverified" in f["category"])
        ]
        yield "docs", name, expected, ",".join(actual) or "ok"


def _score_pair(good, health, project, size):
    name = f"{good} of {size}"
    files = {f"file{i}.txt": str(i) for i in range(good)}
    files["README.md"] = "\n".join(f"[link](file{i}.txt)" for i in range(size))
    data = project(name, files)
    # Subtract the independently known 15 clean and 15 privacy points.
    yield (
        "fit" if size == 10 else "validation",
        name,
        round(10 * good / size, 2),
        round(health(data)["score"] - 30, 2),
    )

    files = {f"file{i}.txt" + ("" if i < good else "~"): str(i) for i in range(size)}
    graded = health(project("clean " + name, files))
    yield (
        "clean-fit" if size == 10 else "clean-validation",
        name,
        round(15 * good / size, 2),
        round(graded["score"] - 15, 2),
    )


def _score_cases(project, health):
    for size in (10, 7, 13):
        for good in range(size + 1):
            yield from _score_pair(good, health, project, size)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output')
    parser.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    sys.path.insert(0,str(args.source.resolve()))
    from repo_auditor.delivery import scan, health
    with open(args.output,'x',newline='') as out:
        writer = csv.writer(out)
        writer.writerow(['group','case','expected','observed','pass'])
        for group,name,expected,actual in run(scan, health):
            writer.writerow([group,name,expected,actual,expected==actual])
