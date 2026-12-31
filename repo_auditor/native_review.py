"""Conservative source checks. No compiler invocations during a scan."""
from pathlib import PurePosixPath
import posixpath
import re

HEADERS={'.h','.hh','.hpp','.hxx'}
CPP=HEADERS|{'.c','.cpp','.cc','.cxx'}
GUARD=re.compile(r'^\s*#\s*ifndef\s+([A-Z_]\w*_(?:H|HPP|HH|HXX)_*)\s*$')
DEFINE=re.compile(r'^\s*#\s*define\s+([A-Z_]\w*_(?:H|HPP|HH|HXX)_*)\s*$')
INCLUDE=re.compile(r'^\s*#\s*include\s*"([\w./-]+)"')
EMBED=re.compile(r'^\s*//go:embed\s+([\w./-]+)\s*$')


def analyze(root, files, emit):
    folded = {k.casefold() for k in files}
    directories = {parent.as_posix() for k in files for parent in PurePosixPath(k).parents}
    counts = dict(c_cpp_files=0, go_files=0, quoted_includes=0, header_guards=0, embed_literals=0)
    for name in files:
        path = PurePosixPath(name)
        ext = path.suffix.lower()
        if ext not in CPP and ext != ".go":
            continue
        counts["go_files" if ext == ".go" else "c_cpp_files"] += 1
        _scan_native(counts, directories, emit, ext, files, folded, name, path, root)
    return counts


def _go_state(comment, line, raw_string):
    if not comment and not line.lstrip().startswith("//") and line.count("`") % 2:
        raw_string = not raw_string
    if not raw_string and line.lstrip().startswith("/*"):
        comment = True
    if "*/" in line:
        comment = False

    return raw_string, comment


def _embed_target(counts, directories, emit, files, line_no, m, name, path):
    if m:
        counts["embed_literals"] += 1
        dest = (path.parent / m[1]).as_posix()
        if dest not in files and dest not in directories:
            emit(name, "Go embed target missing", line_no)


def _go_line(comment, counts, directories, emit, files, line, line_no, name, path, raw_string):
    m = EMBED.match(line) if not raw_string and not comment else None
    raw_string, comment = _go_state(comment, line, raw_string)
    _embed_target(counts, directories, emit, files, line_no, m, name, path)

    return raw_string, comment


def _check_guard(counts, emit, guard, line, line_no, name):
    if guard:
        defined = DEFINE.match(line)
        if defined:
            counts["header_guards"] += 1
            if defined[1] != guard:
                emit(name, "Header guard mismatch", line_no)
        guard = None

    return guard


def _include_case(counts, emit, files, folded, line, line_no, name, path):
    inc = INCLUDE.match(line)
    if inc:
        counts["quoted_includes"] += 1
        dest = posixpath.normpath(str(path.parent / inc[1]))
        if dest not in files and dest.casefold() in folded:
            emit(name, "Local include case mismatch", line_no)


def _new_guard(ext, line, line_no):
    guard = None
    m = GUARD.match(line)
    if m and ext in HEADERS and line_no <= 80:
        guard = m[1]

    return guard


def _scan_native(counts, directories, emit, ext, files, folded, name, path, root):
    guard = None
    comment = False
    raw_string = False
    with (root / name).open(encoding="utf8", errors="replace") as src:
        for line_no, line in enumerate(src, 1):
            if ext == ".go":
                raw_string, comment = _go_line(
                    comment, counts, directories, emit, files, line, line_no, name, path, raw_string
                )
                continue
            if comment or line.lstrip().startswith("/*"):
                comment = "*/" not in line
                continue
            if not line.strip() or line.lstrip().startswith("//"):
                continue
            guard = _check_guard(counts, emit, guard, line, line_no, name)
            guard = _new_guard(ext, line, line_no)
            _include_case(counts, emit, files, folded, line, line_no, name, path)
