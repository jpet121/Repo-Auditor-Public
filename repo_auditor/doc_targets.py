"""Static evidence for Markdown sites. Never import a site's plugins."""
import ast
from collections import Counter, defaultdict
from pathlib import PurePosixPath
import re
import unicodedata


def anchors(text, mkdocs):
    result = set(re.findall(r"""(?:\{#|\b(?:id|name)=["'])([\w.:-]+)""", text))
    counts = Counter()
    fence = ""
    previous = ""
    for line in text.splitlines():
        mark = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if mark:
            fence = _toggle_fence(fence, mark)
            previous = ""
            continue
        if fence:
            continue
        title = _heading_title(line, previous)
        previous = line.strip()
        if not title:
            continue
        slug = _heading_slug(mkdocs, title)
        _add_anchor(counts, mkdocs, result, slug)
    return result


class Site:
    def __init__(self, root, files):
        self.root, self.files = root, files
        self.slugs = {}
        self.labels = defaultdict(set)
        self.generated = set()
        self.locations = set()
        self.builders = set()
        _index_configs(files, self)
        for k in files:
            path = PurePosixPath(k)
            _sphinx_labels(k, path, self)
            if self.configs and re.search(r"(?:generate|build).*?(?:docs|pages).*\.py$", path.name):
                text = self.text(k)
                try:
                    tree = ast.parse(text)
                except SyntaxError:
                    continue
                _index_builder(k, self, tree)

    def text(self, key):
        return (self.root / key).read_text("utf8", "replace")

    def resolve(self, key, name, fragment):
        """Return status and source path if supported by the inventory."""
        path = PurePosixPath(key)
        docs = any(base / "docs" in path.parents for base in self.configs)
        sphinx = bool(self.sphinx.intersection(path.parents))
        if not name:
            return "broken", None
        if name not in self.files:
            return _missing_target(docs, fragment, key, name, self, sphinx)
        return _fragment_status(docs, fragment, name, self)


def _heading_slug(mkdocs, title):
    title = re.sub(r"\[([^]]+)\]\([^)]+\)|<[^>]*>", r"\1", title)
    title = re.sub(r"\s+(?:#+|\{[^}]*\})$", "", title).strip().lower()
    title = re.sub(r"(?<!\w)_{1,2}([^_\n]+?)_{1,2}(?!\w)", r"\1", title)
    if mkdocs:
        title = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^\w\s-]", "", title)
    slug = re.sub(r"[-\s]+", "-", slug).strip("-") if mkdocs else slug.replace(" ", "-")

    return slug


def _add_anchor(counts, mkdocs, result, slug):
    n = counts[slug]
    if not slug and mkdocs:
        n += 1
    counts[slug] += 1
    result.add(slug + (("_" if mkdocs else "-") + str(n) if n else ""))


def _heading_title(line, previous):
    heading = re.match(r"^ {0,3}#{1,6}\s+(.+)", line)
    title = heading[1] if heading else previous if re.fullmatch(r" {0,3}(?:=+|-+)\s*", line) else ""

    return title


def _toggle_fence(fence, mark):
    if not fence:
        fence = mark[1]
    elif mark[1].startswith(fence):
        fence = ""

    return fence


def _generated_pages(node, self):
    for arg in node.args:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.endswith(".md"):
            self.generated.add("docs/" + arg.value)


def _generation_call(node, self):
    if any(
        kw.arg == "generated" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in node.keywords
    ):
        _generated_pages(node, self)


def _index_builder(k, self, tree):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        _generation_call(node, self)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "glob":
            self.locations.update(re.findall(r"""["'](docs/[\w/-]+)["']""", ast.unparse(node.func.value)))
    self.builders.add(k)


def _index_configs(files, self):
    self.configs = {
        PurePosixPath(k).parent
        for k in files
        if re.fullmatch(r"mkdocs(?:\.[\w-]+)*\.ya?ml", PurePosixPath(k).name)
    }
    self.sphinx = {PurePosixPath(k).parent for k in files if PurePosixPath(k).name == "conf.py"}


def _sphinx_labels(k, path, self):
    if path.suffix in {".md", ".rst"} and self.sphinx.intersection(path.parents):
        for label in re.findall(r"(?m)^(?:\(([\w.-]+)\)=|\.\. _([\w.-]+):)\s*$", self.text(k)):
            self.labels[label[0] or label[1]].add(k)


def _translation(name, self):
    parts = PurePosixPath(name).parts
    if len(parts) > 3 and parts[0] == "docs" and parts[2] == "docs":
        other = PurePosixPath("docs/en/docs", *parts[3:]).as_posix()
        if other in self.files:
            return "translation", other


def _mkdocs_target(fragment, key, name, self):
    stem = name.removesuffix(".html")
    for alt in (stem + ".md", stem + "/index.md"):
        if alt in self.files:
            return self.resolve(key, alt, fragment)
    if name in self.generated or (str(PurePosixPath(name).parent) in self.locations and name.endswith(".md")):
        return "generated", None
    return _translation(name, self)


def _sphinx_target(name, self):
    label = PurePosixPath(name).name
    if label in self.labels and len(self.labels[label]) == 1:
        return "ok", next(iter(self.labels[label]))
    if (
        label == "genindex"
        or re.fullmatch(r"[a-zA-Z_]\w*(?:\.\w+)+", label)
        and label.split(".")[-1] not in {"md", "rst", "html", "png", "jpg", "svg", "txt", "py"}
    ):
        return "generated", None
    return "broken", None


def _missing_target(docs, fragment, key, name, self, sphinx):
    if (self.root / name).is_dir() and not fragment:
        return "ok", None
    if docs:
        resolved = _mkdocs_target(fragment, key, name, self)
        if resolved:
            return resolved
    if sphinx:
        return _sphinx_target(name, self)
    return "broken", None


def _fragment_status(docs, fragment, name, self):
    if not fragment:
        return "ok", name
    cache = (name, docs)
    if cache not in self.slugs:
        self.slugs[cache] = anchors(self.text(name), docs)
    if fragment in self.slugs[cache] or fragment.lower() in self.slugs[cache]:
        return "ok", name
    if docs and re.search(r"(?m)^\s*:::\s+[\w.]+", self.text(name)):
        return "generated", name
    return "broken", name
