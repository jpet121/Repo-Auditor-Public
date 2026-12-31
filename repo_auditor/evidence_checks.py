"""Independent evidence. Neither a score nor this module authorizes publication."""
import hashlib
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
import posixpath
from urllib.parse import unquote, urlsplit
import zipfile

from repo_auditor.inspect_project import collect, digest, inventory, need


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get('id'):
            self.ids.add(attrs['id'])
        if tag == 'a':
            if attrs.get('name'):
                self.ids.add(attrs['name'])
            if attrs.get('href'):
                self.links.add(attrs['href'])


def routes(path):
    stem = path.removesuffix('.md').removesuffix('.rst')
    if stem in ('', '.'):
        return ['index.html']
    return [path, stem+'.html', stem.rstrip('/')+'/index.html']


class BuiltSite:
    """Read generated pages without loading scripts, resolving DNS or following links."""

    def __init__(self, folder):
        self.root = Path(folder).absolute()
        self.files, _, self.gaps = collect(self.root)
        self.pages = {k for k in self.files if k.endswith(".html")}
        need(self.pages, "No generated HTML pages")
        self.cache = {}
        self.fingerprint = digest({k: self.files[k]["sha256"] for k in sorted(self.pages)})

    def page(self, name):
        if name not in self.cache:
            data = (self.root / name).read_bytes()
            need(hashlib.sha256(data).hexdigest() == self.files[name]["sha256"], "Site changed")
            page = Page()
            page.feed(data.decode("utf8", "replace"))
            page.close()
            self.cache[name] = page
        return self.cache[name]

    def target(self, path, fragment):
        for name in routes(path):
            if name in self.pages:
                if not fragment or fragment in self.page(name).ids:
                    return "present"
                return "missing anchor"
        if path in self.files and not fragment:
            return "present"
        return "missing page"

    def check(self, source, url):
        if not url or url.startswith("masked-"):
            return "redacted"
        try:
            link = urlsplit(url)
        except ValueError:
            return "unresolved"
        location, path = _link_path(link, self, source)
        if location is None:
            return path
        status = self.target(path, unquote(link.fragment))
        # Sphinx can transform dotted symbols into anchors on a different page.
        if _missing_symbol(location, status):
            return _find_symbol(location, self, source, status)
        return status

    def report(self, data, prefix):
        folder = PurePosixPath(prefix)
        need(not folder.is_absolute() and ".." not in folder.parts, "Use a relative documentation root")
        results = []
        for f in data["findings"]:
            if "target" not in f:
                continue
            path = PurePosixPath(f["path"])
            if not path.is_relative_to(folder):
                continue
            source = path.relative_to(folder).as_posix()
            results.append(
                dict(
                    id=f["id"],
                    path=f["path"],
                    line=f["line"],
                    category=f["category"],
                    target=f["target"],
                    status=self.check(source, f["target"]),
                )
            )
        return dict(
            snapshot=data["snapshot"],
            site_sha256=self.fingerprint,
            html_pages=len(self.pages),
            site_gaps=len(self.gaps),
            source_root=str(folder),
            checks=results,
            scope="Target existence in supplied HTML. Build provenance is separate.",
        )


def source_link(finding, files, reference):
    """Require identical referring bytes and an ordinary target in a trusted source index."""
    target = finding.get('target','')
    doc = finding['path']
    if (not reference or not target or target.startswith(('/', 'masked-'))
            or any(c in target for c in '#?%:\\')
            or reference.get(doc) != files[doc]['sha256']):
        return False
    key = posixpath.normpath(posixpath.join(posixpath.dirname(doc),target))
    return not key.startswith('../') and key in reference


def release_stages(snapshot, evidence):
    """Verify signed stage results. Never execute their contents or grant approval."""
    if evidence is None:
        return {}
    from repo_auditor.build_signing import verify
    stages=verify(evidence,snapshot)
    need(isinstance(stages,dict) and set(stages) in (
         {'build','install','smoke'},{'install','smoke'}),'Expected build, install and smoke or install and smoke')
    need(all(isinstance(s,str) and s in {'pass','fail','unverified'} for s in stages.values()),
         'Invalid external stage result')
    return dict(stages)


def candidate(root, data, archive, *, source_index=None, docs_required=False, evidence=None):
    """Check a source ZIP against a fresh inventory and independent compile step."""
    from repo_auditor.delivery import health, compare, manifest
    root = Path(root).absolute()
    archive = Path(archive).absolute()
    need(archive.is_file() and archive.resolve()==archive, 'Select a regular ZIP')
    def unchanged():
        need(inventory(root,data['exclusions'])[0]==data['snapshot'], 'Rescan the changed project')
    unchanged()
    def checksum():
        with archive.open('rb') as stream:
            return hashlib.file_digest(stream,'sha256').hexdigest()
    before = checksum()
    reasons = []
    coverage = []
    advisories = []
    stages = _check_stages(coverage, data, evidence, reasons)
    issues = health(data)
    _inventory_issues(coverage, data, issues, reasons)
    links,backed = _source_links(advisories, data, source_index)
    rendered_defects = _rendered_links(advisories, coverage, data)
    if docs_required and (links or rendered_defects):
        reasons.append('required documentation has unresolved links')
    if issues['documentation_targets']['unverified']:
        coverage.append('verify generated documentation')
    _coverage_gaps(coverage, data, issues, reasons)
    _binary_review(coverage, data)
    compiled = _archive_checks(archive, data, reasons)
    need(before==checksum(),'Archive changed')
    unchanged()
    integrity = _archive_status(data, reasons)
    return dict(snapshot=data['snapshot'],sha256=before,archive_integrity=integrity,
                advisories=advisories,docs_required=docs_required,external_stages=stages,authenticated_build=bool(stages),
                privacy_vetoes=issues['vetoes'],privacy_summary=issues['privacy_summary'],
                source_only_links=backed,unresolved_links=len(links)-backed,
                compiled=compiled,blockers=sorted(set(reasons)),
                missing_evidence=coverage,status='blocked' if reasons else 'incomplete' if coverage else 'checks passed',
                ready=False,scope='Source ZIP only. Manual release decision required.')


def _has_symbol(location, page, self):
    for href in self.page(page).links:
        try:
            ref = urlsplit(href)
        except ValueError:
            continue
        if not ref.scheme and not ref.netloc and unquote(ref.fragment) == location:
            dest = posixpath.normpath(posixpath.join(posixpath.dirname(page), ref.path)) if ref.path else page
            if self.target(dest, location) == "present":
                return True
    return False


def _find_symbol(location, self, source, status):
    for page in routes(source):
        if page not in self.pages:
            continue
        if _has_symbol(self, page, location):
            return "present"
    return status


def _missing_symbol(location, status):
    return (
        status == "missing page"
        and "/" not in location
        and "." in location
        and not location.endswith((".md", ".html", ".rst"))
    )


def _link_path(link, self, source):
    location = unquote(link.path)
    if link.scheme or link.netloc:
        return None, "external"
    if not any(name in self.pages for name in routes(source)):
        return None, "source not built"
    path = (
        posixpath.normpath(posixpath.join(posixpath.dirname(source), location)).lstrip("/")
        if location
        else source
    )
    if path == ".." or path.startswith("../"):
        return None, "outside site"

    return location, path


def _check_stages(coverage, data, evidence, reasons):
    if evidence is None:
        evidence = data.get("build_receipt")
    stages = release_stages(data["snapshot"], evidence)
    for stage, status in stages.items():
        if status == "fail":
            reasons.append(stage + " failed")
        elif status == "unverified":
            coverage.append("verify " + stage)

    return stages


def _inventory_issues(coverage, data, issues, reasons):
    if data.get("private"):
        reasons.append("private checkout")
    if data["gaps"] or data["exclusions"]:
        reasons.append("incomplete inventory")
    if not data["files"]:
        reasons.append("empty inventory")
    reasons.extend(issues["vetoes"])
    if issues["privacy_summary"]["Public metadata"]:
        coverage.append("confirm attribution and distribution rights")
    reasons.extend(issues["inventory_checks"]["blockers"])


def _source_links(advisories, data, source_index):
    links = [f for f in data["findings"] if f["category"] == "Broken link" and f["priority"] != "context"]
    backed = sum(source_link(f, data["files"], source_index) for f in links)
    if backed:
        advisories.append(f"{backed} links resolve only in companion source")
    missing = len(links) - backed
    if missing:
        advisories.append(f"{missing} unresolved documentation links")

    return links, backed


def _rendered_links(advisories, coverage, data):
    site = data.get("built_site")
    rendered_defects = 0
    if site:
        need(site["snapshot"] == data["snapshot"], "Stale built documentation evidence")
        rendered_defects = sum(
            check["status"] in {"missing anchor", "missing page"} for check in site["checks"]
        )
        if rendered_defects:
            advisories.append(f"{rendered_defects} missing targets in supplied HTML")
        if site["site_gaps"]:
            coverage.append("incomplete generated documentation inventory")

    return rendered_defects


def _coverage_gaps(coverage, data, issues, reasons):
    if any(f["category"] == "Runtime review" for f in data["findings"]):
        coverage.append("verify runtime-dependent behavior")
    if not any(Path(k).name.lower().startswith(("license", "licence", "copying")) for k in data["files"]):
        coverage.append("verify distribution rights")
    if issues["components"]["execution"] != 35:
        coverage.append("matching test evidence required")
    if issues["execution_status"] == "failed":
        reasons.append("test failed")


def _binary_review(coverage, data):
    if any("Binary review" in r["roles"] for r in data["files"].values()):
        coverage.append("manual binary review")


def _compile_sources(data, reasons, z):
    compiled = 0
    for name, row in data["files"].items():
        if name.endswith((".py", ".pyw")) and row["context"] == "source":
            try:
                compile(z.read(name), name, "exec", dont_inherit=True)
                compiled += 1
            except (SyntaxError, ValueError):
                reasons.append("packaged Python failed compilation")

    return compiled


def _archive_checks(archive, data, reasons):
    from repo_auditor.delivery import compare, manifest

    compiled = 0
    try:
        differences = compare(archive, manifest(data), data["folders"])
        if differences:
            reasons.append("archive mismatch")
        else:
            with zipfile.ZipFile(archive) as z:
                compiled = _compile_sources(data, reasons, z)
    except (ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
        reasons.append("invalid archive")

    return compiled


def _archive_status(data, reasons):
    integrity = "mismatch" if {"archive mismatch", "invalid archive"}.intersection(reasons) else "matched"
    if integrity == "matched" and (data["gaps"] or data["exclusions"]):
        integrity = "partial inventory"

    return integrity
