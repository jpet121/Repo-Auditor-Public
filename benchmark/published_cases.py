"""Replay the pinned package corpus offline. Never execute package contents."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent


def unpack(blob, kind, root):
    total = count = 0

    def put(key, stream, size):
        nonlocal total, count
        total += size
        count += 1
        path = _safe_path(key)
        if size > 32000000 or total > 512000000 or count > 100000:
            raise ValueError("Package exceeds limits")
        dest = root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as output:
            data = stream.read(size + 1)
            if len(data) != size:
                raise ValueError("Unexpected size")
            output.write(data)

    if zipfile.is_zipfile(blob):
        with zipfile.ZipFile(blob) as z:
            _read_zip(kind, put, z)
    else:
        with tarfile.open(blob) as tar:
            _unpack_tar(kind, put, tar)


def pinned_index(folder, row):
    """Index regular files and directories only. Never extract a companion archive."""
    archive = folder / (row["repository"].split("/")[1] + ".tgz")
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != row["archive_sha256"]:
            raise ValueError("Source drift " + row["repository"])
        stream.seek(0)
        index = {}
        with tarfile.open(fileobj=stream) as tar:
            _index_sources(index, tar)
        return index


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archives", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--source", type=Path, default=HERE.parent)
    parser.add_argument("--source-archives", type=Path, help="Optional pinned companion source folder")
    args = parser.parse_args()
    with (HERE / "baseline.csv").open() as f:
        sources = {r["repository"].split("/")[1]: r for r in csv.DictReader(f)}
    sys.path.insert(0, str(args.source.resolve()))
    from repo_auditor.delivery import scan, health
    from repo_auditor.evidence_checks import candidate

    with (HERE / "packages.csv").open() as manifest, args.output.open("x", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(
            [
                "name",
                "set",
                "files",
                "privacy_holds",
                "status",
                "integrity",
                "mixed_contact_detected",
                "later_credential_detected",
                "credential_classified",
                "standalone",
                "source_only_links",
                "unresolved_links",
                "blockers",
                "missing_evidence",
            ]
        )
        rows = list(csv.DictReader(manifest))
        if len(rows) != 39:
            raise ValueError("Expected 39 pinned artifacts")
        for row in rows:
            _audit_package(args, candidate, health, output, row, scan, sources, writer)


def _safe_path(key):
    path = PurePosixPath(key)
    if not key or path.is_absolute() or ".." in path.parts or "\\" in key or ":" in key:
        raise ValueError("Unsafe package path")

    return path


def _read_zip(kind, put, z):
    for member in z.infolist():
        if member.is_dir():
            continue
        name = member.filename
        if kind.startswith("go"):
            name = name.split("@", 1)[1].split("/", 1)[1]
        with z.open(member) as stream:
            put(name, stream, member.file_size)


def _read_gem(inner, put):
    for member in inner:
        if member.isfile():
            put(member.name, inner.extractfile(member), member.size)


def _read_tar(put, tar):
    for member in tar:
        if member.isfile():
            put(member.name.partition("/")[2], tar.extractfile(member), member.size)


def _unpack_tar(kind, put, tar):
    if kind == "gem":
        with tarfile.open(fileobj=io.BytesIO(tar.extractfile("data.tar.gz").read(32000001))) as inner:
            _read_gem(inner, put)
    else:
        _read_tar(put, tar)


def _index_sources(index, tar):
    for member in tar:
        name = member.name.partition("/")[2]
        if member.isfile():
            with tar.extractfile(member) as f:
                index[name] = hashlib.file_digest(f, "sha256").hexdigest()
        elif member.isdir():
            index[name] = None


def _normalized_archive(archive, root):
    with zipfile.ZipFile(archive, "w") as z:
        for entry in sorted(root.rglob("*")):
            z.write(entry, entry.relative_to(root).as_posix())


def _personal_control(altered):
    personal = any(
        f["path"] == "audit-controls/LICENSE" and f["line"] == 2 and f["category"] == "Personal data"
        for f in altered["findings"]
    )

    return personal


def _control_results(altered):
    personal = _personal_control(altered)
    secret = any(
        f["path"] == "audit-controls/README.md" and f["line"] == 2 and f["category"] == "Credential risk"
        for f in altered["findings"]
    )
    held = any(
        f["path"] == "audit-controls/README.md" and f["category"] == "Credential risk"
        for f in altered["findings"]
    )

    return personal, secret, held


def _probe_payload(root, scan):
    # Probe only a disposable copy, after collecting unmodified evidence.
    directory = root / "audit-controls"
    directory.mkdir()
    (directory / "LICENSE").write_text(
        "Copyright (c) Demo <maintainer@project.test>\nPrivate: person@customer.test"
    )
    (directory / "README.md").write_text("api_key: YOUR_API_KEY\nBearer " + "B" * 28)
    altered = scan(root)
    personal, secret, held = _control_results(altered)

    return personal, secret, held


def _audit_package(args, candidate, health, output, row, scan, sources, writer):
    blob = args.archives / row["name"]
    with blob.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != row["sha256"]:
            raise ValueError("Package drift " + row["name"])
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve() / "payload"
        unpack(blob, row["kind"], root)
        archive = root.parent / "source.zip"
        _normalized_archive(archive, root)
        data = scan(root)
        standalone = candidate(root, data, archive)
        result = standalone
        if args.source_archives and row["name"] in sources:
            index = pinned_index(args.source_archives, sources[row["name"]])
            result = candidate(root, data, archive, source_index=index)
        personal, secret, held = _probe_payload(root, scan)
        writer.writerow(
            [
                row["name"],
                row["set"],
                len(data["files"]),
                " | ".join(health(data)["vetoes"]),
                result["status"],
                result.get("archive_integrity", "not reported"),
                personal,
                secret,
                held,
                standalone["status"],
                result.get("source_only_links", 0),
                result.get("unresolved_links", ""),
                " | ".join(result["blockers"]),
                " | ".join(result["missing_evidence"]),
            ]
        )
        output.flush()


if __name__=='__main__':
    main()
