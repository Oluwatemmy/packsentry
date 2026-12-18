"""Fetch package metadata and files from PyPI and npm, and unpack them safely.

Nothing here installs or runs a package: archives are only downloaded and extracted.
"""
from __future__ import annotations

import hashlib
import io
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import httpx

MAX_ARCHIVE_BYTES = 60 * 1024 * 1024
MAX_UNPACKED_BYTES = 300 * 1024 * 1024
MAX_FILES = 20_000

_client = httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": "packsentry"})


class PackageNotFound(Exception):
    pass


class PackageTooLarge(Exception):
    pass


@dataclass
class Release:
    version: str
    published: datetime | None
    size: int | None
    publisher: str | None = None


@dataclass
class PackageInfo:
    ecosystem: str  # "pypi" | "npm"
    name: str
    version: str
    summary: str
    repo_url: str | None
    archive_url: str  # what gets installed: the wheel when there is one
    archive_name: str
    # PyPI only: the source archive, when a wheel was chosen above. Its setup.py can still
    # run at install time on machines the wheel does not fit.
    source_url: str | None = None
    source_name: str | None = None
    releases: list[Release] = field(default_factory=list)  # oldest first
    maintainers: list[str] = field(default_factory=list)
    install_scripts: dict[str, str] = field(default_factory=dict)  # npm only


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _github_url(*candidates: str | None) -> str | None:
    for url in candidates:
        match = re.search(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?]|$)", url or "")
        if match:
            return f"https://github.com/{match.group(1)}/{match.group(2)}"
    return None


def _get_json(url: str, what: str) -> dict:
    response = _client.get(url)
    if response.status_code == 404:
        raise PackageNotFound(what)
    response.raise_for_status()
    return response.json()


def fetch_pypi(name: str, version: str | None = None) -> PackageInfo:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise PackageNotFound(f"{name} is not a valid PyPI package name")
    data = _get_json(f"https://pypi.org/pypi/{name}/json", f"{name} is not on PyPI")
    info = data["info"]
    version = version or info["version"]
    if version not in data["releases"] or not data["releases"][version]:
        raise PackageNotFound(f"{name} has no version {version} on PyPI")
    if version != info["version"]:
        # The summary and links above describe the newest release; get this version's own.
        info = _get_json(f"https://pypi.org/pypi/{name}/{version}/json", f"{name} {version}")["info"]

    releases = []
    for ver, files in data["releases"].items():
        if not files:
            continue
        sdists = [f for f in files if f["packagetype"] == "sdist"] or files
        releases.append(
            Release(ver, _parse_time(files[0].get("upload_time_iso_8601")), sdists[0].get("size"))
        )
    releases.sort(key=lambda r: (r.published is None, r.published))

    files = data["releases"][version]
    sdist = next((f for f in files if f["packagetype"] == "sdist"), None)
    wheels = [f for f in files if f["packagetype"] == "bdist_wheel"]
    # A wheel is exactly what lands on disk. Prefer the pure-Python one, then the smallest.
    wheels.sort(key=lambda f: ("none-any" not in f["filename"], f.get("size") or 0))
    chosen = wheels[0] if wheels else sdist or files[0]
    source = sdist if wheels and sdist else None
    urls = info.get("project_urls") or {}
    return PackageInfo(
        ecosystem="pypi",
        name=info["name"],
        version=version,
        summary=info.get("summary") or "",
        repo_url=_github_url(*urls.values(), info.get("home_page")),
        archive_url=chosen["url"],
        archive_name=chosen["filename"],
        source_url=source["url"] if source else None,
        source_name=source["filename"] if source else None,
        releases=releases,
        maintainers=[m for m in (info.get("author"), info.get("maintainer")) if m],
    )


def _newest_in_range(spec: str, versions: dict) -> str | None:
    """The newest stable version a ^ or ~ range allows, which is what npm would install."""
    base = re.fullmatch(r"[\^~](\d+)\.(\d+)\.(\d+)", spec)
    if not base:
        return None
    low = tuple(map(int, base.groups()))
    # ~1.2.3 and ^0.2.3 stay within the minor version; ^1.2.3 stays within the major;
    # ^0.0.3 means exactly 0.0.3.
    fixed = 2 if spec[0] == "~" or low[0] == 0 else 1
    if spec[0] == "^" and low[:2] == (0, 0):
        fixed = 3
    best = None
    for candidate in versions:
        parts = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", candidate)  # skips pre-releases
        if parts:
            found = tuple(map(int, parts.groups()))
            if found[:fixed] == low[:fixed] and found >= low and (best is None or found > best):
                best = found
    return ".".join(map(str, best)) if best else None


def fetch_npm(name: str, version: str | None = None) -> PackageInfo:
    data = _get_json(
        f"https://registry.npmjs.org/{name.replace('/', '%2F')}", f"{name} is not on npm"
    )
    version = version or data.get("dist-tags", {}).get("latest")
    if version and version[0] in "^~":
        version = _newest_in_range(version, data.get("versions", {})) or version
    meta = data.get("versions", {}).get(version)
    if not meta:
        raise PackageNotFound(f"{name} has no version {version} on npm")

    times = data.get("time", {})
    releases = [
        Release(
            ver,
            _parse_time(times.get(ver)),
            (m.get("dist") or {}).get("unpackedSize"),
            (m.get("_npmUser") or {}).get("name"),
        )
        for ver, m in data["versions"].items()
    ]
    releases.sort(key=lambda r: (r.published is None, r.published))

    repo = meta.get("repository") or data.get("repository")
    repo = repo.get("url") if isinstance(repo, dict) else repo
    scripts = meta.get("scripts") or {}
    return PackageInfo(
        ecosystem="npm",
        name=data["name"],
        version=version,
        summary=meta.get("description") or data.get("description") or "",
        repo_url=_github_url(repo, meta.get("homepage")),
        archive_url=meta["dist"]["tarball"],
        archive_name=meta["dist"]["tarball"].rsplit("/", 1)[-1],
        releases=releases,
        maintainers=[m.get("name", "") for m in data.get("maintainers", [])],
        install_scripts={
            k: v for k, v in scripts.items() if k in ("preinstall", "install", "postinstall")
        },
    )


def fetch(ecosystem: str, name: str, version: str | None = None) -> PackageInfo:
    if ecosystem == "pypi":
        return fetch_pypi(name, version)
    if ecosystem == "npm":
        return fetch_npm(name, version)
    raise ValueError(f"Unknown ecosystem: {ecosystem}")


def download(url: str) -> bytes:
    with _client.stream("GET", url) as response:
        response.raise_for_status()
        chunks, total = [], 0
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > MAX_ARCHIVE_BYTES:
                raise PackageTooLarge(f"Archive is larger than {MAX_ARCHIVE_BYTES // 2**20} MB")
            chunks.append(chunk)
    return b"".join(chunks)


def _safe_target(dest: Path, member_name: str) -> Path | None:
    target = (dest / member_name).resolve()
    return target if target.is_relative_to(dest.resolve()) else None


def unpack(archive: bytes, filename: str, dest: Path) -> Path:
    """Extract an archive into dest and return the package root.

    Links, device files and paths that escape dest are skipped; sizes are capped.
    """
    dest.mkdir(parents=True, exist_ok=True)
    written = count = 0

    def account(size: int) -> None:
        nonlocal written, count
        written += size
        count += 1
        if written > MAX_UNPACKED_BYTES or count > MAX_FILES:
            raise PackageTooLarge("Package is too large to unpack")

    if filename.endswith((".whl", ".zip", ".egg")):
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            for item in zf.infolist():
                target = _safe_target(dest, item.filename)
                if item.is_dir() or target is None:
                    continue
                account(item.file_size)
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(item) as src:
                    target.write_bytes(src.read(MAX_UNPACKED_BYTES))
    else:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tf:
            for member in tf:
                target = _safe_target(dest, member.name)
                if not member.isfile() or target is None:
                    continue
                account(member.size)
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    target.write_bytes(src.read())

    # Source archives and npm tarballs wrap everything in a single top-level folder.
    entries = list(dest.iterdir())
    return entries[0] if len(entries) == 1 and entries[0].is_dir() else dest


def content_hash(data: bytes) -> str:
    """Hash of a file's content, ignoring Windows/Unix line-ending differences."""
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


HASHED_SUFFIXES = (".py", ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")


def repo_files(repo_url: str, version: str | None = None) -> tuple[dict[str, str], str | None] | None:
    """Files in a GitHub repository as {path: content hash}, plus the release tag they came from.

    The tag for `version` is tried first. If there is none, the default branch is used and the
    tag is None: names can still be compared, contents cannot. Only code files are hashed.
    Returns None when the repository cannot be read.
    """
    match = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)$", repo_url)
    if not match:
        return None
    base = f"https://codeload.github.com/{match.group(1)}/{match.group(2)}/tar.gz/"
    refs = [(f"refs/tags/{tag}", tag) for tag in (f"v{version}", version) if version] + [("HEAD", None)]
    for ref, tag in refs:
        try:
            archive = download(base + ref)
        except httpx.HTTPStatusError:
            continue  # no such tag
        except (httpx.HTTPError, PackageTooLarge):
            return None
        try:
            files = {}
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tf:
                for member in tf:
                    if not member.isfile() or "/" not in member.name:
                        continue
                    path = member.name.split("/", 1)[1]
                    hashed = path.endswith(HASHED_SUFFIXES) and member.size <= 2 * 1024 * 1024
                    files[path] = content_hash(tf.extractfile(member).read()) if hashed else ""
            return files, tag
        except tarfile.TarError:
            return None
    return None


def known_vulnerabilities(ecosystem: str, name: str, version: str) -> list[dict] | None:
    """Advisories from the public OSV database, or None if it could not be reached."""
    body = {
        "package": {"name": name, "ecosystem": "PyPI" if ecosystem == "pypi" else "npm"},
        "version": version,
    }
    try:
        response = _client.post("https://api.osv.dev/v1/query", json=body, timeout=15)
        response.raise_for_status()
        return response.json().get("vulns", [])
    except (httpx.HTTPError, ValueError):
        return None
