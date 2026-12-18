"""Fetch package metadata and files from PyPI and npm, and unpack them safely.

Nothing here installs or runs a package: archives are only downloaded and extracted.
"""
from __future__ import annotations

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


def fetch_npm(name: str, version: str | None = None) -> PackageInfo:
    data = _get_json(
        f"https://registry.npmjs.org/{name.replace('/', '%2F')}", f"{name} is not on npm"
    )
    version = version or data.get("dist-tags", {}).get("latest")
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


def repo_file_list(repo_url: str) -> set[str] | None:
    """File paths in the default branch of a GitHub repository, or None if unavailable."""
    match = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)$", repo_url)
    if not match:
        return None
    url = f"https://codeload.github.com/{match.group(1)}/{match.group(2)}/tar.gz/HEAD"
    try:
        archive = download(url)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tf:
            return {m.name.split("/", 1)[1] for m in tf if m.isfile() and "/" in m.name}
    except (httpx.HTTPError, tarfile.TarError, PackageTooLarge):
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
