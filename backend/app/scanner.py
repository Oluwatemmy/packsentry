"""Run every check on one package and assemble the report."""
from __future__ import annotations

import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import ai_review, checks, registry


def scan(ecosystem: str, name: str, version: str | None = None, use_ai: bool = False) -> dict:
    info = registry.fetch(ecosystem, name.strip(), version or None)

    # The downloads do not depend on each other, so they run side by side.
    with ThreadPoolExecutor(max_workers=3) as pool, tempfile.TemporaryDirectory(prefix="packsentry-") as tmp:
        repo = pool.submit(registry.repo_files, info.repo_url, info.version) if info.repo_url else None
        vulns = pool.submit(registry.known_vulnerabilities, ecosystem, info.name, info.version)
        source = pool.submit(registry.download, info.source_url) if info.source_url else None
        archive = registry.download(info.archive_url)

        root = registry.unpack(archive, info.archive_name, Path(tmp) / "installed")
        findings, stats = checks.check_files(root, info)
        source_root = None
        if source:
            # The wheel above is what gets installed. From the source archive only setup.py
            # matters: it runs when a machine has to build the package itself.
            source_root = registry.unpack(source.result(), info.source_name, Path(tmp) / "source")
            extra, _ = checks.check_files(source_root, info, {"setup.py"}, checks.SOURCE_LABEL)
            findings += extra
        flagged = {f.file for f in findings if f.file and f.severity != "info"}
        repo_files, ref = (repo.result() if repo else None) or (None, None)
        findings += checks.check_source_match(root, info, repo_files, flagged, ref)
        findings += checks.check_name(info)
        findings += checks.check_history(info)
        findings += checks.check_vulnerabilities(vulns.result())
        rule_score = checks.score(findings)
        review = ai_review.review(root, info, findings, source_root) if use_ai else None

    points = checks.score(findings)
    order = {s: i for i, s in enumerate(reversed(checks.SEVERITIES))}
    findings.sort(key=lambda f: (order[f.severity], f.file or "", f.line or 0))
    dated = [r for r in info.releases if r.published]
    return {
        "ecosystem": info.ecosystem,
        "name": info.name,
        "version": info.version,
        "summary": info.summary,
        "repo_url": info.repo_url,
        "source_ref": ref,
        "archive": info.archive_name,
        "maintainers": info.maintainers,
        "release_count": len(info.releases),
        "first_published": dated[0].published.isoformat() if dated else None,
        "last_published": dated[-1].published.isoformat() if dated else None,
        "stats": stats,
        "score": points,
        "rule_score": rule_score,
        "verdict": checks.verdict(points),
        "findings": [f.to_dict() for f in findings],
        "ai_review": review,
    }
