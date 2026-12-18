"""Run every check on one package and assemble the report."""
from __future__ import annotations

import tempfile
from pathlib import Path

from . import ai_review, checks, registry


def scan(ecosystem: str, name: str, version: str | None = None, use_ai: bool = False) -> dict:
    info = registry.fetch(ecosystem, name.strip(), version or None)
    archive = registry.download(info.archive_url)

    with tempfile.TemporaryDirectory(prefix="packsentry-") as tmp:
        root = registry.unpack(archive, info.archive_name, Path(tmp) / "installed")
        findings, stats = checks.check_files(root, info)
        if info.source_url:
            # The wheel above is what gets installed. From the source archive only setup.py
            # matters: it runs when a machine has to build the package itself.
            source_root = registry.unpack(
                registry.download(info.source_url), info.source_name, Path(tmp) / "source"
            )
            extra, _ = checks.check_files(source_root, info, {"setup.py"}, "(source archive)")
            findings += extra
        flagged = {f.file for f in findings if f.file and f.severity != "info"}
        repo_files = registry.repo_file_list(info.repo_url) if info.repo_url else None
        findings += checks.check_source_match(root, info, repo_files, flagged)
        findings += checks.check_name(info)
        findings += checks.check_history(info)
        findings += checks.check_vulnerabilities(
            registry.known_vulnerabilities(ecosystem, info.name, info.version)
        )
        rule_score = checks.score(findings)
        review = ai_review.review(root, info, findings) if use_ai else None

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
