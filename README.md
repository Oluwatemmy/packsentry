# PackSentry

**Check a PyPI or npm package before you install it.**

PackSentry downloads a package, reads its files without installing or running anything, and gives it a risk score from 0 to 100 with the reasons: the exact file, line and code that triggered each finding.

![The PackSentry home screen: a scan box beside a Package Facts label showing what each finding adds to the score](docs/home.png)

![A PackSentry report for esbuild: a risk score of 64, the findings with file and line, and package facts](docs/report.png)

## Contents

- [Why](#why)
- [What it checks](#what-it-checks)
- [Reading the score](#reading-the-score)
- [Quick start](#quick-start)
- [Using it](#using-it)
- [API](#api)
- [Configuration](#configuration)
- [How a scan works](#how-a-scan-works)
- [Development](#development)
- [Limits](#limits)
- [Licence](#licence)

## Why

`pip install` and `npm install` run code from strangers. A package can execute commands the moment it is installed, and most supply-chain attacks rely on exactly that: a look-alike name, a hijacked maintainer account, or a release that quietly differs from its public source.

PackSentry answers one question before you install: **does this package do anything a package of its kind should not?** It never executes package code, so scanning a malicious package is safe.

## What it checks

| Check | What it looks for |
|---|---|
| **Install-time code** | `setup.py` or npm install scripts that run commands, use the network or run decoded code. |
| **Behaviour in the code** | Decoded or downloaded code being executed, environment variables or key files being sent somewhere, hard-coded webhooks and raw IP addresses, obfuscation, large encoded blocks, `.pth` startup hooks. |
| **Name tricks** | A name one typo away from a popular package. |
| **Publishing history** | Very new packages, a release after years of silence, a new publishing account (npm), a sudden size jump. |
| **Source match** | Code in the package that is missing from the linked GitHub repository, or that differs from the release tag. |
| **Known vulnerabilities** | The public [OSV](https://osv.dev) database, including packages already reported as malware. |
| **Claude review** (optional) | Claude reads the flagged files and judges whether the behaviour is normal for that package. It can lower or raise the score. |

Python is parsed into a syntax tree, so aliased imports, `getattr(os, "system")`, `__import__("os").system(...)` and decode-then-execute split across several lines are all followed. JavaScript and TypeScript are checked with patterns.

## Reading the score

| Score | Verdict | Meaning |
|---|---|---|
| 0 to 14 | Looks clean | Nothing matched, or only weak signals that honest packages also show. |
| 15 to 39 | Worth a look | Something unusual. Read the findings before you install. |
| 40 to 69 | Suspicious | Several signals, or one strong one. Check the flagged files by hand. |
| 70 to 100 | Dangerous | Behaves the way malware does. Do not install it without a review. |

A score is a prompt to look, not proof either way. Honest packages that download a binary at install time (esbuild, node-sass) score high for the same reason a malicious one would: that is what the Claude review and your own eyes are for.

## Quick start

You need Python 3.10+ and Node 20+.

```bash
# 1. Build the dashboard
cd frontend
npm install
npm run build

# 2. Start the server
cd ../backend
python -m venv venv
venv\Scripts\activate            # Windows
source venv/bin/activate         # macOS and Linux
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

Open <http://localhost:8000>. The server hosts both the dashboard and the API.

**Claude review.** This layer uses the Claude Agent SDK with whatever Claude login the machine already has (`claude setup-token`, or being logged in to Claude Code). Without it, every other check still works and the option is switched off in the dashboard.

## Using it

**Scan one package.** Pick PyPI or npm, type the name and, if you want, a version. Leaving the version empty scans the latest release.

**Scan a dependency file.** Upload one of these and every package in it is checked, four at a time, sorted with the riskiest first:

| File | What is scanned |
|---|---|
| `requirements.txt` | Each listed package. `==` pins are respected; anything else scans the latest release. |
| `package.json` | Direct dependencies. `^` and `~` ranges resolve to the newest version the range allows, which is what npm would install. |
| `package-lock.json` | Every locked package at its exact version, including the ones your dependencies pull in. |

A file is limited to 500 packages per upload. A pinned version that was scanned in the last 24 hours is reused instead of downloaded again.

**History.** Every scan is saved. Each report has its own address (`/#/scan/12`), so Back, reload and shared links work.

The top of every report takes the colour of its verdict (green, amber, orange or red), and the Package Facts label shows how many points each rule added. It works on a phone:

<img src="docs/report-phone.png" alt="The same report on a phone" width="300">

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Server status, and whether the Claude review is available. |
| `POST` | `/api/scans` | Scan one package. |
| `GET` | `/api/scans?limit=50` | Recent scans, newest first (summaries only). |
| `GET` | `/api/scans/{id}` | One full report. |
| `DELETE` | `/api/scans/{id}` | Remove a scan from history. |
| `POST` | `/api/manifest` | Turn a dependency file into a list of packages to scan. |

Scan a package:

```bash
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{"ecosystem": "pypi", "name": "requests"}'
```

| Field | Type | Notes |
|---|---|---|
| `ecosystem` | `"pypi"` or `"npm"` | Required. |
| `name` | string | Required. Scoped npm names such as `@scope/name` are accepted. |
| `version` | string or null | Defaults to the latest release. For npm, `^1.2.3` and `~1.2.3` are resolved. |
| `ai` | boolean | Run the Claude review on flagged files. Default `false`. |
| `reuse` | boolean | Return a scan of the same version from the last 24 hours if there is one. Default `false`. |

The response is the full report:

```json
{
  "id": 8,
  "ecosystem": "npm",
  "name": "esbuild",
  "version": "0.28.2",
  "score": 64,
  "rule_score": 64,
  "verdict": "suspicious",
  "repo_url": "https://github.com/evanw/esbuild",
  "source_ref": "v0.28.2",
  "stats": { "files": 7, "python": 0, "javascript": 3, "skipped_large": 0 },
  "findings": [
    {
      "rule": "install-time-code",
      "severity": "high",
      "title": "Code runs during installation",
      "detail": "This file runs when the package is installed and it runs commands, uses the network. Installation should only copy files.",
      "file": "install.js",
      "line": 93,
      "snippet": "var https = require(\"https\");"
    }
  ],
  "ai_review": null
}
```

`verdict` is one of `clean`, `review`, `suspicious`, `dangerous`. `source_ref` is the release tag the repository was compared at, or `null` when no matching tag exists and only file names could be compared.

Errors use the usual status codes with a `detail` message: `404` unknown package or version, `413` package too large, `422` invalid name or version, `502` the registry could not be reached or returned something unreadable.

`POST /api/manifest` takes `{"filename": "package-lock.json", "content": "..."}` and returns `{"packages": [{"ecosystem", "name", "version"}], "total": 812}`. `total` is the number found in the file; `packages` holds at most 500.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `PACKSENTRY_DB` | `backend/packsentry.db` | Where the scan history (SQLite) is stored. |
| `PACKSENTRY_API` | `http://127.0.0.1:8000` | Development only: the API address the Vite dev server forwards `/api` to. |

PackSentry is built to run on your own machine. It has no accounts and no rate limiting, so do not expose it to the internet as it is.

## How a scan works

1. **Fetch** the package's metadata from PyPI or npm.
2. **Download** the archive: the wheel for PyPI (what actually lands on disk) plus `setup.py` from the source archive, or the tarball for npm. The repository and advisory lookups run alongside.
3. **Unpack** into a temporary folder. Links, device files and paths that escape the folder are skipped; archive size, unpacked size and file count are capped.
4. **Read** every code file and apply the rules. Findings in `tests/`, `docs/` and `examples/` are recorded but do not affect the score.
5. **Compare** the package with its GitHub repository at the release tag.
6. **Score.** Each finding carries a severity (low 3, medium 12, high 30, critical 60). Repeats of the same rule count for half as much each time, so fifty weak signals cannot add up to "dangerous". The total is capped at 100.
7. **Review** (optional). Claude reads up to five flagged files. A "benign" verdict lowers that file's findings by one level; "malicious" adds a critical finding. Critical findings, and findings in a part of a long file that Claude was not shown, are never lowered.

```
backend/app/
  main.py        HTTP API
  scanner.py     runs every check on one package and assembles the report
  registry.py    fetches and safely unpacks packages; GitHub and OSV lookups
  checks.py      every rule, the scoring, dependency-file parsing
  popular.py     look-alike name detection
  ai_review.py   optional Claude review of flagged files
  db.py          scan history (SQLite)
frontend/src/
  App.tsx        the dashboard
  api.ts         typed client for the API
  styles.css     all styling
```

## Development

```bash
# Backend, with reload
cd backend
pip install -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000

# Dashboard, with hot reload, on http://localhost:5173
cd frontend
npm run dev

# Tests
cd backend
pytest
```

The tests never touch the network. The malware samples in them imitate real patterns and are only ever read as text.

**Adding a rule.** Rules live in `backend/app/checks.py`. Return a `Finding` with a rule id, a severity and a plain-language title and detail; scoring and the dashboard pick it up without further changes. Add a test in `backend/tests/test_checks.py` with a sample that should trigger it and one that should not.

## Limits

- **It reads Python, JavaScript and TypeScript.** Bundled Windows programs (`.exe`, `.dll`) are reported but not analysed; other compiled files (`.so`, `.pyd`, `.node`) and shell scripts are not looked at.
- **Rules can be fooled.** Code written to avoid them will get through, and they flag some honest packages. Treat anything above "looks clean" as a reason to read the findings.
- **JavaScript is matched line by line**, not parsed, so it is easier to evade than the Python checks.
- **Custom build backends are not followed.** For PyPI, `setup.py` is treated as install-time code; a `pyproject.toml` that points at an in-tree build backend is not.
- **Source match needs GitHub.** Other hosts are not compared. Without a release tag that matches the version, only file names are compared, not contents.
- **Dependency files:** `requirements.txt`, `package.json` and `package-lock.json` are supported. `poetry.lock`, `uv.lock`, `pnpm-lock.yaml` and `yarn.lock` are not.
- **Files over 2 MB are not read.** They are reported as a finding so you know to look.

## Licence

[MIT](LICENSE) © 2026 Ajayi Oluwaseyi Temitope
