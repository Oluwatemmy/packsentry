# PackSentry (working name)

Check a PyPI or npm package before you install it. PackSentry downloads the package, reads its files without installing or running anything, and gives a risk score from 0 to 100 with the reasons.

## What it checks

- **Install-time code:** `setup.py` or npm install scripts that run commands, use the network or run decoded code.
- **Behaviour in the code:** running decoded or downloaded code, sending environment variables or key files somewhere, hard-coded webhooks and raw IP addresses, obfuscation, large encoded blocks, `.pth` startup hooks.
- **Name tricks:** names one typo away from a popular package.
- **Publishing history:** very new packages, a release after years of silence, a new publishing account (npm), a sudden size jump.
- **Source match:** code files in the package that are not in the linked GitHub repository.
- **Known vulnerabilities:** the public OSV database, including packages reported as malware.
- **AI review (optional):** Claude reads the flagged files and says whether the behaviour is normal for that package. It can lower or raise the score.

Scores: 0-14 looks clean, 15-39 worth a look, 40-69 suspicious, 70+ dangerous. A score is a prompt to look, not proof either way.

## Run it

You need Python 3.10+ and Node 20+.

```
cd frontend
npm install
npm run build

cd ../backend
python -m venv .venv
.venv\Scripts\activate          (Windows)   or   source .venv/bin/activate   (Mac/Linux)
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

Open http://localhost:8000. The backend serves the built dashboard and the API from the same address.

The AI review uses the Claude Agent SDK and whatever Claude login this computer has (`claude setup-token`, or being logged in to Claude Code). Without it, everything else still works.

## Develop

```
cd backend && pip install -r requirements-dev.txt && pytest     # tests
cd backend && uvicorn app.main:app --reload --port 8000         # API with reload
cd frontend && npm run dev                                      # dashboard on http://localhost:5173
```

## Layout

```
backend/app/registry.py   fetch and safely unpack packages; GitHub and OSV lookups
backend/app/checks.py     every rule, the scoring, dependency-file parsing
backend/app/popular.py    look-alike name detection
backend/app/ai_review.py  optional Claude review of flagged files
backend/app/scanner.py    runs all checks on one package
backend/app/main.py       HTTP API
backend/app/db.py         scan history (SQLite)
frontend/src/App.tsx      the dashboard
```

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/scans` | Scan one package: `{"ecosystem": "pypi", "name": "requests", "version": null, "ai": false}` |
| GET | `/api/scans` | Recent scans |
| GET | `/api/scans/{id}` | One full report |
| DELETE | `/api/scans/{id}` | Remove a scan from history |
| POST | `/api/manifest` | Turn a `requirements.txt` or `package.json` into a list of packages |

## Limits

- It reads Python and JavaScript. Compiled files inside a package are noted but not analysed.
- For PyPI it scans the wheel (what gets installed) plus `setup.py` from the source archive.
- Rule-based checks can be fooled by code written to avoid them, and they flag some honest packages. Use the AI review and your own eyes for anything that scores above "looks clean".
