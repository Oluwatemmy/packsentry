"""HTTP API for PackSentry. Run with: uvicorn app.main:app --reload"""
from __future__ import annotations

import json
import tarfile
import zipfile
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import ai_review, checks, db, registry, scanner

app = FastAPI(title="PackSentry")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    ecosystem: str = Field(pattern="^(pypi|npm)$")
    name: str = Field(min_length=1, max_length=214, pattern=r"^[@A-Za-z0-9][\w.@/-]*$")
    # A leading ^ or ~ is an npm range; it resolves to the newest version the range allows.
    version: str | None = Field(default=None, max_length=64, pattern=r"^[\^~]?[\w.!+-]+$")
    ai: bool = False
    # Published versions never change, so an earlier scan of the same version can be reused.
    reuse: bool = False


class ManifestRequest(BaseModel):
    filename: str = Field(max_length=200)
    content: str = Field(max_length=5_000_000)  # lockfiles are big


MAX_BATCH = 500


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "ai_available": ai_review.available()}


@app.post("/api/scans")
def create_scan(request: ScanRequest) -> dict:
    version = request.version
    try:
        if request.reuse and version:
            if version[0] in "^~":
                # Scans are stored under the version a range resolved to, so resolve it first.
                # ponytail: one extra metadata request on a miss; pass the info into scan() if it matters.
                version = registry.fetch(request.ecosystem, request.name, version).version
            earlier = db.find(request.ecosystem, request.name, version, request.ai)
            if earlier:
                return earlier
        result = scanner.scan(request.ecosystem, request.name, version, request.ai)
    except registry.PackageNotFound as exc:
        raise HTTPException(404, str(exc))
    except registry.PackageTooLarge as exc:
        raise HTTPException(413, str(exc))
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"Could not reach the package registry: {exc}")
    except (zipfile.BadZipFile, tarfile.TarError, KeyError, EOFError) as exc:
        raise HTTPException(502, f"The registry returned a package this scanner could not read ({exc!r}).")
    scan_id = db.save(result)
    return db.get(scan_id)


@app.get("/api/scans")
def list_scans(limit: int = 50) -> list[dict]:
    return db.recent(max(1, min(limit, 200)))


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int) -> dict:
    result = db.get(scan_id)
    if not result:
        raise HTTPException(404, "Scan not found")
    return result


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int) -> None:
    db.delete(scan_id)


@app.post("/api/manifest")
def parse_manifest(request: ManifestRequest) -> dict:
    """Turn a requirements.txt, package.json or package-lock.json into the packages to scan."""
    try:
        packages = checks.load_manifest_names(request.filename, request.content)
    except json.JSONDecodeError:
        raise HTTPException(400, "That file is not valid JSON.")
    if not packages:
        raise HTTPException(
            400, "No packages found. Use a requirements.txt, package.json or package-lock.json."
        )
    return {"packages": packages[:MAX_BATCH], "total": len(packages)}


# When the frontend has been built, serve it from the same address as the API.
_dist = Path(__file__).parent.parent.parent / "frontend" / "dist"
if _dist.is_dir():
    app.mount("/", StaticFiles(directory=_dist, html=True), name="frontend")
