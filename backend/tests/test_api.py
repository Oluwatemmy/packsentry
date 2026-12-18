import os
import tempfile

os.environ["PACKSENTRY_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")

from fastapi.testclient import TestClient  # noqa: E402

from app import registry, scanner  # noqa: E402
from app.main import app  # noqa: E402

client = TestClient(app)

FAKE = {
    "ecosystem": "pypi", "name": "sample", "version": "1.0.0", "summary": "", "repo_url": None,
    "archive": "sample-1.0.0.tar.gz", "maintainers": [], "release_count": 1, "first_published": None,
    "last_published": None, "stats": {}, "score": 42, "rule_score": 42, "verdict": "suspicious",
    "findings": [], "ai_review": None,
}


def test_scan_is_saved_and_listed(monkeypatch):
    monkeypatch.setattr(scanner, "scan", lambda *a, **k: dict(FAKE))
    created = client.post("/api/scans", json={"ecosystem": "pypi", "name": "sample"}).json()
    assert created["score"] == 42 and created["id"]
    assert client.get("/api/scans").json()[0]["id"] == created["id"]
    assert client.get(f"/api/scans/{created['id']}").json()["verdict"] == "suspicious"
    assert client.delete(f"/api/scans/{created['id']}").status_code == 204
    assert client.get(f"/api/scans/{created['id']}").status_code == 404


def test_unknown_package_is_404(monkeypatch):
    def missing(*a, **k):
        raise registry.PackageNotFound("nope is not on PyPI")

    monkeypatch.setattr(scanner, "scan", missing)
    response = client.post("/api/scans", json={"ecosystem": "pypi", "name": "nope"})
    assert response.status_code == 404 and "not on PyPI" in response.json()["detail"]


def test_bad_input_is_rejected():
    assert client.post("/api/scans", json={"ecosystem": "cargo", "name": "x"}).status_code == 422
    assert client.post("/api/scans", json={"ecosystem": "pypi", "name": "../../etc"}).status_code == 422
    assert client.post("/api/scans", json={"ecosystem": "pypi", "name": "a b; rm"}).status_code == 422


def test_manifest_endpoint():
    ok = client.post("/api/manifest", json={"filename": "requirements.txt", "content": "flask==3.0.0\n"})
    assert ok.json() == {"packages": [{"ecosystem": "pypi", "name": "flask", "version": "3.0.0"}], "total": 1}
    assert client.post("/api/manifest", json={"filename": "package.json", "content": "{bad"}).status_code == 400
    assert client.post("/api/manifest", json={"filename": "x.txt", "content": "# nothing\n"}).status_code == 400


def test_same_version_is_reused_and_unreadable_archives_are_502(monkeypatch):
    calls = []
    monkeypatch.setattr(scanner, "scan", lambda *a, **k: calls.append(a) or {**FAKE, "name": "reused"})
    body = {"ecosystem": "pypi", "name": "Reused", "version": "1.0.0", "reuse": True}
    first = client.post("/api/scans", json=body).json()
    assert client.post("/api/scans", json=body).json()["id"] == first["id"] and len(calls) == 1
    assert client.post("/api/scans", json={**body, "reuse": False}).json()["id"] != first["id"]
    # A range is looked up under the version it resolves to.
    monkeypatch.setattr(registry, "fetch", lambda eco, name, version: type("Info", (), {"version": "1.0.0"}))
    before = len(calls)
    ranged = client.post("/api/scans", json={**body, "version": "^1.0.0"})
    assert len(calls) == before and ranged.json()["version"] == "1.0.0"

    def corrupt(*a, **k):
        import zipfile
        raise zipfile.BadZipFile("File is not a zip file")

    monkeypatch.setattr(scanner, "scan", corrupt)
    assert client.post("/api/scans", json={"ecosystem": "pypi", "name": "broken"}).status_code == 502
