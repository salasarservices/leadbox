from fastapi.testclient import TestClient

from app.server import build


def _site(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app-abc123.js").write_text("console.log('x')")
    (tmp_path / "index.html").write_text("<html><body>LeadBox web app</body></html>")
    (tmp_path.parent / "secret.txt").write_text("outside")
    return TestClient(build(tmp_path))


def test_pages_and_deep_links_serve_the_web_app(tmp_path):
    c = _site(tmp_path)
    for path in ("/", "/leads", "/leads/123/comments", "/users"):
        r = c.get(path)
        assert r.status_code == 200 and "LeadBox web app" in r.text, path
        assert "default-src 'self'" in r.headers["content-security-policy"]
        assert r.headers["x-frame-options"] == "DENY"


def test_hashed_assets_are_cached_and_api_is_not(tmp_path):
    c = _site(tmp_path)
    assert "immutable" in c.get("/assets/app-abc123.js").headers["cache-control"]
    api = c.get("/api/healthz")
    assert api.status_code == 200 and api.headers["cache-control"] == "no-store"
    assert c.get("/healthz").json() == {"status": "ok"}


def test_api_paths_never_fall_back_to_the_web_app(tmp_path):
    c = _site(tmp_path)
    r = c.get("/api/does-not-exist")
    assert r.status_code == 404 and "LeadBox web app" not in r.text
    assert c.get("/api/leads").status_code == 401        # real API route, needs sign-in


def test_cannot_read_files_outside_the_web_app_folder(tmp_path):
    c = _site(tmp_path)
    for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt"):
        assert "outside" not in c.get(path).text, path
