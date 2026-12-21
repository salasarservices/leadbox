"""Production entry point: the web app and the API from one address, so sign-in cookies stay same-site.
    /api/...  the API        /healthz  health check        everything else  the built web app (single-page app)
Run:  uvicorn app.server:server"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .config import get_settings
from .main import app as api

CSP = ("default-src 'self'; img-src 'self' data: https://ik.imagekit.io; style-src 'self' 'unsafe-inline'; "
       "script-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")


def build(static_dir: str | Path | None = None) -> FastAPI:
    root_dir = Path(static_dir or get_settings().static_dir or "")
    root = FastAPI(title="LeadBox", docs_url=None, redoc_url=None, openapi_url=None)
    root.mount("/api", api)

    @root.get("/healthz")
    def healthz():
        return {"status": "ok"}

    if static_dir is not None or get_settings().static_dir:
        base = root_dir.resolve()
        if (base / "assets").is_dir():
            root.mount("/assets", StaticFiles(directory=base / "assets"), name="assets")

        @root.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            if path.startswith("api/"):
                raise HTTPException(404, "Not found.")
            target = (base / path).resolve()
            if path and base in target.parents and target.is_file():      # never leave the web-app folder
                return FileResponse(target)
            index = base / "index.html"
            if not index.is_file():
                raise HTTPException(404, "The web app is not installed.")
            return FileResponse(index, headers={"Cache-Control": "no-cache"})

    @root.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        h = resp.headers
        h.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        if not request.url.path.startswith("/api"):
            h.setdefault("Content-Security-Policy", CSP)
            if request.url.path.startswith("/assets/"):
                h["Cache-Control"] = "public, max-age=31536000, immutable"
        return resp

    @root.exception_handler(404)
    async def not_found(request: Request, exc):
        return JSONResponse({"detail": "Not found."}, status_code=404)

    return root


server = build()
