from fastapi import FastAPI, Request

from . import audit, auth, comments, dashboard, leads, pipeline, policy, users

app = FastAPI(title="LeadBox API", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(auth.router)
app.include_router(leads.router)
app.include_router(comments.router)
app.include_router(policy.router)
app.include_router(dashboard.router)
app.include_router(users.router)
app.include_router(audit.router)
app.include_router(pipeline.router)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
