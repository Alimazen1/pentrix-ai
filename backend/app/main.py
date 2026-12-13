"""
PENTRIX AI - FastAPI entry point
"""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.staticfiles import StaticFiles

from .api.routes import router
from .copilot.routes import router as copilot_router
from .copilot import store as copilot_store
from .core.database import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    copilot_store.init()
    yield


app = FastAPI(
    title="PENTRIX AI",
    description="AI-powered web vulnerability detection. For authorized security testing only.",
    version="2.7.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
app.include_router(copilot_router)


@app.middleware("http")
async def _no_stale_html(request, call_next):
    """HTML pages must be revalidated on every visit so a new deploy (and its ?v= asset versions) is seen at once."""
    resp = await call_next(request)
    if resp.headers.get("content-type", "").startswith("text/html"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"


@app.get("/")
async def landing_page():
    page = FRONTEND_DIR / "index.html"
    if page.exists():
        return FileResponse(page)
    return {"service": "PENTRIX AI", "docs": "/docs", "app": "/app"}


@app.get("/app")
@app.get("/app/")
@app.get("/app/{path:path}")
async def console_app(path: str = ""):
    page = FRONTEND_DIR / "app.html"
    if page.exists():
        return FileResponse(page)
    return JSONResponse({"error": "Console not found"}, status_code=404)


TRUST_PAGES = {"privacy", "terms", "security", "contact"}


@app.get("/privacy")
@app.get("/terms")
@app.get("/security")
@app.get("/contact")
async def trust_page(request: Request):
    page = request.url.path.strip("/")
    if page in TRUST_PAGES:
        f = FRONTEND_DIR / f"{page}.html"
        if f.exists():
            return FileResponse(f)
    raise StarletteHTTPException(status_code=404)


@app.get("/stage")
async def stage_page():
    f = FRONTEND_DIR / "stage.html"
    if f.exists():
        return FileResponse(f)
    raise StarletteHTTPException(status_code=404)


@app.get("/.well-known/security.txt")
@app.get("/security.txt")
async def security_txt(request: Request):
    base = str(request.base_url).rstrip("/")
    body = (
        "Contact: https://github.com/Alimazen1/pentrix-ai/security/advisories/new\n"
        "Expires: 2027-12-31T23:59:59Z\n"
        "Preferred-Languages: en, ar\n"
        f"Policy: {base}/security\n"
        f"Canonical: {base}/.well-known/security.txt\n"
    )
    return PlainTextResponse(body)


@app.get("/favicon.svg")
@app.get("/favicon.ico")
async def favicon():
    icon = FRONTEND_DIR / "favicon.svg"
    if icon.exists():
        return FileResponse(icon, media_type="image/svg+xml")
    return HTMLResponse("", status_code=404)


@app.exception_handler(404)
async def not_found(request: Request, exc):
    # API 404s stay JSON
    if request.url.path.startswith("/api"):
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    page = FRONTEND_DIR / "404.html"
    if page.exists():
        return FileResponse(page, status_code=404)
    return HTMLResponse("<h1>404 — Not found</h1><p><a href='/'>PENTRIX AI</a></p>", status_code=404)


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")
