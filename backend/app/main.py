"""
PENTRIX AI - FastAPI entry point
"""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .api.routes import router
from .core.database import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="PENTRIX AI",
    description="AI-powered web vulnerability detection. For authorized security testing only.",
    version="2.1.0",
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
