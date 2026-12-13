"""HTTP API for PENTRIX Copilot (/api/copilot/*)."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from ..core import llm
from ..core import owner as owner_auth
from . import context as ctxmod
from . import service, store, workspace

router = APIRouter(prefix="/api/copilot", tags=["copilot"])


def _ip(request: Request) -> str:
    """Client IP as resolved by uvicorn (--proxy-headers, trusted proxy 127.0.0.1 only); never parsed from raw headers here."""
    return (request.client.host if request.client else "") or ""


def _ws(request: Request) -> workspace.Workspace:
    ws = workspace.resolve(request)
    if not ws:
        raise HTTPException(401, "Copilot session missing. Reload the console to start one.")
    return ws


def _status(ws: Optional[workspace.Workspace]) -> Dict[str, Any]:
    st = store.get_settings()
    info = llm.llm_info()
    return {
        "enabled": bool(st["enabled"]),
        "mode": "ai" if (info.get("configured") and st["enabled"]) else "local",
        "ai": {"configured": bool(info.get("configured")), "provider_host": info.get("base_host") if info.get("configured") else None,
               "model": (st.get("model") or info.get("model")) if info.get("configured") else None},
        "workspace": ws.label if ws else None,
        "retention_days": st["retention_days"],
        "rate": {"limit": store.RATE_PER_WINDOW, "window_seconds": store.RATE_WINDOW},
        "max_input": 2000,
    }


@router.post("/session")
async def start_session(request: Request, response: Response):
    """Issue the signed workspace cookie for this browser's client id (sent as X-Pentrix-Client)."""
    store.init()
    if owner_auth.is_owner(request):
        return _status(workspace.Workspace("owner", None, True))
    cid = workspace.header_client_id(request)
    if not cid:
        raise HTTPException(400, "Missing or invalid X-Pentrix-Client header")
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(workspace.COOKIE, workspace.cookie_value(cid), httponly=True, samesite="strict",
                        secure=secure, max_age=60 * 60 * 24 * 365, path="/api/copilot")
    return _status(workspace.Workspace("c:pending", cid, False))


@router.get("/status")
async def status(request: Request):
    return _status(workspace.resolve(request))


SUGGESTIONS = ["summary", "fix_first", "critical", "compare", "roadmap", "explain_finding",
               "executive", "unresolved", "posture", "score"]


@router.get("/suggestions")
async def suggestions(request: Request, page: str = "overview", scan_id: Optional[str] = None, finding_id: Optional[int] = None):
    """Only suggestions the workspace's data can actually answer."""
    ws = _ws(request)
    ctx = ctxmod.build(ws, scan_id=scan_id, finding_id=finding_id)
    have: List[str] = []
    if ctx.focus_finding:
        have.append("explain_finding")
    if ctx.focus_scan and ctx.focus_scan.get("status") == "completed":
        real = [f for f in ctx.findings if ctxmod.finding_status(f) in ("confirmed", "pending", "unverified")]
        have.append("summary")
        if real:
            have += ["fix_first", "roadmap", "unresolved"]
        if any((f.get("severity") or "").lower() in ("critical", "high") for f in real):
            have.append("critical")
        have += ["executive", "score"]
    if ctx.diff is not None:
        have += ["compare", "posture"]
    order = {"dashboard": ["posture", "score", "compare"], "audits": ["compare", "posture"],
             "findings": ["explain_finding", "fix_first", "critical"], "overview": ["summary", "fix_first", "score"]}
    first = [k for k in order.get(page, []) if k in have]
    rest = [k for k in SUGGESTIONS if k in have and k not in first]
    return {"suggestions": (first + rest)[:6], "has_data": not ctx.empty}


class ChatBody(BaseModel):
    message: str = Field("", max_length=4000)
    conversation_id: Optional[str] = Field(None, max_length=64)
    page: str = Field("overview", max_length=32)
    scan_id: Optional[str] = Field(None, max_length=40)
    finding_id: Optional[int] = None
    language: str = Field("auto", pattern="^(auto|en|ar)$")
    detail: str = Field("balanced", pattern="^(concise|balanced|detailed)$")
    expertise: str = Field("intermediate", pattern="^(beginner|intermediate|expert)$")
    store_history: bool = True
    share_evidence: bool = True
    regenerate: bool = False


def _sse(ev: Dict[str, Any]) -> str:
    return f"event: {ev['type']}\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"


@router.post("/chat")
async def chat(body: ChatBody, request: Request):
    ws = _ws(request)
    ip = _ip(request)
    store.maybe_purge()
    req = service.TurnRequest(**body.model_dump())

    async def gen():
        try:
            async for ev in service.run_turn(ws, req, ip=ip):
                if await request.is_disconnected():
                    break
                yield _sse(ev)
        except Exception:   # noqa: BLE001 - never leak internals into the stream
            yield _sse({"type": "error", "message": "Copilot hit an internal error. Try again."})

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/conversations")
async def conversations(request: Request):
    ws = _ws(request)
    return {"conversations": store.list_conversations(ws.key)}


@router.get("/conversations/{conversation_id}")
async def conversation(conversation_id: str, request: Request):
    ws = _ws(request)
    c = store.get_conversation(ws.key, conversation_id)
    if not c:
        raise HTTPException(404, "Conversation not found")
    return {"conversation": c, "messages": store.get_messages(ws.key, conversation_id)}


@router.delete("/conversations/{conversation_id}")
async def delete_conversation(conversation_id: str, request: Request):
    ws = _ws(request)
    if not store.delete_conversation(ws.key, conversation_id):
        raise HTTPException(404, "Conversation not found")
    return {"ok": True}


@router.delete("/conversations")
async def delete_all(request: Request):
    ws = _ws(request)
    return {"ok": True, "deleted": store.delete_all(ws.key)}


class AdminBody(BaseModel):
    enabled: Optional[bool] = None
    model: Optional[str] = Field(None, max_length=120, pattern=r"^[A-Za-z0-9._:/\-]*$")
    max_tokens: Optional[int] = Field(None, ge=200, le=4000)
    retention_days: Optional[int] = Field(None, ge=0, le=365)


@router.get("/admin")
async def admin_get(request: Request):
    if not owner_auth.is_owner(request):
        raise HTTPException(403, "Owner only")
    info = llm.llm_info()
    return {"settings": store.get_settings(), "usage": store.usage_summary(), "provider": {"configured": info.get("configured"),
            "base_host": info.get("base_host"), "default_model": info.get("model")}}


@router.put("/admin")
async def admin_put(body: AdminBody, request: Request):
    if not owner_auth.is_owner(request):
        raise HTTPException(403, "Owner only")
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    st = store.update_settings(changes)
    if "retention_days" in changes:
        store.purge_expired()
    return {"settings": st}
