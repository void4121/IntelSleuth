"""Shell tab endpoints (ADR 0029). Plain HTTP + Server-Sent Events instead of a WebSocket, so the login check and the
cross-site check that guard every other route guard these too."""
import asyncio
import base64
import json
import logging
import os
from typing import AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import activity, auth, shell, shell_access
from ..db import SessionLocal, get_session
from ..models import Case

router = APIRouter(prefix="/api/v1/shell", tags=["shell"])
log = logging.getLogger("uvicorn.error")


class ShellStatusOut(BaseModel):
    refusal: str      # why this browser can't open a shell, "" = it can
    account: str      # the account it runs as
    is_root: bool
    working: str | None   # the id of your shell in which IntelSleuth is running something (an install, a root scan)


class ShellOpenIn(BaseModel):
    cols: int = Field(80, ge=2, le=1000)
    rows: int = Field(24, ge=2, le=1000)
    case_id: int | None = None   # the case on screen: its activity log records that a shell was opened


class ShellOut(BaseModel):
    id: str


class ShellInputIn(BaseModel):
    data: str = Field(max_length=200_000)


class ShellSizeIn(BaseModel):
    cols: int = Field(ge=2, le=1000)
    rows: int = Field(ge=2, le=1000)


def _client(request: Request) -> str:
    return request.client.host if request.client else ""


def _refusal(request: Request) -> str:
    return shell_access.refusal(_client(request))


def login_token(request: Request) -> str:
    return request.cookies.get(auth.cookie_name()) or ""


def own_shell(shell_id: str, request: Request) -> shell.Shell:
    """The caller's running shell with this id; 403/404 if it may not use one or has no such shell."""
    if why := _refusal(request):
        raise HTTPException(403, why)
    sh = shell.find(shell_id, login_token(request))
    if sh is None:
        raise HTTPException(404, "this shell has ended")
    return sh


@router.get("", response_model=ShellStatusOut)
def status(request: Request):
    """Can this browser open a shell, and as whom?"""
    why = _refusal(request)
    sh = None if why else shell.working_for(login_token(request))
    return {"refusal": why, "account": shell.account().pw_name, "is_root": os.geteuid() == 0, "working": sh.id if sh else None}


@router.post("", response_model=ShellOut, status_code=201)
async def open_shell(body: ShellOpenIn, request: Request, db: Session = Depends(get_session)):
    """Open a shell. Being logged in is enough (ADR 0032)."""
    client, token = _client(request), login_token(request)
    if why := _refusal(request):
        raise HTTPException(403, why)

    def allowed() -> bool:
        with SessionLocal() as check:
            return shell_access.is_on() and auth.session_user(check, token) is not None

    try:
        sh = shell.open_shell(token, body.cols, body.rows, allowed)
    except shell.ShellError as exc:
        raise HTTPException(409, str(exc))
    who = activity.actor(request)
    log.warning("shell: opened by %s from %s", who, client)
    if body.case_id is not None and db.get(Case, body.case_id):
        activity.log(db, body.case_id, "shell.open", f"opened a shell on the machine from {client}", who)
        db.commit()
    return {"id": sh.id}


async def _events(sh: shell.Shell, after: int) -> AsyncIterator[str]:
    async for item in sh.follow(after):
        if item is None:
            yield ": keepalive\n\n"
        else:
            yield f"id: {item[0]}\nevent: output\ndata: {json.dumps(base64.b64encode(item[1]).decode())}\n\n"
    yield f"event: end\ndata: {json.dumps({'closed': sh.closed})}\n\n"


@router.get("/{shell_id}/stream")
async def stream(shell_id: str, request: Request, after: int = Query(0, ge=0)):
    """SSE: `output` (base64, id = position in the output), then `end`: closed=false means another tab took over."""
    seen = request.headers.get("last-event-id", "")
    start = int(seen) if seen.isascii() and seen.isdigit() and len(seen) < 19 else after
    return StreamingResponse(_events(own_shell(shell_id, request), start), media_type="text/event-stream; charset=utf-8",
                             headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@router.post("/{shell_id}/input", status_code=204)
async def send_input(shell_id: str, body: ShellInputIn, request: Request) -> None:
    try:
        own_shell(shell_id, request).write(body.data.encode("utf-8", "replace"))
    except shell.ShellError as exc:
        raise HTTPException(409, str(exc))


@router.post("/{shell_id}/size", status_code=204)
async def resize(shell_id: str, body: ShellSizeIn, request: Request) -> None:
    own_shell(shell_id, request).resize(body.cols, body.rows)


@router.delete("/{shell_id}", status_code=204)
async def close(shell_id: str, request: Request, leaving: bool = False) -> None:
    """Close a shell. `leaving`: the page is going away, so keep the shell if the app is running something in it."""
    sh = own_shell(shell_id, request)
    if not (leaving and sh.working):
        sh.close()
