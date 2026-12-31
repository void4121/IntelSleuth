"""Shell tab endpoints (ADR 0029). Plain HTTP + Server-Sent Events instead of a WebSocket, so the login check, the
cross-site check and the home-network check that guard every other route guard these too."""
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
THROTTLE_NAME = "\0shell"  # can't be a username, so it never locks a login


class ShellStatusOut(BaseModel):
    refusal: str      # why this browser can't open a shell, "" = it can, with the shell password
    account: str      # the account it runs as
    is_root: bool


class ShellOpenIn(BaseModel):
    password: str = Field(max_length=1000)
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
    return shell_access.refusal(shell_access.load(), _client(request), request.url.scheme == "https")


def _token(request: Request) -> str:
    return request.cookies.get(auth.cookie_name()) or ""


def _shell(shell_id: str, request: Request) -> shell.Shell:
    if why := _refusal(request):
        raise HTTPException(403, why)
    sh = shell.find(shell_id, _token(request))
    if sh is None:
        raise HTTPException(404, "this shell has ended")
    return sh


@router.get("", response_model=ShellStatusOut)
def status(request: Request):
    """Can this browser open a shell, and as whom?"""
    return {"refusal": _refusal(request), "account": shell.account().pw_name, "is_root": os.geteuid() == 0}


@router.post("", response_model=ShellOut, status_code=201)
async def open_shell(body: ShellOpenIn, request: Request, db: Session = Depends(get_session)):
    """Open a shell with the shell password (not the login password)."""
    access, client, token = shell_access.load(), _client(request), _token(request)
    if why := _refusal(request):
        raise HTTPException(403, why)
    if auth.throttle.blocked(THROTTLE_NAME, client):
        raise HTTPException(429, "too many wrong passwords; wait 15 minutes")
    auth.throttle.failed(THROTTLE_NAME, client)  # counted before the slow check, so parallel guesses count too
    if not await asyncio.to_thread(auth.verify_password, body.password, access.password_hash):
        log.warning("shell: wrong password from %s", client)
        raise HTTPException(403, "wrong shell password")
    auth.throttle.reset(THROTTLE_NAME, client)

    def allowed() -> bool:
        with SessionLocal() as check:
            return shell_access.load() == access and auth.session_user(check, token) is not None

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
    return StreamingResponse(_events(_shell(shell_id, request), start), media_type="text/event-stream; charset=utf-8",
                             headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@router.post("/{shell_id}/input", status_code=204)
async def send_input(shell_id: str, body: ShellInputIn, request: Request) -> None:
    try:
        _shell(shell_id, request).write(body.data.encode("utf-8", "replace"))
    except shell.ShellError as exc:
        raise HTTPException(409, str(exc))


@router.post("/{shell_id}/size", status_code=204)
async def resize(shell_id: str, body: ShellSizeIn, request: Request) -> None:
    _shell(shell_id, request).resize(body.cols, body.rows)


@router.delete("/{shell_id}", status_code=204)
async def close(shell_id: str, request: Request) -> None:
    _shell(shell_id, request).close()
