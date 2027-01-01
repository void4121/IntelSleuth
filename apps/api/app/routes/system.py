"""The data folder: where it is, what uses space, a backup download, and "write case files now" (ADR 0016); the VPN (ADR 0024, 0026)."""
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Literal

import os

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from fastapi.responses import FileResponse

from .. import case_files, config, datadir, tunnel, vpn
from ..schemas import DataInfoOut, TunnelIn, TunnelOut, TunnelReconnectIn, VpnCheckOut, VpnIn, VpnOut

router = APIRouter(prefix="/api/v1/system", tags=["system"])


@router.get("/data", response_model=DataInfoOut)
def data_info():
    """Where this installation keeps its data, and how big each part is."""
    return DataInfoOut(data_dir=str(config.DATA_DIR), cases_dir=str(case_files.cases_dir()),
                       evidence_dir=str(config.DATA_DIR / "evidence"), custom="OSINT_DATA_DIR" in config.os.environ,
                       usage=datadir.usage(), restore_pending=datadir.pending_restore_path().exists())


async def _vpn_out(max_age: float) -> VpnOut:
    st = await vpn.status(max_age)
    need = vpn.required()
    return VpnOut(require_vpn=need, proxy=vpn.proxy() or "", state=st.state, ip=st.ip, server=st.server, location=st.location,
                  blocked=vpn.reason(st) if need and vpn.verdict(st) != "ok" else "",
                  dns_strict=vpn.dns_strict(), checks=[VpnCheckOut(name=n, state=s, detail=d) for n, s, d in vpn.checks(st)])


@router.get("/vpn", response_model=VpnOut)
async def vpn_status(fresh: bool = False):
    """Does this machine's traffic leave through Mullvad? Asks am.i.mullvad.net (fresh=true: now, else at most
    once a minute)."""
    return await _vpn_out(0 if fresh else 60)


@router.put("/vpn", response_model=VpnOut)
async def set_vpn(body: VpnIn):
    """Change the Mullvad requirement and the proxy for the app's own web requests. 400 = bad proxy address."""
    try:
        vpn.save(body.require_vpn, body.proxy, body.dns_strict)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return await _vpn_out(0)


async def _tunnel(action: str, request: Request, text: str = "", name: str = "") -> dict:
    try:
        await tunnel.change(action, request.client.host if request.client else "", text, name)
    except tunnel.TunnelError as exc:
        raise HTTPException(409, str(exc)) from None
    return await tunnel.state()


@router.get("/tunnel", response_model=TunnelOut)
async def tunnel_state():
    """The WireGuard tunnel imported here, if any. Never contains keys."""
    return await tunnel.state()


@router.post("/tunnel", response_model=TunnelOut)
async def import_tunnel(body: TunnelIn, request: Request):
    """Import a Mullvad WireGuard config (replaces the earlier one) and connect. 409 = refused or failed, with the reason."""
    return await _tunnel("import", request, body.config, body.name)


@router.put("/tunnel", response_model=TunnelOut)
async def tunnel_reconnect(body: TunnelReconnectIn):
    """Should the tunnel come back by itself after a restart? 409 = no config imported."""
    try:
        tunnel.set_reconnect(body.reconnect)
    except tunnel.TunnelError as exc:
        raise HTTPException(409, str(exc)) from None
    return await tunnel.state()


@router.post("/tunnel/{action}", response_model=TunnelOut)
async def switch_tunnel(action: Literal["up", "down"], request: Request):
    """Connect or disconnect the imported tunnel."""
    return await _tunnel(action, request)


@router.delete("/tunnel", response_model=TunnelOut)
async def remove_tunnel(request: Request):
    """Disconnect and delete the imported tunnel, including its key."""
    return await _tunnel("remove", request)


@router.post("/case-files")
def write_case_files():
    """Rewrite the plain-text copy of every case now (it is also kept up to date automatically)."""
    return {"written": case_files.export_all(), "folder": str(case_files.cases_dir())}


@router.get("/backup")
def backup(tasks: BackgroundTasks):
    """Zip of the data folder: cases, account, plugin settings, recon-ng modules, evidence, case files.
    API keys and passwords (secrets.json) are NOT included (never returned over the API, rule 5);
    `make backup` on the machine itself makes a complete one."""
    tmp = Path(tempfile.mkdtemp(prefix="osint-backup-")) / "backup.zip"
    datadir.write_backup(tmp, include_secrets=False)
    tasks.add_task(lambda: (tmp.unlink(missing_ok=True), tmp.parent.rmdir()))
    name = f"intelsleuth-backup-{datetime.now():%Y%m%d-%H%M}.zip"
    return FileResponse(tmp, media_type="application/zip", filename=name)


MAX_RESTORE_BYTES = 20 * 1024 ** 3


@router.put("/restore")
async def stage_restore(request: Request):
    """Upload a backup zip (raw body). It is checked now and applied at the next start of the platform, which keeps
    the current data folder next to the restored one. API keys in the current folder are kept when the backup has none."""
    dest = datadir.pending_restore_path()
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".restore-upload-")
    size = 0
    try:
        with os.fdopen(fd, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_RESTORE_BYTES:
                    raise HTTPException(413, "backup too large")
                f.write(chunk)
        try:
            datadir.check_backup(Path(tmp))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        os.replace(tmp, dest)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return {"staged": True, "bytes": size, "message": "Backup checked. Restart the platform (intelsleuth restart) to restore it."}


@router.delete("/restore")
def cancel_restore():
    """Forget an uploaded backup that has not been applied yet."""
    datadir.pending_restore_path().unlink(missing_ok=True)
    return {"staged": False}
