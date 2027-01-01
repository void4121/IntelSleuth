"""Tools page: which programs the plugins need, installed or not, and one-click installs (ADR 0015)."""
import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from .. import shell, shell_install, tools
from ..plugins import REGISTRY
from ..schemas import ToolInstallOut, ToolsOut
from .shell import login_token, own_shell

router = APIRouter(prefix="/api/v1/tools", tags=["tools"])


class InstallIn(BaseModel):
    plugin_id: str = Field(max_length=64)
    bin: str = Field(max_length=64)
    method: str = Field(pattern="^(apt|pipx)$")
    shell_id: str | None = Field(None, max_length=64)   # run it in this open shell; null = in the background


def _info(inst: tools.Install, request: Request) -> dict[str, Any]:
    info = inst.info()
    if inst.shell_id and not shell.find(inst.shell_id, login_token(request)):
        info["shell_id"] = None
    return info


def _declared(plugin_id: str, bin_name: str) -> dict:
    p = REGISTRY.get(plugin_id)
    tool = next((t for t in (p.tools if p else []) if t["bin"] == bin_name), None)
    if not tool:
        raise HTTPException(404, "no plugin declares that tool")
    return tool


@router.get("", response_model=ToolsOut)
async def list_tools(request: Request):
    """Every tool declared by a plugin manifest, with path and version if installed."""
    rows = [(p, t) for p in REGISTRY.values() for t in p.tools]
    paths = [tools.find(t["bin"], t["aliases"]) for _, t in rows]
    versions = await asyncio.gather(*(tools.version_of(path, t["version_args"]) if path else asyncio.sleep(0, "")
                                      for path, (_, t) in zip(paths, rows)))
    current = tools.running()
    return {
        "running": _info(current, request) if current else None,
        "tools": [{"plugin_id": p.id, "plugin": p.name, "bin": t["bin"], "purpose": t["purpose"], "path": path, "manual": t.get("manual", ""),
                   "version": v, "methods": [{"method": m, "package": t[m], "command": tools.copy_command(m, t[m])}
                                             for m in tools.METHODS if t.get(m)]}
                  for (p, t), path, v in zip(rows, paths, versions)],
    }


@router.post("/install", response_model=ToolInstallOut)
async def install(body: InstallIn, request: Request):
    """Install a declared tool with its declared package, in the background or in an open shell (ADR 0033).
    409 if another install is running or the shell is busy."""
    tool = _declared(body.plugin_id, body.bin)
    package = tool.get(body.method)
    if not package:
        raise HTTPException(400, f"{body.bin} has no {body.method} package")
    sh = own_shell(body.shell_id, request) if body.shell_id is not None else None
    try:
        if sh:
            return _info(await shell_install.start(sh, body.bin, body.method, package, tool["aliases"]), request)
        return tools.start_install(body.bin, body.method, package).info()
    except (tools.InstallBusy, shell.ShellError) as exc:
        raise HTTPException(409, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.get("/installs/{install_id}", response_model=ToolInstallOut)
def install_status(install_id: int, request: Request):
    inst = tools.INSTALLS.get(install_id)
    if not inst:
        raise HTTPException(404, "install not found")
    return _info(inst, request)
