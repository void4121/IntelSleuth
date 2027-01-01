import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import automation, case_delete, case_files, config, shell, tunnel
from .db import init_db
from .jobs import manager as job_manager
from .plugins import load_plugins
from .routes import auth as auth_routes, automations, cases, graphs as graph_routes, jobs as job_routes, notes, offense, plugins as plugin_routes, reports, shell as shell_routes, subjects, system, tools as tool_routes, views


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    await asyncio.to_thread(case_delete.sweep)  # files of a deletion that was interrupted (ADR 0037)
    load_plugins()
    automation.install()  # reacts to new entities (ADR 0017)
    job_manager.start()  # also marks jobs orphaned by a previous run as failed
    writer = asyncio.create_task(case_files.run_forever())  # plain-text copies of the cases (ADR 0016)
    reconnect = asyncio.create_task(tunnel.resume())  # a Mullvad tunnel that was on before (ADR 0036)
    yield
    reconnect.cancel()
    writer.cancel()
    shell.close_all()
    await asyncio.to_thread(case_files.flush)  # don't lose the last few seconds of changes
    await job_manager.shutdown()


app = FastAPI(title="IntelSleuth", version="0.1.0", lifespan=lifespan)
app.middleware("http")(auth_routes.auth_middleware)  # every /api route needs a session (ADR 0005)
app.include_router(auth_routes.router)
app.include_router(cases.router)
app.include_router(plugin_routes.router)
app.include_router(job_routes.router)
app.include_router(notes.router)
app.include_router(reports.router)
app.include_router(views.router)
app.include_router(tool_routes.router)
app.include_router(graph_routes.router)
app.include_router(system.router)
app.include_router(automations.router)
app.include_router(subjects.router)
app.include_router(offense.router)
app.include_router(shell_routes.router)


@app.get("/api/v1/health")
def health():
    return {"status": "ok"}


def web_file(root: Path, path: str) -> Path:
    """The file of the compiled frontend to serve for `path`; index.html for anything that is not a file inside
    `root` (client-side routes). This route needs no login, so it must never reach outside `root`."""
    root = root.resolve()
    try:
        f = (root / path).resolve()
    except (OSError, ValueError):
        return root / "index.html"
    return f if f.is_relative_to(root) and f.is_file() else root / "index.html"


if config.WEB_DIST.exists():  # production: serve the compiled frontend from the same process
    app.mount("/assets", StaticFiles(directory=config.WEB_DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)  # not part of the API, and absent until the UI is built
    def spa(path: str):
        return FileResponse(web_file(config.WEB_DIST, path))
