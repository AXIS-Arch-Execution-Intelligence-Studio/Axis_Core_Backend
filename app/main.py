from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import get_settings
from .db import close_pool, conn, init_pool
from .mcp_server import mcp as axis_mcp
from .routers import auth, docs, integrations, projects, rag, setup


mcp_app = axis_mcp.http_app(path="/mcp")          # the MCP server; its session manager needs its own lifespan


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        init_pool()
    except Exception as e:  # unconfigured: stay up so the frontend setup screen can fill in .env
        print(f"[axis] database not ready ({type(e).__name__}: {str(e)[:200]}); check DATABASE_URL in .env or open the frontend /setup page")
    async with mcp_app.lifespan(app):
        yield
    close_pool()


app = FastAPI(title="A.X.I.S. Core", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError):
    """The frontend shows `detail` as text, so turn FastAPI's error list into one readable sentence."""
    first = exc.errors()[0] if exc.errors() else {}
    where = ".".join(str(p) for p in first.get("loc", []) if p not in ("body", "query", "path"))
    return JSONResponse(status_code=422, content={"detail": f"Invalid value{f' for {where}' if where else ''}."})


@app.get("/health")
def health():
    with conn() as c:
        c.execute("select 1")
    return {"ok": True}


for r in (auth.router, projects.router, docs.router, integrations.router, rag.router, setup.router):
    app.include_router(r)
app.router.routes.extend(mcp_app.routes)          # POST /mcp (streamable HTTP)
