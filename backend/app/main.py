"""FastAPI application entrypoint for RepoShield."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.routes import router as api_router
from app.config.logging import configure_logging
from app.config.settings import Settings, get_settings
from app.graph.workflow import WorkflowDeps, build_default_deps


def create_app(
    *,
    settings: Settings | None = None,
    deps: WorkflowDeps | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    app = FastAPI(
        title="RepoShield",
        description="Agentic Repository Security & Dependency Auditor (LangGraph + MCP + RAG + RDFLib).",
        version="0.1.0",
    )
    app.state.deps = deps or build_default_deps(cfg)

    @app.middleware("http")
    async def limit_request_size(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > cfg.max_request_size_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request body exceeds limit of {cfg.max_request_size_bytes} bytes."},
                    )
            except ValueError:
                pass
        return await call_next(request)

    app.include_router(api_router)
    return app


app = create_app()
