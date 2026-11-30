
"""Integrate Practice 07 into the existing application."""

from contextlib import asynccontextmanager
from fastapi import FastAPI

from .events import Event
from .filelog import EventSink, safe_emit
from .settings import LogSettings, get_log_settings
from .middleware import SecurityLogMiddleware


def install_practice07(
    app: FastAPI,
    *,
    log_settings: LogSettings | None = None,
    sink: EventSink | None = None,
) -> None:

    if getattr(app.state, "practice07_installed", False):
        raise RuntimeError("Practice 07 is already installed")

    if not getattr(app.state, "practice06_installed", False):
        raise RuntimeError("Practice 06 must be installed first")

    settings = (
        log_settings
        if log_settings is not None
        else get_log_settings()
    )

    app.state.practice07_sink = (
        sink if sink is not None else EventSink(settings)
    )

    old_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application):
        current_sink = application.state.practice07_sink

        try:
            async with old_lifespan(application) as state:
                if not safe_emit(
                    current_sink,
                    Event("app.started", "success"),
                ):
                    raise RuntimeError("security logging unavailable")

                try:
                    yield state
                finally:
                    safe_emit(
                        current_sink,
                        Event("app.stopped", "success"),
                    )
        finally:
            current_sink.close()

    app.router.lifespan_context = lifespan

    app.add_middleware(
        SecurityLogMiddleware,
        sink_provider=lambda: app.state.practice07_sink,
    )

    app.version = "0.7.0"
    app.openapi_schema = None
    app.state.practice07_installed = True
