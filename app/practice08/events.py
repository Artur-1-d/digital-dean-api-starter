
"""Validated security event for login admission denial."""
from app.practice07.context import require_context
from app.practice07.events import Event, EVENT_LEVELS
from app.practice07.filelog import safe_emit
from .settings import LOGIN_PATH

LIMIT_EVENT = "auth.login_limited"


def register_limit_event() -> None:
    if LIMIT_EVENT in EVENT_LEVELS:
        if EVENT_LEVELS[LIMIT_EVENT] != "WARNING":
            raise RuntimeError("conflicting login limit event level")
        return

    EVENT_LEVELS[LIMIT_EVENT] = "WARNING"


def emit_limit_event() -> bool:
    context = require_context()

    return safe_emit(context.sink, Event(
        LIMIT_EVENT,
        "denied",
        request_id=context.request_id,
        action="login.limit",
        method="POST",
        route=LOGIN_PATH,
        status=429,
    ))
