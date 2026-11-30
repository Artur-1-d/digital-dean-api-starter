
"""Pure ASGI middleware for safe security logging."""
from time import perf_counter

from .context import CURRENT, new_request_context
from .events import Event
from .filelog import safe_emit
from app.practice08.settings import LOGIN_PATH


class SecurityLogMiddleware:
    def __init__(self, app, sink_provider):
        self.app = app
        self.sink_provider = sink_provider

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        current = new_request_context()
        current.sink = self.sink_provider()
        token = CURRENT.set(current)

        started = perf_counter()
        status = None

        method = scope.get("method", "")
        if method not in {
            "GET", "POST", "PUT", "PATCH", "DELETE",
            "HEAD", "OPTIONS", "TRACE", "CONNECT"
        }:
            method = "OTHER"

        async def wrapped_send(message):
            nonlocal status

            if message["type"] == "http.response.start":
                status = message["status"]
                headers = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() != b"x-request-id"
                ]
                headers.append(
                    (b"x-request-id", current.request_id.encode("ascii"))
                )
                message = dict(message, headers=headers)

            await send(message)

        def emit(event, outcome):
            if scope.get("practice08_route_template") == LOGIN_PATH:
                route = LOGIN_PATH
            else:
                route = getattr(scope.get("route"), "path", None)
                if not isinstance(route, str) or len(route) > 256:
                    route = "<unmatched>"

            safe_emit(
                current.sink,
                Event(
                    event,
                    outcome,
                    request_id=current.request_id,
                    actor_id=current.actor_id,
                    role=current.role,
                    session_ref=current.session_ref,
                    action=current.action,
                    method=method,
                    route=route,
                    status=status,
                    elapsed_ms=(perf_counter() - started) * 1000,
                ),
            )

        try:
            await self.app(scope, receive, wrapped_send)

            if status == 422:
                emit("input.rejected", "failure")

            if status in (403, 404) and current.actor_id is not None:
                if scope.get("route") is not None:
                    emit("access.denied", "denied")

            if status is None or status >= 500:
                emit("http.failed", "failure")
            else:
                emit(
                    "http.completed",
                    "success" if status < 400 else "failure",
                )

        except Exception:
            emit("http.failed", "failure")
            raise

        finally:
            CURRENT.reset(token)
