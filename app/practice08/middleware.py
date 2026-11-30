
"""Pure ASGI admission gate before authentication."""
from starlette.responses import JSONResponse
from .events import emit_limit_event
from .settings import LOGIN_PATH

LIMIT_DETAIL = "too many login attempts"


class LoginThrottleMiddleware:
    def __init__(self, app, limiter_provider):
        self.app = app
        self.limiter_provider = limiter_provider

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope.get("method") != "POST"
            or scope.get("path") != LOGIN_PATH
        ):
            await self.app(scope, receive, send)
            return

        scope["practice08_route_template"] = LOGIN_PATH

        decision = self.limiter_provider().admit()

        if decision.allowed:
            await self.app(scope, receive, send)
            return

        emit_limit_event()

        response = JSONResponse(
            status_code=429,
            content={"detail": LIMIT_DETAIL},
            headers={
                "Retry-After": str(decision.retry_after),
                "Cache-Control": "no-store",
            },
        )

        await response(scope, receive, send)
