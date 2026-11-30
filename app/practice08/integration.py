
"""Integrate Practice 08 into the existing application."""
from fastapi import FastAPI
from starlette.middleware import Middleware

from app.practice07.middleware import SecurityLogMiddleware
from .events import register_limit_event
from .limiter import FixedWindowLimiter
from .middleware import LoginThrottleMiddleware
from .settings import LOGIN_PATH, LimitSettings, get_limit_settings


def install_practice08(
    app: FastAPI,
    *,
    settings: LimitSettings | None = None,
    clock=None,
) -> None:
    if getattr(app.state, "practice08_installed", False):
        raise RuntimeError("Practice 08 is already installed")

    if not getattr(app.state, "practice07_installed", False):
        raise RuntimeError("Practice 07 must be installed first")

    if app.middleware_stack is not None:
        raise RuntimeError("Application is already started")

    positions = [
        i for i, item in enumerate(app.user_middleware)
        if item.cls is SecurityLogMiddleware
    ]

    if len(positions) != 1:
        raise RuntimeError("Exactly one security middleware required")

    if any(
        item.cls is LoginThrottleMiddleware
        for item in app.user_middleware
    ):
        raise RuntimeError("Login middleware already installed")

    policy = settings if settings is not None else get_limit_settings()

    limiter = (
        FixedWindowLimiter(policy)
        if clock is None
        else FixedWindowLimiter(policy, clock)
    )

    old_schema = app.openapi_schema
    try:
        schema = app.openapi()
        operation = schema.get("paths", {}).get(
            LOGIN_PATH, {}
        ).get("post")

        if not isinstance(operation, dict):
            raise RuntimeError("Login operation required")
    finally:
        app.openapi_schema = old_schema

    response_429 = {
        "description": "Too Many Login Attempts",
        "headers": {
            "Retry-After": {
                "description": "Seconds until next admission window",
                "schema": {"type": "integer", "minimum": 1},
            },
            "Cache-Control": {
                "schema": {"type": "string", "enum": ["no-store"]},
            },
            "X-Request-ID": {
                "schema": {"type": "string", "format": "uuid"},
            },
        },
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "required": ["detail"],
                    "properties": {
                        "detail": {
                            "type": "string",
                            "enum": ["too many login attempts"],
                        }
                    },
                    "additionalProperties": False,
                }
            }
        },
    }

    register_limit_event()

    app.state.practice08_limiter = limiter

    app.user_middleware.insert(
        positions[0] + 1,
        Middleware(
            LoginThrottleMiddleware,
            limiter_provider=lambda: app.state.practice08_limiter,
        ),
    )

    original_openapi = app.openapi

    def custom_openapi():
        schema = original_openapi()

        operation = schema["paths"][LOGIN_PATH]["post"]
        operation.setdefault("responses", {})["429"] = response_429

        return schema

    app.openapi = custom_openapi
    app.version = "0.8.0"
    app.openapi_schema = None
    app.state.practice08_installed = True
