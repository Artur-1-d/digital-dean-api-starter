"""JWT access token issuance and strict validation."""

from datetime import datetime, timezone
import re
import secrets

import jwt

from .config import (
    SecuritySettings,
    LIFETIME_SECONDS,
    MAX_TOKEN_CHARS,
)


REQUIRED = (
    "sub", "iss", "aud", "iat",
    "nbf", "exp", "jti", "token_use",
)

MAX_USER_ID = 9223372036854775807


class BadToken(ValueError):
    """Invalid access token."""


def issue_access_token(
    user_id: int,
    settings: SecuritySettings,
) -> str:

    if type(user_id) is not int:
        raise ValueError("invalid user id")

    if not 1 <= user_id <= MAX_USER_ID:
        raise ValueError("invalid user id")

    now = int(datetime.now(timezone.utc).timestamp())

    payload = {
        "sub": str(user_id),
        "iss": settings.issuer,
        "aud": settings.audience,
        "iat": now,
        "nbf": now,
        "exp": now + LIFETIME_SECONDS,
        "jti": secrets.token_hex(16),
        "token_use": "access",
    }

    return jwt.encode(
        payload,
        settings.key,
        algorithm="HS256",
        headers={"typ": "JWT"},
    )


def read_access_token(
    token: str,
    settings: SecuritySettings,
) -> int:

    try:
        if type(token) is not str:
            raise BadToken("invalid access token")

        if not 1 <= len(token) <= MAX_TOKEN_CHARS:
            raise BadToken("invalid access token")

        header = jwt.get_unverified_header(token)

        if header != {"alg": "HS256", "typ": "JWT"}:
            raise BadToken("invalid access token")

        payload = jwt.decode(
            token,
            settings.key,
            algorithms=["HS256"],
            issuer=settings.issuer,
            audience=settings.audience,
            leeway=0,
            options={
                "require": list(REQUIRED),
                "strict_aud": True,
            },
        )

        if set(payload) != set(REQUIRED):
            raise BadToken("invalid access token")

        if payload["iss"] != settings.issuer:
            raise BadToken("invalid access token")

        if payload["aud"] != settings.audience:
            raise BadToken("invalid access token")

        for field in ("iat", "nbf", "exp"):
            if type(payload[field]) is not int:
                raise BadToken("invalid access token")

        if payload["iat"] != payload["nbf"]:
            raise BadToken("invalid access token")

        if payload["exp"] - payload["iat"] != LIFETIME_SECONDS:
            raise BadToken("invalid access token")

        now = int(datetime.now(timezone.utc).timestamp())

        if not payload["iat"] <= now < payload["exp"]:
            raise BadToken("invalid access token")

        sub = payload["sub"]

        if type(sub) is not str:
            raise BadToken("invalid access token")

        if not re.fullmatch(r"[1-9][0-9]{0,18}", sub):
            raise BadToken("invalid access token")

        user_id = int(sub)

        if not 1 <= user_id <= MAX_USER_ID:
            raise BadToken("invalid access token")

        jti = payload["jti"]

        if type(jti) is not str:
            raise BadToken("invalid access token")

        if not re.fullmatch(r"[0-9a-f]{32}", jti):
            raise BadToken("invalid access token")

        if payload["token_use"] != "access":
            raise BadToken("invalid access token")

        return user_id

    except (jwt.InvalidTokenError, ValueError, TypeError,
            OverflowError, KeyError):
        raise BadToken("invalid access token") from None