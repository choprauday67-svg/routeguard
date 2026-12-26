"""Passwords, login tokens and role checks."""

import hashlib
import hmac
import os
import secrets
import time
from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from demo.db import User, get_session

TOKEN_SECONDS = 15 * 60
# Without a configured key, a new one is made each time the shop starts, so none is stored in the code.
SIGNING_KEY = os.environ.get("DEMO_JWT_SECRET") or secrets.token_urlsafe(32)

bearer = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}:{_scrypt(password, salt).hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt, _, expected = stored.partition(":")
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt)), bytes.fromhex(expected))


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def create_access_token(user_id: int, lifetime: int = TOKEN_SECONDS) -> str:
    return jwt.encode(
        {"sub": str(user_id), "exp": int(time.time()) + lifetime}, SIGNING_KEY, algorithm="HS256"
    )


def current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    session: Annotated[Session, Depends(get_session)],
) -> User:
    """401 unless the token is valid and its user still exists. The role comes from the database."""
    if credentials is None:
        raise HTTPException(401, "Log in first")
    try:
        claims = jwt.decode(
            credentials.credentials, SIGNING_KEY, algorithms=["HS256"], options={"require": ["sub", "exp"]}
        )
        user = session.get(User, int(claims["sub"]))
    except (jwt.InvalidTokenError, ValueError):
        user = None
    if user is None:
        raise HTTPException(401, "Log in again")
    return user


def require_role(*roles: str) -> Callable[..., User]:
    """Make a dependency that lets only these roles through. Admin must be listed too."""

    def guard(user: Annotated[User, Depends(current_user)]) -> User:
        if user.role not in roles:
            raise HTTPException(403, "Your role may not do this")
        return user

    return guard


require_admin = require_role("admin")
require_staff = require_role("admin", "accountant")
