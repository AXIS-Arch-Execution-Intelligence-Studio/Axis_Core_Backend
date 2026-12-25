"""Two kinds of callers:
  1. Leads / managers (browser)  -> `Authorization: Bearer <Supabase JWT>`   -> current_user()
  2. Developers' coding agents   -> `Authorization: Bearer axis_live_...`    -> require_api_key()
"""
import hashlib
import secrets
from functools import lru_cache

import jwt
from fastapi import Depends, Header
from jwt import PyJWKClient

from . import supabase_admin
from .config import get_settings
from .db import conn
from .errors import err

KEY_PREFIX = "axis_live_"


# ---------------------------------------------------------------- API keys
def new_api_key() -> tuple[str, str, str]:
    """-> (secret shown once, sha256 hash to store, last4 for the UI)"""
    secret = KEY_PREFIX + secrets.token_urlsafe(32)
    return secret, hash_key(secret), secret[-4:]


def hash_key(secret: str) -> str:
    # SHA-256 (not bcrypt): the key is 256 random bits, so it cannot be brute-forced and
    # we need a fast lookup on every agent call.
    return hashlib.sha256(secret.encode()).hexdigest()


# ---------------------------------------------------------------- JWT (leads / managers)
@lru_cache
def _jwks() -> PyJWKClient:
    return PyJWKClient(f"{get_settings().supabase_url}/auth/v1/.well-known/jwks.json", cache_keys=True, lifespan=600)


def reset_jwks_cache() -> None:  # tests
    _jwks.cache_clear()


def verify_supabase_token(token: str) -> dict:
    """Returns the JWT claims, or raises 401. Checks signature, expiry, issuer and audience."""
    s = get_settings()
    try:
        alg = jwt.get_unverified_header(token).get("alg")
    except jwt.PyJWTError:
        raise err(401, "Your session has expired.")
    try:
        if alg in ("ES256", "RS256", "EdDSA"):
            key = _jwks().get_signing_key_from_jwt(token).key
            return jwt.decode(token, key, algorithms=[alg], audience="authenticated", issuer=f"{s.supabase_url}/auth/v1")
        if alg == "HS256":
            # Legacy projects sign with a shared secret we deliberately do not hold.
            # Ask Supabase instead (one extra round trip).
            u = supabase_admin.get_user(token)
            if not u or not u.get("id"):
                raise err(401, "Your session has expired.")
            return {"sub": u["id"], "email": u.get("email")}
    except jwt.PyJWTError:
        raise err(401, "Your session has expired.")
    raise err(401, "Your session has expired.")


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise err(401, "Your session has expired.")
    return authorization.split(" ", 1)[1].strip()


def current_user(authorization: str | None = Header(default=None)) -> dict:
    """FastAPI dependency: the signed-in lead/manager as a dict (id, name, email, role, organization_id)."""
    claims = verify_supabase_token(_bearer(authorization))
    with conn() as c:
        row = c.execute("select id, organization_id, name, role from profile where id = %s", (claims["sub"],)).fetchone()
    if not row:
        # valid Supabase user, but not one of our leads/managers
        raise err(401, "Your session has expired.")
    row["email"] = claims.get("email", "")      # the email lives in Supabase Auth, not in our profile table
    return row


def require_project(pid: str, user: dict = Depends(current_user)) -> dict:
    """404 unless the project exists AND belongs to the user's organization (tenant isolation)."""
    try:
        with conn() as c:
            row = c.execute("select * from project where id = %s and organization_id = %s", (pid, user["organization_id"])).fetchone()
    except Exception:
        row = None  # malformed uuid
    if not row:
        raise err(404, "Project not found.")
    return row


# ---------------------------------------------------------------- API key (developers' agents)
def authenticate_api_key(authorization: str | None) -> dict:
    """`Authorization: Bearer axis_live_...` -> {api_key_id, project_id, label}, or 401. Shared by the HTTP endpoints and the MCP server."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise err(401, "Missing API key.")
    token = authorization.split(" ", 1)[1].strip()
    if not token.startswith(KEY_PREFIX):
        raise err(401, "Invalid API key.")
    with conn() as c:
        row = c.execute(
            "update api_key set last_used_at = now() where key_hash = %s and status = 'active' returning id, project_id, label",
            (hash_key(token),),
        ).fetchone()
    if not row:
        raise err(401, "Invalid or revoked API key.")
    return {"api_key_id": row["id"], "project_id": row["project_id"], "label": row["label"]}


def require_api_key(authorization: str | None = Header(default=None)) -> dict:
    return authenticate_api_key(authorization)
