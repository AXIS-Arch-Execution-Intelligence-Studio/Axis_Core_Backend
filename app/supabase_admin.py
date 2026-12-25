"""Talks to Supabase Auth (GoTrue) over plain REST. Only the Core server does this.

  create_user  -> POST /auth/v1/admin/users                  (needs the secret / service_role key)
  password_login / refresh -> POST /auth/v1/token?grant_type=...
  logout       -> POST /auth/v1/logout
Public sign-ups can stay DISABLED in the dashboard: the admin endpoint ignores that switch,
which is exactly how "only leads and managers create accounts" is enforced.
"""
import requests

from .config import get_settings
from .errors import err

TIMEOUT = 10


class AuthUpstreamError(Exception):
    pass


def _base() -> str:
    s = get_settings()
    if not s.supabase_url:
        raise AuthUpstreamError("SUPABASE_URL is not set")
    return f"{s.supabase_url}/auth/v1"


def _admin_headers() -> dict:
    key = get_settings().supabase_secret_key
    h = {"apikey": key, "Content-Type": "application/json"}
    if key.startswith("eyJ"):  # legacy service_role JWT must ALSO be sent as a bearer token; sb_secret_ keys must not
        h["Authorization"] = f"Bearer {key}"
    return h


def _public_headers() -> dict:
    s = get_settings()
    return {"apikey": s.supabase_anon_key or s.supabase_secret_key, "Content-Type": "application/json"}


def _msg(r: requests.Response) -> str:
    try:
        j = r.json()
        return j.get("msg") or j.get("error_description") or j.get("message") or j.get("error") or r.text[:200]
    except ValueError:
        return r.text[:200]


def create_user(email: str, password: str, name: str, role: str) -> str:
    """Creates a confirmed user. Returns the new auth user id (uuid string)."""
    try:
        r = requests.post(
            f"{_base()}/admin/users",
            json={"email": email, "password": password, "email_confirm": True, "user_metadata": {"name": name, "role": role}},
            headers=_admin_headers(),
            timeout=TIMEOUT,
        )
    except requests.RequestException as e:
        raise err(502, "The sign-in service is unreachable. Try again.") from e
    if r.status_code in (200, 201):
        return r.json()["id"]
    text = _msg(r).lower()
    if r.status_code == 422 and ("already" in text or "exists" in text or "registered" in text):
        raise err(409, "An account with this email already exists.")
    if r.status_code == 422 and "password" in text:
        raise err(422, "Password must be at least 8 characters long.")
    raise err(502, "Could not create the account.")


def delete_user(user_id: str, strict: bool = False) -> None:
    """Removes the auth user. Default: best-effort rollback when our own DB insert failed after the user was created.
    strict=True (account deletion): a failure raises 502."""
    try:
        r = requests.delete(f"{_base()}/admin/users/{user_id}", headers=_admin_headers(), timeout=TIMEOUT)
    except requests.RequestException as e:
        if strict:
            raise err(502, "The sign-in service is unreachable. Try again.") from e
        return
    if strict and r.status_code not in (200, 204, 404):
        raise err(502, "Could not remove the sign-in account.")


def recover(email: str, redirect_to: str) -> None:
    """Asks Supabase to email a password-reset link. The caller never reveals whether the email exists, so failures are ignored here."""
    try:
        requests.post(f"{_base()}/recover", params={"redirect_to": redirect_to}, json={"email": email}, headers=_public_headers(), timeout=TIMEOUT)
    except requests.RequestException:
        pass


def update_password(access_token: str, password: str) -> None:
    """Sets a new password for the owner of `access_token` (the token from the emailed reset link)."""
    h = _public_headers()
    h["Authorization"] = f"Bearer {access_token}"
    try:
        r = requests.put(f"{_base()}/user", json={"password": password}, headers=h, timeout=TIMEOUT)
    except requests.RequestException as e:
        raise err(502, "The sign-in service is unreachable. Try again.") from e
    if r.status_code == 200:
        return
    if r.status_code in (401, 403):
        raise err(401, "This reset link has expired or was already used. Request a new one.")
    text = _msg(r).lower()
    if r.status_code == 422 and ("different" in text or "same" in text):
        raise err(422, "Choose a password you have not used before.")
    if r.status_code == 422:
        raise err(422, "Password must be at least 8 characters long.")
    raise err(502, "Could not change the password. Try again.")


def _token(grant: str, body: dict) -> dict:
    try:
        r = requests.post(f"{_base()}/token", params={"grant_type": grant}, json=body, headers=_public_headers(), timeout=TIMEOUT)
    except requests.RequestException as e:
        raise err(502, "The sign-in service is unreachable. Try again.") from e
    if r.status_code == 200:
        j = r.json()
        return {"accessToken": j["access_token"], "refreshToken": j.get("refresh_token")}
    if r.status_code in (400, 401, 422):
        raise err(401, "Incorrect email or password entered." if grant == "password" else "Your session has expired.")
    raise err(502, "The sign-in service had a problem. Try again.")


def password_login(email: str, password: str) -> dict:
    return _token("password", {"email": email, "password": password})


def refresh(refresh_token: str) -> dict:
    return _token("refresh_token", {"refresh_token": refresh_token})


def logout(access_token: str, scope: str = "local") -> None:
    """scope "global" ends every session of the user (used after a password reset)."""
    try:
        h = _public_headers()
        h["Authorization"] = f"Bearer {access_token}"
        requests.post(f"{_base()}/logout", params={"scope": scope}, headers=h, timeout=TIMEOUT)
    except requests.RequestException:
        pass


def get_user(access_token: str) -> dict | None:
    """Asks Supabase 'who owns this token?'. Used for legacy HS256 projects (no JWKS)."""
    try:
        h = _public_headers()
        h["Authorization"] = f"Bearer {access_token}"
        r = requests.get(f"{_base()}/user", headers=h, timeout=TIMEOUT)
    except requests.RequestException:
        return None
    return r.json() if r.status_code == 200 else None
