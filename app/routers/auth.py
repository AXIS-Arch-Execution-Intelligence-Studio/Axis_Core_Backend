"""Accounts. Only leads / managers exist as users (developers use API keys).

Supabase Auth owns the password; we own the profile row (profile) and the organization.
"""
import re

from fastapi import APIRouter, Depends, Header, Response
from pydantic import BaseModel

from .. import supabase_admin as sb
from ..db import conn
from ..errors import err
from ..security import current_user, verify_supabase_token

router = APIRouter(prefix="/auth", tags=["auth"])
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ROLES = ("Technical Lead", "Project Manager")        # what the frontend sends and shows
ROLE_DB = {"Technical Lead": "technical_lead", "Project Manager": "project_manager"}   # what the profile table holds
ROLE_API = {v: k for k, v in ROLE_DB.items()}


class Login(BaseModel):
    email: str
    password: str


class Signup(BaseModel):
    name: str
    email: str
    password: str
    role: str = "Technical Lead"          # the frontend does not send it; the mock also defaulted to Technical Lead
    organization: str | None = None        # optional: name of the organization to create


class Refresh(BaseModel):
    refreshToken: str


def _validate(name: str, email: str, password: str, role: str) -> tuple[str, str]:
    name, email = name.strip(), email.strip().lower()
    if not name:
        raise err(422, "Please enter your name.")
    if not EMAIL.match(email):
        raise err(422, "Enter a valid email address.")
    if len(password) < 8:
        raise err(422, "Password must be at least 8 characters long.")
    if role not in ROLES:
        raise err(422, "Role must be Technical Lead or Project Manager.")
    return name, email


@router.post("/signup")
def signup(body: Signup):
    name, email = _validate(body.name, body.email, body.password, body.role)
    uid = sb.create_user(email, body.password, name, ROLE_DB[body.role])  # 1) account in Supabase Auth (409 if the email exists)
    try:
        with conn() as c:                                                 # 2) our profile + organization, one transaction
            org = c.execute("insert into organization (name) values (%s) returning id",
                            ((body.organization or f"{name}'s organization").strip()[:255],)).fetchone()
            c.execute("insert into profile (id, organization_id, name, role) values (%s,%s,%s,%s)", (uid, org["id"], name, ROLE_DB[body.role]))
    except Exception:
        sb.delete_user(uid)                                               # do not leave a half-created account behind
        raise err(500, "Could not create the account.")
    return sb.password_login(email, body.password)


@router.post("/login")
def login(body: Login):
    session = sb.password_login(body.email.strip().lower(), body.password)
    claims = verify_supabase_token(session["accessToken"])
    with conn() as c:
        if not c.execute("select 1 from profile where id=%s", (claims["sub"],)).fetchone():
            raise err(401, "Incorrect email or password entered.")  # a Supabase user that is not a lead/manager
    return session


@router.post("/refresh")
def refresh(body: Refresh):
    return sb.refresh(body.refreshToken)


@router.post("/logout", status_code=204)
def logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.lower().startswith("bearer "):
        sb.logout(authorization.split(" ", 1)[1].strip())   # best effort: ends the Supabase session
    return Response(status_code=204)


@router.get("/me")
def me(user: dict = Depends(current_user)):
    return {"name": user["name"], "email": user["email"], "role": ROLE_API.get(user["role"], user["role"])}


class NewMember(BaseModel):
    name: str
    email: str
    password: str
    role: str = "Technical Lead"


@router.post("/members", status_code=201, tags=["team"])
def add_member(body: NewMember, user: dict = Depends(current_user)):
    """A lead/manager creates an account for a colleague in the SAME organization (this is the only way in besides /signup)."""
    name, email = _validate(body.name, body.email, body.password, body.role)
    uid = sb.create_user(email, body.password, name, ROLE_DB[body.role])
    try:
        with conn() as c:
            c.execute("insert into profile (id, organization_id, name, role) values (%s,%s,%s,%s)", (uid, user["organization_id"], name, ROLE_DB[body.role]))
    except Exception:
        sb.delete_user(uid)
        raise err(500, "Could not create the account.")
    return {"name": name, "email": email, "role": body.role}
