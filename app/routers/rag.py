"""Endpoints for the developers' coding agents (HTTP). Auth = API key, not a login. Logic: services/agent_tools.py."""
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from ..security import require_api_key
from ..services import agent_tools as T

router = APIRouter(prefix="/rag", tags=["rag (agents)"])


class ContextIn(BaseModel):
    query: str = Field(min_length=1, max_length=4000)
    limit: int = Field(default=8, ge=1, le=20)
    agent: str | None = None


@router.post("/context")
def context(body: ContextIn, key: dict = Depends(require_api_key)):
    return T.get_context(key, body.query, body.limit, body.agent)


class CheckIn(BaseModel):
    request: str = Field(min_length=1, max_length=4000)
    agent: str | None = None


@router.post("/check")
def check(body: CheckIn, key: dict = Depends(require_api_key)):
    return T.check_request(key, body.request, body.agent)


class DecisionIn(BaseModel):
    constraint_ref: str | None = None      # empty for a file-change (structural) conflict; then check_id is required
    request: str = Field(min_length=1, max_length=4000)
    approved: bool
    agent: str | None = None
    channel: str = "mcp"
    check_id: str | None = None      # the "checkId" returned by /rag/check (optional)


@router.post("/decision", status_code=201)
def decision(body: DecisionIn, key: dict = Depends(require_api_key)):
    return T.record_decision(key, body.constraint_ref, body.request, body.approved, body.agent, body.channel, body.check_id)


class FileCheckIn(BaseModel):
    file_path: str = Field(min_length=1, max_length=1000)
    imports: list[str] = Field(default_factory=list, max_length=200)
    code: str | None = Field(default=None, max_length=200_000)      # new text of the file or edit; imports are read from it
    agent: str | None = None


@router.post("/file-check")
def file_check(body: FileCheckIn, key: dict = Depends(require_api_key)):
    return T.check_file_change(key, body.file_path, body.imports, body.code, body.agent)
