"""The A.X.I.S. MCP server (FastMCP), mounted by `main.py` at `/mcp` (streamable HTTP).

Three tools, each a thin wrapper over `services/agent_tools.py` (the same functions `/rag/*` uses):
  axis_get_context     - the active rules that matter for a task
  axis_check_request   - does a request break a rule? On a conflict the developer is asked yes/no INSIDE the agent
                         (MCP elicitation) and the answer is recorded; a client without elicitation gets `needs_confirmation`
  axis_record_decision - the chat fallback for that answer
Login is the developer API key (`Authorization: Bearer axis_live_...`), checked on every call. Slow or failing checks never
block: the request is allowed and marked `degraded` (decision in the HTTP-layer rules of AGENTS.md).
"""
import asyncio
import json
import logging
from typing import Annotated

from fastapi.exceptions import HTTPException
from fastmcp import Context, FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers
from mcp import types as mt
from pydantic import Field, StrictBool

from .security import authenticate_api_key
from .services import agent_tools as T

INSTRUCTIONS = """\
A.X.I.S. is the team's "company brain": its current rules, decisions and constraints.
BEFORE writing or changing code for a developer's request, call `axis_check_request` with the request (verbatim).
- status "ok"                 -> proceed.
- status "override_approved"  -> the developer said yes to a conflict; proceed and mention which rule was overridden.
- status "cancelled"          -> the developer said no; do NOT write the code, say what was blocked.
- status "needs_confirmation" -> ask the developer the returned `question` (yes/no) and wait; then call `axis_record_decision`.
Call `axis_get_context` when planning larger work to read the rules that apply.
If A.X.I.S. cannot be reached or is slow, say that team context is unavailable and continue normally.
"""

YES = "Yes, proceed anyway"
NO = "No, cancel the request"

log = logging.getLogger(__name__)
mcp = FastMCP(name="axis", instructions=INSTRUCTIONS)

Text = Annotated[str, Field(min_length=1, max_length=4000)]


async def _key() -> dict:
    """The developer's key from this request's Authorization header (FastMCP hides it unless asked for)."""
    auth = get_http_headers(include={"authorization"}).get("authorization")
    try:
        return await asyncio.to_thread(authenticate_api_key, auth)
    except HTTPException as e:
        raise ToolError(str(e.detail)) from None


async def _run(fn, *args):
    """Run a blocking tool function (database, embedding, LLM) off the event loop; its HTTP errors become tool errors."""
    try:
        return await asyncio.to_thread(fn, *args)
    except HTTPException as e:
        raise ToolError(str(e.detail)) from None


def _agent(ctx: Context) -> str | None:
    """The agent name announced when it connected (e.g. "claude-code"), if any."""
    try:
        return ctx.session.client_params.clientInfo.name
    except AttributeError:
        return None


@mcp.tool
async def axis_get_context(
    query: Annotated[str, Field(min_length=1, max_length=4000, description="What you are about to do")],
    ctx: Context,
    limit: Annotated[int, Field(ge=1, le=20)] = 8,
) -> dict:
    """Get the team's active rules that matter for a task. Call before starting larger work."""
    return await _run(T.get_context, await _key(), query, limit, _agent(ctx))


def _can_ask(ctx: Context) -> bool:
    """Did the client say it can show an elicitation (yes/no) prompt?"""
    caps = ctx.session.client_capabilities
    return bool(caps and caps.elicitation)


def _chat_fallback(out: dict) -> dict:
    return {**out, "status": "needs_confirmation",
            "instruction": "Ask the developer this yes/no question and WAIT, then call axis_record_decision with their answer."}


def _modern(ctx: Context) -> bool:
    """MCP 2026-07-28 clients have no back-channel: the server asks by returning `InputRequiredResult` and is called again with
    the answer. Older clients (most agents today) are asked directly with `ctx.elicit`. Both end in `_finish`."""
    return ctx._is_modern_protocol()  # noqa: SLF001 - FastMCP has no public check yet


async def _finish(key: dict, agent: str | None, request: str, out: dict, approved: bool) -> dict:
    await _run(T.record_decision, key, out["constraint"]["ref"], request, approved, agent, "elicitation", out["checkId"])
    if approved:
        return {**out, "status": "override_approved",
                "instruction": "The developer confirmed. Proceed, and say in your reply which rule was overridden."}
    return {**out, "status": "cancelled", "instruction": "The developer declined. Do NOT write this code; explain what was blocked."}


def _ask(question: str) -> mt.InputRequiredResult:
    schema = {"type": "object", "properties": {"value": {"type": "string", "enum": [YES, NO], "title": "Proceed anyway?"}}, "required": ["value"]}
    return mt.InputRequiredResult(input_requests={"confirm": mt.ElicitRequest(params=mt.ElicitRequestFormParams(message=question, requested_schema=schema))})


@mcp.tool
async def axis_check_request(
    request: Annotated[str, Field(min_length=1, max_length=4000, description="The developer's request, verbatim")],
    ctx: Context,
) -> dict | mt.InputRequiredResult:
    """Check whether a request breaks a team rule BEFORE writing code. On a conflict the developer is asked yes/no."""
    key, agent = await _key(), _agent(ctx)
    answers = ctx.input_responses
    if answers and "confirm" in answers and ctx.request_state:            # second round of a modern client: the answer is here
        out, a = json.loads(ctx.request_state), answers["confirm"]
        return await _finish(key, agent, request, out, a.action == "accept" and (a.content or {}).get("value") == YES)
    out = await _run(T.check_request, key, request, agent)
    if out["decision"] != "confirm":
        return {**out, "status": "ok", "instruction": "No conflict. Proceed."}
    if not _can_ask(ctx):                                                 # no prompt support: the agent asks in chat
        return _chat_fallback(out)
    if _modern(ctx):                                                      # ask by returning; the client calls again with the answer
        res = _ask(out["question"])
        res.request_state = json.dumps(out, default=str)
        return res
    try:                                                                  # the native yes/no prompt, inside the developer's agent
        answer = await ctx.elicit(out["question"], response_type=[YES, NO])
    except Exception as e:  # noqa: BLE001 - the client cannot show it (or the call failed): the agent asks in chat instead
        log.info("elicitation not available (%s: %s); falling back to chat", type(e).__name__, e)
        return _chat_fallback(out)
    return await _finish(key, agent, request, out, answer.action == "accept" and getattr(answer, "data", None) == YES)


@mcp.tool
async def axis_record_decision(
    request: Text,
    approved: Annotated[StrictBool, Field(description="true = the developer chose to proceed anyway; a real boolean, not text")],
    ctx: Context,
    constraint_ref: Annotated[str | None, Field(min_length=1, max_length=40, description="Rule id from the check, e.g. D-104 (omit for a file-change conflict)")] = None,
    check_id: Annotated[str | None, Field(max_length=64, description="checkId from the check; required for a file-change conflict")] = None,
) -> dict:
    """Record the developer's yes/no answer to a conflict question (axis_check_request or axis_check_file_change returned a question)."""
    return await _run(T.record_decision, await _key(), constraint_ref, request, approved, _agent(ctx), "chat", check_id)


@mcp.tool
async def axis_check_file_change(
    file_path: Annotated[str, Field(min_length=1, max_length=1000, description="Repo-relative path of the file about to change")],
    ctx: Context,
    code: Annotated[str | None, Field(max_length=200_000, description="The new text of the file or edit; its imports are checked")] = None,
    imports: Annotated[list[str] | None, Field(max_length=200, description="Imports the change adds, if you do not pass code")] = None,
) -> dict:
    """Structural check BEFORE editing a file: does the change add a dependency the architecture canvas does not allow?
    decision "confirm" means: ask the developer the returned question; record the answer with axis_record_decision."""
    return await _run(T.check_file_change, await _key(), file_path, imports, code, _agent(ctx))
