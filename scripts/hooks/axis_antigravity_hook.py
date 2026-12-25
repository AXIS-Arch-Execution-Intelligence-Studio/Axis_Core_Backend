#!/usr/bin/env python3
"""Google Antigravity hook (`PreInvocation` and `PreToolUse` in `.agents/hooks.json`): the same two A.X.I.S. checks as for Claude Code.

PreInvocation (before the model is called): checks the developer's last message once (repeat model calls in the same turn are
skipped) and, on a rule conflict, injects a system message telling the agent to ask the developer yes/no and record the answer
with the `axis_record_decision` MCP tool.
PreToolUse for write_file / edit_file: the structural check; a conflict answers `decision: "ask"` (Antigravity's own prompt).

Written from Antigravity's hooks page (https://antigravity.google/docs/hooks). NOT yet run inside Antigravity: the field names
`injectSteps`/`systemMessage`, `toolCall.args.Path` and `decision` follow that page and must be confirmed in a real session.
Setup: AXIS_URL and AXIS_KEY in the environment Antigravity runs in. Standard library only. Fail open: any problem prints nothing.
"""
import hashlib
import json
import os
import sys
import tempfile
import urllib.request

TIMEOUT_S = 4.0
WRITE_TOOLS = {"write_file": "Content", "edit_file": "Replacement"}


def post(path: str, body: dict) -> dict:
    req = urllib.request.Request(
        os.environ["AXIS_URL"].rstrip("/") + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {os.environ['AXIS_KEY']}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
        return json.load(r)


def seen_before(conversation: str, text: str) -> bool:
    """True when this exact user message was already checked in this conversation (PreInvocation fires on every model call)."""
    name = hashlib.sha256(f"{conversation}\n{text}".encode()).hexdigest()[:32]
    path = os.path.join(tempfile.gettempdir(), f"axis_ag_{name}")
    if os.path.exists(path):
        return True
    open(path, "w").close()
    return False


def pre_invocation(payload: dict, call=post) -> dict | None:
    prompt = (payload.get("lastUserInput") or "").strip()
    if not prompt or seen_before(str(payload.get("conversationId", "")), prompt):
        return None
    try:
        res = call("/rag/check", {"request": prompt[:4000], "agent": "Antigravity"})
    except Exception:  # noqa: BLE001
        return None
    con = res.get("constraint")
    if res.get("decision") != "confirm" or not con:
        return None
    text = (f"A.X.I.S. says the developer's request conflicts with team rule {con['ref']} ({con['severity']}): {con['title']}. {res.get('reason', '')}\n"
            f"BEFORE doing anything else, ask the developer this yes/no question and wait: \"{res.get('question')}\"\n"
            f"Then call the axis_record_decision tool (constraint_ref=\"{con['ref']}\", approved=true or false, request=the original request, "
            f"check_id=\"{res.get('checkId', '')}\"). If the answer is no, do not do the conflicting part.")
    return {"injectSteps": [{"systemMessage": {"systemMessage": text}}]}


def pre_tool_use(payload: dict, call=post) -> dict | None:
    tc = payload.get("toolCall") or {}
    field = WRITE_TOOLS.get(tc.get("name"))
    args = tc.get("args") or {}
    if not field or not args.get("Path"):
        return None
    root = (payload.get("workspacePaths") or [payload.get("cwd") or os.getcwd()])[0]
    rel = os.path.relpath(args["Path"], root).replace(os.sep, "/")
    try:
        res = call("/rag/file-check", {"file_path": rel, "code": str(args.get(field, ""))[:200000], "agent": "Antigravity"})
    except Exception:  # noqa: BLE001
        return None
    if res.get("decision") != "confirm":
        return None
    return {"decision": "ask", "reason": f"A.X.I.S.: {res.get('question') or res.get('reason')}"}


def main() -> int:
    if not (os.environ.get("AXIS_URL") and os.environ.get("AXIS_KEY")):
        return 0
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0
    event = payload.get("hookEventName")
    out = pre_invocation(payload) if event == "PreInvocation" else pre_tool_use(payload) if event == "PreToolUse" else None
    if out:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
