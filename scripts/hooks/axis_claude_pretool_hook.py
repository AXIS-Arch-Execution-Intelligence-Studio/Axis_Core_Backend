#!/usr/bin/env python3
"""Claude Code `PreToolUse` + `PostToolUse` hook: the structural check before the agent writes or edits a file.

Before Write / Edit / MultiEdit it sends the file path and the new text to A.X.I.S. (POST /rag/file-check). If the change adds
a dependency the architecture canvas does not allow, it answers `permissionDecision: "ask"`, so Claude Code shows its own native
yes/no prompt with the reason. After the tool ran (= the developer said yes) the PostToolUse half records the answer (POST /rag/decision).
A "no" never runs the tool, so no PostToolUse follows; the check stays in the audit log as a conflict without an approval.

Setup: set AXIS_URL and AXIS_KEY in Claude Code's environment, then register this file for both events (README, "Connect a coding agent").
Standard library only. It NEVER blocks on its own failure: A.X.I.S. slow, down or misconfigured -> it prints nothing and the tool runs.
"""
import json
import os
import sys
import tempfile
import urllib.request

TIMEOUT_S = 4.0
EDIT_TOOLS = {"Write", "Edit", "MultiEdit"}


def post(path: str, body: dict) -> dict:
    req = urllib.request.Request(
        os.environ["AXIS_URL"].rstrip("/") + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {os.environ['AXIS_KEY']}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
        return json.load(r)


def new_text(tool: str, tool_input: dict) -> str:
    """The text the tool is about to put into the file."""
    if tool == "Write":
        return tool_input.get("content", "")
    if tool == "Edit":
        return tool_input.get("new_string", "")
    return "\n".join(e.get("new_string", "") for e in tool_input.get("edits", []))


def state_file(tool_use_id: str) -> str:
    return os.path.join(tempfile.gettempdir(), "axis_hook_" + "".join(ch for ch in tool_use_id if ch.isalnum() or ch in "-_"))


def pre(payload: dict, call=post) -> dict | None:
    tool, tin = payload.get("tool_name"), payload.get("tool_input") or {}
    if tool not in EDIT_TOOLS or not tin.get("file_path"):
        return None
    root = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    rel = os.path.relpath(tin["file_path"], root).replace(os.sep, "/")
    try:
        res = call("/rag/file-check", {"file_path": rel, "code": new_text(tool, tin)[:200000], "agent": "Claude Code"})
    except Exception:  # noqa: BLE001  A.X.I.S. unreachable: allow
        return None
    if res.get("decision") != "confirm":
        return None
    if payload.get("tool_use_id"):
        with open(state_file(payload["tool_use_id"]), "w") as f:
            json.dump({"checkId": res.get("checkId"), "request": f"{tool} {rel}"}, f)
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                   "permissionDecisionReason": f"A.X.I.S.: {res.get('question') or res.get('reason')}"}}


def post_tool(payload: dict, call=post) -> None:
    """The tool ran after we asked: the developer approved. Record it against the check."""
    tid = payload.get("tool_use_id")
    path = state_file(tid) if tid else None
    if not path or not os.path.exists(path):
        return
    try:
        with open(path) as f:
            st = json.load(f)
        os.remove(path)
        call("/rag/decision", {"request": st["request"], "approved": True, "check_id": st["checkId"], "agent": "Claude Code", "channel": "elicitation"})
    except Exception:  # noqa: BLE001
        pass


def main() -> int:
    if not (os.environ.get("AXIS_URL") and os.environ.get("AXIS_KEY")):
        return 0
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0
    if payload.get("hook_event_name") == "PostToolUse":
        post_tool(payload)
        return 0
    out = pre(payload)
    if out:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
